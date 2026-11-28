/*
 * rpm.c -- RPM package parsing: lead, signature header, main header
 *          (big-endian index store) and the compressed cpio payload.
 *
 * Metadata comes from the header tags; the payload is handed to
 * libarchive (cpio + any compression) for staging.
 */
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <archive.h>
#include <archive_entry.h>

#include "pkgbridge.h"

/* header/tag constants */
#define RPM_LEAD_SIZE     96
#define RPM_HDR_MAGIC     "\x8e\xad\xe8"
#define RPM_HDR_MAGIC_LEN 4

#define RPMTAG_NAME        1000
#define RPMTAG_VERSION     1001
#define RPMTAG_RELEASE     1002
#define RPMTAG_SUMMARY     1004
#define RPMTAG_DESCRIPTION 1005
#define RPMTAG_SIZE        1009
#define RPMTAG_LICENSE     1014
#define RPMTAG_PACKAGER    1015
#define RPMTAG_URL         1020
#define RPMTAG_ARCH        1022
#define RPMTAG_REQUIREFLAGS  1048
#define RPMTAG_REQUIRENAME   1049
#define RPMTAG_REQUIREVERSION 1050
#define RPMTAG_CONFLICTNAME  1054
#define RPMTAG_PAYLOADFORMAT 1124
#define RPMTAG_PAYLOADCOMPRESSOR 1125

#define RPM_TYPE_STRING         6
#define RPM_TYPE_BIN            7
#define RPM_TYPE_STRING_ARRAY   8
#define RPM_TYPE_I18NSTRING     9

/* rpm sense flags */
#define RPMSENSE_LESS     (1 << 1)
#define RPMSENSE_GREATER  (1 << 2)
#define RPMSENSE_EQUAL    (1 << 3)
#define RPMSENSE_PREREQ   (1 << 6)
#define RPMSENSE_INTERP   (1 << 8)
#define RPMSENSE_RPMLIB   (1 << 24)

typedef struct {
        const uint8_t *buf;
        size_t len;
        size_t index_off;    /* offset of index entries */
        size_t data_off;     /* offset of data store */
        size_t nindex;
} rpm_header;

static uint32_t be32(const uint8_t *p)
{
        return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
               ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static int rpm_header_parse(const uint8_t *buf, size_t len, size_t off,
                            rpm_header *h)
{
        if (off + 16 > len) return -1;
        if (memcmp(buf + off, RPM_HDR_MAGIC, 3) != 0) return -1;
        if (buf[off + 3] != 1) return -1;

        uint32_t nindex = be32(buf + off + 8);
        uint32_t hsize  = be32(buf + off + 12);

        h->buf = buf;
        h->len = len;
        h->nindex = nindex;
        h->index_off = off + 16;
        h->data_off = off + 16 + (size_t)nindex * 16;

        if (h->data_off + hsize > len) return -1;
        return 0;
}

typedef struct {
        uint32_t tag, type, offset, count;
} rpm_idx;

static bool rpm_index_get(const rpm_header *h, uint32_t tag, rpm_idx *out)
{
        for (uint32_t i = 0; i < h->nindex; i++) {
                const uint8_t *p = h->buf + h->index_off + (size_t)i * 16;
                if (be32(p) == tag) {
                        out->tag = tag;
                        out->type = be32(p + 4);
                        out->offset = be32(p + 8);
                        out->count = be32(p + 12);
                        return true;
                }
        }
        return false;
}

/* bounds-checked pointer into the data store */
static const uint8_t *rpm_data(const rpm_header *h, const rpm_idx *ix)
{
        size_t pos = h->data_off + ix->offset;
        if (pos >= h->len) return NULL;
        return h->buf + pos;
}

static char *rpm_string(const rpm_header *h, uint32_t tag)
{
        rpm_idx ix;
        const uint8_t *d;
        size_t n, i;

        if (!rpm_index_get(h, tag, &ix)) return NULL;
        d = rpm_data(h, &ix);
        if (!d) return NULL;
        n = h->len - (size_t)(d - h->buf);
        for (i = 0; i < n; i++)
                if (d[i] == '\0')
                        return xstrdup((const char *)d);
        return NULL;
}

/* collect an array of strings */
#define RPM_MAX_COUNT (1u << 20)   /* sane upper bound on tag counts */

static char **rpm_string_array(const rpm_header *h, uint32_t tag, size_t *count)
{
        rpm_idx ix;
        const uint8_t *d, *end;
        char **out;
        size_t n = 0;

        *count = 0;
        if (!rpm_index_get(h, tag, &ix) || ix.count == 0) return NULL;
        if (ix.count > RPM_MAX_COUNT) return NULL;   /* malicious header */
        d = rpm_data(h, &ix);
        if (!d) return NULL;
        end = h->buf + h->len;
        out = xmalloc(ix.count * sizeof(char *));

        const uint8_t *p = d;
        for (uint32_t i = 0; i < ix.count && p < end; i++) {
                const uint8_t *q = p;
                while (q < end && *q != '\0') q++;
                if (q >= end) break;
                out[n++] = xstrdup((const char *)p);
                p = q + 1;
        }
        *count = n;
        if (n == 0) { free(out); return NULL; }
        return out;
}

static int32_t *rpm_int32_array(const rpm_header *h, uint32_t tag, size_t *count)
{
        rpm_idx ix;
        const uint8_t *d;
        int32_t *out;

        *count = 0;
        if (!rpm_index_get(h, tag, &ix) || ix.count == 0) return NULL;
        if (ix.type != 4) return NULL;
        if (ix.count > RPM_MAX_COUNT) return NULL;
        d = rpm_data(h, &ix);
        if (!d || h->data_off + ix.offset + (size_t)ix.count * 4 > h->len) return NULL;
        out = xmalloc((size_t)ix.count * 4);
        for (uint32_t i = 0; i < ix.count; i++)
                out[i] = (int32_t)be32(d + (size_t)i * 4);
        *count = ix.count;
        return out;
}

static void free_str_array(char **a, size_t n)
{
        if (!a) return;
        for (size_t i = 0; i < n; i++) free(a[i]);
        free(a);
}

/* Parse the file, returning malloc'd file buffer, header offsets. */
typedef struct {
        uint8_t *buf;
        size_t   len;
        rpm_header sig;      /* signature header  */
        rpm_header main;     /* main header       */
        size_t   payload_off;
} rpm_file;

static void rpm_file_close(rpm_file *r)
{
        free(r->buf);
        memset(r, 0, sizeof(*r));
}

static int rpm_file_open(const char *path, rpm_file *r)
{
#define RPM_MAX_FILE (2ULL << 30)   /* 2 GiB sanity cap */
        memset(r, 0, sizeof(*r));
        r->buf = (uint8_t *)fs_read_file_cap(path, RPM_MAX_FILE, &r->len);
        if (!r->buf || r->len < RPM_LEAD_SIZE + 32) {
                pb_err("%s: too small to be an RPM", path);
                free(r->buf);
                return -1;
        }
        if (r->buf[0] != 0xED || r->buf[1] != 0xAB || r->buf[2] != 0xEE || r->buf[3] != 0xDB) {
                pb_err("%s: bad RPM magic", path);
                free(r->buf);
                return -1;
        }

        size_t sig_off = RPM_LEAD_SIZE;
        if (rpm_header_parse(r->buf, r->len, sig_off, &r->sig) != 0) {
                pb_err("%s: bad signature header", path);
                free(r->buf);
                return -1;
        }
        size_t sig_size = 16 + r->sig.nindex * 16 +
                          be32(r->buf + sig_off + 12);
        size_t pad = (8 - (sig_size % 8)) % 8;
        size_t main_off = sig_off + sig_size + pad;

        if (rpm_header_parse(r->buf, r->len, main_off, &r->main) != 0) {
                pb_err("%s: bad main header", path);
                free(r->buf);
                return -1;
        }
        size_t main_size = 16 + r->main.nindex * 16 +
                           be32(r->buf + main_off + 12);
        r->payload_off = main_off + main_size;
        return 0;
}

static void sense_to_op(uint32_t flags, char *op, size_t sz)
{
        op[0] = '\0';
        if (flags & RPMSENSE_GREATER) strncat(op, ">", sz - strlen(op) - 1);
        if (flags & RPMSENSE_LESS)    strncat(op, "<", sz - strlen(op) - 1);
        if (flags & RPMSENSE_EQUAL)   strncat(op, "=", sz - strlen(op) - 1);
}

static bool rpm_dep_skip(const char *name, uint32_t flags)
{
        if (flags & RPMSENSE_RPMLIB) return true;
        if (name[0] == '/') return true;         /* file dependencies        */
        if (str_starts_with(name, "rpmlib(")) return true;
        if (str_starts_with(name, "config(")) return true;
        if (str_starts_with(name, "rtld(")) return true;
        if (str_starts_with(name, "pkgconfig(")) return false; /* handled by depmap */
        if (str_starts_with(name, "perl(")) return true;       /* perl modules: skip */
        if (str_starts_with(name, "python")) return false;     /* python3.11 etc.   */
        if (strcmp(name, "glibc") == 0 || strcmp(name, "libc") == 0) return true;
        return false;
}

int rpm_read_meta(const char *path, pkg_meta *m)
{
        rpm_file r;
        char *s;
        int32_t *flags = NULL;
        size_t nflags = 0;

        meta_init(m, FMT_RPM);
        if (rpm_file_open(path, &r) != 0) return -1;

        if ((s = rpm_string(&r.main, RPMTAG_NAME)))    { m->name = s; s = NULL; }
        if ((s = rpm_string(&r.main, RPMTAG_VERSION))) { m->version = s; s = NULL; }
        if ((s = rpm_string(&r.main, RPMTAG_RELEASE))) { m->release = s; s = NULL; }
        if ((s = rpm_string(&r.main, RPMTAG_ARCH)))    { m->arch = s; s = NULL; }
        if ((s = rpm_string(&r.main, RPMTAG_SUMMARY))) {
                m->summary = s;
                s = NULL;
        }
        if ((s = rpm_string(&r.main, RPMTAG_DESCRIPTION))) {
                m->description = s;
                s = NULL;
        }
        if ((s = rpm_string(&r.main, RPMTAG_URL)))     { m->url = s; s = NULL; }
        if ((s = rpm_string(&r.main, RPMTAG_LICENSE))) { m->license = s; s = NULL; }
        if ((s = rpm_string(&r.main, RPMTAG_PACKAGER))) { m->maintainer = s; s = NULL; }

        {
                size_t nsize = 0;
                int32_t *sz = rpm_int32_array(&r.main, RPMTAG_SIZE, &nsize);
                if (sz && nsize) { m->size = sz[0]; free(sz); }
        }

        if (!m->summary && m->description) m->summary = xstrdup(m->description);
        if (!m->description && m->summary) m->description = xstrdup(m->summary);
        if (!m->distro) m->distro = xstrdup("rpm");

        /* requirements */
        {
                size_t nnames = 0, nvers = 0;
                char **names = rpm_string_array(&r.main, RPMTAG_REQUIRENAME, &nnames);
                char **vers  = rpm_string_array(&r.main, RPMTAG_REQUIREVERSION, &nvers);
                flags = rpm_int32_array(&r.main, RPMTAG_REQUIREFLAGS, &nflags);

                for (size_t i = 0; i < nnames; i++) {
                        const char *nm = names[i];
                        uint32_t fl = (i < nflags && flags) ? (uint32_t)flags[i] : 0;
                        if (rpm_dep_skip(nm, fl)) continue;
                        char op[8];
                        sense_to_op(fl, op, sizeof(op));
                        /* strip "(64bit)" decorations from soname deps */
                        char clean[256];
                        snprintf(clean, sizeof(clean), "%s", nm);
                        char *paren = strchr(clean, '(');
                        if (paren) *paren = '\0';
                        meta_add_dep_full(m, clean, op, (i < nvers && vers && vers[i][0]) ? vers[i] : "");
                }
                free_str_array(names, nnames);
                free_str_array(vers, nvers);
                free(flags);
        }

        int rc = (m->name && *m->name && m->version && *m->version) ? 0 : -1;
        if (rc != 0)
                pb_err("%s: RPM header did not contain name/version", path);
        rpm_file_close(&r);
        return rc;
}

int stage_cpio_file(const char *file, const char *dest_root,
                    remap_fn remap, void *ud, stage_stats *st);

int rpm_stage(const char *path, const char *dest_root,
              remap_fn remap, void *ud, stage_stats *st)
{
        rpm_file r;
        char *payload = NULL;
        int rc = -1;

        if (rpm_file_open(path, &r) != 0) return -1;

        /* sanity: PAYLOADFORMAT must be cpio */
        {
                rpm_idx ix;
                const uint8_t *d;
                if (rpm_index_get(&r.main, RPMTAG_PAYLOADFORMAT, &ix) &&
                    (d = rpm_data(&r.main, &ix)) != NULL) {
                        if (strncmp((const char *)d, "cpio", 4) != 0)
                                pb_warn("unusual payload format (expected cpio)");
                }
        }

        if (r.payload_off >= r.len) {
                pb_err("%s: no payload found", path);
                goto out;
        }

        pb_debug("rpm: len=%zu payload_off=%zu dump=%zu", r.len, r.payload_off,
                 r.len - r.payload_off);
        payload = stage_new_dir("rpm");
        if (!payload) goto out;
        {
                char *pf = path_join(payload, "payload.cpio");
                if (!pf) goto out;
                rc = fs_write_file(pf, r.buf + r.payload_off,
                                   r.len - r.payload_off, 0644);
                if (rc != 0) {
                        pb_err("cannot dump RPM payload: %s", strerror(errno));
                        free(pf);
                        goto out;
                }
                rc = stage_cpio_file(pf, dest_root, remap, ud, st);
                free(pf);
        }

out:
        free(payload);
        rpm_file_close(&r);
        return rc;
}
