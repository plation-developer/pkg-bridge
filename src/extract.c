/*
 * extract.c -- format detection and payload staging for foreign packages.
 *
 *   .deb  : ar(5) archive; control.tar.* + data.tar.* members, each a
 *           compressed tar (libarchive: ar + tar + all filters).
 *   .apk  : concatenated gzip-member tar segments (v2).  Each segment is
 *           walked separately with zlib (single-member inflate) so the
 *           next segment offset is known exactly.
 *   .pkg.tar.* : single compressed tar with .PKGINFO (libarchive).
 *   .rpm  : handled by rpm.c (cpio payload after the header store).
 */
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <zlib.h>

#include <archive.h>
#include <archive_entry.h>

#include "pkgbridge.h"

static bool gz_file_multimember(const char *path);

/* ----------------------------------------------------------- libarchive -- */

#define LA_TAR  (1u << 0)
#define LA_CPIO (1u << 1)
#define LA_AR   (1u << 2)
#define LA_ISO  (1u << 3)

static int la_support(struct archive *a, unsigned formats)
{
        int rc = 0;
        rc |= archive_read_support_format_tar(a);
        if (formats & LA_CPIO) rc |= archive_read_support_format_cpio(a);
        if (formats & LA_AR)   rc |= archive_read_support_format_ar(a);
        if (formats & LA_ISO)  rc |= archive_read_support_format_iso9660(a);
        archive_read_support_filter_all(a);
        return (rc < 0) ? -1 : 0;
}

typedef int (*la_cb)(void *ud, struct archive *a, struct archive_entry *e);

static int la_foreach_file(const char *path, unsigned formats, la_cb cb, void *ud);
static int stage_entry_shim(void *ud, struct archive *a, struct archive_entry *e);

static int la_foreach_fd(int fd, unsigned formats, la_cb cb, void *ud)
{
        struct archive *a;
        struct archive_entry *e;
        int rc = 0, r;

        a = archive_read_new();
        if (!a) return -1;
        if (la_support(a, formats) != 0) {
                archive_read_free(a);
                return -1;
        }
        if (archive_read_open_fd(a, fd, 65536) != ARCHIVE_OK) {
                pb_err("archive open failed: %s", archive_error_string(a));
                archive_read_free(a);
                return -1;
        }
        while ((r = archive_read_next_header(a, &e)) == ARCHIVE_OK) {
                rc = cb(ud, a, e);
                if (rc != 0) break;
        }
        if (rc == 0 && r != ARCHIVE_EOF && r < ARCHIVE_WARN) {
                pb_err("archive read error: %s", archive_error_string(a));
                rc = -1;
        }
        archive_read_free(a);
        return rc;
}

static int la_foreach_mem(const void *buf, size_t len, unsigned formats,
                          la_cb cb, void *ud)
{
        struct archive *a;
        struct archive_entry *e;
        int rc = 0, r;

        a = archive_read_new();
        if (!a) return -1;
        if (la_support(a, formats) != 0) {
                archive_read_free(a);
                return -1;
        }
        if (archive_read_open_memory(a, (void *)buf, len) != ARCHIVE_OK) {
                archive_read_free(a);
                return -1;
        }
        while ((r = archive_read_next_header(a, &e)) == ARCHIVE_OK) {
                rc = cb(ud, a, e);
                if (rc != 0) break;
        }
        if (rc == 0 && r != ARCHIVE_EOF && r < ARCHIVE_WARN) {
                pb_err("archive read error: %s", archive_error_string(a));
                rc = -1;
        }
        archive_read_free(a);
        return rc;
}

/* ------------------------------------------------------------ detection -- */

pb_format foreign_detect(const char *path, char *detail, size_t detail_sz)
{
        unsigned char head[16];
        unsigned char probe[40960]; /* must cover 0x8008 magic offset */
        ssize_t n;
        const char *base = path_basename(path);

        if (detail && detail_sz) detail[0] = '\0';

        if (fs_is_dir(path)) {
                char *apprun = path_join(path, "AppRun");
                char *usr = path_join(path, "usr");
                bool ok = fs_exists(apprun) || fs_is_dir(usr);
                free(apprun);
                free(usr);
                if (ok) {
                        snprintf(detail, detail_sz, "AppImage directory");
                        return FMT_APPDIR;
                }
                return FMT_UNKNOWN;
        }

        int fd = open(path, O_RDONLY);
        if (fd < 0) return FMT_UNKNOWN;
        n = read(fd, head, sizeof(head));
        if (n < 8) { close(fd); return FMT_UNKNOWN; }

        /* squashfs / ELF -> AppImage types need a wider probe */
        memset(probe, 0, sizeof(probe));
        (void)lseek(fd, 0, SEEK_SET);
        ssize_t got = read(fd, probe, sizeof(probe));
        close(fd);
        (void)got;

        if (memcmp(head, "!<arch>\n", 8) == 0) {
                /* ar member names: "debian-binary", "control.tar.*", "data.tar.*" */
                char names[49];
                memcpy(names, probe + 8, 48);
                names[48] = '\0';
                if (strstr(names, "debian-binary") || strstr(names, "control.tar") ||
                    strstr(names, "data.tar")) {
                        snprintf(detail, detail_sz, "Debian binary package");
                        return FMT_DEB;
                }
                snprintf(detail, detail_sz, "ar archive (not a .deb)");
                return FMT_UNKNOWN;
        }

        if (head[0] == 0xED && head[1] == 0xAB && head[2] == 0xEE && head[3] == 0xDB) {
                snprintf(detail, detail_sz, "RPM package");
                return FMT_RPM;
        }

        if (head[0] == 0x7F && head[1] == 'E' && head[2] == 'L' && head[3] == 'F') {
                if (probe[0x8008] == 'A' && probe[0x8009] == 'I' && probe[0x800a] == 1) {
                        snprintf(detail, detail_sz, "AppImage type 1 (ISO9660)");
                        return FMT_APPIMAGE_T1;
                }
                if (probe[0x8008] == 'A' && probe[0x8009] == 'I' && probe[0x800a] == 2) {
                        snprintf(detail, detail_sz, "AppImage type 2 (squashfs)");
                        return FMT_APPIMAGE_T2;
                }
                /* type 3: no magic; try squashfs at computed offset */
                {
                        long off = ai_sqfs_offset(path);
                        if (off > 0) {
                                FILE *f = fopen(path, "rb");
                                unsigned char sq[4] = { 0 };
                                bool ok = false;
                                if (f) {
                                        if (fseek(f, off, SEEK_SET) == 0 && fread(sq, 1, 4, f) == 4 &&
                                            memcmp(sq, "hsqs", 4) == 0)
                                                ok = true;
                                        fclose(f);
                                }
                                if (ok) {
                                        snprintf(detail, detail_sz, "AppImage type 3 (squashfs)");
                                        return FMT_APPIMAGE_T3;
                                }
                        }
                }
                snprintf(detail, detail_sz, "raw ELF binary");
                return FMT_UNKNOWN;
        }

        /* gzip: apk (multi-member) vs .pkg.tar.gz (single member) */
        if (head[0] == 0x1F && head[1] == 0x8B) {
                bool multi = gz_file_multimember(path);
                if (multi) {
                        snprintf(detail, detail_sz, "Alpine package (v2)");
                        return FMT_APK;
                }
                if (str_ends_with(base, ".apk")) {
                        snprintf(detail, detail_sz, "Alpine package (single stream)");
                        return FMT_APK;
                }
                snprintf(detail, detail_sz, "Arch package (gz)");
                return FMT_ARCH;
        }

        /* zstd / xz / bzip2: Arch .pkg.tar.* */
        if (head[0] == 0x28 && head[1] == 0xB5 && head[2] == 0x2F && head[3] == 0xFD) {
                snprintf(detail, detail_sz, "Arch package (zstd)");
                return FMT_ARCH;
        }
        if (head[0] == 0xFD && head[1] == '7' && head[2] == 'z' &&
            head[3] == 'X' && head[4] == 'Z') {
                snprintf(detail, detail_sz, "Arch package (xz)");
                return FMT_ARCH;
        }
        if (head[0] == 'B' && head[1] == 'Z' && head[2] == 'h') {
                snprintf(detail, detail_sz, "Arch package (bzip2)");
                return FMT_ARCH;
        }

        /* plain ustar: uncompressed .pkg.tar or uncompressed .apk */
        if (memcmp(probe + 257, "ustar", 5) == 0) {
                if (str_ends_with(base, ".apk")) {
                        snprintf(detail, detail_sz, "Alpine package (uncompressed v2)");
                        return FMT_APK;
                }
                snprintf(detail, detail_sz, "Arch package (uncompressed)");
                return FMT_ARCH; /* parsers will fail loudly if this is a plain tarball */
        }

        /* extension last resort */
        if (str_ends_with(base, ".deb"))  return FMT_DEB;
        if (str_ends_with(base, ".rpm"))  return FMT_RPM;
        if (str_ends_with(base, ".apk"))  return FMT_APK;
        if (strstr(base, ".pkg.tar"))     return FMT_ARCH;

        return FMT_UNKNOWN;
}

/* ----------------------------------------------------------------- apk --- */

/* Does the file contain more than one gzip member (apk v2 signature)? */
#define APK_MAX_FILE (2ULL << 30)   /* 2 GiB sanity cap on .apk input */

static bool gz_file_multimember(const char *path)
{
        size_t len;
        uint8_t *data = (uint8_t *)fs_read_file_cap(path, APK_MAX_FILE, &len);
        z_stream zs;
        unsigned char out[65536];
        size_t off = 0;
        int members = 0;

        if (!data) return false;
        while (off + 18 <= len && members < 16) {
                if (data[off] != 0x1F || data[off + 1] != 0x8B) break;
                memset(&zs, 0, sizeof(zs));
                if (inflateInit2(&zs, 15 + 16) != Z_OK) break;
                zs.next_in = data + off;
                zs.avail_in = (uInt)(len - off);
                zs.next_out = out;
                zs.avail_out = sizeof(out);
                int r = inflate(&zs, Z_SYNC_FLUSH);
                /* drain the rest of the member */
                while (r == Z_OK || r == Z_BUF_ERROR) {
                        zs.next_out = out;
                        zs.avail_out = sizeof(out);
                        r = inflate(&zs, Z_SYNC_FLUSH);
                        if (r == Z_BUF_ERROR && zs.avail_in == 0) break;
                }
                if (r != Z_STREAM_END) {
                        inflateEnd(&zs);
                        break;
                }
                size_t consumed = (size_t)((uint8_t *)zs.next_in - (data + off));
                inflateEnd(&zs);
                members++;
                if (consumed == 0) break;
                off += consumed;
                /* skip padding zeros between members */
                while (off < len && data[off] == 0) off++;
        }
        free(data);
        return members > 1;
}

/*
 * Decompress exactly one gzip member starting at member_off.
 * Returns malloc'd buffer; *consumed_out = bytes the member used.
 */
static uint8_t *gz_member(const uint8_t *data, size_t len, size_t member_off,
                          size_t *consumed_out, size_t *out_len)
{
        z_stream zs;
        uint8_t *out = NULL;
        size_t out_cap = 1 << 20, out_len_ = 0;

        if (member_off + 18 > len || data[member_off] != 0x1F ||
            data[member_off + 1] != 0x8B)
                return NULL;

        memset(&zs, 0, sizeof(zs));
        if (inflateInit2(&zs, 15 + 16) != Z_OK) return NULL;

        zs.next_in = (uint8_t *)data + member_off;
        zs.avail_in = (uInt)(len - member_off);

        out = xmalloc(out_cap);
        for (;;) {
                int r;
                if (out_len_ + 65536 > out_cap) {
                        out_cap *= 2;
                        out = xrealloc(out, out_cap);
                }
                zs.next_out = out + out_len_;
                zs.avail_out = (uInt)(out_cap - out_len_);
                r = inflate(&zs, Z_NO_FLUSH);
                out_len_ = zs.total_out;
                if (r == Z_STREAM_END) break;
                if (r == Z_OK || r == Z_BUF_ERROR) {
                        if (zs.avail_in == 0 && r == Z_BUF_ERROR) { free(out); inflateEnd(&zs); return NULL; }
                        continue;
                }
                free(out);
                inflateEnd(&zs);
                return NULL;
        }
        size_t consumed = (size_t)((uint8_t *)zs.next_in - (data + member_off));
        inflateEnd(&zs);
        if (consumed_out) *consumed_out = consumed;
        if (out_len) *out_len = out_len_;
        return out;
}

typedef int (*apk_walk_cb)(void *ud, struct archive *a, struct archive_entry *e);

static bool apk_skip_name(const char *name)
{
        static const char *scripts[] = {
                ".pre-install", ".post-install", ".pre-upgrade", ".post-upgrade",
                ".pre-deinstall", ".post-deinstall", ".trigger", NULL
        };
        if (str_starts_with(name, ".SIGN.")) return true;
        for (const char **s = scripts; *s; s++)
                if (strcmp(name, *s) == 0) return true;
        return false;
}

static int apk_walk(const char *path, apk_walk_cb cb, void *ud)
{
        size_t len;
        uint8_t *data = (uint8_t *)fs_read_file_cap(path, APK_MAX_FILE, &len);
        size_t off = 0;
        int rc = 0;

        if (!data) return -1;

        if (!(len > 2 && data[0] == 0x1F && data[1] == 0x8B)) {
                /* uncompressed v2: one concatenated tar stream */
                rc = la_foreach_mem(data, len, LA_TAR, (la_cb)cb, ud);
                free(data);
                return rc;
        }

        while (off < len) {
                size_t consumed = 0, mlen = 0;
                uint8_t *member = gz_member(data, len, off, &consumed, &mlen);
                if (!member) {
                        if (off == 0) { free(data); return -1; }
                        break; /* trailing junk tolerated */
                }
                rc = la_foreach_mem(member, mlen, LA_TAR, (la_cb)cb, ud);
                free(member);
                if (rc != 0) break;
                off += consumed;
                while (off < len && data[off] == 0) off++;
        }
        free(data);
        return rc;
}

/* ------------------------------------------------------------- deb bits -- */

/* extract one ar member (by name prefix) into a temp file */
static char *deb_member_to_file(const char *deb, const char *prefix)
{
        int fd = open(deb, O_RDONLY);
        struct archive *a;
        struct archive_entry *e;
        char *result = NULL;
        char *tmpdir = stage_new_dir("debtmp");

        if (!tmpdir) return NULL;
        if (fd < 0) { free(tmpdir); return NULL; }

        a = archive_read_new();
        archive_read_support_format_ar(a);
        if (archive_read_open_fd(a, fd, 65536) == ARCHIVE_OK) {
                while (archive_read_next_header(a, &e) == ARCHIVE_OK) {
                        const char *name = archive_entry_pathname(e);
                        char clean[64];
                        snprintf(clean, sizeof(clean), "%s", name);
                        for (char *p = clean; *p; p++)
                                if (*p == '/') { *p = '\0'; break; }
                        if (strncmp(clean, prefix, strlen(prefix)) != 0) {
                                const void *skip;
                                size_t sz;
                                la_int64_t off;
                                while (archive_read_data_block(a, &skip, &sz, &off) == ARCHIVE_OK)
                                        ;
                                continue;
                        }
                        result = path_join(tmpdir, clean);
                        FILE *out = fs_fopen_write_nofollow(result);
                        if (!out) { free(result); result = NULL; break; }
                        char buf[65536];
                        ssize_t n;
                        size_t total = 0, want = (size_t)archive_entry_size(e);
                        while (total < want && (n = (ssize_t)archive_read_data(a, buf, sizeof(buf))) > 0) {
                                fwrite(buf, 1, (size_t)n, out);
                                total += (size_t)n;
                        }
                        fclose(out);
                        break;
                }
        }
        archive_read_free(a);
        close(fd);
        free(tmpdir);
        return result;
}

/* --------------------------------------------------------- staging core -- */

typedef struct {
        const char *root;
        remap_fn    remap;
        void       *ud;
        stage_stats *st;
} stage_ctx;

static int stage_one_entry(struct archive *a, struct archive_entry *e, stage_ctx *c)
{
        const char *apath = archive_entry_pathname(e);
        mode_t mode = archive_entry_mode(e);
        char *rel = normalize_rel_path(apath);
        char *mapped = NULL;
        char *dest;
        int rc = 0;

        if (!*rel) { free(rel); return 0; }

        mapped = c->remap ? c->remap(c->ud, rel) : xstrdup(rel);
        if (!mapped || !*mapped) {
                if (c->st) {
                        c->st->skipped++;
                        sl_pushf(&c->st->skipped_names, "%s", rel);
                }
                free(rel);
                free(mapped);
                return 0;
        }

        /* zip-slip guard: the staged path must stay inside the root */
        if (!path_is_safe_rel(mapped)) {
                pb_warn("refusing unsafe archive path '%s' (mapped to '%s'): "
                        "path escapes the staging root", apath, mapped);
                if (c->st) {
                        c->st->skipped++;
                        sl_pushf(&c->st->skipped_names, "%s (unsafe path)", rel);
                }
                free(rel);
                free(mapped);
                return 0;
        }

        dest = path_join(c->root, mapped);
        if (!dest) { free(rel); free(mapped); return -1; }

        {
                char *parent = xstrdup(dest);
                char *slash = strrchr(parent, '/');
                if (slash && slash != parent) {
                        *slash = '\0';
                        fs_mkdir_p(parent, 0755);
                }
                free(parent);
        }

        switch (archive_entry_filetype(e)) {
        case AE_IFDIR:
                fs_mkdir_p(dest, 0755);
                if (c->st) c->st->dirs++;
                break;
        case AE_IFLNK: {
                const char *target = archive_entry_symlink(e);
                fs_rm_rf(dest);
                if (target && symlink(target, dest) != 0)
                        pb_warn("symlink %s -> %s failed: %s", dest, target, strerror(errno));
                if (c->st) c->st->symlinks++;
                break;
        }
        case AE_IFREG: {
                /* O_NOFOLLOW: an earlier archive entry may have planted a
                 * symlink here; never write through it */
                FILE *out = fs_fopen_write_nofollow(dest);
                if (!out) {
                        if (errno == ELOOP) {
                                /* the archive itself planted a symlink at
                                 * this path (or a pre-existing link): skip
                                 * the entry, keep converting the rest */
                                pb_warn("refusing to write '%s': it would "
                                        "follow a symlink planted by the "
                                        "package itself", rel);
                                if (c->st) {
                                        c->st->skipped++;
                                        sl_pushf(&c->st->skipped_names,
                                                 "%s (symlink collision)", rel);
                                }
                        } else {
                                pb_warn("cannot create %s: %s", dest,
                                        strerror(errno));
                                rc = -1;
                        }
                } else {
                        char buf[65536];
                        ssize_t n;
                        size_t total = 0;
                        while ((n = (ssize_t)archive_read_data(a, buf, sizeof(buf))) > 0) {
                                if (fwrite(buf, 1, (size_t)n, out) != (size_t)n) { rc = -1; break; }
                                total += (size_t)n;
                        }
                        fclose(out);
                        if (rc == 0) {
                                mode_t m = mode & 07777;
                                if (m & (S_ISUID | S_ISGID)) {
                                        m &= ~(mode_t)(S_ISUID | S_ISGID);
                                        pb_warn("stripped set[ug]id bits from %s", mapped);
                                }
                                if (chmod(dest, m ? m : 0644) != 0) { /* best effort */ }
                                if (c->st) { c->st->files++; c->st->bytes += (long long)total; }
                        }
                }
                break;
        }
        default:
                if (c->st) {
                        c->st->skipped++;
                        sl_pushf(&c->st->skipped_names, "%s (special file)", rel);
                }
                break;
        }

        /* hardlink: entry_hardlink target is an archive-relative path */
        {
                const char *hl = archive_entry_hardlink(e);
                if (hl) {
                        char *trel = normalize_rel_path(hl);
                        char *tmapped = c->remap ? c->remap(c->ud, trel) : xstrdup(trel);
                        if (tmapped && *tmapped && !path_is_safe_rel(tmapped)) {
                                pb_warn("refusing unsafe hardlink target '%s' "
                                        "(mapped to '%s')", hl, tmapped);
                                free(trel);
                                free(tmapped);
                                free(rel);
                                free(mapped);
                                free(dest);
                                return rc;
                        }
                        if (tmapped && *tmapped) {
                                char *tdest = path_join(c->root, tmapped);
                                fs_rm_rf(dest);
                                if (link(tdest, dest) != 0)
                                        pb_warn("hardlink %s -> %s failed", dest, tdest);
                                if (c->st) c->st->hardlinks++;
                                free(tdest);
                        }
                        free(trel);
                        free(tmapped);
                }
        }

        free(rel);
        free(mapped);
        free(dest);
        return rc;
}

typedef struct {
        const char *prefix;    /* capture entries whose name starts with this */
        sbuf *capture;
} meta_capture_ctx;

static int capture_entry(void *ud, struct archive *a, struct archive_entry *e)
{
        meta_capture_ctx *mc = ud;
        const char *name = archive_entry_pathname(e);
        char *rel;

        (void)a;
        rel = normalize_rel_path(name);
        if (strcmp(rel, mc->prefix) == 0) {
                char buf[65536];
                ssize_t n;
                while ((n = (ssize_t)archive_read_data(a, buf, sizeof(buf))) > 0)
                        sb_addn(mc->capture, buf, (size_t)n);
        }
        free(rel);
        return 0;
}

typedef struct {
        stage_ctx stage;
        int rc;
} apk_stage_ud;

static int apk_stage_cb(void *ud, struct archive *a, struct archive_entry *e)
{
        apk_stage_ud *u = ud;
        const char *name = archive_entry_pathname(e);
        char *rel = normalize_rel_path(name);
        bool skip = apk_skip_name(rel) || strcmp(rel, ".PKGINFO") == 0;
        free(rel);
        if (skip) return 0;
        return stage_one_entry(a, e, &u->stage);
}

typedef struct {
        sbuf *pkginfo;
} apk_meta_ud;

static int apk_meta_cb(void *ud, struct archive *a, struct archive_entry *e)
{
        apk_meta_ud *u = ud;
        char *rel = normalize_rel_path(archive_entry_pathname(e));
        if (strcmp(rel, ".PKGINFO") == 0) {
                char buf[65536];
                ssize_t n;
                while ((n = (ssize_t)archive_read_data(a, buf, sizeof(buf))) > 0)
                        sb_addn(u->pkginfo, buf, (size_t)n);
        }
        free(rel);
        return 0;
}

/* ------------------------------------------------------------ public API -- */

int foreign_read_meta(const char *path, pb_format f, pkg_meta *m)
{
        sbuf capture;
        int rc = -1;

        sb_init(&capture);
        meta_init(m, f);

        switch (f) {
        case FMT_DEB: {
                char *ctl = deb_member_to_file(path, "control.tar");
                if (ctl) {
                        meta_capture_ctx mc = { "control", &capture };
                        la_foreach_file(ctl, LA_TAR, capture_entry, &mc);
                        free(ctl);
                }
                if (sb_len(&capture) > 0)
                        rc = parse_deb_control(sb_cstr(&capture), m);
                else
                        pb_err("%s: no control data found (not a .deb?)", path);
                break;
        }
        case FMT_APK: {
                apk_meta_ud ud;
                ud.pkginfo = &capture;
                if (apk_walk(path, apk_meta_cb, &ud) == 0 && sb_len(&capture) > 0)
                        rc = parse_apk_pkginfo(sb_cstr(&capture), m);
                else
                        pb_err("%s: no .PKGINFO found (APK v3 is not supported)", path);
                break;
        }
        case FMT_ARCH: {
                meta_capture_ctx mc = { ".PKGINFO", &capture };
                if (la_foreach_file(path, LA_TAR, capture_entry, &mc) == 0 &&
                    sb_len(&capture) > 0)
                        rc = parse_pkginfo(sb_cstr(&capture), m);
                else
                        pb_err("%s: no .PKGINFO found (not an Arch package?)", path);
                break;
        }
        case FMT_RPM:
                rc = rpm_read_meta(path, m);
                break;
        default:
                pb_err("cannot read metadata from format %s", pb_format_name(f));
                break;
        }

        sb_free(&capture);
        return rc;
}

int foreign_stage(const char *path, pb_format f, const char *dest_root,
                  remap_fn remap, void *ud, stage_stats *st);

int foreign_stage(const char *path, pb_format f, const char *dest_root,
                  remap_fn remap, void *ud, stage_stats *st)
{
        stage_stats dummy;

        if (!st) { memset(&dummy, 0, sizeof(dummy)); st = &dummy; }
        if (fs_mkdir_p(dest_root, 0755) != 0) return -1;

        switch (f) {
        case FMT_DEB: {
                char *data = deb_member_to_file(path, "data.tar");
                int rc = -1;
                if (!data) {
                        pb_err("%s: no data.tar member found", path);
                        return -1;
                }
                stage_ctx ctx = { dest_root, remap, ud, st };
                rc = la_foreach_file(data, LA_TAR, stage_entry_shim, &ctx);
                free(data);
                return rc;
        }
        case FMT_APK: {
                apk_stage_ud u;
                u.stage.root = dest_root;
                u.stage.remap = remap;
                u.stage.ud = ud;
                u.stage.st = st;
                return apk_walk(path, apk_stage_cb, &u);
        }
        case FMT_ARCH: {
                stage_ctx ctx = { dest_root, remap, ud, st };
                return la_foreach_file(path, LA_TAR, stage_entry_shim, &ctx);
        }
        case FMT_RPM:
                return rpm_stage(path, dest_root, remap, ud, st);
        default:
                pb_err("cannot stage format %s", pb_format_name(f));
                return -1;
        }
}

/* stage a plain directory tree (used by aur.c for built pkgdir trees) */

static int dir_stage_walk(const char *src_dir, const char *dst_root,
                          remap_fn remap, void *ud, stage_stats *st)
{
        DIR *d = opendir(src_dir);
        struct dirent *de;
        int rc = 0;
        size_t src_len = strlen(src_dir);
        if (src_len > 0 && src_dir[src_len - 1] == '/') src_len--;  /* no trailing slash */

        if (!d) return -1;
        while ((de = readdir(d))) {
                char *s, *rel, *mapped, *dest;
                struct stat sb;

                if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
                s = path_join(src_dir, de->d_name);
                if (lstat(s, &sb) != 0) { free(s); continue; }
                rel = normalize_rel_path(s + src_len + 1);
                mapped = remap ? remap(ud, rel) : xstrdup(rel);
                if (mapped && *mapped && !path_is_safe_rel(mapped)) {
                        pb_warn("refusing unsafe staged path '%s' (from '%s')",
                                mapped, rel);
                        free(mapped);
                        mapped = NULL;   /* fall through: counted as a skip below */
                }
                if (mapped && *mapped) {
                        dest = path_join(dst_root, mapped);
                        if (S_ISDIR(sb.st_mode)) {
                                fs_mkdir_p(dest, 0755);
                                rc = dir_stage_walk(s, dest, remap, ud, st);
                        } else if (S_ISLNK(sb.st_mode)) {
                                char target[4096];
                                ssize_t n = readlink(s, target, sizeof(target) - 1);
                                if (n >= 0) {
                                        target[n] = '\0';
                                        fs_mkdir_p(dst_root, 0755);
                                        fs_symlink(target, dest);
                                        if (st) st->symlinks++;
                                }
                        } else if (S_ISREG(sb.st_mode)) {
                                char *parent = xstrdup(dest);
                                char *slash = strrchr(parent, '/');
                                if (slash) { *slash = '\0'; fs_mkdir_p(parent, 0755); }
                                free(parent);
                                if (fs_cp_file(s, dest, sb.st_mode & 07777) == 0) {
                                        if (st) { st->files++; st->bytes += sb.st_size; }
                                } else
                                        rc = -1;
                        }
                        free(dest);
                } else if (st && mapped == NULL) {
                        st->skipped++;
                }
                free(mapped);
                free(rel);
                free(s);
                if (rc != 0) break;
        }
        closedir(d);
        return rc;
}

int stage_dir_tree(const char *src_dir, const char *dst_root,
                   remap_fn remap, void *ud, stage_stats *st)
{
        stage_stats dummy;
        if (!st) { memset(&dummy, 0, sizeof(dummy)); st = &dummy; }
        if (fs_mkdir_p(dst_root, 0755) != 0) return -1;
        return dir_stage_walk(src_dir, dst_root, remap, ud, st);
}

/* stage a (possibly compressed) cpio archive -- used by rpm.c */
int stage_cpio_file(const char *file, const char *dest_root,
                    remap_fn remap, void *ud, stage_stats *st)
{
        stage_ctx ctx = { dest_root, remap, ud, st };
        if (fs_mkdir_p(dest_root, 0755) != 0) return -1;
        return la_foreach_file(file, LA_CPIO, stage_entry_shim, &ctx);
}

/* wrappers needed because la_cb/stage_one_entry signatures differ subtly */
static int stage_entry_shim(void *ud, struct archive *a, struct archive_entry *e)
{
        return stage_one_entry(a, e, (stage_ctx *)ud);
}

static int la_foreach_file(const char *path, unsigned formats, la_cb cb, void *ud)
{
        int fd = open(path, O_RDONLY);
        int rc;
        if (fd < 0) {
                pb_err("cannot open %s: %s", path, strerror(errno));
                return -1;
        }
        rc = la_foreach_fd(fd, formats, cb, ud);
        close(fd);
        return rc;
}
