/*
 * repoindex.c -- remote distro repository indexes, used by the Linuxulator
 *                fallback to resolve and download foreign dependency chains.
 *
 *   Debian : dists/<suite>/main/binary-amd64/Packages.xz  (text)
 *   Alpine : <repo>/x86_64/APKINDEX.tar.gz                (text in tar)
 *   Arch   : core.db and extra.db under os/x86_64       (desc files in tar)
 *   Fedora : releases/<r>/Everything/x86_64/os/repodata/  (primary.xml.gz)
 */
#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <archive.h>
#include <archive_entry.h>

#include "pkgbridge.h"

/* ------------------------------------------------------------- fetching -- */

const char *fetcher_name(void)
{
        static char *cached;
        const char *env;
        const char *try[] = { "curl", "fetch", "wget", NULL };

        if (cached) return cached;
        env = getenv("PKG_BRIDGE_FETCHER");
        if (env && *env) {
                cached = xstrdup(env);
                return cached;
        }
        for (const char **t = try; *t; t++) {
                char *p = which_bin(*t);
                if (p) {
                        free(p);
                        cached = xstrdup(*t);
                        return cached;
                }
        }
        cached = xstrdup("");
        return cached;
}

/* 0 on success */
int fetch_url(const char *url, const char *dest_path, long max_bytes)
{
        char *argv[16];
        int n = 0, rc;
        const char *f;

        if (G_opts.dry_run) {
                pb_info("dry-run: would download %s", url);
                return 0;
        }

        if (str_starts_with(url, "file://")) {
                const char *src = url + 5;   /* skip "file:" */
                while (*src == '/') src++;
                {
                        char *real = xasprintf("/%s", src);
                        pb_step("copying %s", real);
                        rc = fs_cp_file(real, dest_path, 0644);
                        free(real);
                        return rc;
                }
        }

        f = fetcher_name();
        if (!*f) {
                pb_err("no download program found (install curl, or use fetch(1))");
                return -1;
        }

        pb_step("downloading %s", url);
        if (strcmp(f, "curl") == 0) {
                argv[n++] = (char *)"curl";
                argv[n++] = (char *)"-fSL";
                argv[n++] = (char *)"--max-time";
                argv[n++] = (char *)"180";
                argv[n++] = (char *)"--retry";
                argv[n++] = (char *)"2";
                argv[n++] = (char *)"-o";
                argv[n++] = (char *)dest_path;
                argv[n++] = (char *)url;
        } else if (strcmp(f, "fetch") == 0) {
                argv[n++] = (char *)"fetch";
                argv[n++] = (char *)"-T";
                argv[n++] = (char *)"180";
                argv[n++] = (char *)"-o";
                argv[n++] = (char *)dest_path;
                argv[n++] = (char *)url;
        } else if (strcmp(f, "wget") == 0) {
                argv[n++] = (char *)"wget";
                argv[n++] = (char *)"-q";
                argv[n++] = (char *)"--timeout=180";
                argv[n++] = (char *)"-O";
                argv[n++] = (char *)dest_path;
                argv[n++] = (char *)url;
        } else {
                /* custom fetcher: <prog> <url> <dest> */
                argv[n++] = (char *)f;
                argv[n++] = (char *)url;
                argv[n++] = (char *)dest_path;
        }
        argv[n] = NULL;

        rc = run_argv(argv, NULL);
        if (rc != 0) {
                unlink(dest_path);
                pb_err("download failed: %s", url);
                return -1;
        }

        {
                off_t sz = fs_file_size(dest_path);
                if (sz <= 0) {
                        pb_err("downloaded file is empty: %s", url);
                        unlink(dest_path);
                        return -1;
                }
                if (max_bytes > 0 && sz > max_bytes) {
                        pb_err("downloaded file exceeds %ld bytes: %s", max_bytes, url);
                        unlink(dest_path);
                        return -1;
                }
        }
        return 0;
}

/* quick reachability probe; returns HTTP-ish status (200 ok) or -1 */
int probe_url(const char *url, long *ms_out);

int probe_url(const char *url, long *ms_out)
{
        long t0 = now_ms();
        sbuf out;
        int status = -1;

        if (str_starts_with(url, "file://")) {
                char *real = xasprintf("/%s", url + 7);
                bool ok = fs_exists(real);
                free(real);
                if (ms_out) *ms_out = now_ms() - t0;
                return ok ? 200 : 404;
        }

        sb_init(&out);
        if (strcmp(fetcher_name(), "curl") == 0) {
                char *argv[] = { (char *)"curl", (char *)"-sIL", (char *)"--max-time",
                                 (char *)"10", (char *)"-o", (char *)"/dev/null",
                                 (char *)"-w", (char *)"%{http_code}", (char *)url, NULL };
                if (run_argv(argv, &out) == 0 && sb_len(&out) > 0)
                        status = atoi(sb_cstr(&out));
        } else {
                /* fall back to downloading to /dev/null */
                char *argv[] = { (char *)fetcher_name(), (char *)"-o",
                                 (char *)"/dev/null", (char *)url, NULL };
                status = (run_argv(argv, NULL) == 0) ? 200 : -1;
        }
        sb_free(&out);
        if (ms_out) *ms_out = now_ms() - t0;
        return status;
}

/* -------------------------------------------------- raw decompression ---- */

/* decompress a single-member xz/gz/bz2/zst file into a malloc'd buffer */
static char *raw_decompress_file(const char *path, size_t *len_out)
{
        struct archive *a;
        struct archive_entry *e;
        sbuf out;
        char buf[65536];
        ssize_t n;

        a = archive_read_new();
        if (!a) return NULL;
        archive_read_support_format_raw(a);
        archive_read_support_filter_all(a);
        if (archive_read_open_filename(a, path, 65536) != ARCHIVE_OK) {
                archive_read_free(a);
                return NULL;
        }
        sb_init(&out);
        if (archive_read_next_header(a, &e) == ARCHIVE_OK) {
                while ((n = (ssize_t)archive_read_data(a, buf, sizeof(buf))) > 0)
                        sb_addn(&out, buf, (size_t)n);
        }
        archive_read_free(a);
        if (len_out) *len_out = out.len;
        sb_addch(&out, '\0');
        return sb_steal(&out);
}

/* ------------------------------------------------------------ hash map --- */

#define DI_BUCKETS 262144

typedef struct {
        char     name[192];
        char     version[96];
        char     arch[24];
        char     url[768];
        strlist  deps;
        int      used;
} di_rec;

struct di {
        di_rec *recs;
        size_t  nrecs, cap;
        int32_t *buckets;      /* -1 empty, else index into recs */
        char    distro_dir[512];
        int     full;          /* table exhausted: refuse more entries */
};

static uint32_t djb2(const char *s)
{
        uint32_t h = 5381;
        for (; *s; s++) h = ((h << 5) + h) + (uint8_t)*s;
        return h;
}

static di_rec *di_put(di *d, const char *name)
{
        uint32_t b = djb2(name) % DI_BUCKETS;
        int32_t idx = d->buckets[b];

        if (d->full) return NULL;

        /* existing? */
        while (idx >= 0) {
                if (strcmp(d->recs[idx].name, name) == 0)
                        return &d->recs[idx];
                b = (b + 1) % DI_BUCKETS;
                idx = d->buckets[b];
        }

        /* the open-addressing table must never fill completely or the
         * probe loops in di_put/di_lookup would spin forever */
        if (d->nrecs + 1 >= DI_BUCKETS) {
                if (!d->full)
                        pb_warn("repository index too large (%zu entries); "
                                "ignoring the rest", d->nrecs);
                d->full = 1;
                return NULL;
        }

        if (d->nrecs == d->cap) {
                /* rehash not needed: buckets hold indices; grow recs only */
                d->cap = d->cap ? d->cap * 2 : 4096;
                d->recs = xrealloc(d->recs, d->cap * sizeof(di_rec));
        }
        di_rec *r = &d->recs[d->nrecs];
        memset(r, 0, sizeof(*r));
        snprintf(r->name, sizeof(r->name), "%s", name);
        sl_init(&r->deps);
        r->used = 0;
        d->buckets[b] = (int32_t)d->nrecs;
        d->nrecs++;
        return r;
}

/* ----------------------------------------------------------- parsers ----- */

static void di_parse_debian(di *d, const char *text)
{
        char *copy = xstrdup(text);
        char name[192] = "", version[96] = "", fname[512] = "";
        strlist deps;

        sl_init(&deps);
        for (char *line = copy; line; ) {
                char *eol = strchr(line, '\n');
                char *next = NULL;
                if (eol) { *eol = '\0'; next = eol + 1; }

                char *s = str_trim(line);
                if (!*s) {
                        /* end of paragraph */
                        if (name[0] && fname[0]) {
                                di_rec *r = di_put(d, name);
                                if (r && !r->used) {
                                        snprintf(r->version, sizeof(r->version), "%s", version);
                                        snprintf(r->arch, sizeof(r->arch), "amd64");
                                        snprintf(r->url, sizeof(r->url), "%s/%s",
                                                 G_cfg.m_debian, fname);
                                        SL_FOREACH(&deps, i)
                                                sl_push(&r->deps, deps.items[i]);
                                        r->used = 1;
                                }
                        }
                        name[0] = version[0] = fname[0] = '\0';
                        sl_clear(&deps);
                } else if (str_starts_with(s, "Package: ")) {
                        snprintf(name, sizeof(name), "%s", s + 9);
                } else if (str_starts_with(s, "Version: ")) {
                        snprintf(version, sizeof(version), "%s", s + 9);
                } else if (str_starts_with(s, "Filename: ")) {
                        snprintf(fname, sizeof(fname), "%s", s + 10);
                } else if (str_starts_with(s, "Depends: ")) {
                        char *c = xstrdup(s + 9), *sv = NULL;
                        for (char *item = strtok_r(c, ",", &sv); item;
                             item = strtok_r(NULL, ",", &sv)) {
                                item = str_trim(item);
                                if (*item) sl_push(&deps, item);
                        }
                        free(c);
                }
                line = next;
        }
        sl_free(&deps);
        free(copy);
}

static void di_parse_alpine(di *d, const char *text)
{
        char *copy = xstrdup(text);
        char name[192] = "", version[96] = "";
        strlist deps;

        sl_init(&deps);
        for (char *line = copy; line; ) {
                char *eol = strchr(line, '\n');
                char *next = NULL;
                if (eol) { *eol = '\0'; next = eol + 1; }
                char *s = str_trim(line);

                if (!*s) {
                        if (name[0]) {
                                di_rec *r = di_put(d, name);
                                if (r && !r->used) {
                                        snprintf(r->version, sizeof(r->version), "%s", version);
                                        snprintf(r->arch, sizeof(r->arch), "x86_64");
                                        snprintf(r->url, sizeof(r->url), "%s/%s/x86_64/%s-%s.apk",
                                                 G_cfg.m_alpine, G_cfg.m_alpine_repo,
                                                 name, version);
                                        SL_FOREACH(&deps, i)
                                                sl_push(&r->deps, deps.items[i]);
                                        r->used = 1;
                                }
                        }
                        name[0] = version[0] = '\0';
                        sl_clear(&deps);
                } else if (s[0] == 'P' && s[1] == ':') {
                        snprintf(name, sizeof(name), "%s", s + 2);
                } else if (s[0] == 'V' && s[1] == ':') {
                        snprintf(version, sizeof(version), "%s", s + 2);
                } else if (s[0] == 'D' && s[1] == ':') {
                        str_split_ws(s + 2, &deps);
                }
                line = next;
        }
        sl_free(&deps);
        free(copy);
}

static void di_add_arch_desc(di *d, const char *repo, const char *text)
{
        char *copy = xstrdup(text), *save = NULL;
        char name[192] = "", version[96] = "", fname[512] = "";
        strlist deps;
        int section = 0;   /* 0 none, 1 NAME, 2 VERSION, 3 FILENAME, 4 DEPENDS */

        sl_init(&deps);
        for (char *line = strtok_r(copy, "\n", &save); line;
             line = strtok_r(NULL, "\n", &save)) {
                char *s = str_trim(line);
                if (!*s) { section = 0; continue; }
                if (!strcmp(s, "%NAME%")) { section = 1; continue; }
                if (!strcmp(s, "%VERSION%")) { section = 2; continue; }
                if (!strcmp(s, "%FILENAME%")) { section = 3; continue; }
                if (!strcmp(s, "%DEPENDS%")) { section = 4; continue; }
                if (s[0] == '%') { section = 0; continue; }

                switch (section) {
                case 1: snprintf(name, sizeof(name), "%s", s); break;
                case 2: snprintf(version, sizeof(version), "%s", s); break;
                case 3: snprintf(fname, sizeof(fname), "%s", s); break;
                case 4: sl_push(&deps, s); break;
                default: break;
                }
        }
        if (name[0] && fname[0]) {
                di_rec *r = di_put(d, name);
                if (r && !r->used) {
                        snprintf(r->version, sizeof(r->version), "%s", version);
                        snprintf(r->arch, sizeof(r->arch), "x86_64");
                        snprintf(r->url, sizeof(r->url), "%s/%s/os/x86_64/%s",
                                 G_cfg.m_arch, repo, fname);
                        SL_FOREACH(&deps, i)
                                sl_push(&r->deps, deps.items[i]);
                        r->used = 1;
                }
        }
        sl_free(&deps);
        free(copy);
}

/* libarchive callback for arch .db tarballs */
typedef struct {
        di *d;
        const char *repo;
} arch_db_ud;

static int arch_db_cb(void *ud, struct archive *a, struct archive_entry *e)
{
        arch_db_ud *u = ud;
        const char *name = archive_entry_pathname(e);
        sbuf text;

        if (!name || !str_ends_with(name, "/desc"))
                return 0;
        sb_init(&text);
        char buf[65536];
        ssize_t n;
        while ((n = (ssize_t)archive_read_data(a, buf, sizeof(buf))) > 0)
                sb_addn(&text, buf, (size_t)n);
        sb_addch(&text, '\0');
        di_add_arch_desc(u->d, u->repo, sb_cstr(&text));
        sb_free(&text);
        return 0;
}

/* ------------------------------------------------------------ fedora ----- */

static char *xml_find(char *hay, const char *tag, size_t *len_out)
{
        char open[64], close[64];
        size_t ol;
        char *a, *b;

        snprintf(open, sizeof(open), "<%s>", tag);
        snprintf(close, sizeof(close), "</%s>", tag);
        ol = strlen(open);
        a = strstr(hay, open);
        if (!a) return NULL;
        b = strstr(a + ol, close);
        if (!b) return NULL;
        if (len_out) *len_out = (size_t)(b - (a + ol));
        return a + ol;
}

static void di_parse_fedora_pkg(di *d, char *block)
{
        size_t nl, al;
        char *name_p = xml_find(block, "name", &nl);
        char *arch_p = xml_find(block, "arch", &al);
        char name[192], arch[24];
        char ver[96] = "";
        char href[512] = "";
        strlist deps;

        if (!name_p || !arch_p) return;
        /* copy into locals: terminating in place would truncate the block */
        if (nl >= sizeof(name)) nl = sizeof(name) - 1;
        memcpy(name, name_p, nl);
        name[nl] = '\0';
        if (al >= sizeof(arch)) al = sizeof(arch) - 1;
        memcpy(arch, arch_p, al);
        arch[al] = '\0';
        if (strcmp(arch, "x86_64") != 0 && strcmp(arch, "noarch") != 0)
                return;

        /* <version epoch="e" ver="v" rel="r"/> */
        {
                char *v = strstr(block, "<version ");
                if (v) {
                        char *ver_a = strstr(v, "ver=\"");
                        char *rel_a = strstr(v, "rel=\"");
                        char *ve = ver_a ? strchr(ver_a + 5, '"') : NULL;
                        char *re = rel_a ? strchr(rel_a + 5, '"') : NULL;
                        if (ver_a && ve) {
                                if (re && rel_a)
                                        snprintf(ver, sizeof(ver), "%.*s-%.*s",
                                                 (int)(ve - ver_a - 5), ver_a + 5,
                                                 (int)(re - rel_a - 5), rel_a + 5);
                                else
                                        snprintf(ver, sizeof(ver), "%.*s",
                                                 (int)(ve - ver_a - 5), ver_a + 5);
                        }
                }
        }
        /* <location href="..."/> */
        {
                char *h = strstr(block, "<location ");
                if (h) {
                        char *ha = strstr(h, "href=\"");
                        char *he = ha ? strchr(ha + 6, '"') : NULL;
                        if (ha && he)
                                snprintf(href, sizeof(href), "%.*s",
                                         (int)(he - ha - 6), ha + 6);
                }
        }
        if (!ver[0] || !href[0]) return;

        /* requires */
        sl_init(&deps);
        {
                char *req = strstr(block, "<rpm:requires>");
                char *reqe = req ? strstr(req, "</rpm:requires>") : NULL;
                if (req && reqe) {
                        *reqe = '\0';
                        char *p = req;
                        while ((p = strstr(p, "name=\"")) != NULL) {
                                char *e = strchr(p + 6, '"');
                                if (!e) break;
                                {
                                        char dep[256];
                                        size_t dl = (size_t)(e - (p + 6));
                                        if (dl >= sizeof(dep)) dl = sizeof(dep) - 1;
                                        memcpy(dep, p + 6, dl);
                                        dep[dl] = '\0';
                                        sl_push(&deps, dep);
                                }
                                p = e + 1;
                        }
                }
        }

        di_rec *r = di_put(d, name);
        if (r && !r->used) {
                snprintf(r->version, sizeof(r->version), "%s", ver);
                snprintf(r->arch, sizeof(r->arch), "%s", arch);
                snprintf(r->url, sizeof(r->url), "%s/releases/%s/Everything/x86_64/os/%s",
                         G_cfg.m_fedora, G_cfg.m_fedora_release, href);
                SL_FOREACH(&deps, i)
                        sl_push(&r->deps, deps.items[i]);
                r->used = 1;
        }
        sl_free(&deps);
}

static void di_parse_fedora_xml(di *d, const char *path)
{
        FILE *f = fopen(path, "rb");
        sbuf pending;
        char buf[262144];
        size_t n;

        if (!f) return;
        sb_init(&pending);
        while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
                sb_addn(&pending, buf, n);
                char *data = pending.buf;
                char *start;
                while ((start = strstr(data, "<package ")) != NULL) {
                        char *end = strstr(start, "</package>");
                        if (!end) break;
                        end += strlen("</package>");
                        {
                            char *block = xstrndup(start, (size_t)(end - start));
                                                    di_parse_fedora_pkg(d, block);
                            free(block);
                        }
                        /* drop consumed part */
                        size_t consumed = (size_t)(end - data);
                        memmove(pending.buf, pending.buf + consumed, pending.len - consumed);
                        pending.len -= consumed;
                        pending.buf[pending.len] = '\0';
                        data = pending.buf;
                }
        }
        fclose(f);
        /* the file is already decompressed by the caller */
        sb_free(&pending);
}

/* -------------------------------------------------------------- di API --- */

static bool index_fresh(const char *path)
{
        struct stat st;
        if (stat(path, &st) != 0) return false;
        return (time(NULL) - st.st_mtime) < (24 * 3600);
}

di *di_open(pb_format distro, const char *cache_dir)
{
        di *d = xmalloc(sizeof(di));
        char path[1024], url[1024];
        char *tmp = NULL;
        size_t tlen;
        bool need_fetch = true;

        memset(d, 0, sizeof(*d));
        d->buckets = xmalloc(DI_BUCKETS * sizeof(int32_t));
        for (int i = 0; i < DI_BUCKETS; i++) d->buckets[i] = -1;
        snprintf(d->distro_dir, sizeof(d->distro_dir), "%s/%s",
                 cache_dir, pb_format_name(distro));
        fs_mkdir_p(d->distro_dir, 0755);

        switch (distro) {
        case FMT_DEB:
                snprintf(path, sizeof(path), "%s/Packages", d->distro_dir);
                snprintf(url, sizeof(url), "%s/dists/%s/main/binary-amd64/Packages.xz",
                         G_cfg.m_debian, G_cfg.m_debian_suite);
                if (index_fresh(path)) {
                        /* cached: use the decompressed copy, rebuilding it
                         * from the .xz when it is missing (the on-disk file
                         * is compressed; parsing it directly fails) */
                        char *dec = xasprintf("%s.dec", path);
                        if (fs_exists(dec)) {
                                tmp = fs_read_file(dec, &tlen);
                        } else {
                                char *txt = raw_decompress_file(path, &tlen);
                                if (txt) {
                                        fs_write_file(dec, txt, tlen, 0644);
                                        tmp = txt;
                                }
                        }
                        free(dec);
                        need_fetch = false;
                } else if (fetch_url(url, path, 400 * 1024 * 1024) == 0) {
                        /* decompress to path.dec */
                        char *dec = xasprintf("%s.dec", path);
                        tmp = raw_decompress_file(path, &tlen);
                        if (tmp) {
                                fs_write_file(dec, tmp, tlen, 0644);
                                free(tmp);
                                tmp = fs_read_file(dec, &tlen);
                        }
                        free(dec);
                        need_fetch = false;
                }
                if (!need_fetch) {
                        if (!tmp) tmp = fs_read_file(path, &tlen);
                        if (tmp && tlen) {
                                di_parse_debian(d, tmp);
                                free(tmp);
                        }
                }
                break;

        case FMT_APK:
                snprintf(path, sizeof(path), "%s/APKINDEX.tar.gz", d->distro_dir);
                snprintf(url, sizeof(url), "%s/%s/x86_64/APKINDEX.tar.gz",
                         G_cfg.m_alpine, G_cfg.m_alpine_repo);
                if (!index_fresh(path) &&
                    fetch_url(url, path, 64 * 1024 * 1024) != 0)
                        break;
                /* extract the APKINDEX member via libarchive */
                {
                        struct archive *a = archive_read_new();
                        struct archive_entry *e;
                        archive_read_support_format_tar(a);
                        archive_read_support_filter_all(a);
                        if (archive_read_open_filename(a, path, 65536) == ARCHIVE_OK) {
                                while (archive_read_next_header(a, &e) == ARCHIVE_OK) {
                                        const char *name = archive_entry_pathname(e);
                                        if (!name || strcmp(name, "APKINDEX") != 0) continue;
                                        sbuf text;
                                        char buf[65536];
                                        ssize_t n;
                                        sb_init(&text);
                                        while ((n = (ssize_t)archive_read_data(a, buf, sizeof(buf))) > 0)
                                                sb_addn(&text, buf, (size_t)n);
                                        sb_addch(&text, '\0');
                                        di_parse_alpine(d, sb_cstr(&text));
                                        sb_free(&text);
                                        break;
                                }
                        }
                        archive_read_free(a);
                }
                break;

        case FMT_ARCH: {
                static const char *repos[] = { "core", "extra", "community", NULL };
                for (const char **r = repos; *r; r++) {
                        snprintf(path, sizeof(path), "%s/%s.db", d->distro_dir, *r);
                        snprintf(url, sizeof(url), "%s/%s/os/x86_64/%s.db",
                                 G_cfg.m_arch, *r, *r);
                        if (!index_fresh(path)) {
                                if (fetch_url(url, path, 64 * 1024 * 1024) != 0)
                                        continue;   /* some mirrors lack community now */
                        }
                        arch_db_ud ud = { d, *r };
                        {
                                struct archive *a = archive_read_new();
                                struct archive_entry *e;
                                archive_read_support_format_tar(a);
                                archive_read_support_filter_all(a);
                                if (archive_read_open_filename(a, path, 65536) == ARCHIVE_OK) {
                                        while (archive_read_next_header(a, &e) == ARCHIVE_OK) {
                                                if (arch_db_cb(&ud, a, e) != 0) break;
                                        }
                                }
                                archive_read_free(a);
                        }
                }
                break;
        }

        case FMT_RPM: {
                char repomd[1024];
                snprintf(path, sizeof(path), "%s/primary.xml", d->distro_dir);
                snprintf(repomd, sizeof(repomd),
                         "%s/releases/%s/Everything/x86_64/os/repodata/repomd.xml",
                         G_cfg.m_fedora, G_cfg.m_fedora_release);
                if (index_fresh(path)) {
                        /* primary.xml stored gzipped? store decompressed for streaming */
                        char *dec = xasprintf("%s.dec", path);
                        if (!fs_exists(dec) && fs_exists(path)) {
                                char *txt = raw_decompress_file(path, &tlen);
                                if (txt) {
                                        fs_write_file(dec, txt, tlen, 0644);
                                        free(txt);
                                }
                        }
                        if (fs_exists(dec)) di_parse_fedora_xml(d, dec);
                        free(dec);
                } else {
                        char rmdest[1024];
                        snprintf(rmdest, sizeof(rmdest), "%s/repomd.xml", d->distro_dir);
                        if (fetch_url(repomd, rmdest, 1024 * 1024) == 0) {
                                size_t rl;
                                char *rm = fs_read_file(rmdest, &rl);
                                if (rm) {
                                        /* find the primary location href */
                                        char *p = strstr(rm, "type=\"primary\"");
                                        char href[512] = "";
                                        if (p) {
                                                char *h = strstr(p, "href=\"");
                                                char *he = h ? strchr(h + 6, '"') : NULL;
                                                if (h && he)
                                                        snprintf(href, sizeof(href), "%.*s",
                                                                 (int)(he - h - 6), h + 6);
                                        }
                                        free(rm);
                                        if (href[0]) {
                                                snprintf(url, sizeof(url),
                                                         "%s/releases/%s/Everything/x86_64/os/%s",
                                                         G_cfg.m_fedora, G_cfg.m_fedora_release, href);
                                                if (fetch_url(url, path, 1024 * 1024 * 1024) == 0) {
                                                        char *txt = raw_decompress_file(path, &tlen);
                                                        if (txt) {
                                                                char *dec = xasprintf("%s.dec", path);
                                                                fs_write_file(dec, txt, tlen, 0644);
                                                                free(txt);
                                                                di_parse_fedora_xml(d, dec);
                                                                free(dec);
                                                        }
                                                }
                                        }
                                }
                        }
                }
                break;
        }

        default:
                break;
        }

        if (d->nrecs == 0) {
                pb_warn("repository index for %s could not be loaded", pb_format_name(distro));
        }
        return d;
}

void di_close(di *d)
{
        if (!d) return;
        for (size_t i = 0; i < d->nrecs; i++)
                sl_free(&d->recs[i].deps);
        free(d->recs);
        free(d->buckets);
        free(d);
}

bool di_lookup(di *d, const char *name, di_entry *e)
{
        uint32_t b = djb2(name) % DI_BUCKETS;
        int32_t idx = d->buckets[b];

        while (idx >= 0) {
                di_rec *r = &d->recs[idx];
                if (strcmp(r->name, name) == 0) {
                        memset(e, 0, sizeof(*e));
                        sl_init(&e->deps);
                        snprintf(e->name, sizeof(e->name), "%s", r->name);
                        snprintf(e->version, sizeof(e->version), "%s", r->version);
                        snprintf(e->arch, sizeof(e->arch), "%s", r->arch);
                        snprintf(e->url, sizeof(e->url), "%s", r->url);
                        SL_FOREACH(&r->deps, i)
                                sl_push(&e->deps, r->deps.items[i]);
                        e->found = true;
                        return true;
                }
                b = (b + 1) % DI_BUCKETS;
                idx = d->buckets[b];
        }
        memset(e, 0, sizeof(*e));
        sl_init(&e->deps);
        e->found = false;
        return false;
}

/* --------------------------------------------------- dependency closure -- */

static bool linux_base_provides(const char *name)
{
        /* things linux_base-c7 (or the user's chosen base) already ships */
        dep_action a = depmap_resolve(name, FMT_DEB, NULL, NULL);
        if (a == DEP_BASE || a == DEP_FILE) return true;
        static const char *skip[] = {
                "base-files", "filesystem", "setup", "basesystem", "chkconfig",
                "glibc", "musl", "busybox", "ncurses-base", "ncurses-libs",
                NULL
        };
        for (const char **s = skip; *s; s++)
                if (strcmp(name, *s) == 0) return true;
        return false;
}

static void closure_visit(di *d, const char *name, strlist *order,
                          strlist *urls, strlist *seen, int depth)
{
        di_entry e;

        if (depth > 12 || order->n > 250) return;
        if (sl_contains(seen, name)) return;
        sl_push(seen, name);

        if (!di_lookup(d, name, &e)) {
                pb_warn("package %s not found in the %s index; assuming it is "
                        "provided by the Linux base", name, "distro");
                return;
        }

        /* visit deps first */
        SL_FOREACH(&e.deps, i) {
                dep_atom atom;
                parse_dep_atom(e.deps.items[i], &atom);
                if (*atom.name && !linux_base_provides(atom.name))
                        closure_visit(d, atom.name, order, urls, seen, depth + 1);
                dep_atom_free(&atom);
        }

        sl_push(order, e.name);
        sl_push(urls, e.url);
        sl_free(&e.deps);
}

int di_resolve_closure(di *d, const char *root_name, strlist *urls_out,
                       strlist *names_out)
{
        strlist seen;

        if (!d || d->nrecs == 0) return -1;
        sl_init(&seen);
        closure_visit(d, root_name, names_out, urls_out, &seen, 0);
        sl_free(&seen);
        return (names_out->n > 0) ? 0 : -1;
}
