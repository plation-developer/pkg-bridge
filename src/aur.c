/*
 * aur.c -- AUR support: query the RPC v5 API, fetch the source snapshot,
 *          verify checksums, emulate enough of makepkg(1) to build
 *          straightforward PKGBUILDs, and convert the result into a
 *          FreeBSD package.
 */
#include <ctype.h>
#include <errno.h>
#include <libgen.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

#include <archive.h>
#include <archive_entry.h>

#include "pkgbridge.h"

/* ------------------------------------------------------------ helpers ---- */

static void url_encode(sbuf *out, const char *s)
{
        for (; *s; s++) {
                unsigned char c = (unsigned char)*s;
                if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~')
                        sb_addch(out, (char)c);
                else
                        sb_addf(out, "%%%02X", c);
        }
}

/* fetch a URL and return the body (malloc'd, NUL-terminated) */
static char *http_get(const char *url)
{
        char *tmp = stage_new_dir("http");
        char *dest;
        char *body = NULL;
        const char *fetcher = fetcher_name();

        if (!tmp) return NULL;
        dest = path_join(tmp, "body");
        if (fetch_url(url, dest, 64 * 1024 * 1024) == 0)
                body = fs_read_file(dest, NULL);
        free(dest);
        if (!body) {
                /* curl -s <url> directly */
                if (strcmp(fetcher, "curl") == 0) {
                        sbuf out;
                        char *argv[] = { (char *)"curl", (char *)"-sSL",
                                         (char *)"--max-time", (char *)"60",
                                         (char *)url, NULL };
                        sb_init(&out);
                        if (run_argv(argv, &out) == 0)
                                body = sb_steal(&out);
                        else
                                sb_free(&out);
                }
        }
        return body;
}

/* extract a tar.gz snapshot with libarchive */
static int extract_tarball(const char *file, const char *destdir)
{
        struct archive *a;
        struct archive_entry *e;
        int bad = 0;

        a = archive_read_new();
        archive_read_support_format_tar(a);
        archive_read_support_filter_all(a);
        if (archive_read_open_filename(a, file, 65536) != ARCHIVE_OK) {
                archive_read_free(a);
                return -1;
        }
        while (archive_read_next_header(a, &e) == ARCHIVE_OK) {
                const char *name = archive_entry_pathname(e);
                char *rel = normalize_rel_path(name);
                char *dest;
                mode_t mode = archive_entry_mode(e);

                /* zip-slip guard: entry must stay inside destdir */
                if (!path_is_safe_rel(rel)) {
                        pb_warn("refusing unsafe path '%s' in snapshot", name);
                        bad++;
                        free(rel);
                        continue;
                }
                dest = path_join(destdir, rel);

                switch (archive_entry_filetype(e)) {
                case AE_IFDIR:
                        fs_mkdir_p(dest, 0755);
                        break;
                case AE_IFLNK: {
                        char *parent = xstrdup(dest);
                        char *slash = strrchr(parent, '/');
                        if (slash) { *slash = '\0'; fs_mkdir_p(parent, 0755); }
                        free(parent);
                        fs_symlink(archive_entry_symlink(e), dest);
                        break;
                }
                case AE_IFREG: {
                        FILE *f;
                        char *parent = xstrdup(dest);
                        char *slash = strrchr(parent, '/');
                        if (slash) { *slash = '\0'; fs_mkdir_p(parent, 0755); }
                        free(parent);
                        /* O_NOFOLLOW: never write through a planted symlink */
                        f = fs_fopen_write_nofollow(dest);
                        if (f) {
                                char buf[65536];
                                ssize_t n;
                                while ((n = (ssize_t)archive_read_data(a, buf, sizeof(buf))) > 0)
                                        fwrite(buf, 1, (size_t)n, f);
                                fclose(f);
                                /* strip setuid/setgid: sources are untrusted */
                                chmod(dest, mode ? ((mode & 07777) & ~(S_ISUID | S_ISGID)) : 0644);
                        } else {
                                pb_warn("refusing to extract '%s' through a symlink", rel);
                                bad++;
                        }
                        break;
                }
                default:
                        break;
                }
                free(rel);
                free(dest);
        }
        archive_read_free(a);
        return bad ? -1 : 0;
}

/* ---------------------------------------------------------------- RPC ---- */

typedef struct {
        char name[256];
        char version[128];
        char desc[512];
        char url[512];
        char urlpath[512];
        strlist depends;
        strlist makedepends;
        strlist license;
        bool found;
} aur_info;

static void aur_info_free(aur_info *i)
{
        sl_free(&i->depends);
        sl_free(&i->makedepends);
        sl_free(&i->license);
}

static bool aur_query(const char *name, aur_info *out)
{
        sbuf url;
        char *body = NULL;
        jval *root = NULL;
        bool ok = false;

        memset(out, 0, sizeof(*out));
        sl_init(&out->depends);
        sl_init(&out->makedepends);
        sl_init(&out->license);

        sb_init(&url);
        sb_addf(&url, "%s/rpc/v5/info?arg%%5B%%5D=", G_cfg.m_aur);
        url_encode(&url, name);

        body = http_get(sb_cstr(&url));
        sb_free(&url);
        if (!body) {
                pb_err("cannot reach the AUR RPC at %s", G_cfg.m_aur);
                return false;
        }

        root = json_parse(body, strlen(body));
        free(body);
        if (!root) {
                pb_err("AUR RPC returned invalid JSON");
                return false;
        }

        {
                jval *results = json_get(root, "results");
                if (results && results->t == J_ARR && results->n > 0) {
                        jval *r = results->items[0];
                        snprintf(out->name, sizeof(out->name), "%s",
                                 json_str(json_get(r, "Name"), name));
                        snprintf(out->version, sizeof(out->version), "%s",
                                 json_str(json_get(r, "Version"), ""));
                        snprintf(out->desc, sizeof(out->desc), "%s",
                                 json_str(json_get(r, "Description"), ""));
                        snprintf(out->url, sizeof(out->url), "%s",
                                 json_str(json_get(r, "URL"), ""));
                        snprintf(out->urlpath, sizeof(out->urlpath), "%s",
                                 json_str(json_get(r, "URLPath"), ""));
                        json_str_array(json_get(r, "Depends"), &out->depends);
                        json_str_array(json_get(r, "MakeDepends"), &out->makedepends);
                        json_str_array(json_get(r, "License"), &out->license);
                        out->found = out->version[0] != '\0';
                }
        }
        json_free(root);
        ok = out->found;
        if (!ok)
                pb_err("AUR package '%s' not found", name);
        return ok;
}

bool aur_exists(const char *name)
{
        aur_info info;
        bool ok = aur_query(name, &info);
        aur_info_free(&info);
        return ok;
}

/* -------------------------------------------------------- PKGBUILD bits -- */

/* run a bash script file, capture stdout */
static int bash_run_script(const char *script_path, sbuf *out)
{
        char *bash = which_bin("bash");
        char *argv[4];
        int rc;

        if (!bash) {
                pb_err("AUR builds require bash: pkg install bash");
                return -1;
        }
        /* use the resolved path: PATH may not contain it */
        argv[0] = bash;
        argv[1] = (char *)script_path;
        argv[2] = NULL;
        rc = run_argv(argv, out);
        free(bash);
        return rc == 0 ? 0 : -1;
}

typedef struct {
        char pkgname[256];
        char pkgver[128];
        char pkgrel[32];
        char pkgdesc[512];
        char url[512];
        strlist arch;
        strlist depends;
        strlist makedepends;
        strlist source;
        strlist sha256sums;
        int npkgs;
} pkgbuild;

static void pkgbuild_free(pkgbuild *pb)
{
        sl_free(&pb->arch);
        sl_free(&pb->depends);
        sl_free(&pb->makedepends);
        sl_free(&pb->source);
        sl_free(&pb->sha256sums);
}

/* escape a string for embedding between single quotes in a generated
 * shell script: ' -> '\'' (safe even for paths from the config) */
static void fputs_shq(FILE *f, const char *s)
{
        fputc('\'', f);
        for (; s && *s; s++) {
                if (*s == '\'') fputs("'\\''", f);
                else fputc(*s, f);
        }
        fputc('\'', f);
}

/* read variables out of a PKGBUILD by letting bash source it */
static bool pkgbuild_probe(const char *dir, pkgbuild *pb)
{
        char *script;
        FILE *f;
        sbuf out;
        char *copy, *save = NULL;
        char section[32] = "";

        memset(pb, 0, sizeof(*pb));
        sl_init(&pb->arch);
        sl_init(&pb->depends);
        sl_init(&pb->makedepends);
        sl_init(&pb->source);
        sl_init(&pb->sha256sums);

        script = path_join(dir, ".pbprobe.sh");
        f = fopen(script, "wb");
        if (!f) {
                free(script);
                return false;
        }
        fprintf(f, "set +u\n");
        fprintf(f, "msg() { echo \"==> $*\"; }\n");
        fprintf(f, "msg2() { echo \"  -> $*\"; }\n");
        fprintf(f, "warning() { echo \"warning: $*\" >&2; }\n");
        fprintf(f, "error() { echo \"error: $*\" >&2; }\n");
        fprintf(f, "cd ");
        fputs_shq(f, dir);
        fprintf(f, " || exit 1\n");
        fprintf(f, "source ./PKGBUILD || exit 1\n");
        fprintf(f, "echo NP:$(( ${#pkgname[@]} ))\n");
        fprintf(f, "echo PN:${pkgname[0]}\n");
        fprintf(f, "echo PV:$pkgver\n");
        fprintf(f, "echo PR:$pkgrel\n");
        fprintf(f, "echo PD:${pkgdesc:-}\n");
        fprintf(f, "echo PU:${url:-}\n");
        fprintf(f, "echo BEGINARCH\n");
        fprintf(f, "printf '%%s\\n' ${arch[@]+\"${arch[@]}\"}\n");
        fprintf(f, "echo BEGINDEP\n");
        fprintf(f, "printf '%%s\\n' ${depends[@]+\"${depends[@]}\"}\n");
        fprintf(f, "echo BEGINMAKE\n");
        fprintf(f, "printf '%%s\\n' ${makedepends[@]+\"${makedepends[@]}\"}\n");
        fprintf(f, "echo BEGINSRC\n");
        fprintf(f, "printf '%%s\\n' ${source[@]+\"${source[@]}\"}\n");
        fprintf(f, "echo BEGINSHA\n");
        fprintf(f, "printf '%%s\\n' ${sha256sums[@]+\"${sha256sums[@]}\"}\n");
        fclose(f);

        sb_init(&out);
        if (bash_run_script(script, &out) != 0) {
                pb_err("could not source the PKGBUILD (bash error)");
                sb_free(&out);
                free(script);
                return false;
        }
        unlink(script);
        free(script);

        pb_debug("probe output begin");
        pb_debug("%s", sb_cstr(&out));
        pb_debug("probe output end");
        copy = xstrdup(sb_cstr(&out));
        sb_free(&out);
        for (char *line = strtok_r(copy, "\n", &save); line;
             line = strtok_r(NULL, "\n", &save)) {
                if (str_starts_with(line, "NP:")) pb->npkgs = atoi(line + 3);
                else if (str_starts_with(line, "PN:")) snprintf(pb->pkgname, sizeof(pb->pkgname), "%s", line + 3);
                else if (str_starts_with(line, "PV:")) snprintf(pb->pkgver, sizeof(pb->pkgver), "%s", line + 3);
                else if (str_starts_with(line, "PR:")) snprintf(pb->pkgrel, sizeof(pb->pkgrel), "%s", line + 3);
                else if (str_starts_with(line, "PD:")) snprintf(pb->pkgdesc, sizeof(pb->pkgdesc), "%s", line + 3);
                else if (str_starts_with(line, "PU:")) snprintf(pb->url, sizeof(pb->url), "%s", line + 3);
                else if (!strcmp(line, "BEGINARCH")) snprintf(section, sizeof(section), "arch");
                else if (!strcmp(line, "BEGINDEP")) snprintf(section, sizeof(section), "dep");
                else if (!strcmp(line, "BEGINMAKE")) snprintf(section, sizeof(section), "make");
                else if (!strcmp(line, "BEGINSRC")) snprintf(section, sizeof(section), "src");
                else if (!strcmp(line, "BEGINSHA")) snprintf(section, sizeof(section), "sha");
                else {
                        if (!*section) continue;
                        char *s = str_trim(line);
                        if (!*s) continue;
                        if (!strcmp(section, "arch")) sl_push(&pb->arch, s);
                        else if (!strcmp(section, "dep")) sl_push(&pb->depends, s);
                        else if (!strcmp(section, "make")) sl_push(&pb->makedepends, s);
                        else if (!strcmp(section, "src")) sl_push(&pb->source, s);
                        else if (!strcmp(section, "sha")) sl_push(&pb->sha256sums, s);
                }
        }
        free(copy);

        if (!pb->pkgname[0] || !pb->pkgver[0]) {
                pb_err("PKGBUILD did not define pkgname/pkgver");
                return false;
        }
        return true;
}

/* arch check: pkgbuild must support any or x86_64 (or host arch) */
static bool pkgbuild_arch_ok(const pkgbuild *pb)
{
        struct utsname u;
        char want[96] = "x86_64";

        if (uname(&u) == 0) {
                if (strcmp(u.machine, "amd64") == 0) snprintf(want, sizeof(want), "x86_64");
                else if (strcmp(u.machine, "aarch64") == 0) snprintf(want, sizeof(want), "aarch64");
                else snprintf(want, sizeof(want), "%s", u.machine);
        }
        if (pb->arch.n == 0) return true;   /* no arch restriction */
        SL_FOREACH(&pb->arch, i) {
                if (!strcmp(pb->arch.items[i], "any") ||
                    !strcmp(pb->arch.items[i], want))
                        return true;
        }
        return false;
}

/* download/prepare sources into srcdir */
static bool pkgbuild_fetch_sources(const pkgbuild *pb, const char *srcdir,
                                   const char *startdir)
{
        SL_FOREACH(&pb->source, i) {
                const char *s = pb->source.items[i];
                char *dest;

                if (str_starts_with(s, "git+") || str_starts_with(s, "git://")) {
                        char *url = xstrdup(str_starts_with(s, "git+") ? s + 4 : s);
                        char *frag = strrchr(url, '#');
                        if (frag) *frag = '\0';
                        char *name = xstrdup(path_basename(url));
                        char *dot = strrchr(name, '.');
                        if (dot) *dot = '\0';
                        char *target = path_join(srcdir, name);
                        pb_step("cloning %s", url);
                        /* argv, never a shell: the URL comes from the
                         * PKGBUILD and must not be able to inject */
                        {
                                char *gav[8];
                                gav[0] = (char *)"git";
                                gav[1] = (char *)"clone";
                                gav[2] = (char *)"--depth";
                                gav[3] = (char *)"1";
                                gav[4] = url;
                                gav[5] = target;
                                gav[6] = NULL;
                                if (run_argv(gav, NULL) != 0) {
                                        free(url); free(name); free(target);
                                        pb_err("failed to clone %s", s);
                                        return false;
                                }
                        }
                        free(url); free(name);
                        free(target);
                        continue;
                }
                if (str_starts_with(s, "http://") || str_starts_with(s, "https://") ||
                    str_starts_with(s, "ftp://")) {
                        dest = path_join(srcdir, path_basename(s));
                        if (!fs_exists(dest) && fetch_url(s, dest, 0) != 0) {
                                free(dest);
                                pb_err("failed to download source %s", s);
                                return false;
                        }
                        free(dest);
                        continue;
                }
                /* local file (may live next to the PKGBUILD) */
                {
                        /* reject references that escape the source tree:
                         * a PKGBUILD must not pull in ../../etc/passwd */
                        if (s[0] == '/' || !path_is_safe_rel(s)) {
                                pb_err("source '%s' is not a URL and escapes the "
                                       "build directory; refusing", s);
                                return false;
                        }
                        char *local = path_join(startdir, s);
                        char *plain = path_join(srcdir, path_basename(s));
                        if (fs_exists(local)) {
                                if (!fs_exists(plain)) fs_cp_file(local, plain, 0644);
                        } else if (fs_exists(s)) {
                                if (!fs_exists(plain)) fs_cp_file(s, plain, 0644);
                        } else if (!fs_exists(plain)) {
                                pb_err("source '%s' not found and not a URL", s);
                                free(local); free(plain);
                                return false;
                        }
                        free(local);
                        free(plain);
                }
        }

        /* checksums */
        if (!G_opts.skip_checksums && pb->sha256sums.n > 0 &&
            pb->sha256sums.n == pb->source.n) {
                SL_FOREACH(&pb->source, i) {
                        const char *sum = pb->sha256sums.items[i];
                        if (str_ieq(sum, "SKIP")) continue;
                        const char *s = pb->source.items[i];
                        char *local = NULL;
                        if (str_starts_with(s, "git+") || str_starts_with(s, "git://"))
                                continue;
                        if (str_starts_with(s, "http://") || str_starts_with(s, "https://") ||
                            str_starts_with(s, "ftp://"))
                                local = path_join(srcdir, path_basename(s));
                        else {
                                char *t = path_join(startdir, s);
                                if (fs_exists(t)) local = t;
                                else { free(t); local = path_join(srcdir, path_basename(s)); }
                        }
                        if (fs_exists(local)) {
                                char hex[65];
                                if (sha256_file_hex(local, hex) == 0) {
                                        if (!str_ieq(hex, sum)) {
                                                pb_err("checksum mismatch for %s:\n  expected %s\n  got      %s",
                                                       local, sum, hex);
                                                free(local);
                                                return false;
                                        }
                                        pb_info("checksum ok: %s", path_basename(local));
                                }
                        }
                        free(local);
                }
        }
        return true;
}



/* create PATH shims so Arch-centric build scripts find GNU-ish tools */
static void write_shim(const char *dir, const char *name, const char *content)
{
        char *p = path_join(dir, name);
        fs_write_file(p, content, strlen(content), 0755);
        free(p);
}

bool have_gnu_make(void)
{
        sbuf out;
        bool gnu = false;

        sb_init(&out);
        if (run_sh("make --version 2>/dev/null | head -1", &out) == 0)
                gnu = strstr(sb_cstr(&out), "GNU") != NULL;
        sb_free(&out);
        return gnu;
}

static char *make_shim_dir(const char *stage)
{
        char *dir = path_join(stage, "shims");

        fs_mkdir_p(dir, 0755);
        /* make -> gmake shim, but only where gmake exists and make is not
         * already GNU make (FreeBSD make is BSD make) */
        if (which_bin("gmake") && !have_gnu_make())
                write_shim(dir, "make", "#!/bin/sh\nexec gmake \"$@\"\n");
        /* gcc/g++: only shim when no real gcc exists */
        if (!which_bin("gcc"))
                write_shim(dir, "gcc", "#!/bin/sh\nexec cc \"$@\"\n");
        if (!which_bin("g++"))
                write_shim(dir, "g++", "#!/bin/sh\nexec c++ \"$@\"\n");
        /* install: translate GNU -D (BSD install lacks it) and combined flags */
        write_shim(dir, "install",
                "#!/bin/sh\n"
                "# minimal GNU install shim: supports -D, -m and combined flags\n"
                "mode=''\n"
                "dflag=0\n"
                "args=\"\"\n"
                "while [ $# -gt 0 ]; do\n"
                "  case \"$1\" in\n"
                "  -D) dflag=1 ;;\n"
                "  -m) mode=\"$2\"; shift ;;\n"
                "  -Dm*) dflag=1; mode=\"${1#-Dm}\" ;;\n"
                "  -m*) mode=\"${1#-m}\" ;;\n"
                "  -*) ;;\n"
                "  *) args=\"$args $1\" ;;\n"
                "  esac\n"
                "  shift\n"
                "done\n"
                "set -- $args\n"
                "if [ $# -lt 2 ]; then echo 'install shim: need src dst' >&2; exit 1; fi\n"
                "src=\"$1\"; dst=\"$2\"\n"
                "if [ \"$dflag\" = 1 ]; then\n"
                "  mkdir -p \"$(dirname \"$dst\")\"\n"
                "fi\n"
                "if [ -n \"$mode\" ]; then exec /usr/bin/install -m \"$mode\" \"$src\" \"$dst\"; fi\n"
                "exec /usr/bin/install \"$src\" \"$dst\"\n");
        return dir;
}

/* build: run prepare/build/package */
static bool pkgbuild_build(const char *dir, const char *stage, const char *srcdir,
                           const char *pkgdir)
{
        char *script = path_join(stage, ".build.sh");
        char *shimdir = make_shim_dir(stage);
        FILE *f = fopen(script, "wb");
        int rc;

        if (!f) {
                free(script); free(shimdir);
                return false;
        }
        fprintf(f, "#!/usr/bin/env bash\n");
        fprintf(f, "set -e\n");
        fprintf(f, "msg() { echo \"==> $*\"; }\n");
        fprintf(f, "msg2() { echo \"  -> $*\"; }\n");
        fprintf(f, "warning() { echo \"warning: $*\" >&2; }\n");
        fprintf(f, "error() { echo \"error: $*\" >&2; }\n");
        fprintf(f, "export PATH=");
        fputs_shq(f, shimdir);
        fprintf(f, ":$PATH\n");
        fprintf(f, "export srcdir=");
        fputs_shq(f, srcdir);
        fprintf(f, "\n");
        fprintf(f, "export pkgdir=");
        fputs_shq(f, pkgdir);
        fprintf(f, "\n");
        fprintf(f, "export startdir=");
        fputs_shq(f, dir);
        fprintf(f, "\n");
        fprintf(f, ": ${CFLAGS:=-O2 -pipe}\n");
        fprintf(f, ": ${CXXFLAGS:=-O2 -pipe}\n");
        fprintf(f, "export CFLAGS CXXFLAGS\n");
        fprintf(f, "cd ");
        fputs_shq(f, dir);
        fprintf(f, "\n");
        fprintf(f, "source ./PKGBUILD\n");
        fprintf(f, "mkdir -p \"$srcdir\" \"$pkgdir\"\n");
        fprintf(f, "if declare -F prepare >/dev/null; then cd \"$srcdir\"; prepare; fi\n");
        fprintf(f, "cd \"$srcdir\"\n");
        fprintf(f, "if declare -F build >/dev/null; then build; fi\n");
        fprintf(f, "if declare -F package >/dev/null; then\n");
        fprintf(f, "  package\n");
        fprintf(f, "elif [ ${#pkgname[@]} -gt 1 ]; then\n");
        fprintf(f, "  for _p in \"${pkgname[@]}\"; do\n");
        fprintf(f, "    if declare -F package_$_p >/dev/null; then\n");
        fprintf(f, "      pkgdir=");
        fputs_shq(f, pkgdir);
        fprintf(f, "/$_p; mkdir -p \"$pkgdir\"; package_$_p\n");
        fprintf(f, "    fi\n");
        fprintf(f, "  done\n");
        fprintf(f, "else\n");
        fprintf(f, "  echo 'PKGBUILD has no package() function' >&2; exit 1\n");
        fprintf(f, "fi\n");
        fclose(f);

        pb_step("running the PKGBUILD build (bash)");
        rc = bash_run_script(script, NULL);
        unlink(script);
        free(script);
        free(shimdir);
        if (rc != 0) {
                pb_err("the PKGBUILD build failed.  Complex PKGBUILDs that depend on\n"
                       "Arch-specific tooling may not build here; try building on Arch\n"
                       "and installing the resulting .pkg.tar.zst with: %s install <file>",
                       PB_PROG);
                return false;
        }
        return true;
}

/* ------------------------------------------------------------- install --- */

/* arch pkgdir layout remap (usr/... -> ...) for the staging root */
static char *aur_remap(void *ud, const char *rel)
{
        (void)ud;
        if (str_starts_with(rel, "usr/"))
                return xstrdup(rel + 4);
        if (str_starts_with(rel, "lib/systemd/") || str_starts_with(rel, "usr/lib/systemd/"))
                return NULL;
        return xstrdup(rel);
}

int aur_install(const char *name, const pb_opts *o, conv_out *out)
{
        aur_info info;
        pkgbuild pb;
        char *stage = NULL, *snap = NULL, *srcdir = NULL, *pkgdir = NULL, *root = NULL;

        memset(&pb, 0, sizeof(pb));   /* safe for pkgbuild_free on early exits */
        char *pkgname = NULL, *version = NULL, *manifest = NULL;
        strlist dep_names, dep_vers;
        int rc = PB_EXIT_FAIL;

        (void)o;
        sl_init(&dep_names);
        sl_init(&dep_vers);
        conv_out_init(out);

        pb_step("looking up %s on the AUR", name);
        if (!aur_query(name, &info)) {
                aur_info_free(&info);
                sl_free(&dep_names);
                sl_free(&dep_vers);
                return PB_EXIT_FAIL;
        }
        pb_info("found: %s %s -- %s", info.name, info.version,
                info.desc[0] ? info.desc : "(no description)");

        stage = stage_new_dir(name);
        if (!stage) goto out;

        /* snapshot */
        {
                char *url = xasprintf("%s%s", G_cfg.m_aur, info.urlpath);
                snap = path_join(stage, "snapshot.tar.gz");
                if (fetch_url(url, snap, 256 * 1024 * 1024) != 0) {
                        free(url);
                        pb_err("failed to download the AUR snapshot");
                        goto out;
                }
                free(url);
        }
        {
                char *srcroot = path_join(stage, "srcroot");
                fs_mkdir_p(srcroot, 0755);
                if (extract_tarball(snap, srcroot) != 0) {
                        free(srcroot);
                        pb_err("failed to extract the AUR snapshot");
                        goto out;
                }
                /* the snapshot contains <pkgname>/ */
                srcdir = path_join(srcroot, info.name);
                free(srcroot);
                if (!fs_is_dir(srcdir) || !fs_exists(path_join(srcdir, "PKGBUILD"))) {
                        pb_err("snapshot did not contain %s/PKGBUILD", info.name);
                        goto out;
                }
        }

        if (!pkgbuild_probe(srcdir, &pb)) goto out;
        if (!pkgbuild_arch_ok(&pb)) {
                pb_err("PKGBUILD arch=(%s) does not support this machine",
                       pb.arch.n ? pb.arch.items[0] : "?");
                goto out;
        }
        pb_info("PKGBUILD: %s %s-%s (%d source files, %zu deps)",
                pb.pkgname, pb.pkgver, pb.pkgrel, (int)pb.source.n, pb.depends.n);

        /* build deps (FreeBSD mapping) */
        {
                strlist all;
                sl_init(&all);
                SL_FOREACH(&pb.depends, i) sl_push(&all, pb.depends.items[i]);
                SL_FOREACH(&pb.makedepends, i) sl_push(&all, pb.makedepends.items[i]);
                SL_FOREACH(&all, i) {
                        char *mapped = NULL;
                        const char *reason = NULL;
                        dep_atom atom;
                        parse_dep_atom(all.items[i], &atom);
                        dep_action act = depmap_full(atom.name, FMT_ARCH, &mapped, &reason);
                        if (act == DEP_MAPPED && mapped) {
                                char *ver = NULL, *origin = NULL;
                                if (pkgi_installed(mapped, &ver, &origin)) {
                                        pb_info("build dep %s: %s (installed)", atom.name, mapped);
                                } else if (pkgi_install(mapped) == 0) {
                                        pb_info("build dep %s: installed %s", atom.name, mapped);
                                        free(ver); free(origin);
                                        if (!pkgi_installed(mapped, &ver, &origin)) { /* refresh */ }
                                } else {
                                        pb_warn("build dep %s (%s) could not be installed; "
                                                "the build may fail", atom.name, mapped);
                                        free(mapped);
                                        dep_atom_free(&atom);
                                        continue;
                                }
                                /* runtime deps = depends only */
                                if (i < pb.depends.n && !sl_contains(&dep_names, mapped)) {
                                        sl_push(&dep_names, mapped);
                                        if (ver && origin)
                                                sl_pushf(&dep_vers, "%s|%s", ver, origin);
                                        else
                                                sl_push(&dep_vers, "0");
                                }
                                free(ver); free(origin);
                                free(mapped);
                        } else if (act == DEP_BASE || act == DEP_FILE) {
                                pb_info("build dep %s: provided by the base system", atom.name);
                        } else {
                                pb_warn("build dep %s cannot be mapped to a FreeBSD package; "
                                        "assuming it is already present", atom.name);
                        }
                        dep_atom_free(&atom);
                }
                sl_free(&all);
        }

        /* fetch sources */
        {
                char *sdir = path_join(stage, "src");
                char *pdir = path_join(stage, "pkg");
                fs_mkdir_p(sdir, 0755);
                fs_mkdir_p(pdir, 0755);
                if (!pkgbuild_fetch_sources(&pb, sdir, srcdir)) {
                        free(sdir); free(pdir);
                        goto out;
                }
                if (!pkgbuild_build(srcdir, stage, sdir, pdir)) {
                        free(sdir); free(pdir);
                        goto out;
                }
                free(srcdir);            /* the extracted snapshot dir */
                srcdir = sdir;            /* now the working src dir */
                pkgdir = pdir;
        }

        /* stage pkgdir into the package root */
        root = path_join(stage, "root");
        {
                stage_stats st;
                memset(&st, 0, sizeof(st));
                if (stage_dir_tree(pkgdir, root, aur_remap, NULL, &st) != 0 ||
                    st.files == 0) {
                        pb_err("the build produced no files to package");
                        goto out;
                }
                pb_info("built payload: %ld files (%s)", st.files, human_size(st.bytes));
        }
        conv_fix_shebangs(root);

        /* name + version */
        if (G_opts.name_override)
                pkgname = sanitize_pkg_name(G_opts.name_override);
        else
                pkgname = sanitize_pkg_name(pb.pkgname);
        {
                char *raw = xasprintf("%s-%s", pb.pkgver, pb.pkgrel);
                version = sanitize_pkg_version(raw);
                free(raw);
        }

        /* manifest + create + add */
        {
                char *origin = xasprintf("pkg-bridge/aur-%s", pkgname);
                sbuf desc;
                char manifest_path[512];
                sb_init(&desc);
                sb_addf(&desc, "%s\n\nBuilt from the AUR package '%s' by pkg-bridge "
                        "(PKGBUILD executed with bash on this host).",
                        pb.pkgdesc[0] ? pb.pkgdesc : info.desc, info.name);
                snprintf(manifest_path, sizeof(manifest_path), "%s/manifest.json", stage);
                if (conv_write_manifest(manifest_path, pkgname, version, origin,
                                        "/usr/local", pb.pkgdesc[0] ? pb.pkgdesc : info.desc,
                                        sb_cstr(&desc), pb.url[0] ? pb.url : info.url,
                                        "", 0, &dep_names, &dep_vers, NULL) != 0) {
                        free(origin); sb_free(&desc);
                        goto out;
                }
                free(origin);
                sb_free(&desc);
                manifest = xstrdup(manifest_path);
        }
        out->pkgname = xstrdup(pkgname);
        out->pkgversion = xstrdup(version);
        out->root = xstrdup(root);
        out->manifest_path = xstrdup(manifest);

        if (G_opts.dry_run) {
                pb_info("dry-run: would run 'pkg create -M %s -r %s' and pkg add", manifest, root);
                rc = PB_EXIT_OK;
                goto out;
        }

        {
                char *outdir = G_opts.out_dir ? xstrdup(G_opts.out_dir)
                                              : path_join(stage, "out");
                if (pkgi_create(manifest, root, outdir, &out->pkgfile) != 0) {
                        free(outdir);
                        goto out;
                }
                free(outdir);
        }
        if (!G_opts.out_dir && pkgi_add(out->pkgfile) != 0) {
                pb_err("pkg add failed");
                goto out;
        }

        pb_info("installed %s-%s from the AUR as a real FreeBSD package "
                "('pkg delete %s' removes it)", pkgname, version, pkgname);
        rc = PB_EXIT_OK;

out:
        aur_info_free(&info);
        pkgbuild_free(&pb);
        sl_free(&dep_names);
        sl_free(&dep_vers);
        free(stage);
        free(snap);
        free(srcdir);
        free(pkgdir);
        free(root);
        free(pkgname);
        free(version);
        free(manifest);
        return rc;
}

