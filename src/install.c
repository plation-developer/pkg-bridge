/*
 * install.c -- everything that talks to the real pkg(8):
 *              queries, repo probes, `pkg create` for our manifests and
 *              `pkg add` for the resulting packages.
 */
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <dirent.h>
#include <time.h>

#include "pkgbridge.h"

const char *pkgi_binary(void)
{
        static char *cached;
        char *env;

        if (cached) return cached;
        env = getenv("PKG_BRIDGE_PKG");
        if (env && *env) {
                cached = xstrdup(env);
                return cached;
        }
        if (G_cfg.o_pkg_bin && *G_cfg.o_pkg_bin) {
                cached = xstrdup(G_cfg.o_pkg_bin);
                return cached;
        }
        cached = which_bin("pkg");
        if (!cached) cached = xstrdup("/usr/local/sbin/pkg");
        return cached;
}

/* run pkg with argv (after "pkg"), capture stdout, return exit code */
static int pkg_run(sbuf *capture, ...)
{
        char *argv[32];
        int n = 0;
        va_list ap;
        char *a;

        argv[n++] = (char *)pkgi_binary();
        va_start(ap, capture);
        while ((a = va_arg(ap, char *)) != NULL && n < 31)
                argv[n++] = a;
        argv[n] = NULL;
        va_end(ap);
        return run_argv(argv, capture);
}

/* parse first line "version origin" */
static bool parse_vo(const char *out, char *ver[static 1], char *origin[static 1])
{
        char *copy = xstrdup(out), *sp = NULL;
        char *v = strtok_r(copy, " \t\r\n", &sp);
        char *o = v ? strtok_r(NULL, " \t\r\n", &sp) : NULL;

        if (!v || !o) { free(copy); return false; }
        *ver = xstrdup(v);
        *origin = xstrdup(o);
        free(copy);
        return true;
}

bool pkgi_installed(const char *name, char *ver_out[static 1], char *origin_out[static 1])
{
        sbuf out;
        bool ok = false;

        sb_init(&out);
        if (pkg_run(&out, "query", "%v %o", (char *)name, NULL) == 0) {
                ok = parse_vo(sb_cstr(&out), ver_out, origin_out);
        }
        sb_free(&out);
        return ok;
}

bool pkgi_rquery(const char *name, char *ver_out[static 1], char *origin_out[static 1])
{
        sbuf out;
        bool ok = false;

        sb_init(&out);
        if (pkg_run(&out, "rquery", "%v %o", (char *)name, NULL) == 0) {
                ok = parse_vo(sb_cstr(&out), ver_out, origin_out);
        }
        sb_free(&out);
        return ok;
}

bool pkgi_probe(const char *name, char **ver_out, char **origin_out)
{
        if (pkgi_installed(name, ver_out, origin_out))
                return true;
        return pkgi_rquery(name, ver_out, origin_out);
}

int pkgi_install(const char *name)
{
        if (!name || !*name || name[0] == '-') {
                pb_err("refusing to install invalid package name '%s'",
                       name ? name : "(null)");
                return -1;
        }
        pb_step("installing dependency %s via pkg(8)", name);
        return pkg_run(NULL, "install", "-y", (char *)name, NULL);
}

int pkgi_delete(const char *name)
{
        if (!name || !*name || name[0] == '-') {
                pb_err("refusing to delete invalid package name '%s'",
                       name ? name : "(null)");
                return -1;
        }
        return pkg_run(NULL, "delete", "-y", (char *)name, NULL);
}

bool pkgi_name_in_repo(const char *name)
{
        sbuf out;
        bool ok;
        sb_init(&out);
        ok = pkg_run(&out, "rquery", "%n", (char *)name, NULL) == 0 && sb_len(&out) > 0;
        sb_free(&out);
        return ok;
}

char *pkgi_abi(void)
{
        sbuf out;
        char *abi = NULL;

        sb_init(&out);
        if (pkg_run(&out, "config", "abi", NULL) == 0 && sb_len(&out) > 0) {
                char *tmp = xstrdup(sb_cstr(&out));
                char *s = xstrdup(str_trim(tmp));
                free(tmp);
                if (*s) abi = s; else free(s);
        }
        sb_free(&out);
        if (!abi) {
                struct utsname u;
                if (uname(&u) == 0 && strcmp(u.sysname, "FreeBSD") == 0) {
                        int major = atoi(u.release);
                        abi = xasprintf("freebsd:%d:%s", major, u.machine);
                } else {
                        abi = xstrdup("freebsd:*:*");
                }
        }
        return abi;
}

/* newest file in dir created after t0 whose name starts with prefix */
static char *newest_matching(const char *dir, const char *prefix, long t0)
{
        DIR *d = opendir(dir);
        struct dirent *de;
        char *best = NULL;
        long best_mtime = t0;

        if (!d) return NULL;
        while ((de = readdir(d))) {
                char *p;
                struct stat st;
                if (!strncmp(de->d_name, prefix, strlen(prefix))) {
                        p = path_join(dir, de->d_name);
                        if (stat(p, &st) == 0 && S_ISREG(st.st_mode) &&
                            (long)st.st_mtime >= best_mtime) {
                                best_mtime = (long)st.st_mtime;
                                free(best);
                                best = p;
                                continue;
                        }
                        free(p);
                }
        }
        closedir(d);
        return best;
}

int pkgi_create(const char *manifest_path, const char *root, const char *outdir,
                char **pkgfile_out)
{
        long t0 = time(NULL);
        int rc;

        if (fs_mkdir_p(outdir, 0755) != 0) {
                pb_err("cannot create output dir %s", outdir);
                return -1;
        }

        pb_step("building package with pkg create(8)");
        rc = pkg_run(NULL, "create", "-M", (char *)manifest_path, "-r", (char *)root,
                     "-o", (char *)outdir, NULL);
        if (rc != 0) {
                /* older pkg: -m takes a directory containing +MANIFEST */
                char *dir = stage_new_dir("manifest");
                char *mf;
                if (!dir) return -1;
                mf = path_join(dir, "+MANIFEST");
                if (fs_cp_file(manifest_path, mf, 0644) == 0)
                        rc = pkg_run(NULL, "create", "-m", dir, "-r", (char *)root,
                                     "-o", (char *)outdir, NULL);
                else
                        rc = -1;
                free(mf);
                free(dir);
        }
        if (rc != 0) {
                pb_err("pkg create failed (exit %d)", rc);
                return -1;
        }

        /* find produced file: <name>-<version>.<pkg|txz|...> */
        {
                const char *base = path_basename(manifest_path);
                char prefix[256];
                snprintf(prefix, sizeof(prefix), "%s", base);
                char *dot = strrchr(prefix, '.');
                if (dot) *dot = '\0';   /* strip .json -> manifest prefix */

                /* try manifest name prefix, else any new file */
                char *f = newest_matching(outdir, prefix, t0);
                if (!f) {
                        DIR *d = opendir(outdir);
                        struct dirent *de;
                        if (d) {
                                while ((de = readdir(d))) {
                                        if (de->d_name[0] == '.') continue;
                                        char *p = path_join(outdir, de->d_name);
                                        struct stat st;
                                        if (stat(p, &st) == 0 && (long)st.st_mtime >= t0) {
                                                free(f);
                                                f = p;
                                        } else {
                                                free(p);
                                        }
                                }
                                closedir(d);
                        }
                }
                if (!f) {
                        pb_err("pkg create produced no output in %s", outdir);
                        return -1;
                }
                *pkgfile_out = f;
                pb_info("created %s", f);
                return 0;
        }
}

int pkgi_add(const char *pkgfile)
{
        pb_step("installing %s with pkg add(8)", pkgfile);
        int rc = pkg_run(NULL, "add", "-y", (char *)pkgfile, NULL);
        if (rc != 0) {
                pb_info("pkg add failed; retrying with pkg install(8)");
                rc = pkg_run(NULL, "install", "-y", (char *)pkgfile, NULL);
        }
        return rc;
}

int pkgi_upgrade(const char *pkgfile)
{
        return pkg_run(NULL, "install", "-y", (char *)pkgfile, NULL);
}

int pkgi_list_foreign(void)
{
        sbuf out;
        char *copy, *save = NULL;

        sb_init(&out);
        if (pkg_run(&out, "query", "%n-%v\t%o", NULL) != 0) {
                sb_free(&out);
                pb_err("pkg query failed");
                return -1;
        }
        int n = 0;
        copy = xstrdup(sb_cstr(&out));
        for (char *line = strtok_r(copy, "\n", &save); line;
             line = strtok_r(NULL, "\n", &save)) {
                char *tab = strchr(line, '\t');
                if (tab && str_starts_with(tab + 1, "pkg-bridge/")) {
                        printf("%s\n", line);
                        n++;
                }
        }
        free(copy);
        sb_free(&out);
        if (n == 0)
                pb_info("no pkg-bridge packages installed");
        return 0;
}
