/*
 * linuxulator.c -- the Linuxulator fallback: when a foreign package cannot
 *                  be converted to run natively (Linux ELF payloads or
 *                  unmappable deps), install it into /compat/linux as
 *                  "linux-<name>" FreeBSD packages, pulling its distro
 *                  dependency chain from the configured mirrors.
 */
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <unistd.h>

#include "pkgbridge.h"

/* The test-suite sets PKG_BRIDGE_PRETEND_FREEBSD=1 to exercise the
 * Linuxulator code paths on non-FreeBSD development machines. */
static bool pretend_freebsd(void)
{
        const char *e = getenv("PKG_BRIDGE_PRETEND_FREEBSD");
        return e && *e == '1';
}

bool lin_sc_supported(void)
{
        struct utsname u;
        if (pretend_freebsd()) return true;
        if (uname(&u) != 0) return false;
        return strcmp(u.sysname, "FreeBSD") == 0;
}

bool lin_available(void)
{
        sbuf out;
        static int cached = -1;

        if (pretend_freebsd()) return true;
        if (cached >= 0) return cached == 1;
        sb_init(&out);
        if (run_sh("sysctl -n kern.features.linuxulator 2>/dev/null", &out) == 0) {
                char *tmp = xstrdup(sb_cstr(&out));
                char *t = xstrdup(str_trim(tmp));
                free(tmp);
                cached = (strcmp(t, "1") == 0) ? 1 : 0;
                free(t);
        } else {
                cached = 0;
        }
        sb_free(&out);
        return cached == 1;
}

bool lin_base_installed(char **ver_out)
{
        char *origin = NULL;
        char *ver = NULL;
        bool ok = pkgi_installed(G_cfg.o_linux_base, &ver, &origin);
        if (ok && ver_out)
                *ver_out = ver;
        else
                free(ver);
        free(origin);
        return ok;
}

int lin_ensure(bool interactive)
{
        if (!lin_sc_supported()) {
                pb_err("this system does not provide a Linuxulator; the Linuxulator "
                       "fallback only exists on FreeBSD");
                return -1;
        }

        if (!lin_available()) {
                if (am_root()) {
                        pb_step("loading the Linux kernel modules (linux64)");
                        if (run_sh("kldload -n linux64 || kldload linux64", NULL) != 0) {
                                pb_err("could not load the linux64 kernel module");
                        }
                } else {
                        pb_warn("not running as root: cannot kldload(8) linux64");
                }
                if (!lin_available()) {
                        pb_err("the Linuxulator is not active.  Enable it with:\n"
                               "    # sysrc linux_enable=YES\n"
                               "    # service linux start\n"
                               "or add linux_enable=\"YES\" to /etc/rc.conf and reboot, "
                               "then retry.");
                        return -1;
                }
        }

        if (!lin_base_installed(NULL)) {
                pb_info("the Linux base system (%s) is not installed", G_cfg.o_linux_base);
                if (interactive && !ask_yesno("Install it now with pkg(8)?", true))
                        return -1;
                if (pkgi_install(G_cfg.o_linux_base) != 0) {
                        pb_err("failed to install %s", G_cfg.o_linux_base);
                        return -1;
                }
        }
        return 0;
}

/* strip a possible epoch ("1:2.3-4" -> "2.3-4"); NULL-safe */
static char *strip_epoch(const char *v)
{
        const char *c;

        if (!v) return xstrdup("");
        c = strchr(v, ':');
        if (c && (size_t)(c - v) < 8)
                return xstrdup(c + 1);
        return xstrdup(v);
}

static char *linux_manifest_for(const char *stage_dir, pkg_meta *m,
                                const char *pkgname, const char *pkgversion,
                                const strlist *extra_dep_names,
                                const strlist *extra_dep_vers,
                                long long flatsize)
{
        char *manifest = path_join(stage_dir, "manifest.json");
        sbuf desc;
        char *origin = xasprintf("pkg-bridge/linux-%s-%s", pb_format_name(m->fmt), pkgname);
        strlist dep_names, dep_vers;

        sl_init(&dep_names);
        sl_init(&dep_vers);
        sl_push(&dep_names, G_cfg.o_linux_base);
        {
                char *ver = NULL;
                if (lin_base_installed(&ver) && ver)
                        sl_pushf(&dep_vers, "%s|%s", ver, G_cfg.o_linux_base_origin);
                else
                        sl_pushf(&dep_vers, "1.0|%s", G_cfg.o_linux_base_origin);
                free(ver);
        }
        if (extra_dep_names) {
                SL_FOREACH(extra_dep_names, i) {
                        if (sl_contains(&dep_names, extra_dep_names->items[i]))
                                continue;
                        sl_push(&dep_names, extra_dep_names->items[i]);
                        if (extra_dep_vers && i < extra_dep_vers->n)
                                sl_push(&dep_vers, extra_dep_vers->items[i]);
                        else
                                sl_push(&dep_vers, "0");
                }
        }

        sb_init(&desc);
        sb_addf(&desc,
                "%s\n\nConverted from a %s package (%s %s) by pkg-bridge "
                "Linuxulator fallback.\n"
                "Files live under %s; the Linux compatibility layer is required "
                "to run them (linux_enable=YES).\n"
                "Maintainer scripts of the original package were NOT executed.",
                m->description ? m->description :
                (m->summary ? m->summary : "foreign Linux package"),
                pb_format_name(m->fmt), m->name ? m->name : "?",
                m->version ? m->version : "?",
                G_cfg.o_compat_dir);

        if (conv_write_manifest(manifest, pkgname, pkgversion, origin,
                                G_cfg.o_compat_dir, m->summary, sb_cstr(&desc),
                                m->url, m->maintainer, flatsize,
                                &dep_names, &dep_vers, NULL) != 0) {
                free(manifest);
                manifest = NULL;
        }
        sb_free(&desc);
        free(origin);
        sl_free(&dep_names);
        sl_free(&dep_vers);
        return manifest;
}

/*
 * Stage + create + install ONE foreign package in Linuxulator mode.
 * local_file: the package file on disk.  Returns 0 on success.
 */
static int lin_install_one(const char *local_file, pb_format f, pkg_meta *m,
                           const strlist *dep_names, const strlist *dep_vers,
                           bool use_override, char **pkgname_out,
                           char **pkgfile_out)
{
        char *stage = NULL, *root = NULL, *manifest = NULL, *name = NULL, *ver = NULL;
        stage_stats st;
        long long flatsize = 0;
        int rc = -1;

        if (use_override && G_opts.name_override)
                name = sanitize_pkg_name(G_opts.name_override);
        else {
                char *t = xasprintf("linux-%s", m->name);
                name = sanitize_pkg_name(t);
                free(t);
        }
        {
                char *raw = strip_epoch(m->version ? m->version : "1.0");
                if (m->release && *m->release) {
                        char *t = xasprintf("%s-%s", raw, m->release);
                        free(raw);
                        raw = t;
                }
                ver = sanitize_pkg_version(raw);
                free(raw);
        }

        if (pkgname_out)
                *pkgname_out = xstrdup(name);

        stage = stage_new_dir(name);
        if (!stage) goto out;
        root = path_join(stage, "root");

        memset(&st, 0, sizeof(st));
        pb_step("staging %s into %s (prefix %s)", name, root, G_cfg.o_compat_dir);
        if (foreign_stage(local_file, f, root, NULL, NULL, &st) != 0) {
                pb_err("failed to extract payload of %s", local_file);
                goto out;
        }
        if (st.files == 0 && st.dirs == 0) {
                pb_err("%s contains no files", local_file);
                goto out;
        }
        flatsize = st.bytes;

        manifest = linux_manifest_for(stage, m, name, ver, dep_names, dep_vers,
                                      flatsize);
        if (!manifest) {
                pb_err("cannot write manifest for %s", name);
                goto out;
        }

        if (G_opts.dry_run) {
                pb_info("dry-run: would run 'pkg create -M %s -r %s' and pkg add", manifest, root);
                rc = 0;
                goto out;
        }

        {
                char *outdir = path_join(stage, "out");
                char *pkgfile = NULL;
                if (pkgi_create(manifest, root, outdir, &pkgfile) != 0) {
                        free(outdir);
                        goto out;
                }
                free(outdir);
                if (pkgi_add(pkgfile) != 0) {
                        pb_err("pkg add failed for %s (file conflicts with the existing "
                               "%s tree?)", name, G_cfg.o_compat_dir);
                        free(pkgfile);
                        goto out;
                }
                if (pkgfile_out)
                        *pkgfile_out = pkgfile;
                else
                        free(pkgfile);
        }
        pb_info("installed %s-%s under %s [Linuxulator]", name, ver, G_cfg.o_compat_dir);
        rc = 0;

out:
        free(name);
        free(ver);
        free(manifest);
        free(root);
        return rc;
}

int lin_install_foreign(const char *path, pb_format f, pkg_meta *m,
                        const pb_opts *o, conv_out *out)
{
        di *d = NULL;
        strlist names, urls, installed_names, installed_vers;
        size_t i;
        int rc = -1;

        (void)o;

        if (lin_ensure(true) != 0)
                return -1;

        sl_init(&names);
        sl_init(&urls);
        sl_init(&installed_names);
        sl_init(&installed_vers);

        /* resolve the distro dependency chain */
        d = di_open(f, G_cfg.o_cache_dir);
        if (d) {
                if (di_resolve_closure(d, m->name, &urls, &names) == 0) {
                        pb_info("dependency chain to fetch (%zu packages):", names.n);
                        SL_FOREACH(&names, k)
                                pb_info("  %zu. %s", k + 1, names.items[k]);
                } else {
                        pb_warn("could not resolve the dependency chain for %s via the "
                                "%s index; installing the main package only",
                                m->name, pb_format_name(f));
                }
        }

        /* install chain packages (all but the last, which is the root) */
        for (i = 0; i + 1 < names.n; i++) {
                const char *depname = names.items[i];
                char *lname = xasprintf("linux-%s", depname);
                char *cache, *dest, *ver = NULL, *origin = NULL;

                if (pkgi_installed(lname, &ver, &origin)) {
                        pb_info("%s already installed", lname);
                        sl_push(&installed_names, lname);
                        sl_pushf(&installed_vers, "%s|pkg-bridge/linux-%s-%s",
                                 ver ? ver : "0", pb_format_name(f), depname);
                        free(ver); free(origin);
                        free(lname);
                        continue;
                }
                free(ver); free(origin);

                cache = path_join(G_cfg.o_cache_dir, pb_format_name(f));
                fs_mkdir_p(cache, 0755);
                dest = path_join(cache, path_basename(urls.items[i]));
                if (!fs_exists(dest) && fetch_url(urls.items[i], dest, 0) != 0) {
                        pb_err("failed to download %s", urls.items[i]);
                        free(cache); free(dest); free(lname);
                        goto out;
                }

                {
                        pkg_meta dm;
                        if (foreign_read_meta(dest, f, &dm) != 0) {
                                pb_err("downloaded package %s is invalid", dest);
                                free(cache); free(dest); free(lname);
                                goto out;
                        }
                        /* previously installed packages become manifest deps
                         * (closure order guarantees they exist already) */
                        if (lin_install_one(dest, f, &dm, &installed_names,
                                            &installed_vers, false, NULL, NULL) != 0) {
                                meta_free(&dm);
                                free(cache); free(dest); free(lname);
                                goto out;
                        }
                        meta_free(&dm);
                }
                sl_push(&installed_names, lname);
                sl_pushf(&installed_vers, "1.0|pkg-bridge/linux-%s-%s",
                         pb_format_name(f), depname);
                free(lname);
                free(cache);
                free(dest);
        }

        /* the root package itself */
        if (lin_install_one(path, f, m, &installed_names, &installed_vers,
                            true, &out->pkgname, &out->pkgfile) != 0)
                goto out;
        {
                char *rawver = strip_epoch(m->version);
                out->pkgversion = sanitize_pkg_version(rawver);
                free(rawver);
        }
        sl_pushf(&out->notes,
                 "installed via the Linuxulator: binaries run through the Linux "
                 "compatibility layer; files live under %s", G_cfg.o_compat_dir);
        rc = 0;

out:
        sl_free(&names);
        sl_free(&urls);
        sl_free(&installed_names);
        sl_free(&installed_vers);
        if (d) di_close(d);
        return rc;
}
