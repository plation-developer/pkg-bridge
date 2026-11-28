/*
 * doctor.c -- environment diagnostics: is pkg there, are the mirrors
 *             reachable, is the Linuxulator ready, is unsquashfs present?
 */
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <unistd.h>

#include "pkgbridge.h"

typedef struct {
        int checks, failed;
} doc;

static void vcheck(doc *d, bool ok, const char *fix, const char *fmt, va_list ap)
{
        d->checks++;
        if (ok) {
                printf("  [ok]   ");
                vprintf(fmt, ap);
                printf("\n");
        } else {
                d->failed++;
                printf("  [!!]   ");
                vprintf(fmt, ap);
                printf("\n");
                if (fix && *fix)
                        printf("         fix: %s\n", fix);
        }
}

static void check(doc *d, bool ok, const char *what, const char *fix, ...)
{
        va_list ap;
        va_start(ap, fix);
        vcheck(d, ok, fix, what, ap);
        va_end(ap);
}

int cmd_doctor(int argc, char **argv)
{
        doc d = { 0, 0 };
        struct utsname u;
        bool want_net = (argc >= 2 && !strcmp(argv[1], "--net"));

        uname(&u);
        printf("\n%s %s -- doctor\n\n", PB_PROG, PB_VERSION);

        printf("System:\n");
        check(&d, true, NULL, "running on %s %s (%s)", u.sysname, u.release, u.machine);
        if (!lin_sc_supported())
                printf("  [note] not FreeBSD: conversion still works, the "
                       "Linuxulator fallback will not\n");

        printf("\nCore tools:\n");
        {
                char *pkg = which_bin("pkg");
                if (!pkg) pkg = xstrdup(pkgi_binary());
                check(&d, fs_is_exec(pkg), NULL, "pkg(8) found at %s", pkg);
                if (fs_is_exec(pkg)) {
                        sbuf out;
                        sb_init(&out);
                        char *argv2[] = { pkg, (char *)"--version", NULL };
                        if (run_argv(argv2, &out) == 0)
                                printf("         pkg version: %s", sb_cstr(&out));
                        sb_free(&out);
                }
                free(pkg);
        }
        check(&d, have_cmd("bash") || !lin_sc_supported(),
              "pkg install bash",
              "bash available (needed for AUR builds)");
        check(&d, have_cmd("unsquashfs"),
              "pkg install squashfs-tools",
              "unsquashfs available (needed for AppImages)");
        {
                const char *f = fetcher_name();
                check(&d, *f != '\0', "pkg install curl",
                      "download program available (curl/fetch/wget)");
                if (*f) printf("         using: %s\n", f);
        }

        printf("\nConfiguration:\n");
        {
                const char *cp = G_opts.conf_path ? G_opts.conf_path : cfg_path_default();
                check(&d, G_cfg.path != NULL, "run 'pkg-bridge setup' once",
                      "configuration loaded from %s", cp);
        }
        check(&d, fs_mkdir_p(G_cfg.o_stage_dir, 0755) == 0, NULL,
              "staging dir %s usable", G_cfg.o_stage_dir);
        check(&d, fs_mkdir_p(G_cfg.o_cache_dir, 0755) == 0, NULL,
              "cache dir %s usable", G_cfg.o_cache_dir);

        printf("\npkg(8) integration:\n");
        {
                char *ver = NULL, *origin = NULL;
                bool inst = pkgi_installed("openssl", &ver, &origin);
                check(&d, true, NULL, "pkg query works (%s)",
                      inst ? "openssl installed" : "openssl not installed; fine");
                free(ver); free(origin);
        }
        {
                char *shim = G_cfg.o_shim_path;
                if (G_cfg.o_attached)
                        check(&d, shim_is_attached(shim), "run 'pkg-bridge attach'",
                              "pkg shim attached at %s (--appimage active)", shim);
                else
                        printf("  [note] pkg shim not attached; 'pkg --appimage' is "
                               "inactive (pkg-bridge --appimage still works)\n");
        }

        printf("\nLinuxulator (fallback for Linux binaries):\n");
        if (!lin_sc_supported()) {
                printf("  [note] not available on this OS (only on FreeBSD)\n");
        } else {
                check(&d, lin_available(),
                      "sysrc linux_enable=YES && service linux start",
                      "linuxulator enabled");
                {
                        char *ver = NULL;
                        char *fix = xasprintf("pkg install %s", G_cfg.o_linux_base);
                        check(&d, lin_base_installed(&ver), fix,
                              "%s installed", G_cfg.o_linux_base);
                        free(fix);
                        free(ver);
                }
        }

        if (want_net) {
                printf("\nMirrors:\n");
                {
                        struct { const char *name, *url, *probe; } probes[] = {
                                { "FreeBSD pkg", G_cfg.m_freebsd, "/" },
                                { "Debian",  G_cfg.m_debian, "/dists/" },
                                { "Fedora",  G_cfg.m_fedora, "/releases/" },
                                { "Alpine",  G_cfg.m_alpine, "/MIRRORS.txt" },
                                { "Arch",    G_cfg.m_arch, "/core/os/x86_64/core.db" },
                                { "AUR",     G_cfg.m_aur, "/rpc/v5/info?arg%%5B%%5D=pkg" },
                                { NULL, NULL, NULL }
                        };
                        for (int i = 0; probes[i].name; i++) {
                                char *url = xasprintf("%s%s", probes[i].url, probes[i].probe);
                                long ms = -1;
                                int status = probe_url(url, &ms);
                                check(&d, status >= 200 && status < 400, NULL,
                                      "%s reachable (HTTP %d, %ld ms)",
                                      probes[i].name, status, ms);
                                free(url);
                        }
                }
        }

        printf("\n%d checks, %d problem(s)%s\n\n", d.checks, d.failed,
               d.failed ? "" : " -- all good");
        if (!want_net)
                printf("Run 'pkg-bridge doctor --net' to also test the mirrors.\n\n");
        return d.failed ? PB_EXIT_FAIL : PB_EXIT_OK;
}
