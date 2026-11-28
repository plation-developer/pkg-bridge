/*
 * setup.c -- interactive first-run wizard ("for normal people"):
 *            pick mirrors from a curated list with live reachability
 *            tests, choose a Linux base, optionally attach to pkg(8)
 *            and install helper tools.
 */
#include <ctype.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "pkgbridge.h"

typedef struct {
        const char *label;     /* shown to the user   */
        const char *region;    /* short region tag    */
        const char *url;       /* base URL            */
} mirror_choice;

/* Curated public mirrors.  All entries are well-known, openly hosted
 * infrastructure; users can always enter a custom URL instead. */
static const mirror_choice debian_mirrors[] = {
        { "deb.debian.org (global CDN, recommended)", "global", "https://deb.debian.org/debian" },
        { "ftp.us.debian.org (USA)",                  "us",     "https://ftp.us.debian.org/debian" },
        { "ftp.de.debian.org (Germany)",              "de",     "https://ftp.de.debian.org/debian" },
        { "ftp.fr.debian.org (France)",               "fr",     "https://ftp.fr.debian.org/debian" },
        { "ftp.uk.debian.org (United Kingdom)",       "uk",     "https://ftp.uk.debian.org/debian" },
        { "ftp.jp.debian.org (Japan)",                "jp",     "https://ftp.jp.debian.org/debian" },
        { "ftp.au.debian.org (Australia)",            "au",     "https://ftp.au.debian.org/debian" },
        { "mirrors.kernel.org (USA, kernel.org)",     "us",     "https://mirrors.kernel.org/debian" },
        { NULL, NULL, NULL }
};

static const mirror_choice fedora_mirrors[] = {
        { "download.fedoraproject.org (global redirector, recommended)", "global",
          "https://download.fedoraproject.org/pub/fedora/linux" },
        { "dl.fedoraproject.org (direct)", "global",
          "https://dl.fedoraproject.org/pub/fedora/linux" },
        { "mirrors.kernel.org (USA)", "us",
          "https://mirrors.kernel.org/fedora" },
        { NULL, NULL, NULL }
};

static const mirror_choice alpine_mirrors[] = {
        { "dl-cdn.alpinelinux.org (global CDN, recommended)", "global",
          "https://dl-cdn.alpinelinux.org/alpine" },
        { "dl-2.alpinelinux.org", "global", "https://dl-2.alpinelinux.org/alpine" },
        { "dl-3.alpinelinux.org", "global", "https://dl-3.alpinelinux.org/alpine" },
        { "dl-4.alpinelinux.org", "global", "https://dl-4.alpinelinux.org/alpine" },
        { "uk.alpinelinux.org (United Kingdom)", "uk",
          "https://uk.alpinelinux.org/alpine" },
        { "mirrors.tuna.tsinghua.edu.cn (China)", "cn",
          "https://mirrors.tuna.tsinghua.edu.cn/alpine" },
        { NULL, NULL, NULL }
};

static const mirror_choice arch_mirrors[] = {
        { "geo.mirror.pkgbuild.com (geo-redirect, recommended)", "global",
          "https://geo.mirror.pkgbuild.com" },
        { "mirror.rackspace.com (global)", "global",
          "https://mirror.rackspace.com/archlinux" },
        { "mirrors.kernel.org (USA)", "us",
          "https://mirrors.kernel.org/archlinux" },
        { NULL, NULL, NULL }
};

/* -------------------------------------------------------------- helpers -- */

static int ask_choice(const char *title, const mirror_choice *choices,
                      int def)
{
        int i;
        char buf[128], *line;

        printf("\n%s\n", title);
        print_line('-', 62);
        for (i = 0; choices[i].label; i++)
                printf("  [%d] %s%s\n", i + 1, choices[i].label,
                       (i + 1 == def) ? "  <default>" : "");
        printf("  [c] enter a custom URL\n");
        printf("  [t] test all mirrors and pick the fastest\n");
        print_line('-', 62);

        for (;;) {
                printf("Choice [%d]: ", def);
                fflush(stdout);
                if (!fgets(buf, sizeof(buf), stdin)) return def;
                line = str_trim(buf);
                if (!*line) return def;
                if (*line == 'c' || *line == 'C') return -1;
                if (*line == 't' || *line == 'T') return -2;
                {
                        int v = atoi(line);
                        for (int j = 0; choices[j].label; j++)
                                if (v == j + 1) return v;
                }
                printf("Please enter one of the numbers, 'c' or 't'.\n");
        }
}

static char *ask_url(const char *what)
{
        char buf[512], *line;
        printf("Enter the %s URL: ", what);
        fflush(stdout);
        if (!fgets(buf, sizeof(buf), stdin)) return NULL;
        line = str_trim(buf);
        return *line ? xstrdup(line) : NULL;
}

/* probe all choices; returns index of fastest reachable one, -1 if none */
static int test_mirrors(const mirror_choice *choices, const char *probe_suffix)
{
        int best = -1;
        long best_ms = -1;

        printf("\n  Testing mirrors (10s timeout each)...\n");
        for (int i = 0; choices[i].label; i++) {
                char *url = xasprintf("%s%s", choices[i].url, probe_suffix);
                long ms = -1;
                int status = probe_url(url, &ms);
                free(url);
                if (status >= 200 && status < 400) {
                        printf("  [ok]    %-46s %4ld ms\n", choices[i].label, ms);
                        if (best < 0 || ms < best_ms) { best = i; best_ms = ms; }
                } else {
                        printf("  [FAIL]  %-46s (%d)\n", choices[i].label, status);
                }
        }
        if (best >= 0)
                printf("  ==> fastest: %s\n", choices[best].label);
        else
                printf("  ==> no mirror reachable; check the network\n");
        return best;
}

static void pick_mirror(const char *title, const mirror_choice *choices,
                        const char *probe_suffix, char **cfg_field)
{
        int def = 1;
        /* default to current value if it matches */
        for (int i = 0; choices[i].label; i++)
                if (*cfg_field && strcmp(*cfg_field, choices[i].url) == 0)
                        def = i + 1;

        int c = ask_choice(title, choices, def);
        if (c == -2) {
                int fast = test_mirrors(choices, probe_suffix);
                if (fast >= 0) c = fast + 1;
                else return;
        }
        if (c == -1) {
                char *u = ask_url(title);
                if (u) {
                        free(*cfg_field);
                        *cfg_field = u;
                }
                return;
        }
        free(*cfg_field);
        *cfg_field = xstrdup(choices[c - 1].url);
}

static int ask_number(const char *q, int def, int lo, int hi)
{
        char buf[64];
        for (;;) {
                printf("%s [%d]: ", q, def);
                fflush(stdout);
                if (!fgets(buf, sizeof(buf), stdin)) return def;
                char *line = str_trim(buf);
                if (!*line) return def;
                int v = atoi(line);
                if (v >= lo && v <= hi) return v;
                printf("Please enter a number between %d and %d.\n", lo, hi);
        }
}

/* ------------------------------------------------------------ cmd_setup -- */

int cmd_setup(int argc, char **argv)
{
        bool save = true;
        const char *confpath;

        (void)argc; (void)argv;
        confpath = G_opts.conf_path ? G_opts.conf_path : cfg_path_default();

        printf("\n");
        print_line('=', 62);
        printf("  %s %s -- setup\n", PB_PROG, PB_VERSION);
        print_line('=', 62);
        printf(
"This tool converts Linux packages (.deb / .rpm / .apk / Arch .pkg.tar.* /\n"
"AUR) and AppImages into real FreeBSD packages.  A few questions and you\n"
"are done -- pressing Enter everywhere keeps the recommended defaults.\n");

        /* 1. FreeBSD repo branch */
        {
                printf("\n[1/6] FreeBSD package repository branch\n");
                print_line('-', 62);
                int b = ask_number(
"  1 = quarterly (tested, recommended)   2 = latest (bleeding edge)\n"
"  Branch", 1, 1, 2);
                free(G_cfg.m_freebsd_branch);
                G_cfg.m_freebsd_branch = xstrdup(b == 2 ? "latest" : "quarterly");
                free(G_cfg.m_freebsd);
                char *abi = pkgi_abi();
                G_cfg.m_freebsd = xasprintf("pkg+https://pkg.freebsd.org/%s/%s",
                                            abi ? abi : "freebsd:*:*",
                                            G_cfg.m_freebsd_branch);
                free(abi);
        }

        /* 2. Debian mirror */
        printf("\n[2/6] Debian mirror\n");
        printf("  (used to fetch Linux-compat dependencies when converting "
               ".deb packages)\n");
        pick_mirror("  Debian mirror:", debian_mirrors, "/dists/",
                    &G_cfg.m_debian);
        {
                printf("  Debian suite:\n");
                int s = ask_number("  1 = bookworm (stable 12)   2 = trixie (13)   "
                                   "3 = bullseye (11, older binaries)\n  Suite", 1, 1, 3);
                free(G_cfg.m_debian_suite);
                G_cfg.m_debian_suite = xstrdup(s == 2 ? "trixie" :
                                               s == 3 ? "bullseye" : "bookworm");
        }

        /* 3. Fedora */
        printf("\n[3/6] Fedora mirror\n");
        printf("  (used for .rpm dependency chains)\n");
        pick_mirror("  Fedora mirror:", fedora_mirrors, "/releases/",
                    &G_cfg.m_fedora);
        {
                int r = ask_number("  Fedora release to resolve against (30-42)", 41, 30, 42);
                free(G_cfg.m_fedora_release);
                G_cfg.m_fedora_release = xasprintf("%d", r);
        }

        /* 4. Alpine */
        printf("\n[4/6] Alpine mirror\n");
        printf("  (used for .apk dependency chains)\n");
        pick_mirror("  Alpine mirror:", alpine_mirrors, "/MIRRORS.txt",
                    &G_cfg.m_alpine);
        {
                printf("  Alpine repository branch:\n");
                int s = ask_number("  1 = v3.21 (stable)   2 = v3.20 (stable)   "
                                   "3 = v3.19   4 = edge (unstable)\n  Branch", 1, 1, 4);
                free(G_cfg.m_alpine_repo);
                G_cfg.m_alpine_repo = xstrdup(s == 2 ? "v3.20/main" :
                                               s == 3 ? "v3.19/main" :
                                               s == 4 ? "edge/main" : "v3.21/main");
        }

        /* 5. Arch / AUR */
        printf("\n[5/6] Arch Linux mirror and AUR\n");
        printf("  (the AUR itself is fetched from aur.archlinux.org)\n");
        pick_mirror("  Arch binary mirror (AUR build dependencies):",
                    arch_mirrors, "/core/os/x86_64/core.db", &G_cfg.m_arch);

        /* 6. behaviour */
        printf("\n[6/6] Behaviour\n");
        {
                int f = ask_number("  When native conversion is impossible:\n"
                                   "  1 = ask me (recommended)   2 = always use Linuxulator   "
                                   "3 = never (fail)\n  Fallback", 1, 1, 3);
                free(G_cfg.o_fallback);
                G_cfg.o_fallback = xstrdup(f == 2 ? "always" : f == 3 ? "never" : "ask");
        }
        if (am_root()) {
                printf("\nAttach to pkg(8)?  This installs a small shim so that\n"
                       "  'pkg --appimage <file>' and 'pkg install ./foo.deb' work.\n");
                if (ask_yesno("  Attach to pkg(8)?", true)) {
                        if (cmd_attach(0, NULL) == PB_EXIT_OK)
                                G_cfg.o_attached = 1;
                }
        } else {
                printf("\nNote: run as root to attach the 'pkg --appimage' shim.\n");
        }

        printf("\nHelper tools (optional):\n");
        if (!have_cmd("unsquashfs"))
                printf("  - squashfs-tools (needed for AppImages): "
                       "pkg install squashfs-tools\n");
        if (!lin_sc_supported())
                printf("  - Linuxulator (run Linux binaries): sysrc linux_enable=YES\n");
        else if (!lin_base_installed(NULL))
                printf("  - %s: pkg install %s\n", G_cfg.o_linux_base,
                       G_cfg.o_linux_base);

        if (save) {
                printf("\nWriting configuration to %s\n", confpath);
                if (cfg_save(confpath, &G_cfg))
                        pb_info("configuration saved");
                else
                        pb_err("could not write %s (permissions?)", confpath);
        }

        printf("\nSetup complete.  Try:\n"
               "  pkg-bridge doctor                 # verify everything\n"
               "  pkg-bridge install ./foo.deb      # convert + install\n"
               "  pkg-bridge --appimage ./Bar.AppImage\n"
               "  pkg-bridge aur package-name       # build from the AUR\n\n");
        return PB_EXIT_OK;
}

/* ----------------------------------------------------------- cmd_mirror -- */

int cmd_mirror(int argc, char **argv)
{
        if (argc >= 2 && !strcmp(argv[1], "test")) {
                struct { const char *name; const mirror_choice *choices;
                         const char *suffix; const char *cur; } sets[] = {
                        { "Debian", debian_mirrors, "/dists/", G_cfg.m_debian },
                        { "Fedora", fedora_mirrors, "/releases/", G_cfg.m_fedora },
                        { "Alpine", alpine_mirrors, "/MIRRORS.txt", G_cfg.m_alpine },
                        { "Arch",   arch_mirrors, "/core/os/x86_64/core.db", G_cfg.m_arch },
                        { NULL, NULL, NULL, NULL }
                };
                int fail = 0;
                for (int i = 0; sets[i].name; i++) {
                        printf("\n%s (currently: %s)\n", sets[i].name, sets[i].cur);
                        if (test_mirrors(sets[i].choices, sets[i].suffix) < 0) fail++;
                }
                return fail ? PB_EXIT_FAIL : PB_EXIT_OK;
        }

        if (argc >= 4 && !strcmp(argv[1], "set")) {
                const char *key = argv[2], *val = argv[3];
                bool ok = true;
                if (!strcmp(key, "debian"))          { free(G_cfg.m_debian); G_cfg.m_debian = xstrdup(val); }
                else if (!strcmp(key, "debian_suite"))    { free(G_cfg.m_debian_suite); G_cfg.m_debian_suite = xstrdup(val); }
                else if (!strcmp(key, "fedora"))     { free(G_cfg.m_fedora); G_cfg.m_fedora = xstrdup(val); }
                else if (!strcmp(key, "fedora_release"))  { free(G_cfg.m_fedora_release); G_cfg.m_fedora_release = xstrdup(val); }
                else if (!strcmp(key, "alpine"))     { free(G_cfg.m_alpine); G_cfg.m_alpine = xstrdup(val); }
                else if (!strcmp(key, "alpine_repository")) { free(G_cfg.m_alpine_repo); G_cfg.m_alpine_repo = xstrdup(val); }
                else if (!strcmp(key, "arch"))       { free(G_cfg.m_arch); G_cfg.m_arch = xstrdup(val); }
                else if (!strcmp(key, "aur"))        { free(G_cfg.m_aur); G_cfg.m_aur = xstrdup(val); }
                else if (!strcmp(key, "freebsd"))    { free(G_cfg.m_freebsd); G_cfg.m_freebsd = xstrdup(val); }
                else { pb_err("unknown mirror key '%s'", key); ok = false; }
                if (ok) {
                        if (cfg_save(G_opts.conf_path ? G_opts.conf_path : cfg_path_default(),
                                     &G_cfg))
                                { pb_info("%s = %s saved", key, val); return PB_EXIT_OK; }
                        pb_err("could not save configuration");
                }
                return PB_EXIT_FAIL;
        }

        /* show */
        printf("Mirrors (from %s):\n",
               G_opts.conf_path ? G_opts.conf_path : cfg_path_default());
        printf("  freebsd          = %s\n", G_cfg.m_freebsd);
        printf("  debian           = %s (%s)\n", G_cfg.m_debian, G_cfg.m_debian_suite);
        printf("  fedora           = %s (release %s)\n", G_cfg.m_fedora, G_cfg.m_fedora_release);
        printf("  alpine           = %s (%s)\n", G_cfg.m_alpine, G_cfg.m_alpine_repo);
        printf("  arch             = %s\n", G_cfg.m_arch);
        printf("  aur              = %s\n", G_cfg.m_aur);
        printf("\nUsage:\n"
               "  pkg-bridge mirror set <debian|fedora|alpine|arch|aur|...> <url>\n"
               "  pkg-bridge mirror test\n");
        return PB_EXIT_OK;
}
