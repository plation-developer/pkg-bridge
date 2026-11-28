/*
 * main.c -- command line front-end, pkg(8) passthrough and the
 *           "attach" shim that teaches pkg(8) the --appimage flag.
 *
 * When pkg-bridge is invoked with argv[0] == "pkg" (the attached shim)
 * it recognises:
 *     pkg --appimage <file|dir>
 *     pkg install ./foo.deb ./bar.rpm ... (foreign package files)
 *     pkg --bridge-probe / pkg --bridge-detach
 * and transparently forwards everything else to the real pkg(8).
 */
#include <errno.h>
#include <fcntl.h>
#include <libgen.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "pkgbridge.h"

/* compiled-in marker so we can recognise our own shim on disk */
static const char shim_marker[] = "PKG-BRIDGE-SHIM-V1:" PB_VERSION;

static void usage(FILE *out)
{
        fprintf(out,
"\n"
"pkg-bridge %s -- install Linux packages and AppImages as FreeBSD packages\n"
"\n"
"USAGE\n"
"  pkg-bridge [options] <command> [arguments]\n"
"  pkg-bridge --appimage <file.AppImage | directory>\n"
"\n"
"COMMANDS\n"
"  setup                        guided configuration (mirrors, attach)\n"
"  install <file|name>...       convert and install .deb/.rpm/.apk/\n"
"                               .pkg.tar.* files, AppImages or AppDirs;\n"
"                               plain names are forwarded to pkg(8)\n"
"  appimage <file|dir>          install an AppImage as a real package\n"
"  aur <name>...                build and install from the AUR\n"
"  convert [-o dir] <file>...   convert without installing (.pkg output)\n"
"  mirror [set <k> <url>|test]  show / change / test mirrors\n"
"  attach | detach              install/remove the pkg(8) shim that adds\n"
"                               the --appimage flag to pkg(8)\n"
"  doctor [--net]               environment diagnostics\n"
"  list                         list packages installed by pkg-bridge\n"
"  clean                        remove staging dirs and download caches\n"
"  selftest                     internal consistency checks\n"
"  <anything else>              forwarded to pkg(8) verbatim\n"
"\n"
"OPTIONS\n"
"  -y, --yes          assume yes at prompts\n"
"  -n, --dry-run      show what would happen, install nothing\n"
"  -v, --verbose      more output (repeatable)\n"
"      --linux        force Linuxulator fallback mode\n"
"      --native       forbid the Linuxulator fallback\n"
"      --name NAME    override the resulting package name\n"
"      --keep         keep staging directories for inspection\n"
"      --run-scripts  (DANGEROUS) not supported; kept for compatibility\n"
"      --skip-checksums   do not verify AUR source checksums\n"
"      --conf FILE    use this configuration file\n"
"  -o DIR             output directory for 'convert'\n"
"  -h, --help         this help\n"
"  -V, --version      version\n"
"\n"
"After 'pkg-bridge attach' (as root), pkg(8) itself understands:\n"
"  pkg --appimage <file|dir>\n"
"  pkg install ./package.deb ./package.rpm ./package.apk ...\n"
"\n", PB_VERSION);
}

/* ------------------------------------------------------------ shim bits -- */

bool shim_is_attached(const char *shim_path)
{
        size_t len;
        char *data;
        bool found = false;

        if (!shim_path || !fs_is_file(shim_path)) return false;
        data = fs_read_file(shim_path, &len);
        if (!data) return false;
        {
                size_t ml = strlen(shim_marker);
                for (size_t i = 0; i + ml <= len; i++) {
                        if (memcmp(data + i, shim_marker, ml) == 0) { found = true; break; }
                }
        }
        free(data);
        return found;
}

int cmd_attach(int argc, char **argv)
{
        const char *shim = G_cfg.o_shim_path;
        char *self;

        (void)argc; (void)argv;

        if (!am_root()) {
                pb_err("attach must run as root (it writes %s)", shim);
                return PB_EXIT_FAIL;
        }

        self = which_bin(PB_PROG);
        if (!self) {
                char *exe = (char *)"/usr/local/sbin/pkg-bridge";
                self = xstrdup(exe);
        }
        if (!fs_is_file(self)) {
                pb_err("cannot locate the pkg-bridge binary to install as shim");
                free(self);
                return PB_EXIT_FAIL;
        }

        if (shim_is_attached(shim)) {
                pb_info("already attached (%s is the pkg-bridge shim)", shim);
                free(self);
                G_cfg.o_attached = 1;
                return PB_EXIT_OK;
        }

        /* back up the real pkg(8) */
        if (fs_is_file(shim)) {
                char *backup = G_cfg.o_pkg_real;
                if (!fs_is_file(backup)) {
                        if (fs_cp_file(shim, backup, 0755) != 0) {
                                pb_err("cannot back up %s to %s: %s", shim, backup,
                                       strerror(errno));
                                free(self);
                                return PB_EXIT_FAIL;
                        }
                        pb_info("backed up the original pkg to %s", backup);
                }
        } else {
                pb_warn("%s does not exist yet; the shim will be created there "
                        "(install pkg(8) first for full functionality)", shim);
        }

        if (fs_cp_file(self, shim, 0755) != 0) {
                pb_err("cannot install the shim at %s: %s", shim, strerror(errno));
                free(self);
                return PB_EXIT_FAIL;
        }
        free(self);

        G_cfg.o_attached = 1;
        if (cfg_save(G_opts.conf_path ? G_opts.conf_path : cfg_path_default(),
                     &G_cfg))
                pb_debug("configuration updated (attached=1)");

        pb_info("attached: %s is now the pkg-bridge shim", shim);
        pb_info("you can now use:");
        pb_info("  pkg --appimage <file.AppImage>");
        pb_info("  pkg install ./something.deb");
        pb_info("everything else is forwarded to the real pkg(8) at %s",
                G_cfg.o_pkg_real);
        pb_info("detach any time with: pkg-bridge detach  (or pkg --bridge-detach)");
        return PB_EXIT_OK;
}

int cmd_detach(int argc, char **argv)
{
        const char *shim = G_cfg.o_shim_path;

        (void)argc; (void)argv;

        if (!am_root()) {
                pb_err("detach must run as root");
                return PB_EXIT_FAIL;
        }

        if (!shim_is_attached(shim)) {
                pb_info("not attached (nothing to do)");
                G_cfg.o_attached = 0;
                return PB_EXIT_OK;
        }

        if (fs_is_file(G_cfg.o_pkg_real)) {
                if (fs_cp_file(G_cfg.o_pkg_real, shim, 0755) != 0) {
                        pb_err("cannot restore %s from %s", shim, G_cfg.o_pkg_real);
                        return PB_EXIT_FAIL;
                }
                unlink(G_cfg.o_pkg_real);
                pb_info("restored the original pkg(8) to %s", shim);
        } else {
                unlink(shim);
                pb_warn("no backup found; removed the shim.  Reinstall pkg(8) if "
                        "needed: 'pkg bootstrap -f'");
        }

        G_cfg.o_attached = 0;
        cfg_save(G_opts.conf_path ? G_opts.conf_path : cfg_path_default(), &G_cfg);
        pb_info("detached");
        return PB_EXIT_OK;
}

/* exec the real pkg(8); only returns on failure */
int exec_real_pkg(char *const argv[], const char *from_shim)
{
        const char *real = NULL;
        char *candidates[3];
        char *path = NULL;
        int i;

        if (from_shim && fs_is_file(from_shim)) {
                real = from_shim;
        } else {
                candidates[0] = G_cfg.o_pkg_real;
                candidates[1] = (char *)"/usr/local/sbin/pkg.real";
                candidates[2] = NULL;
                for (i = 0; i < 2; i++) {
                        if (fs_is_exec(candidates[i]) && !shim_is_attached(candidates[i])) {
                                real = candidates[i];
                                break;
                        }
                }
                if (!real) {
                        path = which_bin("pkg");
                        if (path && !shim_is_attached(path)) real = path;
                        else {
                                free(path);
                                path = xstrdup("/usr/local/sbin/pkg");
                                if (!shim_is_attached(path)) real = path;
                        }
                }
        }

        pb_debug("passing through to %s", real);
        execv(real, argv);
        fprintf(stderr, PB_TAG " cannot execute %s: %s\n", real, strerror(errno));
        free(path);
        return -1;
}

/* -------------------------------------------------------------- selftest -- */

int cmd_selftest(void)
{
        int fails = 0;
        char hex[65];

        printf("pkg-bridge %s selftest\n", PB_VERSION);

        /* sha256 */
        sha256_hex("abc", 3, hex);
        if (strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") == 0)
                printf("  [ok]   sha256\n");
        else { printf("  [!!]   sha256 (%s)\n", hex); fails++; }

        /* json */
        {
                const char *j = "{\"a\":[1,\"two\",true,null],\"b\":{\"c\":\"d\"}}";
                jval *v = json_parse(j, strlen(j));
                bool ok = false;
                if (v) {
                        jval *b = json_get(v, "b");
                        jval *a = json_get(v, "a");
                        ok = b && a && a->t == J_ARR && a->n == 4 &&
                             strcmp(json_str(json_get(b, "c"), "?"), "d") == 0;
                        json_free(v);
                }
                if (ok) printf("  [ok]   json\n");
                else { printf("  [!!]   json\n"); fails++; }
        }

        /* depmap */
        {
                char *mapped = NULL;
                bool ok = depmap_resolve("libc6", FMT_DEB, &mapped, NULL) == DEP_BASE &&
                          depmap_resolve("libcurl4", FMT_DEB, &mapped, NULL) == DEP_MAPPED &&
                          strcmp(mapped, "curl") == 0 &&
                          depmap_soname("libssl.so.3", &mapped, NULL) == DEP_BASE;
                free(mapped);
                if (ok) printf("  [ok]   depmap\n");
                else { printf("  [!!]   depmap\n"); fails++; }
        }

        /* elf (on any unix there is an ELF around) */
        {
                static const char *try[] = { "/bin/ls", "/bin/sh", "/usr/bin/env",
                                             "/bin/echo", NULL };
                bool ok = false;
                for (const char **t = try; *t; t++) {
                        elf_info e;
                        if (elf_scan_file(*t, &e) == 0 && e.is_elf) {
                                ok = true;
                                printf("  [ok]   elf (%s: %s %s)\n", *t, e.machine,
                                       elf_is_freebsd(&e) ? "FreeBSD" : "Linux/SysV");
                                elf_info_free(&e);
                                break;
                        }
                }
                if (!ok) { printf("  [!!]   elf\n"); fails++; }
        }

        /* config round-trip */
        {
                char *tmp = xasprintf("%s/selftest.conf", G_cfg.o_stage_dir);
                fs_mkdir_p(G_cfg.o_stage_dir, 0755);
                pb_config c1, c2;
                cfg_defaults(&c1);
                free(c1.m_debian);
                c1.m_debian = xstrdup("https://example.org/debian");
                cfg_save(tmp, &c1);
                cfg_defaults(&c2);
                cfg_load(tmp, &c2);
                bool ok = strcmp(c2.m_debian, "https://example.org/debian") == 0;
                cfg_free(&c1);
                cfg_free(&c2);
                unlink(tmp);
                free(tmp);
                if (ok) printf("  [ok]   config\n");
                else { printf("  [!!]   config\n"); fails++; }
        }

        printf("%s: %d failure(s)\n", fails ? "FAILED" : "ALL OK", fails);
        return fails ? PB_EXIT_FAIL : PB_EXIT_OK;
}

/* ---------------------------------------------------------------- main --- */

static bool is_foreign_file(const char *arg, pb_format *fmt_out)
{
        if (!fs_exists(arg) || fs_is_dir(arg)) return false;
        {
                pb_format f = foreign_detect(arg, NULL, 0);
                if (f == FMT_UNKNOWN) return false;
                if (fmt_out) *fmt_out = f;
                return true;
        }
}

static int clean_all(void)
{
        pb_step("cleaning %s and %s", G_cfg.o_stage_dir, G_cfg.o_cache_dir);
        fs_rm_rf(G_cfg.o_stage_dir);
        fs_rm_rf(G_cfg.o_cache_dir);
        fs_mkdir_p(G_cfg.o_stage_dir, 0755);
        fs_mkdir_p(G_cfg.o_cache_dir, 0755);
        pb_info("clean");
        return PB_EXIT_OK;
}

int main(int argc, char **argv)
{
        char *cmd = NULL;
        int i;
        int mode = 0;                 /* 0 auto, 1 native, 2 linux */
        char *appimage_arg = NULL;
        strlist passthrough_args;
        const char *conf_file = NULL;
        bool is_shim = false;
        char *argv0base;
        int rc = PB_EXIT_FAIL;

        sl_init(&passthrough_args);
        memset(&G_opts, 0, sizeof(G_opts));

        /* who am I? */
        argv0base = xstrdup(basename(argv[0]));
        {
                const char *env = getenv("PB_SHIM");
                if ((env && *env == '1') || strcmp(argv0base, "pkg") == 0)
                        is_shim = true;
        }
        free(argv0base);

        /* --conf= must be honoured before loading the config */
        for (i = 1; i < argc; i++) {
                if (str_starts_with(argv[i], "--conf="))
                        conf_file = argv[i] + 7;
                else if (i + 1 < argc && !strcmp(argv[i], "--conf")) {
                        conf_file = argv[i + 1];
                        i++;
                }
        }

        /* configuration */
        cfg_defaults(&G_cfg);
        {
                const char *p = conf_file ? conf_file : cfg_path_default();
                if (fs_exists(p)) {
                        if (!cfg_load(p, &G_cfg))
                                pb_warn("could not parse %s; using defaults", p);
                }
                if (conf_file)
                        G_opts.conf_path = xstrdup(conf_file);
        }
        G_opts.prefix = xstrdup(G_cfg.o_prefix);
        G_opts.stage_base = xstrdup(G_cfg.o_stage_dir);
        atexit(stage_cleanup_all);

        /* ---------------- shim mode: act as pkg(8) ---------------- */
        if (is_shim) {
                strlist mine;          /* pkg-bridge flags: never forwarded */
                sl_init(&mine);

                /* probe/detach handling */
                for (i = 1; i < argc; i++) {
                        if (!strcmp(argv[i], "--bridge-probe")) {
                                printf("pkg-bridge %s\n", PB_VERSION);
                                return PB_EXIT_OK;
                        }
                        if (!strcmp(argv[i], "--bridge-detach"))
                                return cmd_detach(0, NULL);
                        if (!strcmp(argv[i], "--appimage")) {
                                conv_out out;
                                int r;
                                if (i + 1 >= argc) {
                                        pb_err("--appimage needs a file or directory argument");
                                        return PB_EXIT_USAGE;
                                }
                                r = ai_install(argv[i + 1], &G_opts, &out);
                                conv_out_free(&out);
                                return r;
                        }
                        /* pkg-bridge specific flags: consume, don't forward */
                        if (!strcmp(argv[i], "-y") || !strcmp(argv[i], "--yes")) {
                                G_opts.yes = 1;
                                sl_push(&mine, argv[i]);
                                continue;
                        }
                        if (!strcmp(argv[i], "-v") || !strcmp(argv[i], "--verbose")) {
                                G_opts.verbose++;
                                sl_push(&mine, argv[i]);
                                continue;
                        }
                        if (!strcmp(argv[i], "-n") || !strcmp(argv[i], "--dry-run")) {
                                G_opts.dry_run = 1;
                                sl_push(&mine, argv[i]);
                                continue;
                        }
                        if (!strcmp(argv[i], "--linux")) {
                                mode = 2; G_opts.force_linux = 1;
                                sl_push(&mine, argv[i]);
                                continue;
                        }
                        if (!strcmp(argv[i], "--native")) {
                                mode = 1; G_opts.force_native = 1;
                                sl_push(&mine, argv[i]);
                                continue;
                        }
                        if (!strcmp(argv[i], "--keep")) {
                                G_opts.keep = 1;
                                sl_push(&mine, argv[i]);
                                continue;
                        }
                        if (!strcmp(argv[i], "--skip-checksums")) {
                                G_opts.skip_checksums = 1;
                                sl_push(&mine, argv[i]);
                                continue;
                        }
                        if (str_starts_with(argv[i], "--name=")) {
                                free(G_opts.name_override);
                                G_opts.name_override = xstrdup(argv[i] + 7);
                                sl_push(&mine, argv[i]);
                                continue;
                        }
                        if (str_starts_with(argv[i], "--conf=")) {
                                sl_push(&mine, argv[i]);
                                continue;
                        }
                        if (!strcmp(argv[i], "--conf") && i + 1 < argc) {
                                sl_push(&mine, argv[i]);
                                sl_push(&mine, argv[i + 1]);
                                i++;
                                continue;
                        }
                        if (!strcmp(argv[i], "-o") && i + 1 < argc) {
                                free(G_opts.out_dir);
                                G_opts.out_dir = xstrdup(argv[i + 1]);
                                sl_push(&mine, argv[i]);
                                sl_push(&mine, argv[i + 1]);
                                i++;
                                continue;
                        }
                }

                /* install/add with foreign package files */
                if (argc >= 2 && (!strcmp(argv[1], "install") || !strcmp(argv[1], "add"))) {
                        strlist files;
                        sl_init(&files);
                        for (i = 2; i < argc; i++) {
                                if (argv[i][0] == '-') continue;
                                if (is_foreign_file(argv[i], NULL))
                                        sl_push(&files, argv[i]);
                        }
                        if (files.n > 0) {
                                int bad = 0;
                                pb_info("pkg-bridge shim: converting %zu foreign package(s)",
                                        files.n);
                                SL_FOREACH(&files, k) {
                                        pb_format f;
                                        conv_out out;
                                        if (!is_foreign_file(files.items[k], &f)) continue;
                                        if (conv_convert_file(files.items[k], f, mode, NULL, &out) != PB_EXIT_OK)
                                                bad++;
                                        conv_out_free(&out);
                                }
                                /* forward remaining plain package names to real pkg */
                                {
                                        char **nargv = xmalloc(sizeof(char *) * (size_t)(argc + 2));
                                        int n = 0;
                                        nargv[n++] = (char *)"pkg";
                                        nargv[n++] = argv[1];
                                        for (i = 2; i < argc; i++) {
                                                if (argv[i][0] == '-' ||
                                                    sl_contains(&files, argv[i]) ||
                                                    sl_contains(&mine, argv[i]))
                                                        continue;
                                                nargv[n++] = argv[i];
                                        }
                                        nargv[n] = NULL;
                                        if (n > 2) {
                                                if (exec_real_pkg(nargv, G_cfg.o_pkg_real) != 0)
                                                        bad++;
                                        }
                                        free(nargv);
                                }
                                sl_free(&files);
                                sl_free(&mine);
                                return bad ? PB_EXIT_FAIL : PB_EXIT_OK;
                        }
                        sl_free(&files);
                }

                /* plain passthrough */
                {
                        char **nargv = xmalloc(sizeof(char *) * (size_t)(argc + 1));
                        int n = 0;
                        nargv[n++] = (char *)"pkg";
                        for (i = 1; i < argc; i++) {
                                if (sl_contains(&mine, argv[i])) continue;
                                nargv[n++] = argv[i];
                        }
                        nargv[n] = NULL;
                        sl_free(&mine);
                        exec_real_pkg(nargv, G_cfg.o_pkg_real);
                        free(nargv);
                        return PB_EXIT_FAIL;
                }
        }

        /* ---------------- normal pkg-bridge mode ---------------- */
        for (i = 1; i < argc; i++) {
                const char *a = argv[i];

                if (!strcmp(a, "-h") || !strcmp(a, "--help")) {
                        usage(stdout);
                        return PB_EXIT_OK;
                }
                if (!strcmp(a, "-V") || !strcmp(a, "--version")) {
                        printf("pkg-bridge %s\n", PB_VERSION);
                        return PB_EXIT_OK;
                }
                if (!strcmp(a, "-y") || !strcmp(a, "--yes")) { G_opts.yes = 1; continue; }
                if (!strcmp(a, "-n") || !strcmp(a, "--dry-run")) { G_opts.dry_run = 1; continue; }
                if (!strcmp(a, "-v") || !strcmp(a, "--verbose")) { G_opts.verbose++; continue; }
                if (!strcmp(a, "--linux")) { mode = 2; G_opts.force_linux = 1; continue; }
                if (!strcmp(a, "--native")) { mode = 1; G_opts.force_native = 1; continue; }
                if (!strcmp(a, "--keep")) { G_opts.keep = 1; continue; }
                if (!strcmp(a, "--run-scripts")) { pb_warn("--run-scripts: foreign maintainer scripts are never executed (safety)"); continue; }
                if (!strcmp(a, "--skip-checksums")) { G_opts.skip_checksums = 1; continue; }
                if (str_starts_with(a, "--name=")) { G_opts.name_override = xstrdup(a + 7); continue; }
                if (str_starts_with(a, "--conf=")) continue;   /* handled earlier */
                if (!strcmp(a, "--conf")) { i++; continue; }
                if (str_starts_with(a, "--prefix=")) {
                        free(G_opts.prefix);
                        G_opts.prefix = xstrdup(a + 9);
                        continue;
                }
                if (!strcmp(a, "-o")) {
                        if (i + 1 < argc) { G_opts.out_dir = xstrdup(argv[++i]); continue; }
                        pb_err("-o needs a directory");
                        return PB_EXIT_USAGE;
                }
                if (!strcmp(a, "--appimage")) {
                        if (i + 1 >= argc) {
                                pb_err("--appimage needs a file or directory argument");
                                return PB_EXIT_USAGE;
                        }
                        appimage_arg = argv[++i];
                        continue;
                }
                if (a[0] == '-' && a[1]) {
                        /* unknown flag: collect for pass-through to pkg */
                        sl_push(&passthrough_args, a);
                        continue;
                }
                if (!cmd) { cmd = xstrdup(a); continue; }
                sl_push(&passthrough_args, a);
        }

        if (appimage_arg) {
                conv_out out;
                rc = ai_install(appimage_arg, &G_opts, &out);
                conv_out_free(&out);
                goto done;
        }

        if (!cmd) {
                usage(stderr);
                rc = PB_EXIT_USAGE;
                goto done;
        }

        if (!strcmp(cmd, "setup")) {
                rc = cmd_setup(argc - 1, argv + 1);
        } else if (!strcmp(cmd, "doctor")) {
                rc = cmd_doctor(argc - 1, argv + 1);
        } else if (!strcmp(cmd, "mirror")) {
                rc = cmd_mirror(argc - 1, argv + 1);
        } else if (!strcmp(cmd, "attach")) {
                rc = cmd_attach(argc - 1, argv + 1);
        } else if (!strcmp(cmd, "detach")) {
                rc = cmd_detach(argc - 1, argv + 1);
        } else if (!strcmp(cmd, "selftest")) {
                rc = cmd_selftest();
        } else if (!strcmp(cmd, "clean")) {
                rc = clean_all();
        } else if (!strcmp(cmd, "list")) {
                rc = pkgi_list_foreign();
        } else if (!strcmp(cmd, "appimage")) {
                if (passthrough_args.n < 1) {
                        pb_err("appimage needs a file or directory");
                        rc = PB_EXIT_USAGE;
                } else {
                        conv_out out;
                        rc = ai_install(passthrough_args.items[0], &G_opts, &out);
                        conv_out_free(&out);
                }
        } else if (!strcmp(cmd, "install") || !strcmp(cmd, "add")) {
                if (passthrough_args.n < 1) {
                        pb_err("install needs at least one package");
                        rc = PB_EXIT_USAGE;
                } else {
                        int bad = 0, did_foreign = 0;
                        strlist plain;
                        sl_init(&plain);
                        SL_FOREACH(&passthrough_args, k) {
                                const char *arg = passthrough_args.items[k];
                                pb_format f = foreign_detect(arg, NULL, 0);
                                if (fs_is_dir(arg) && f == FMT_APPDIR) {
                                        conv_out out;
                                        did_foreign = 1;
                                        if (ai_install(arg, &G_opts, &out) != PB_EXIT_OK) bad++;
                                        conv_out_free(&out);
                                } else if (fs_exists(arg) && f != FMT_UNKNOWN) {
                                        conv_out out;
                                        did_foreign = 1;
                                        if (conv_convert_file(arg, f, mode, G_opts.out_dir, &out) != PB_EXIT_OK)
                                                bad++;
                                        conv_out_free(&out);
                                } else if (fs_exists(arg) && fs_is_file(arg)) {
                                        pb_err("%s: not a recognized package format "
                                               "(supported: .deb .rpm .apk .pkg.tar.* AppImage)",
                                               arg);
                                        bad++;
                                } else {
                                        sl_push(&plain, arg);
                                }
                        }
                        if (plain.n > 0) {
                                /* plain package names: hand them to the real pkg */
                                char **nargv = xmalloc(sizeof(char *) * (plain.n + 4));
                                int n = 0;
                                nargv[n++] = (char *)"pkg";
                                nargv[n++] = (char *)"install";
                                nargv[n++] = (char *)"-y";
                                SL_FOREACH(&plain, k)
                                        nargv[n++] = plain.items[k];
                                nargv[n] = NULL;
                                pb_step("forwarding plain names to pkg(8)");
                                if (run_argv(nargv, NULL) != 0) bad++;
                                free(nargv);
                        }
                        (void)did_foreign;
                        sl_free(&plain);
                        rc = bad ? PB_EXIT_FAIL : PB_EXIT_OK;
                }
        } else if (!strcmp(cmd, "convert")) {
                if (passthrough_args.n < 1) {
                        pb_err("convert needs at least one package file");
                        rc = PB_EXIT_USAGE;
                } else {
                        int bad = 0;
                        SL_FOREACH(&passthrough_args, k) {
                                const char *arg = passthrough_args.items[k];
                                pb_format f = foreign_detect(arg, NULL, 0);
                                if (f == FMT_UNKNOWN) {
                                        pb_err("%s: not a recognized package format", arg);
                                        bad++;
                                        continue;
                                }
                                if (f == FMT_APPDIR || f == FMT_APPIMAGE_T1 ||
                                    f == FMT_APPIMAGE_T2 || f == FMT_APPIMAGE_T3) {
                                        conv_out out;
                                        if (ai_install(arg, &G_opts, &out) != PB_EXIT_OK) bad++;
                                        conv_out_free(&out);
                                } else {
                                        conv_out out;
                                        if (conv_convert_file(arg, f, mode,
                                                              G_opts.out_dir ? G_opts.out_dir : ".",
                                                              &out) != PB_EXIT_OK)
                                                bad++;
                                        conv_out_free(&out);
                                }
                        }
                        rc = bad ? PB_EXIT_FAIL : PB_EXIT_OK;
                }
        } else if (!strcmp(cmd, "aur")) {
                if (passthrough_args.n < 1) {
                        pb_err("aur needs at least one package name");
                        rc = PB_EXIT_USAGE;
                } else {
                        int bad = 0;
                        SL_FOREACH(&passthrough_args, k) {
                                conv_out out;
                                if (aur_install(passthrough_args.items[k], &G_opts, &out) != PB_EXIT_OK)
                                        bad++;
                                conv_out_free(&out);
                        }
                        rc = bad ? PB_EXIT_FAIL : PB_EXIT_OK;
                }
        } else {
                /* unknown command: pass everything through to pkg(8) */
                char **nargv = xmalloc(sizeof(char *) * (size_t)(argc + 1));
                int n = 0;
                nargv[n++] = (char *)"pkg";
                for (i = 1; i < argc; i++)
                        if (!str_starts_with(argv[i], "--conf=") && strcmp(argv[i], "--conf"))
                                nargv[n++] = argv[i];
                nargv[n] = NULL;
                pb_debug("unknown command '%s'; passing through to pkg(8)", cmd);
                exec_real_pkg(nargv, G_cfg.o_pkg_real);
                free(nargv);
                rc = PB_EXIT_FAIL;
        }

done:
        sl_free(&passthrough_args);
        return rc;
}
