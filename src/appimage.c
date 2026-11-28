/*
 * appimage.c -- AppImage support for pkg-bridge.
 *
 * AppImages are self-mounting squashfs (type 2/3) or ISO9660 (type 1)
 * images.  pkg-bridge extracts the payload, checks every ELF binary's
 * dependencies (bundled libs, FreeBSD base, /compat/linux), generates a
 * launcher + .desktop entry and installs the whole thing as a REAL
 * FreeBSD package so 'pkg info' / 'pkg delete' work.
 */
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

#include "pkgbridge.h"

static const char *g_ai_payload_root = NULL;

/* ------------------------------------------------------------- detect ---- */

pb_format ai_detect(const char *path, char *detail, size_t sz)
{
        unsigned char probe[40960]; /* must cover 0x8008 magic offset */
        FILE *f;

        if (fs_is_dir(path)) {
                snprintf(detail, sz, "AppImage directory");
                return FMT_APPDIR;
        }
        f = fopen(path, "rb");
        if (!f) return FMT_UNKNOWN;
        memset(probe, 0, sizeof(probe));
        if (fread(probe, 1, sizeof(probe), f) != sizeof(probe)) {
                /* small file: read what we can */
        }
        fclose(f);

        if (probe[0] == 0x7F && probe[1] == 'E' && probe[2] == 'L' && probe[3] == 'F') {
                if (probe[0x8008] == 'A' && probe[0x8009] == 'I' && probe[0x800a] == 1)
                        { snprintf(detail, sz, "AppImage type 1 (ISO9660)"); return FMT_APPIMAGE_T1; }
                if (probe[0x8008] == 'A' && probe[0x8009] == 'I' && probe[0x800a] == 2)
                        { snprintf(detail, sz, "AppImage type 2 (squashfs)"); return FMT_APPIMAGE_T2; }
                {
                        long off = ai_sqfs_offset(path);
                        if (off > 0) {
                                FILE *g = fopen(path, "rb");
                                unsigned char sq[4] = { 0 };
                                bool ok = false;
                                if (g) {
                                        if (fseek(g, off, SEEK_SET) == 0 && fread(sq, 1, 4, g) == 4 &&
                                            memcmp(sq, "hsqs", 4) == 0)
                                                ok = true;
                                        fclose(g);
                                }
                                if (ok) { snprintf(detail, sz, "AppImage type 3 (squashfs)"); return FMT_APPIMAGE_T3; }
                        }
                }
        }
        snprintf(detail, sz, "not an AppImage");
        return FMT_UNKNOWN;
}

/*
 * For a type 2/3 AppImage, the squashfs starts right after the runtime
 * ELF, aligned up to 4096.  We compute the end of the runtime from the
 * section header table (and sanity check against program headers).
 */
long ai_sqfs_offset(const char *path)
{
        FILE *f = fopen(path, "rb");
        unsigned char e[64];
        uint64_t phoff, shoff, maxend = 0;
        uint16_t phentsize, phnum, shentsize, shnum;
        int bits, le;

        if (!f) return -1;
        if (fread(e, 1, 64, f) != 64 || e[0] != 0x7F || e[1] != 'E') {
                fclose(f);
                return -1;
        }
        fclose(f);
        bits = e[4] == 2 ? 64 : 32;
        le = e[5] == 1;

#define RD16(o) ((uint16_t)((le ? ((uint16_t)e[o] | ((uint16_t)e[o+1] << 8)) : ((uint16_t)e[o] << 8 | (uint16_t)e[o+1]))))
#define RD32(o) ((uint32_t)((le ? ((uint32_t)e[o] | ((uint32_t)e[o+1] << 8) | ((uint32_t)e[o+2] << 16) | ((uint32_t)e[o+3] << 24)) : ((uint32_t)e[o] << 24 | (uint32_t)e[o+1] << 16 | (uint32_t)e[o+2] << 8 | (uint32_t)e[o+3]))))
#define RD64(o) ({ uint64_t v = 0; for (int _i = 0; _i < 8; _i++) v = le ? (v | ((uint64_t)e[o+_i] << (8*_i))) : ((v << 8) | e[o+_i]); v; })

        if (bits == 64) {
                phoff = RD64(32);
                shoff = RD64(40);
                phentsize = RD16(54);
                phnum = RD16(56);
                shentsize = RD16(58);
                shnum = RD16(60);
        } else {
                phoff = RD32(28);
                shoff = RD32(32);
                phentsize = RD16(42);
                phnum = RD16(44);
                shentsize = RD16(46);
                shnum = RD16(48);
        }
#undef RD16
#undef RD32
#undef RD64

        if (shoff && shentsize && shnum < 1000)
                maxend = shoff + (uint64_t)shentsize * shnum;

        /* also consider program headers (offset+filesz) */
        if (phoff && phentsize) {
                FILE *g = fopen(path, "rb");
                unsigned char ph[64];
                if (g) {
                        for (int i = 0; i < (int)phnum && i < 64; i++) {
                                uint64_t p_offset, p_filesz;
                                memset(ph, 0, sizeof(ph));
                                if (fseek(g, (long)(phoff + (uint64_t)i * phentsize), SEEK_SET) != 0)
                                        break;
                                if (fread(ph, 1, bits == 64 ? 56 : 32, g) == 0)
                                        break;
                                if (bits == 64) {
                                        unsigned char *q = ph;
                                        uint32_t ptype = (uint32_t)q[0] | ((uint32_t)q[1] << 8) |
                                                         ((uint32_t)q[2] << 16) | ((uint32_t)q[3] << 24);
                                        if (ptype == 0) break;
                                        p_offset = 0; p_filesz = 0;
                                        for (int k = 0; k < 8; k++) {
                                                p_offset = le ? (p_offset | ((uint64_t)ph[8 + k] << (8 * k)))
                                                              : ((p_offset << 8) | ph[8 + k]);
                                                p_filesz = le ? (p_filesz | ((uint64_t)ph[32 + k] << (8 * k)))
                                                              : ((p_filesz << 8) | ph[32 + k]);
                                        }
                                } else {
                                        uint32_t ptype = (uint32_t)ph[0] | ((uint32_t)ph[1] << 8) |
                                                         ((uint32_t)ph[2] << 16) | ((uint32_t)ph[3] << 24);
                                        if (ptype == 0) break;
                                        p_offset = (uint32_t)ph[4] | ((uint32_t)ph[5] << 8) |
                                                   ((uint32_t)ph[6] << 16) | ((uint32_t)ph[7] << 24);
                                        p_filesz = (uint32_t)ph[16] | ((uint32_t)ph[17] << 8) |
                                                   ((uint32_t)ph[18] << 16) | ((uint32_t)ph[19] << 24);
                                }
                                if (p_offset + p_filesz > maxend)
                                        maxend = p_offset + p_filesz;
                        }
                        fclose(g);
                }
        }

        if (maxend == 0) return -1;
        /* page-align to 4096, per the AppImage spec */
        long off = (long)((maxend + 4095) & ~4095ULL);
        off += 0;   /* squashfs begins exactly at the aligned offset */
        return off;
}

/* ------------------------------------------------------------ extract ---- */

static int extract_iso(const char *path, const char *destdir)
{
        /* libarchive reads ISO9660 */
        char *argv[16];
        int n = 0;
        char *bsdtar = which_bin("bsdtar");
        int rc;

        if (bsdtar) {
                argv[n++] = bsdtar;
                argv[n++] = (char *)"-x";
                argv[n++] = (char *)"-C";
                argv[n++] = (char *)destdir;
                argv[n++] = (char *)"-f";
                argv[n++] = (char *)path;
                argv[n] = NULL;
                rc = run_argv(argv, NULL);
                free(bsdtar);
                return rc == 0 ? 0 : -1;
        }
        /* tar(1) on FreeBSD is bsdtar */
        argv[n++] = (char *)"tar";
        argv[n++] = (char *)"-x";
        argv[n++] = (char *)"-C";
        argv[n++] = (char *)destdir;
        argv[n++] = (char *)"-f";
        argv[n++] = (char *)path;
        argv[n] = NULL;
        return run_argv(argv, NULL) == 0 ? 0 : -1;
}

static int extract_squashfs(const char *path, long offset, const char *destdir)
{
        char *unsq = which_bin("unsquashfs");
        char *argv[16];
        char *destpayload = NULL, *sqfile = NULL;
        int n = 0, rc;

        if (!unsq) {
                pb_err("AppImages need 'unsquashfs' (sysutils/squashfs-tools) which "
                       "is not installed.\n"
                       "  Fix with:   pkg install squashfs-tools\n"
                       "  Then retry: %s --appimage %s", PB_PROG, path);
                return -1;
        }
        free(unsq);

        /* unsquashfs has no offset option: dump the squashfs part first */
        destpayload = path_join(destdir, "payload");
        sqfile = path_join(destdir, "payload.squashfs");
        {
                FILE *in = fopen(path, "rb");
                FILE *out;
                char buf[65536];
                size_t got;

                if (!in) {
                        pb_err("cannot open the AppImage %s: %s", path,
                               strerror(errno));
                        free(destpayload); free(sqfile);
                        return -1;
                }
                if (fseek(in, offset, SEEK_SET) != 0) {
                        pb_err("cannot read the AppImage at offset %ld", offset);
                        fclose(in);
                        free(destpayload); free(sqfile);
                        return -1;
                }
                out = fopen(sqfile, "wb");
                if (!out) {
                        fclose(in);
                        free(destpayload); free(sqfile);
                        return -1;
                }
                while ((got = fread(buf, 1, sizeof(buf), in)) > 0)
                        fwrite(buf, 1, got, out);
                fclose(out);
                fclose(in);
        }

        argv[n++] = (char *)"unsquashfs";
        argv[n++] = (char *)"-q";
        argv[n++] = (char *)"-n";          /* no progress bar */
        argv[n++] = (char *)"-d";
        argv[n++] = destpayload;
        argv[n++] = sqfile;
        argv[n] = NULL;
        rc = run_argv(argv, NULL);
        if (rc != 0) {
                pb_err("unsquashfs failed to extract the AppImage payload");
        }
        unlink(sqfile);
        free(sqfile);
        free(destpayload);
        return rc == 0 ? 0 : -1;
}

/* --------------------------------------------------------- desktop file -- */

static char *find_file_by_suffix(const char *root, const char *suffix)
{
        /* search root and root/usr/share for *.desktop / icons */
        static const char *dirs[] = { "", "usr/share/applications",
                                      "usr/share/appdata", NULL };
        for (const char **d = dirs; *d; d++) {
                char *dir = **d ? path_join(root, *d) : xstrdup(root);
                DIR *dh = opendir(dir);
                struct dirent *de;
                if (!dh) { free(dir); continue; }
                while ((de = readdir(dh))) {
                        size_t nl = strlen(de->d_name);
                        size_t sl = strlen(suffix);
                        if (nl > sl && strcmp(de->d_name + nl - sl, suffix) == 0 &&
                            !str_starts_with(de->d_name, ".")) {
                                char *p = path_join(dir, de->d_name);
                                closedir(dh);
                                free(dir);
                                return p;
                        }
                }
                closedir(dh);
                free(dir);
        }
        return NULL;
}

static void desktop_get(const char *file, const char *key, char *out, size_t sz)
{
        size_t len;
        char *text = fs_read_file(file, &len);
        char *save = NULL;

        *out = '\0';
        if (!text) return;
        for (char *line = strtok_r(text, "\n", &save); line;
             line = strtok_r(NULL, "\n", &save)) {
                char *s = str_trim(line);
                if (str_starts_with(s, "[") || *s == '#') continue;
                if (strncasecmp(s, key, strlen(key)) == 0 && s[strlen(key)] == '=') {
                        snprintf(out, sz, "%s", str_trim(s + strlen(key) + 1));
                        /* strip field codes %f %u ... */
                        for (char *p = out; *p; p++) {
                                if (*p == '%' && p[1]) {
                                        *p = '\0';
                                        break;
                                }
                        }
                        while (*out && out[strlen(out) - 1] == ' ')
                                out[strlen(out) - 1] = '\0';
                        break;
                }
        }
        free(text);
}

/* find a suitable icon inside the payload */
static char *find_icon(const char *payload, const char *iconname)
{
        static const char *exts[] = { ".png", ".svg", ".xpm", NULL };
        static const char *places[] = {
                "usr/share/icons", "usr/share/pixmaps", "icons", "pixmaps",
                "usr/share/icons/hicolor/scalable/apps", "usr/share/icons/hicolor/512x512/apps",
                NULL
        };

        /* .DirIcon first */
        {
                char *p = path_join(payload, ".DirIcon");
                if (fs_exists(p)) return p;
                free(p);
        }
        for (const char **pl = places; *pl; pl++) {
                char *dir = path_join(payload, *pl);
                if (!fs_is_dir(dir)) { free(dir); continue; }
                for (const char **e = exts; *e; e++) {
                        char *want = iconname && *iconname ?
                                xasprintf("%s%s", iconname, *e) : NULL;
                        char *direct = want ? path_join(dir, want) : NULL;
                        free(want);
                        if (direct && fs_exists(direct)) {
                                free(dir);
                                return direct;
                        }
                        free(direct);
                        /* any app-ish icon: recursive search (depth 2) */
                        DIR *dh = opendir(dir);
                        struct dirent *de;
                        if (!dh) { free(dir); continue; }
                        while ((de = readdir(dh))) {
                                size_t nl = strlen(de->d_name);
                                size_t el = strlen(*e);
                                if (nl > el && strcmp(de->d_name + nl - el, *e) == 0 &&
                                    !str_starts_with(de->d_name, ".")) {
                                        char *hit = path_join(dir, de->d_name);
                                        closedir(dh);
                                        free(dir);
                                        return hit;
                                }
                        }
                        closedir(dh);
                }
                free(dir);
        }
        /* root level icons */
        for (const char **e = exts; *e; e++) {
                char *p = xasprintf("%s%s", iconname ? iconname : "icon", *e);
                char *full = path_join(payload, p);
                free(p);
                if (fs_exists(full)) return full;
                free(full);
        }
        return NULL;
}

/* --------------------------------------------------------- dependency --- */

/*
 * Icons come from the (untrusted) AppImage payload and are copied into
 * the package tree.  Resolve symlinks and make sure the icon really
 * lives inside the payload: a .DirIcon -> /etc/shadow must not ship
 * system files.  Returns a malloc'd safe path or NULL.
 */
static char *icon_within_payload(const char *payload, const char *icon)
{
        struct stat st;
        char *cur = xstrdup(icon);
        int hops = 0;

        while (hops++ < 8) {
                if (lstat(cur, &st) != 0) { free(cur); return NULL; }
                if (!S_ISLNK(st.st_mode)) break;
                {
                        char target[4096];
                        ssize_t n = readlink(cur, target, sizeof(target) - 1);
                        char *next;
                        if (n < 0) { free(cur); return NULL; }
                        target[n] = '\0';
                        if (target[0] == '/') {
                                /* absolute: only accept if it points back
                                 * inside the payload (rare); else refuse */
                                size_t pl = strlen(payload);
                                if (strncmp(target, payload, pl) != 0 ||
                                    (target[pl] != '/' && target[pl] != '\0')) {
                                        free(cur);
                                        return NULL;
                                }
                                next = xstrdup(target);
                        } else {
                                char *slash = strrchr(cur, '/');
                                char *dir;
                                if (slash) { *slash = '\0'; dir = xstrdup(cur); }
                                else dir = xstrdup(".");
                                next = path_join(dir, target);
                                free(dir);
                        }
                        free(cur);
                        cur = next;
                        /* lexical containment: no ".." may survive */
                        {
                                size_t pl = strlen(payload);
                                if (strncmp(cur, payload, pl) != 0 ||
                                    (cur[pl] != '/' && cur[pl] != '\0')) {
                                        free(cur);
                                        return NULL;
                                }
                        }
                }
        }
        if (hops >= 8) { free(cur); return NULL; }
        return cur;
}

/* strip characters that would allow injection into .desktop files or
 * the generated shell launcher (newlines, quotes, $, backticks) */
static void sanitize_desktop_str(char *s)
{
        for (char *p = s; *p; p++) {
                unsigned char c = (unsigned char)*p;
                if (c < 0x20 || c == 0x7f || c == '"' || c == '\'' ||
                    c == '`' || c == '$' || c == '\\' || c == ';')
                        *p = ' ';
        }
}

typedef struct {
        strlist *missing;
        strlist *linux_bins;
        strlist *fbsd_bins;
        long checked;
} ai_scan;

static int ai_elf_cb(void *ud, const char *path, const struct stat *st)
{
        ai_scan *sc = ud;
        elf_info e;

        if (!S_ISREG(st->st_mode) || st->st_size < 64) return 0;
        if (elf_scan_file(path, &e) != 0) return 0;
        sc->checked++;

        if (elf_is_linux(&e)) {
                sl_push(sc->linux_bins, path);
                /* needed sonames resolved against bundled libs or /compat/linux */
                SL_FOREACH(&e.needed, i) {
                        const char *soname = e.needed.items[i];
                        bool found = false;
                        /* bundled? (common lib dirs, by basename) */
                        static const char *libdirs[] = { "usr/lib", "lib", "usr/lib64", NULL };
                        for (const char **ld = libdirs; *ld && !found; ld++) {
                                char *dir = path_join(g_ai_payload_root ? g_ai_payload_root : ".", *ld);
                                char *lp = path_join(dir, soname);
                                if (fs_exists(lp)) found = true;
                                free(lp); free(dir);
                        }
                        /* linuxulator base provides the loader + core libs */
                        if (!found) {
                                char *lp = xasprintf("%s/usr/lib64/%s", G_cfg.o_compat_dir, soname);
                                if (!fs_exists(lp)) {
                                        char *lp2 = xasprintf("%s/lib64/%s", G_cfg.o_compat_dir, soname);
                                        if (fs_exists(lp2)) found = true;
                                        free(lp2);
                                } else {
                                        found = true;
                                }
                                free(lp);
                        }
                        /* glibc core sonames are provided by the linux base */
                        {
                                dep_action a = depmap_soname(soname, NULL, NULL);
                                if (a == DEP_BASE) found = true;
                        }
                        if (!found && !sl_contains(sc->missing, soname))
                                sl_push(sc->missing, soname);
                }
        } else if (elf_is_freebsd(&e)) {
                sl_push(sc->fbsd_bins, path);
        }
        elf_info_free(&e);
        return 0;
}
/* walk helper shared with convert.c-style recursion */
static int ai_walk(const char *dir, int (*cb)(void *, const char *, const struct stat *), void *ud)
{
        DIR *d = opendir(dir);
        struct dirent *de;
        int rc = 0;

        if (!d) return -1;
        while ((de = readdir(d))) {
                char *p;
                struct stat st;
                if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
                p = path_join(dir, de->d_name);
                if (lstat(p, &st) != 0) { free(p); continue; }
                if (S_ISDIR(st.st_mode)) {
                        rc = ai_walk(p, cb, ud);
                } else {
                        rc = cb(ud, p, &st);
                }
                free(p);
                if (rc != 0) break;
        }
        closedir(d);
        return rc;
}

/* ------------------------------------------------------------- install --- */

int ai_install(const char *path_or_dir, const pb_opts *o, conv_out *out)
{
        pb_format f;
        char detail[128];
        char *stage = NULL, *payload = NULL, *apprun = NULL, *desktop = NULL;
        char comment[256] = "", iconname[256] = "", exec[256] = "";
        char *pkgname = NULL, *version = NULL, *icon_src = NULL;
        char *root_stage = NULL, *manifest = NULL;
        strlist missing, linux_bins, fbsd_bins, dep_names, dep_vers;
        int rc = PB_EXIT_FAIL;

        sl_init(&missing);
        sl_init(&linux_bins);
        sl_init(&fbsd_bins);
        sl_init(&dep_names);
        sl_init(&dep_vers);
        conv_out_init(out);

        f = ai_detect(path_or_dir, detail, sizeof(detail));
        if (f == FMT_UNKNOWN) {
                pb_err("%s: %s", path_or_dir, detail);
                goto out;
        }
        pb_step("AppImage detected: %s", detail);

        stage = stage_new_dir("appimage");
        if (!stage) goto out;

        /* ---- extraction ---- */
        if (f == FMT_APPDIR) {
                payload = xstrdup(path_or_dir);
        } else if (f == FMT_APPIMAGE_T1) {
                if (extract_iso(path_or_dir, stage) != 0) {
                        pb_err("failed to extract the ISO9660 AppImage");
                        goto out;
                }
                payload = path_join(stage, "payload");
                /* ISO extraction may not create the dir itself */
                if (!fs_is_dir(payload)) {
                        free(payload);
                        payload = xstrdup(stage);
                }
        } else {
                long off = ai_sqfs_offset(path_or_dir);
                if (off <= 0) {
                        pb_err("cannot compute the squashfs offset of %s", path_or_dir);
                        goto out;
                }
                pb_step("squashfs starts at offset %ld", off);
                if (extract_squashfs(path_or_dir, off, stage) != 0) {
                        pb_err("failed to extract the AppImage squashfs");
                        goto out;
                }
                payload = path_join(stage, "payload");
        }

        /* ---- locate AppRun / desktop / icon ---- */
        apprun = path_join(payload, "AppRun");
        if (!fs_exists(apprun)) {
                /* some AppImages nest under usr/ */
                char *alt = path_join(payload, "usr/AppRun");
                if (fs_exists(alt)) {
                        free(apprun);
                        apprun = alt;
                } else {
                        free(alt);
                }
        }
        desktop = find_file_by_suffix(payload, ".desktop");
        if (desktop) {
                desktop_get(desktop, "Name", comment, sizeof(comment));
                desktop_get(desktop, "Icon", iconname, sizeof(iconname));
                desktop_get(desktop, "Exec", exec, sizeof(exec));
        }
        /* the desktop file comes from the image: neutralize control
         * characters and shell metacharacters before they reach the
         * generated .desktop entry and launcher script */
        sanitize_desktop_str(comment);
        sanitize_desktop_str(exec);
        sanitize_desktop_str(iconname);
        if (!comment[0]) {
                const char *base = path_basename(path_or_dir);
                snprintf(comment, sizeof(comment), "%s", base);
                char *dot = strrchr(comment, '.');
                if (dot && str_ieq(dot, ".appimage")) *dot = '\0';
        }

        /* package name */
        if (G_opts.name_override)
                pkgname = sanitize_pkg_name(G_opts.name_override);
        else {
                char *raw = xstrdup(comment);
                for (char *p = raw; *p; p++)
                        if (!isalnum((unsigned char)*p) && *p != '-' && *p != '_')
                                *p = '-';
                pkgname = sanitize_pkg_name(raw);
                free(raw);
                if (!*pkgname) { free(pkgname); pkgname = xstrdup("app"); }
                {
                        char *t = xasprintf("appimage-%s", pkgname);
                        free(pkgname);
                        pkgname = t;
                }
        }

        /* ---- dependency check ---- */
        {
                ai_scan sc;
                sc.missing = &missing;
                sc.linux_bins = &linux_bins;
                sc.fbsd_bins = &fbsd_bins;
                sc.checked = 0;
                g_ai_payload_root = payload;
                ai_walk(payload, ai_elf_cb, &sc);
                g_ai_payload_root = NULL;
                pb_step("checked %ld ELF binaries for library dependencies", sc.checked);
                if (linux_bins.n)
                        pb_info("%zu Linux binaries (will run via the Linuxulator loader "
                                "or bundled libs)", linux_bins.n);
                if (fbsd_bins.n)
                        pb_info("%zu FreeBSD-native binaries", fbsd_bins.n);
                if (missing.n) {
                        pb_warn("missing shared libraries (not bundled, not in %s):",
                                G_cfg.o_compat_dir);
                        SL_FOREACH(&missing, i)
                                pb_warn("  - %s", missing.items[i]);
                        pb_warn("the launcher will still be installed; install the "
                                "missing libraries into %s or enable the Linuxulator "
                                "base package if the app fails to start.",
                                G_cfg.o_compat_dir);
                        if (!o->yes && !ask_yesno("Continue installing anyway?", true))
                                goto out;
                }
                /* Linux bins require the linux base at runtime */
                if (linux_bins.n > 0) {
                        sl_push(&dep_names, G_cfg.o_linux_base);
                        {
                                char *ver = NULL;
                                if (lin_base_installed(&ver) && ver)
                                        sl_pushf(&dep_vers, "%s|%s", ver, G_cfg.o_linux_base_origin);
                                else {
                                        sl_pushf(&dep_vers, "1.0|%s", G_cfg.o_linux_base_origin);
                                        sl_pushf(&out->notes, "Linux binaries present: install "
                                                 "%s and enable linux_enable=YES for them to run",
                                                 G_cfg.o_linux_base);
                                }
                                free(ver);
                        }
                }
        }

        /* ---- staging tree ---- */
        root_stage = path_join(stage, "root");
        {
                char *appdir = xasprintf("share/pkg-bridge/appimages/%s", pkgname);
                char *dst = path_join(root_stage, appdir);
                fs_mkdir_p(dst, 0755);
                if (f == FMT_APPDIR) {
                        if (copy_all_entries(payload, dst) != 0) {
                                pb_err("failed to copy the AppDir contents");
                                free(appdir); free(dst);
                                goto out;
                        }
                } else {
                        if (fs_cp_tree(payload, dst) != 0) {
                                pb_err("failed to copy the extracted payload");
                                free(appdir); free(dst);
                                goto out;
                        }
                }
                free(appdir);

                /* keep the original image (provenance + smaller extraction cost) */
                if (f != FMT_APPDIR) {
                        char *keepdir = path_join(G_cfg.o_cache_dir, "appimages");
                        fs_mkdir_p(keepdir, 0755);
                        char *kp = path_join(keepdir, path_basename(path_or_dir));
                        if (!fs_exists(kp))
                                fs_cp_file(path_or_dir, kp, 0755);
                        free(keepdir);
                        free(kp);
                }

                /* icon */
                icon_src = find_icon(payload, iconname);
                if (icon_src) {
                        /* refuse icons that resolve outside the payload
                         * (symlink exfiltration guard) */
                        char *safe_icon = icon_within_payload(payload, icon_src);
                        if (!safe_icon) {
                                pb_warn("ignoring icon %s: it resolves outside "
                                        "the AppImage payload", icon_src);
                                free(icon_src);
                                icon_src = NULL;
                        } else {
                                free(icon_src);
                                icon_src = safe_icon;
                        }
                }
                if (icon_src) {
                        char *icons_dir = path_join(root_stage, "share/icons/hicolor/512x512/apps");
                        fs_mkdir_p(icons_dir, 0755);
                        char *ext = strrchr(icon_src, '.');
                        char *iconname_file = xasprintf("%s%s", pkgname, ext ? ext : ".png");
                        char *ic = path_join(icons_dir, iconname_file);
                        free(iconname_file);
                        fs_cp_file(icon_src, ic, 0644);
                        snprintf(iconname, sizeof(iconname), "%s", pkgname);
                        free(icons_dir);
                        free(ic);
                }

                /* desktop file */
                {
                        char *apps_dir = path_join(root_stage, "share/applications");
                        fs_mkdir_p(apps_dir, 0755);
                        char *dfname = xasprintf("%s.desktop", pkgname);
                        char *df = path_join(apps_dir, dfname);
                        free(dfname);
                        sbuf d;
                        sb_init(&d);
                        sb_addf(&d, "[Desktop Entry]\n");
                        sb_addf(&d, "Type=Application\n");
                        sb_addf(&d, "Name=%s\n", comment);
                        if (exec[0]) sb_addf(&d, "GenericName=%s\n", exec);
                        sb_addf(&d, "Comment=%s (installed by pkg-bridge)\n", comment);
                        sb_addf(&d, "Exec=%s\n", pkgname);
                        if (iconname[0]) sb_addf(&d, "Icon=%s\n", iconname);
                        sb_addf(&d, "Terminal=false\n");
                        sb_addf(&d, "Categories=Utility;\n");
                        fs_write_file(df, sb_cstr(&d), sb_len(&d), 0644);
                        sb_free(&d);
                        free(apps_dir);
                        free(df);
                }

                /* launcher */
                {
                        char *bin_dir = path_join(root_stage, "bin");
                        fs_mkdir_p(bin_dir, 0755);
                        char *lp = path_join(bin_dir, pkgname);
                        sbuf L;
                        sb_init(&L);
                        sb_addf(&L, "#!/bin/sh\n");
                        sb_addf(&L, "# Generated by pkg-bridge for %s\n", comment);
                        sb_addf(&L, "APPDIR=\"/usr/local/share/pkg-bridge/appimages/%s\"\n", pkgname);
                        sb_addf(&L, "export APPDIR\n");
                        sb_addf(&L, "export APPIMAGE=\"$APPDIR\"\n");
                        sb_addf(&L, "export ARGV0=\"%s\"\n", pkgname);
                        sb_addf(&L, "export PATH=\"$APPDIR/usr/bin:$APPDIR:$PATH\"\n");
                        sb_addf(&L, "for d in \"$APPDIR/usr/lib\" \"$APPDIR/lib\" "
                                 "\"$APPDIR/usr/lib64\"; do\n");
                        sb_addf(&L, "  [ -d \"$d\" ] && LD_LIBRARY_PATH=\"$d:$LD_LIBRARY_PATH\"\n");
                        sb_addf(&L, "done\n");
                        sb_addf(&L, "export LD_LIBRARY_PATH\n");
                        if (fs_exists(apprun)) {
                                /* figure out how to run AppRun */
                                elf_info ei;
                                bool is_elf = (elf_scan_file(apprun, &ei) == 0);
                                bool is_linux = is_elf && elf_is_linux(&ei);
                                elf_info_free(&ei);
                                size_t len;
                                char *head = fs_read_file(apprun, &len);
                                bool is_script = head && len >= 2 && head[0] == '#' && head[1] == '!';
                                free(head);
                                if (is_linux) {
                                        sb_addf(&L, "LOADER=\"/compat/linux/lib64/ld-linux-x86-64.so.2\"\n");
                                        sb_addf(&L, "if [ -x \"$LOADER\" ]; then\n");
                                        sb_addf(&L, "  exec \"$LOADER\" --library-path "
                                                 "\"$LD_LIBRARY_PATH\" \"$APPDIR/AppRun\" \"$@\"\n");
                                        sb_addf(&L, "fi\n");
                                        sb_addf(&L, "echo \"%s: Linuxulator loader not found "
                                                 "(install %s, linux_enable=YES)\" >&2\n",
                                                 pkgname, G_cfg.o_linux_base);
                                        sb_addf(&L, "exit 1\n");
                                } else if (is_script || !is_elf) {
                                        sb_addf(&L, "exec \"$APPDIR/AppRun\" \"$@\"\n");
                                } else {
                                        sb_addf(&L, "exec \"$APPDIR/AppRun\" \"$@\"\n");
                                }
                        } else {
                                sb_addf(&L, "echo \"%s: no AppRun found inside the image\" >&2\n", pkgname);
                                sb_addf(&L, "exit 1\n");
                        }
                        fs_write_file(lp, sb_cstr(&L), sb_len(&L), 0755);
                        sb_free(&L);
                        free(bin_dir);
                        free(lp);
                }
        }

        /* ---- manifest ---- */
        version = xstrdup("1.0.0");
        {
                char *origin = xasprintf("pkg-bridge/appimage-%s", pkgname);
                sbuf desc;
                sb_init(&desc);
                sb_addf(&desc, "%s\n\nInstalled by pkg-bridge from an AppImage "
                        "(%s).\nRun it with '%s'; files live under "
                        "/usr/local/share/pkg-bridge/appimages/%s.",
                        comment, detail, pkgname, pkgname);
                manifest = path_join(stage, "manifest.json");
                if (conv_write_manifest(manifest, pkgname, version, origin,
                                        "/usr/local", comment, sb_cstr(&desc), "",
                                        "", 0, &dep_names, &dep_vers, NULL) != 0) {
                        pb_err("cannot write manifest");
                        free(origin); sb_free(&desc); goto out;
                }
                free(origin);
                sb_free(&desc);
        }
        out->pkgname = xstrdup(pkgname);
        out->pkgversion = xstrdup(version);
        out->root = xstrdup(root_stage);
        out->manifest_path = xstrdup(manifest);

        if (G_opts.dry_run) {
                pb_info("dry-run: would run 'pkg create -M %s -r %s' and pkg add",
                        manifest, root_stage);
                rc = PB_EXIT_OK;
                goto out;
        }

        {
                char *outdir = G_opts.out_dir ? xstrdup(G_opts.out_dir)
                                              : path_join(stage, "out");
                if (pkgi_create(manifest, root_stage, outdir, &out->pkgfile) != 0) {
                        free(outdir);
                        goto out;
                }
                free(outdir);
        }

        if (!G_opts.out_dir) {
                if (pkgi_add(out->pkgfile) != 0) {
                        pb_err("pkg add failed for the AppImage package");
                        goto out;
                }
        }

        SL_FOREACH(&out->notes, i)
                pb_info("%s", out->notes.items[i]);
        pb_info("installed %s %s as a real FreeBSD package "
                "('pkg delete %s' removes it completely)", pkgname, version, pkgname);
        rc = PB_EXIT_OK;

out:
        sl_free(&missing);
        sl_free(&linux_bins);
        sl_free(&fbsd_bins);
        sl_free(&dep_names);
        sl_free(&dep_vers);
        free(stage);
        free(payload);
        free(apprun);
        free(desktop);
        free(pkgname);
        free(version);
        free(icon_src);
        free(root_stage);
        free(manifest);
        return rc;
}
