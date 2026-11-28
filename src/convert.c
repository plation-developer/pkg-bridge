/*
 * convert.c -- the conversion pipeline:
 *
 *   foreign package -> staging tree -> dependency resolution ->
 *   FreeBSD manifest -> pkg create -> pkg add
 *
 * If the payload contains Linux ELF binaries or unmappable dependencies the
 * native path is abandoned and the Linuxulator fallback is used instead.
 */
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "pkgbridge.h"

/* ---------------------------------------------------------- dir walking -- */

typedef int (*walk_cb)(void *ud, const char *path, const struct stat *st);

static int walk_tree(const char *dir, walk_cb cb, void *ud)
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
                        rc = cb(ud, p, &st);
                        if (rc == 0) rc = walk_tree(p, cb, ud);
                } else {
                        rc = cb(ud, p, &st);
                }
                free(p);
                if (rc != 0) break;
        }
        closedir(d);
        return rc;
}

/* ------------------------------------------------------- path remapping -- */

typedef struct {
        strlist warnings;
} remap_ud;

static void remap_warn(remap_ud *u, const char *fmt, ...)
{
        va_list ap;
        sbuf s;
        va_start(ap, fmt);
        sb_init(&s);
        sb_addv(&s, fmt, ap);
        va_end(ap);
        sl_push(&u->warnings, sb_cstr(&s));
        sb_free(&s);
}

/*
 * Map a foreign payload path to a FreeBSD /usr/local-relative path.
 * Rules:
 *   usr/...                  -> ...                    (usr/bin -> bin)
 *   usr/lib/<triplet>/...    -> lib/...                (multiarch flatten)
 *   lib/<triplet>/...        -> lib/...
 *   bin sbin lib libexec etc var opt share include   -> unchanged
 *   systemd and udev paths are skipped (with a warning)
 */
static char *native_remap(void *ud, const char *rel)
{
        remap_ud *u = ud;
        const char *p = rel;
        static const char *triplets[] = {
                "x86_64-linux-gnu/", "aarch64-linux-gnu/", "i386-linux-gnu/",
                "arm-linux-gnueabihf/", "arm-linux-gnueabi/",
                "riscv64-linux-gnu/", "powerpc64le-linux-gnu/", "s390x-linux-gnu/",
                "mips64el-linux-gnu/", "x86_64-alpine-linux-musl/",
                "aarch64-alpine-linux-musl/", "armv7-alpine-linux-musl/",
                NULL
        };

        /* systemd / udev units are meaningless on FreeBSD */
        {
                static const char *junk_dirs[] = {
                        "lib/systemd/", "usr/lib/systemd/", "lib/udev/", "usr/lib/udev/",
                        "usr/share/systemd/", NULL
                };
                for (const char **j = junk_dirs; *j; j++)
                        if (str_starts_with(rel, *j)) {
                                remap_warn(u, "skipped %s (systemd/udev unit)", rel);
                                return NULL;
                        }
        }

        if (str_starts_with(p, "usr/")) {
                p += 4;
                /* usr/lib/<triplet> -> lib */
                if (str_starts_with(p, "lib/")) {
                        for (const char **t = triplets; *t; t++) {
                                size_t tl = strlen(*t);
                                if (str_starts_with(p + 4, *t))
                                        return xasprintf("lib/%s", p + 4 + tl);
                        }
                }
                if (!*p) return NULL;
                return xstrdup(p);
        }
        if (str_starts_with(p, "lib/")) {
                for (const char **t = triplets; *t; t++) {
                        size_t tl = strlen(*t);
                        if (str_starts_with(p + 4, *t))
                                return xasprintf("lib/%s", p + 4 + tl);
                }
                return xstrdup(p);
        }
        /* already relative to prefix: bin/, sbin/, etc/, var/, opt/, share/ ... */
        return xstrdup(p);
}

/* ------------------------------------------------------ shebang fixing -- */

typedef struct {
        int rewritten;
        strlist warnings;
} shebang_ud;

static void fix_one_shebang(const char *path, shebang_ud *su)
{
        FILE *f = fopen(path, "rb");
        char line[512];
        char *newline;
        char old[512];

        if (!f) return;
        if (!fgets(line, sizeof(line), f)) { fclose(f); return; }
        fclose(f);
        if (line[0] != '#' || line[1] != '!') return;

        newline = strchr(line, '\n');
        if (newline) *newline = '\0';
        snprintf(old, sizeof(old), "%s", str_trim(line + 2));

        /* split interpreter and argument */
        char *sp = strchr(old, ' ');
        char interp[512], arg[256] = "";
        if (sp) {
                size_t il = (size_t)(sp - old);
                if (il >= sizeof(interp)) il = sizeof(interp) - 1;
                memcpy(interp, old, il);
                interp[il] = '\0';
                snprintf(arg, sizeof(arg), "%s", sp + 1);
        } else {
                snprintf(interp, sizeof(interp), "%s", old);
        }

        struct { const char *from, *to; const char *note; } fixes[] = {
                { "/bin/bash",      "/usr/local/bin/bash",   "bash" },
                { "/usr/bin/bash",  "/usr/local/bin/bash",   "bash" },
                { "/usr/bin/python3", "/usr/local/bin/python3", "python3" },
                { "/usr/bin/python",  "/usr/local/bin/python3", "python (mapped to 3)" },
                { "/usr/bin/perl",   "/usr/local/bin/perl",   "perl" },
                { "/usr/bin/env",    NULL,                    NULL },  /* exists in base */
                { "/bin/sh",         NULL,                    NULL },  /* exists in base */
                { "/usr/bin/make",   "/usr/local/bin/gmake",  "gnu make" },
                { NULL, NULL, NULL }
        };

        for (int i = 0; fixes[i].from; i++) {
                if (strcmp(interp, fixes[i].from) != 0) continue;
                if (!fixes[i].to) return;  /* fine on FreeBSD already */

                /* does the FreeBSD interpreter exist? */
                const char *base = strrchr(fixes[i].to, '/');
                char *have = base ? which_bin(base + 1) : NULL;
                if (!have) {
                        sl_pushf(&su->warnings, "%s: needs %s (%s) which is not installed; "
                                  "shebang left unchanged", path, fixes[i].to, fixes[i].note);
                        return;
                }
                free(have);

                /* rewrite */
                {
                        char *data = fs_read_file(path, NULL);
                        if (!data) return;
                        sbuf out;
                        sb_init(&out);
                        if (arg[0])
                                sb_addf(&out, "#!%s %s\n", fixes[i].to, arg);
                        else
                                sb_addf(&out, "#!%s\n", fixes[i].to);
                        /* skip the old first line */
                        char *rest = strchr(data, '\n');
                        if (rest) sb_add(&out, rest + 1);
                        if (fs_write_file(path, sb_cstr(&out), sb_len(&out), 0755) != 0)
                                sl_pushf(&su->warnings, "%s: could not rewrite shebang", path);
                        else {
                                su->rewritten++;
                                pb_debug("rewrote shebang of %s: %s -> %s", path, interp, fixes[i].to);
                        }
                        sb_free(&out);
                        free(data);
                }
                return;
        }
}

typedef struct {
        shebang_ud *su;
} shebang_walk_ud;

static int shebang_cb(void *ud, const char *path, const struct stat *st)
{
        shebang_walk_ud *w = ud;
        if (!S_ISREG(st->st_mode)) return 0;
        if (st->st_size < 4 || st->st_size > (1024 * 1024)) return 0;
        fix_one_shebang(path, w->su);
        return 0;
}

int conv_fix_shebangs(const char *root)
{
        shebang_ud su;
        shebang_walk_ud w;
        int rc;

        su.rewritten = 0;
        sl_init(&su.warnings);
        w.su = &su;
        rc = walk_tree(root, shebang_cb, &w);
        SL_FOREACH(&su.warnings, i)
                pb_warn("%s", su.warnings.items[i]);
        if (su.rewritten)
                pb_info("rewrote %d script interpreter(s) for FreeBSD", su.rewritten);
        sl_free(&su.warnings);
        return rc == 0 ? su.rewritten : -1;
}

/* ---------------------------------------------------------- ELF scan ---- */

typedef struct {
        strlist *linux_elf;
        strlist *fbsd_elf;
        strlist *all_needed;
        long scanned;
} elf_walk_ud;

static int elf_cb(void *ud, const char *path, const struct stat *st)
{
        elf_walk_ud *w = ud;
        elf_info e;

        if (!S_ISREG(st->st_mode) || st->st_size < 64) return 0;
        if (elf_scan_file(path, &e) != 0) return 0;
        w->scanned++;
        if (elf_is_linux(&e)) {
                sl_pushf(w->linux_elf, "%s (%s)", path, e.interp[0] ? e.interp : e.machine);
                SL_FOREACH(&e.needed, i)
                        sl_push(w->all_needed, e.needed.items[i]);
        } else if (elf_is_freebsd(&e)) {
                sl_push(w->fbsd_elf, path);
        }
        elf_info_free(&e);
        return 0;
}

int conv_scan_elf(const char *root, strlist *linux_elf, strlist *fbsd_elf,
                  strlist *missing_sonames_out)
{
        elf_walk_ud w;
        int rc;

        w.linux_elf = linux_elf;
        w.fbsd_elf = fbsd_elf;
        w.all_needed = missing_sonames_out;
        w.scanned = 0;
        rc = walk_tree(root, elf_cb, &w);
        return (rc == 0) ? (int)w.scanned : -1;
}

/* ---------------------------------------------------------- manifest ---- */

static long long tree_size(const char *root)
{
        /* simple recursive size sum */
        long long total = 0;
        DIR *d = opendir(root);
        struct dirent *de;
        if (!d) return 0;
        while ((de = readdir(d))) {
                char *p;
                struct stat st;
                if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
                p = path_join(root, de->d_name);
                if (lstat(p, &st) == 0) {
                        if (S_ISDIR(st.st_mode)) total += tree_size(p);
                        else if (S_ISREG(st.st_mode)) total += (long long)st.st_size;
                }
                free(p);
        }
        closedir(d);
        return total;
}

int conv_write_manifest(const char *path, const char *name, const char *version,
                        const char *origin, const char *prefix,
                        const char *comment, const char *desc, const char *www,
                        const char *maintainer, long long flatsize,
                        const strlist *dep_names,
                        const strlist *dep_vers,
                        const char *raw_format_note)
{
        sbuf m;

        sb_init(&m);
        sb_add(&m, "{\n");
        sb_addf(&m, "  \"origin\": ");    json_escape(&m, origin);    sb_add(&m, ",\n");
        sb_addf(&m, "  \"name\": ");      json_escape(&m, name);      sb_add(&m, ",\n");
        sb_addf(&m, "  \"version\": ");   json_escape(&m, version);   sb_add(&m, ",\n");
        sb_addf(&m, "  \"arch\": \"freebsd:*:*\",\n");
        sb_addf(&m, "  \"www\": ");       json_escape(&m, www && *www ? www : "https://github.com/freebsd/pkg"); sb_add(&m, ",\n");
        sb_addf(&m, "  \"maintainer\": ");json_escape(&m, maintainer && *maintainer ? maintainer : "pkg-bridge <root@localhost>"); sb_add(&m, ",\n");

        /* comment: single line, <= 72 chars */
        {
                sbuf c;
                sb_init(&c);
                sb_add(&c, comment && *comment ? comment : "converted by pkg-bridge");
                for (size_t i = 0; i < sb_len(&c); i++)
                        if (c.buf[i] == '\n' || c.buf[i] == '\r' || c.buf[i] == '\t')
                                c.buf[i] = ' ';
                while (sb_len(&c) > 1 && c.buf[sb_len(&c) - 1] == ' ') c.buf[--c.len] = '\0';
                if (sb_len(&c) > 72) { c.len = 72; c.buf[72] = '\0'; }
                sb_addf(&m, "  \"comment\": "); json_escape(&m, sb_cstr(&c)); sb_add(&m, ",\n");
                sb_free(&c);
        }

        sb_addf(&m, "  \"prefix\": "); json_escape(&m, prefix ? prefix : "/usr/local"); sb_add(&m, ",\n");
        sb_addf(&m, "  \"flatsize\": %lld,\n", flatsize);

        sb_add(&m, "  \"desc\": ");
        json_escape(&m, desc && *desc ? desc : comment ? comment : "converted by pkg-bridge");
        if (raw_format_note && *raw_format_note) {
                sb_addf(&m, "\nConverted with pkg-bridge %s.\n%s", PB_VERSION, raw_format_note);
        }
        sb_add(&m, ",\n");

        sb_add(&m, "  \"deps\": {");
        bool first = true;
        if (dep_names) {
                SL_FOREACH(dep_names, i) {
                        const char *dn = dep_names->items[i];
                        const char *dv = (dep_vers && i < dep_vers->n) ? dep_vers->items[i] : NULL;
                        if (!dv || !*dv) dv = "0";
                        sb_addf(&m, "%s\n    ", first ? "" : ",");
                        json_escape(&m, dn);
                        sb_add(&m, ": { \"origin\": ");
                        {
                                char *fake = xasprintf("pkg-bridge/dep-%s", dn);
                                /* prefer a real origin when we probed it: caller passes
                                 * version strings as "ver|origin" to smuggle it in */
                                char *bar = dv ? strchr(dv, '|') : NULL;
                                if (bar) {
                                        *bar = '\0';
                                        json_escape(&m, bar + 1);
                                } else {
                                        json_escape(&m, fake);
                                }
                                free(fake);
                        }
                        {
                                char *bar = strchr(dv, '|');
                                if (bar) *bar = '\0';
                        }
                        sb_addf(&m, ", \"version\": \">=%s\" }", dv);
                        first = false;
                }
        }
        sb_add(&m, first ? "},\n" : "\n  },\n");

        sb_add(&m, "  \"scripts\": { }\n");
        sb_add(&m, "}\n");

        int rc = fs_write_file(path, sb_cstr(&m), sb_len(&m), 0644);
        sb_free(&m);
        return rc;
}

/* ------------------------------------------------------ the pipeline ---- */

void conv_out_init(conv_out *o)
{
        memset(o, 0, sizeof(*o));
        sl_init(&o->notes);
}

void conv_out_free(conv_out *o)
{
        free(o->manifest_path);
        free(o->root);
        free(o->pkgfile);
        free(o->pkgname);
        free(o->pkgversion);
        sl_free(&o->notes);
}

/* returns 0 native ok; 1 needs linux; -1 hard fail */
static int try_native(const char *path, pb_format f, pkg_meta *meta,
                      const char *stage_dir, const char *out_dir,
                      conv_out *out, strlist *reasons)
{
        remap_ud ru;
        stage_stats st;
        char *root;
        strlist linux_elf, fbsd_elf, needed;
        strlist dep_names, dep_vers;
        int rc = 0;

        sl_init(&ru.warnings);
        memset(&st, 0, sizeof(st));
        sl_init(&linux_elf);
        sl_init(&fbsd_elf);
        sl_init(&needed);
        sl_init(&dep_names);
        sl_init(&dep_vers);

        root = path_join(stage_dir, "root");
        pb_step("staging payload natively under %s", root);
        if (foreign_stage(path, f, root, native_remap, &ru, &st) != 0) {
                sl_pushf(reasons, "payload extraction failed");
                rc = -1;
                goto done;
        }

        conv_fix_shebangs(root);

        pb_step("scanning payload for Linux binaries");
        conv_scan_elf(root, &linux_elf, &fbsd_elf, &needed);
        if (linux_elf.n > 0) {
                sl_pushf(reasons, "%zu Linux ELF binaries in payload "
                         "(e.g. %s) cannot run on a FreeBSD kernel natively",
                         linux_elf.n, linux_elf.items[0]);
                rc = 1;
                goto done;
        }

        /* architecture sanity */
        if (meta->arch && *meta->arch) {
                static const char *ok[] = { "all", "noarch", "any", "x86_64", "amd64",
                                            "aarch64", "arm64", "i386", "i486", "i586",
                                            "i686", "x86", NULL };
                bool okarch = false;
                for (const char **a = ok; *a; a++)
                        if (str_ieq(meta->arch, *a)) { okarch = true; break; }
                if (!okarch) {
                        sl_pushf(reasons, "package architecture '%s' is not supported here",
                                 meta->arch);
                        rc = 1;
                        goto done;
                }
        }

        /* dependencies */
        pb_step("resolving dependencies");
        for (size_t di = 0; di < meta->ndeps; di++) {
                dep_atom *a = &meta->deps[di];
                char *mapped = NULL;
                const char *reason = NULL;
                dep_action act = depmap_full(a->name, f, &mapped, &reason);

                switch (act) {
                case DEP_BASE:
                case DEP_FILE:
                        pb_debug("dep %s: %s (skip)", a->name,
                                 act == DEP_BASE ? "FreeBSD base provides it" : "file dep");
                        break;
                case DEP_LINUXONLY:
                        sl_pushf(reasons, "dependency '%s' is Linux-specific (%s)",
                                 a->name, reason ? reason : "Linux-only subsystem");
                        rc = 1;
                        goto done;
                case DEP_MAPPED: {
                        char *ver = NULL, *origin = NULL;
                        if (!pkgi_probe(mapped, &ver, &origin)) {
                                sl_pushf(reasons, "dependency '%s' (mapped to '%s') is not "
                                         "available via pkg(8)", a->name, mapped);
                                rc = 1;
                                goto done;
                        }
                        if (!sl_contains(&dep_names, mapped)) {
                                sl_push(&dep_names, mapped);
                                if (ver && origin)
                                        sl_pushf(&dep_vers, "%s|%s", ver, origin);
                                else
                                        sl_push(&dep_vers, "0");
                        }
                        free(ver); free(origin);
                        pb_info("dep %s -> %s", a->name, mapped);
                        free(mapped);
                        break;
                }
                default:
                        sl_pushf(reasons, "dependency '%s' cannot be mapped to a FreeBSD "
                                 "package", a->name);
                        rc = 1;
                        goto done;
                }
        }

        /* package name sanity / collision */
        {
                char *final_name = NULL;
                char *ver = NULL, *origin = NULL;
                if (G_opts.name_override) {
                        final_name = sanitize_pkg_name(G_opts.name_override);
                } else {
                        final_name = sanitize_pkg_name(meta->name);
                        if (pkgi_installed(final_name, &ver, &origin) &&
                            !str_starts_with(origin, "pkg-bridge/")) {
                                sl_pushf(&out->notes, "package '%s' is already installed from "
                                         "origin %s; converting as '%s-foreign' instead",
                                         final_name, origin, final_name);
                                char *t = xasprintf("%s-foreign", final_name);
                                free(final_name);
                                final_name = sanitize_pkg_name(t);
                                free(t);
                        } else if (!G_opts.name_override && pkgi_name_in_repo(final_name)) {
                                sl_pushf(&out->notes, "a FreeBSD package named '%s' exists in "
                                         "the repositories; consider 'pkg install %s' instead. "
                                         "Converting as '%s-foreign'.",
                                         final_name, final_name, final_name);
                                char *t = xasprintf("%s-foreign", final_name);
                                free(final_name);
                                final_name = sanitize_pkg_name(t);
                                free(t);
                        }
                }
                free(ver); free(origin);
                out->pkgname = final_name;
        }

        out->pkgversion = meta_full_version(meta);
        out->root = xstrdup(root);

        /* manifest */
        {
                char *manifest = path_join(stage_dir, "manifest.json");
                sbuf desc;
                sb_init(&desc);
                sb_addf(&desc, "%s\n\nConverted from a %s package (%s %s-%s) by pkg-bridge.",
                        meta->description ? meta->description :
                        (meta->summary ? meta->summary : "foreign package"),
                        pb_format_name(f), meta->distro ? meta->distro : "?",
                        meta->name, meta->version);
                if (ru.warnings.n) {
                        sb_add(&desc, "\nNotes:\n");
                        SL_FOREACH(&ru.warnings, i)
                                sb_addf(&desc, "- %s\n", ru.warnings.items[i]);
                }
                char *origin = xasprintf("pkg-bridge/%s-%s", pb_format_name(f), out->pkgname);
                if (conv_write_manifest(manifest, out->pkgname, out->pkgversion, origin,
                                        G_opts.prefix ? G_opts.prefix : "/usr/local",
                                        meta->summary, sb_cstr(&desc), meta->url,
                                        meta->maintainer, tree_size(root),
                                        &dep_names, &dep_vers, NULL) != 0) {
                        pb_err("cannot write manifest");
                        free(origin);
                        sb_free(&desc);
                        rc = -1;
                        goto done;
                }
                free(origin);
                sb_free(&desc);
                out->manifest_path = manifest;
        }

        /* install deps that are missing */
        SL_FOREACH(&dep_names, i) {
                char *ver = NULL, *origin = NULL;
                if (!pkgi_installed(dep_names.items[i], &ver, &origin)) {
                        if (G_opts.dry_run) {
                                pb_info("dry-run: would install %s", dep_names.items[i]);
                        } else if (pkgi_install(dep_names.items[i]) != 0) {
                                sl_pushf(reasons, "failed to install dependency %s",
                                         dep_names.items[i]);
                                rc = -1;
                                free(ver); free(origin);
                                goto done;
                        }
                }
                free(ver); free(origin);
        }

        /* create the FreeBSD package */
        if (G_opts.dry_run) {
                pb_info("dry-run: would run 'pkg create -M %s -r %s'", out->manifest_path, root);
                goto done;
        }
        {
                char *outdir = out_dir ? xstrdup(out_dir) : path_join(stage_dir, "out");
                char *pkgfile = NULL;
                if (pkgi_create(out->manifest_path, root, outdir, &pkgfile) != 0) {
                        sl_pushf(reasons, "pkg create failed");
                        free(outdir);
                        rc = -1;
                        goto done;
                }
                out->pkgfile = pkgfile;
                free(outdir);
        }

done:
        sl_free(&ru.warnings);
        sl_free(&linux_elf);
        sl_free(&fbsd_elf);
        sl_free(&needed);
        if (rc != 0) {
                sl_free(&dep_names);
                sl_free(&dep_vers);
        } else {
                sl_free(&dep_names);
                sl_free(&dep_vers);
        }
        free(root);
        return rc;
}

int conv_convert_file(const char *path, pb_format f, int mode,
                      const char *out_dir, conv_out *out)
{
        pkg_meta meta;
        strlist reasons;
        char *stage;
        int rc = PB_EXIT_FAIL;

        sl_init(&reasons);
        conv_out_init(out);

        pb_step("reading %s (%s package)", path, pb_format_name(f));
        if (foreign_read_meta(path, f, &meta) != 0) {
                pb_err("could not read package metadata from %s", path);
                sl_free(&reasons);
                return PB_EXIT_FAIL;
        }

        pb_info("package: %s %s%s%s (%s)", meta.name, meta.version,
                meta.release && *meta.release ? "-" : "",
                meta.release && *meta.release ? meta.release : "",
                meta.arch ? meta.arch : "?");
        if (meta.summary)
                pb_info("summary: %s", meta.summary);
        if (meta.ndeps)
                pb_info("declared dependencies: %zu", meta.ndeps);

        stage = stage_new_dir(meta.name);
        if (!stage) { meta_free(&meta); sl_free(&reasons); return PB_EXIT_FAIL; }

        if (mode != 2) {  /* native attempt (auto or forced) */
                int nrc = try_native(path, f, &meta, stage, out_dir, out, &reasons);
                if (nrc == 0) {
                        out->used_linux_mode = 0;
                        rc = PB_EXIT_OK;
                        goto finish;
                }
                if (nrc < 0) {
                        /* hard failure (extraction, pkg create, ...) */
                        if (mode == 1) goto finish;
                        pb_warn("native conversion failed:");
                        SL_FOREACH(&reasons, i) pb_warn("  - %s", reasons.items[i]);
                        sl_clear(&reasons);
                        /* fall through to linux mode */
                }
                if (nrc > 0) {
                        if (mode == 1) {
                                pb_err("native conversion is not possible:");
                                SL_FOREACH(&reasons, i) pb_err("  - %s", reasons.items[i]);
                                rc = PB_EXIT_FAIL;
                                goto finish;
                        }
                        pb_info("native conversion is not possible:");
                        SL_FOREACH(&reasons, i) pb_info("  - %s", reasons.items[i]);
                        sl_clear(&reasons);
                }
        }

        /* Linuxulator fallback */
        {
                const char *policy = G_cfg.o_fallback ? G_cfg.o_fallback : "ask";
                if (strcmp(policy, "never") == 0 && !G_opts.force_linux) {
                        pb_err("fallback disabled (fallback=never) and native conversion "
                               "is not possible; aborting");
                        rc = PB_EXIT_FAIL;
                        goto finish;
                }
                if (!G_opts.yes && strcmp(policy, "ask") == 0 && !G_opts.force_linux &&
                    !G_opts.dry_run) {
                        if (!ask_yesno("\nInstall through the Linuxulator (Linux "
                                       "compatibility layer) instead?", true)) {
                                pb_info("aborted by user");
                                rc = PB_EXIT_FAIL;
                                goto finish;
                        }
                }
        }

        pb_step("falling back to Linuxulator (Linux compatibility) mode");
        if (lin_install_foreign(path, f, &meta, &G_opts, out) != 0) {
                pb_err("Linuxulator installation failed:");
                SL_FOREACH(&reasons, i) pb_err("  - %s", reasons.items[i]);
                rc = PB_EXIT_FAIL;
                goto finish;
        }
        out->used_linux_mode = 1;
        rc = PB_EXIT_OK;

finish:
        if (rc == PB_EXIT_OK && out->pkgfile && !out_dir && !G_opts.dry_run) {
                if (pkgi_add(out->pkgfile) != 0) {
                        pb_err("package was built but could not be installed: %s", out->pkgfile);
                        rc = PB_EXIT_FAIL;
                } else {
                        SL_FOREACH(&out->notes, i)
                                pb_info("%s", out->notes.items[i]);
                        pb_info("installed %s %s%s (as a real FreeBSD package: "
                                "'pkg info %s' works, 'pkg delete %s' removes it)",
                                out->pkgname, out->pkgversion,
                                out->used_linux_mode ? " [Linuxulator]" : "",
                                out->pkgname, out->pkgname);
                }
        } else if (rc == PB_EXIT_OK && out_dir) {
                pb_info("package written to %s (not installed)", out->pkgfile);
        }

        meta_free(&meta);
        sl_free(&reasons);
        return rc;
}
