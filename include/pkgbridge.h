/*
 * pkg-bridge -- convert foreign Linux packages (.deb / .rpm / .apk / Arch
 * .pkg.tar.*, AUR sources) and AppImages into native FreeBSD packages,
 * with a Linuxulator fallback, wrapped around pkg(8).
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */
#ifndef PKGBRIDGE_H
#define PKGBRIDGE_H

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/types.h>

#define PB_VERSION "1.1.0"
#define PB_PROG    "pkg-bridge"
#define PB_TAG     "[" PB_PROG "]"

struct pkg_meta;   /* defined below, used by extraction prototypes */

/* ---------------------------------------------------------------- enums -- */

typedef enum {
        FMT_UNKNOWN = 0,
        FMT_DEB,          /* Debian/Ubuntu .deb                       */
        FMT_RPM,          /* Fedora/RHEL/SUSE .rpm                     */
        FMT_APK,          /* Alpine .apk (v2)                          */
        FMT_ARCH,         /* Arch / AUR built .pkg.tar.{gz,xz,zst}     */
        FMT_APPIMAGE_T1,  /* AppImage type 1 (ISO9660)                 */
        FMT_APPIMAGE_T2,  /* AppImage type 2 (squashfs after runtime)  */
        FMT_APPIMAGE_T3,  /* AppImage type 3 (like 2, no magic)        */
        FMT_APPDIR,       /* extracted AppImage directory              */
        FMT_LAST
} pb_format;

const char *pb_format_name(pb_format f);

/* exit codes */
#define PB_EXIT_OK      0
#define PB_EXIT_FAIL    1
#define PB_EXIT_USAGE   2

/* ---------------------------------------------------------------- sbuf  -- */

typedef struct {
        char  *buf;
        size_t len;
        size_t cap;
} sbuf;

void  sb_init(sbuf *b);
void  sb_free(sbuf *b);
void  sb_reset(sbuf *b);
void  sb_addn(sbuf *b, const char *s, size_t n);
void  sb_add(sbuf *b, const char *s);
void  sb_addch(sbuf *b, char c);
void  sb_addf(sbuf *b, const char *fmt, ...);
void  sb_addv(sbuf *b, const char *fmt, va_list ap);
const char *sb_cstr(const sbuf *b);   /* NUL-terminated, "" if empty */
size_t sb_len(const sbuf *b);
char  *sb_steal(sbuf *b);             /* detach buffer, caller frees */

/* ------------------------------------------------------------- strlist -- */

typedef struct {
        char **items;
        size_t n, cap;
} strlist;

void   sl_init(strlist *l);
void   sl_free(strlist *l);
void   sl_push(strlist *l, const char *s);
void   sl_pushf(strlist *l, const char *fmt, ...);
bool   sl_contains(const strlist *l, const char *s);
void   sl_sort(strlist *l);
void   sl_uniq(strlist *l);           /* sort + dedupe */
void   sl_clear(strlist *l);
#define SL_FOREACH(l, i) for (size_t i = 0; i < (l)->n; i++)

/* -------------------------------------------------------------- global -- */

typedef struct {
        int   verbose;
        int   yes;            /* -y: answer yes to prompts        */
        int   dry_run;        /* -n                               */
        int   force_linux;    /* --linux: force Linuxulator mode  */
        int   force_native;   /* --native: forbid fallback        */
        int   keep;           /* --keep: keep staging dirs        */
        int   run_scripts;    /* --run-scripts (DANGEROUS)        */
        int   skip_checksums; /* --skip-checksums (AUR)           */
        char *name_override;  /* --name=                          */
        char *prefix;         /* effective install prefix         */
        char *conf_path;      /* config file in use               */
        char *out_dir;        /* convert -o                       */
        char *stage_base;     /* per-job staging parent dir       */
        char *fetcher;        /* preferred download program       */
} pb_opts;

extern pb_opts G_opts;

typedef struct {
        /* [mirrors] */
        char *m_freebsd;
        char *m_freebsd_branch;
        char *m_debian;
        char *m_debian_suite;
        char *m_fedora;
        char *m_fedora_release;
        char *m_alpine;
        char *m_alpine_repo;
        char *m_arch;
        char *m_aur;
        /* [options] */
        char *o_prefix;
        char *o_stage_dir;
        char *o_cache_dir;
        char *o_compat_dir;
        char *o_fallback;        /* ask | always | never */
        char *o_linux_base;
        char *o_linux_base_origin;
        char *o_pkg_bin;         /* path to real pkg(8) if not in PATH */
        char *o_shim_path;       /* where the pkg shim is installed    */
        char *o_pkg_real;        /* backed-up real pkg path            */
        int   o_attached;
        int   o_run_scripts;
        /* misc */
        char *path;              /* file config was loaded from */
} pb_config;

extern pb_config G_cfg;

void cfg_defaults(pb_config *c);
bool cfg_load(const char *path, pb_config *c);
bool cfg_save(const char *path, const pb_config *c);
const char *cfg_path_default(void);     /* $PKG_BRIDGE_CONF or /usr/local/etc/pkg-bridge.conf */
void cfg_free(pb_config *c);

/* --------------------------------------------------------------- util.c -- */

void *xmalloc(size_t n);
void *xrealloc(void *p, size_t n);
char *xstrdup(const char *s);
char *xstrndup(const char *s, size_t n);
char *xasprintf(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

bool  str_starts_with(const char *s, const char *pre);
bool  str_ends_with(const char *s, const char *suf);
bool  str_ieq(const char *a, const char *b);
char *str_trim(char *s);                 /* in-place */
void  str_split_ws(const char *s, strlist *out);
char *path_join(const char *a, const char *b);
const char *path_basename(const char *p);
char *normalize_rel_path(const char *p); /* strip leading "./" and "/" */
char *sanitize_pkg_name(const char *s);
char *sanitize_pkg_version(const char *s);
void json_escape(sbuf *out, const char *s);
char *human_size(off_t bytes);

/* filesystem */
bool  fs_exists(const char *p);
bool  fs_is_dir(const char *p);
bool  fs_is_file(const char *p);
bool  fs_is_exec(const char *p);
int   fs_mkdir_p(const char *path, mode_t mode);
int   fs_rm_rf(const char *path);
int   fs_cp_file(const char *src, const char *dst, mode_t mode);
int   fs_cp_tree(const char *src, const char *dst);
int   fs_write_file(const char *path, const void *data, size_t len, mode_t mode);
/* like fs_write_file but refuses to follow a pre-existing symlink at path */
FILE *fs_fopen_write_nofollow(const char *path);
char *fs_read_file(const char *path, size_t *len_out);
/* same, but fails (NULL) when the file exceeds max bytes */
char *fs_read_file_cap(const char *path, size_t max, size_t *len_out);
off_t fs_file_size(const char *path);
int   fs_symlink(const char *target, const char *linkpath);
int   fs_copy_mode(const char *src, const char *dst);
bool  fs_dir_empty(const char *path);
/* true when p is a relative path without ".." components (safe to
 * join under a staging root); rejects absolute paths */
bool  path_is_safe_rel(const char *p);

/* process */
int   run_argv(char *const argv[], sbuf *capture_out);      /* -1 spawn fail */
int   run_sh(const char *cmd, sbuf *capture_out);
char *which_bin(const char *name);
bool  am_root(void);
bool  have_cmd(const char *name);
long  now_ms(void);
int   hex_from_byte(char hi, char lo);

/* logging / prompts */
void  pb_logv(int level, const char *fmt, va_list ap);
void  pb_log(int level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
#define PB_L_DEBUG 0
#define PB_L_INFO  1
#define PB_L_WARN  2
#define PB_L_ERROR 3
#define pb_info(...)    pb_log(PB_L_INFO,  __VA_ARGS__)
#define pb_warn(...)    pb_log(PB_L_WARN,  __VA_ARGS__)
#define pb_err(...)     pb_log(PB_L_ERROR, __VA_ARGS__)
#define pb_debug(...)   pb_log(PB_L_DEBUG, __VA_ARGS__)
#define pb_step(...)    pb_log(PB_L_INFO, "==> " __VA_ARGS__)
bool  ask_yesno(const char *q, bool defval);
void  print_line(char c, int n);

/* ------------------------------------------------------------- sha256.c -- */

typedef struct {
        uint32_t state[8];
        uint64_t bitlen;
        uint8_t  data[64];
        size_t   datalen;
} sha256_ctx;

void sha256_init(sha256_ctx *c);
void sha256_update(sha256_ctx *c, const uint8_t *data, size_t len);
void sha256_final(sha256_ctx *c, uint8_t out[32]);
int  sha256_hex(const void *data, size_t len, char out[65]);
int  sha256_file_hex(const char *path, char out[65]);

/* --------------------------------------------------------------- json.c -- */

typedef enum { J_NULL, J_BOOL, J_NUM, J_STR, J_ARR, J_OBJ } jtype;

typedef struct jval jval;
struct jval {
        jtype    t;
        bool     b;
        double   num;
        char    *str;
        jval   **items;      /* array/object members */
        char   **keys;       /* object keys */
        size_t   n;
};

jval *json_parse(const char *text, size_t len);
void  json_free(jval *v);
jval *json_get(const jval *obj, const char *key);   /* object member */
const char *json_str(const jval *v, const char *def); /* J_STR value or def */
void  json_str_array(const jval *v, strlist *out);  /* array of strings */

/* ---------------------------------------------------------------- elf.c -- */

typedef struct {
        bool   is_elf;
        int    bits;             /* 32 | 64 | 0 */
        bool   little_endian;
        int    osabi;            /* EI_OSABI byte */
        char   machine[20];      /* "x86-64", "aarch64", ... */
        char   interp[256];      /* PT_INTERP, "" if none */
        char   soname[160];      /* DT_SONAME, "" if none */
        strlist needed;          /* DT_NEEDED sonames */
} elf_info;

void elf_info_init(elf_info *e);
void elf_info_free(elf_info *e);
int  elf_scan_file(const char *path, elf_info *out);   /* 0 ok, -1 not elf/err */
bool elf_is_linux(const elf_info *e);                  /* needs Linux kernel  */
bool elf_is_freebsd(const elf_info *e);

/* ------------------------------------------------------------ extract.c -- */

typedef struct {
        long files, dirs, symlinks, hardlinks, skipped;
        long long bytes;
        strlist skipped_names;
} stage_stats;

/*
 * Remap callback: receives an archive-relative path ("usr/bin/foo"),
 * returns a malloc()ed destination path relative to the staging root,
 * or NULL to skip the entry.
 */
typedef char *(*remap_fn)(void *ud, const char *archive_path);

/* Detection (reads magic bytes only, cheap). */
pb_format foreign_detect(const char *path, char *detail, size_t detail_sz);

/* Read package metadata into a fresh meta (meta_new/meta_free). */
int foreign_read_meta(const char *path, pb_format f, struct pkg_meta *m);

/* Stage payload (files) of a foreign package under dest_root. */
int foreign_stage(const char *path, pb_format f, const char *dest_root,
                  remap_fn remap, void *ud, stage_stats *st);
/* Stage a plain directory tree through a remap (used by aur.c). */
int stage_dir_tree(const char *src_dir, const char *dst_root,
                   remap_fn remap, void *ud, stage_stats *st);
/* Stage a raw (possibly compressed) cpio archive (used by rpm.c). */
int stage_cpio_file(const char *file, const char *dest_root,
                    remap_fn remap, void *ud, stage_stats *st);

/* ---------------------------------------------------------------- meta -- */

typedef struct {
        char *name, *op, *ver;   /* op: "" | ">=" | "<=" | "=" | ">" | "<" */
} dep_atom;

typedef struct pkg_meta {
        pb_format fmt;
        char *name;        /* package name                              */
        char *version;     /* upstream version                          */
        char *release;     /* distro revision ("3", "r2", ...) or NULL */
        char *arch;        /* x86_64, all, noarch, aarch64, ...        */
        char *summary;     /* one-liner                                 */
        char *description; /* long text                                 */
        char *url;
        char *license;
        char *maintainer;
        char *distro;      /* "debian", "fedora", "alpine", "arch", "" */
        dep_atom *deps;    /* declared runtime deps                    */
        size_t   ndeps;
        dep_atom *provides;
        size_t   nprovides;
        long long size;    /* aggregate payload size if known, else -1 */
} pkg_meta;

void meta_init(pkg_meta *m, pb_format f);
void meta_free(pkg_meta *m);
void meta_add_dep(pkg_meta *m, const char *raw);       /* parses atom */
void meta_add_dep_full(pkg_meta *m, const char *name, const char *op, const char *ver);
void meta_add_provide(pkg_meta *m, const char *name);
char *meta_full_version(const pkg_meta *m);            /* "1.2.3_4" style */

/* atom parsing: "libfoo (>= 1.2)" / "libfoo>=1.2" / "libfoo=1:2.3-r1" */
void parse_dep_atom(const char *raw, dep_atom *out);
void dep_atom_free(dep_atom *a);

/* parsers used by foreign_read_meta internals */
int  parse_deb_control(const char *text, pkg_meta *m);     /* Debian control */
int  parse_pkginfo(const char *text, pkg_meta *m);         /* Arch .PKGINFO */
int  parse_apk_pkginfo(const char *text, pkg_meta *m);     /* Alpine .PKGINFO */

/* -------------------------------------------------------------- rpm.c --- */

int  rpm_read_meta(const char *path, pkg_meta *m);
int  rpm_stage(const char *path, const char *dest_root,
               remap_fn remap, void *ud, stage_stats *st);

/* ------------------------------------------------------------ depmap.c -- */

typedef enum {
        DEP_BASE = 0,   /* provided by FreeBSD base system -- skip     */
        DEP_MAPPED,     /* maps to a FreeBSD package name (out set)    */
        DEP_UNKNOWN,    /* cannot be mapped                             */
        DEP_LINUXONLY,  /* Linux-specific (systemd, alsa...) -- only
                           satisfiable in Linuxulator mode             */
        DEP_FILE,       /* file-path or virtual dependency -- skip     */
        DEP_INVALID
} dep_action;

dep_action depmap_resolve(const char *raw, pb_format from, char **mapped_out,
                          const char **reason_out);
/* soname "libssl.so.3" (optionally with "()(64bit)" junk) -> same actions */
dep_action depmap_soname(const char *soname, char **mapped_out,
                         const char **reason_out);
/* probe pkg(8) for existence; fills version+origin; ok=false if absent */
bool pkgi_probe(const char *name, char **ver_out, char **origin_out);
/* full resolution: table -> fuzzy -> pkg(8) probe */
dep_action depmap_full(const char *raw, pb_format from, char **mapped_out,
                       const char **reason_out);

/* ----------------------------------------------------------- install.c -- */

const char *pkgi_binary(void);                 /* real pkg(8) path          */
bool pkgi_installed(const char *name, char *ver_out[static 1], char *origin_out[static 1]);
bool pkgi_rquery(const char *name, char *ver_out[static 1], char *origin_out[static 1]);
int  pkgi_install(const char *name);           /* pkg install -y            */
int  pkgi_delete(const char *name);
int  pkgi_create(const char *manifest_path, const char *root, const char *outdir,
                 char **pkgfile_out);
int  pkgi_add(const char *pkgfile);
int  pkgi_upgrade(const char *pkgfile);        /* fallback: pkg install -y f */
bool pkgi_name_in_repo(const char *name);
int  pkgi_list_foreign(void);                  /* list pkg-bridge origin pkgs */
char *pkgi_abi(void);                          /* freebsd:14:amd64 style    */

/* ------------------------------------------------------------ convert.c -- */

typedef enum {
        CONV_NATIVE_OK = 0,
        CONV_NEED_LINUX,      /* payload contains Linux ELF / unmappable deps */
        CONV_FAILED
} conv_result;

typedef struct {
        char *manifest_path;
        char *root;           /* staging root                                */
        char *pkgfile;        /* produced .pkg                               */
        char *pkgname;
        char *pkgversion;
        int   used_linux_mode;
        strlist notes;
} conv_out;

void conv_out_init(conv_out *o);
void conv_out_free(conv_out *o);

/*
 * Full pipeline for one foreign package file.
 * mode: 0 = auto, 1 = force native, 2 = force linuxulator.
 */
int conv_convert_file(const char *path, pb_format f, int mode,
                      const char *out_dir, conv_out *out);

/* Shared manifest writer (used by appimage + aur too). */
int  conv_write_manifest(const char *path, const char *name, const char *version,
                         const char *origin, const char *prefix,
                         const char *comment, const char *desc, const char *www,
                         const char *maintainer, long long flatsize,
                         const strlist *dep_names,
                         const strlist *dep_vers,   /* parallel array, may be NULL */
                         const char *raw_format_note);
/* shebang rewriting for staged scripts; returns #rewritten */
int  conv_fix_shebangs(const char *root);
/* scan staged tree for Linux ELF; returns count; also collects sonames */
int  conv_scan_elf(const char *root, strlist *linux_elf, strlist *fbsd_elf,
                   strlist *missing_sonames_out);

/* --------------------------------------------------------- linuxulator.c -- */

bool lin_available(void);            /* linuxulator present/enabled?       */
int  lin_ensure(bool interactive);   /* try kldload + linux_base; 0 ok     */
bool lin_base_installed(char **ver_out);
bool lin_sc_supported(void);         /* are we on FreeBSD at all?          */
int  lin_install_foreign(const char *path, pb_format f, pkg_meta *m,
                         const pb_opts *o, conv_out *out);

/* ------------------------------------------------------------ repoindex.c -- */

typedef struct {
        char     name[256];
        char     version[128];
        char     arch[32];
        char     url[1024];       /* download URL for the package itself */
        strlist  deps;            /* raw dep atoms of the distro         */
        bool     found;
} di_entry;

typedef struct di di;

di      *di_open(pb_format distro, const char *cache_dir);
void     di_close(di *d);
bool     di_lookup(di *d, const char *name, di_entry *e);
/* download helper used everywhere: file://, http(s)://; 0 on success */
int      fetch_url(const char *url, const char *dest_path, long max_bytes);
const char *fetcher_name(void);
/* reachability probe: HTTP status code (200) or -1; ms latency out */
int      probe_url(const char *url, long *ms_out);
/* BFS closure over distro deps; returns list of URLs to download */
int      di_resolve_closure(di *d, const char *root_name, strlist *urls_out,
                            strlist *names_out);

/* ------------------------------------------------------------ appimage.c -- */

int  ai_install(const char *path_or_dir, const pb_opts *o, conv_out *out);
pb_format ai_detect(const char *path, char *detail, size_t sz);
/* squashfs offset of a type 2/3 appimage (from ELF runtime), -1 on error */
long ai_sqfs_offset(const char *path);

/* ---------------------------------------------------------------- aur.c -- */

int  aur_install(const char *name, const pb_opts *o, conv_out *out);
bool aur_exists(const char *name);

/* -------------------------------------------------------------- setup.c -- */

int  cmd_setup(int argc, char **argv);
int  cmd_mirror(int argc, char **argv);

/* ------------------------------------------------------------- doctor.c -- */

int  cmd_doctor(int argc, char **argv);

/* --------------------------------------------------------------- misc ---- */

int  cmd_selftest(void);
int  cmd_attach(int argc, char **argv);
int  cmd_detach(int argc, char **argv);
bool shim_is_attached(const char *shim_path);
/* exec real pkg(8) with given argv (never returns on success) */
int  exec_real_pkg(char *const argv[], const char *from_shim);

/* helpers shared across modules */
char *stage_new_dir(const char *hint);      /* fresh staging dir under G_cfg */
void  stage_cleanup_all(void);
int   copy_all_entries(const char *src_dir, const char *dst_dir); /* merge trees */

#endif /* PKGBRIDGE_H */
