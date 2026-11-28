/*
 * util.c -- allocation helpers, string builder, lists, filesystem,
 *           process execution and logging for pkg-bridge.
 */
#include <errno.h>
#include <fcntl.h>
#include <ctype.h>
#include <dirent.h>
#include <libgen.h>
#include <limits.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "pkgbridge.h"

pb_opts G_opts;

/* ---------------------------------------------------------------- alloc -- */

static void oom(void)
{
        fprintf(stderr, PB_TAG " fatal: out of memory\n");
        exit(PB_EXIT_FAIL);
}

void *xmalloc(size_t n)
{
        void *p = malloc(n ? n : 1);
        if (!p) oom();
        return p;
}

void *xrealloc(void *p, size_t n)
{
        void *q = realloc(p, n ? n : 1);
        if (!q) oom();
        return q;
}

char *xstrdup(const char *s)
{
        char *d;
        if (!s) return NULL;
        d = strdup(s);
        if (!d) oom();
        return d;
}

char *xstrndup(const char *s, size_t n)
{
        char *d = xmalloc(n + 1);
        memcpy(d, s, n);
        d[n] = '\0';
        return d;
}

char *xasprintf(const char *fmt, ...)
{
        va_list ap;
        char *p;
        int n;

        va_start(ap, fmt);
        n = vsnprintf(NULL, 0, fmt, ap);
        va_end(ap);
        if (n < 0) oom();
        p = xmalloc((size_t)n + 1);
        va_start(ap, fmt);
        vsnprintf(p, (size_t)n + 1, fmt, ap);
        va_end(ap);
        return p;
}

/* ----------------------------------------------------------------- sbuf -- */

void sb_init(sbuf *b)
{
        b->cap = 128;
        b->buf = xmalloc(b->cap);
        b->buf[0] = '\0';
        b->len = 0;
}

void sb_free(sbuf *b)
{
        free(b->buf);
        b->buf = NULL;
        b->len = b->cap = 0;
}

void sb_reset(sbuf *b)
{
        b->len = 0;
        if (b->buf) b->buf[0] = '\0';
}

static void sb_grow(sbuf *b, size_t need)
{
        if (b->len + need + 1 <= b->cap) return;
        while (b->cap < b->len + need + 1) b->cap *= 2;
        b->buf = xrealloc(b->buf, b->cap);
}

void sb_addn(sbuf *b, const char *s, size_t n)
{
        if (!s || !n) { if (b->buf) b->buf[b->len] = '\0'; return; }
        sb_grow(b, n);
        memcpy(b->buf + b->len, s, n);
        b->len += n;
        b->buf[b->len] = '\0';
}

void sb_add(sbuf *b, const char *s) { sb_addn(b, s, strlen(s)); }

void sb_addch(sbuf *b, char c) { sb_addn(b, &c, 1); }

void sb_addf(sbuf *b, const char *fmt, ...)
{
        va_list ap, ap2;
        int n;
        char *tmp;

        va_start(ap, fmt);
        va_copy(ap2, ap);
        n = vsnprintf(NULL, 0, fmt, ap2);
        va_end(ap2);
        if (n < 0) { va_end(ap); return; }
        tmp = xmalloc((size_t)n + 1);
        vsnprintf(tmp, (size_t)n + 1, fmt, ap);
        va_end(ap);
        sb_add(b, tmp);
        free(tmp);
}

void sb_addv(sbuf *b, const char *fmt, va_list ap)
{
        va_list ap2;
        int n;
        char *tmp;

        va_copy(ap2, ap);
        n = vsnprintf(NULL, 0, fmt, ap2);
        va_end(ap2);
        if (n < 0) return;
        tmp = xmalloc((size_t)n + 1);
        vsnprintf(tmp, (size_t)n + 1, fmt, ap);
        sb_add(b, tmp);
        free(tmp);
}

const char *sb_cstr(const sbuf *b) { return b->buf ? b->buf : ""; }
size_t sb_len(const sbuf *b) { return b->len; }

char *sb_steal(sbuf *b)
{
        char *p = b->buf;
        b->buf = NULL;
        b->len = b->cap = 0;
        return p;
}

/* -------------------------------------------------------------- strlist -- */

void sl_init(strlist *l) { l->items = NULL; l->n = l->cap = 0; }

void sl_free(strlist *l)
{
        size_t i;
        for (i = 0; i < l->n; i++) free(l->items[i]);
        free(l->items);
        l->items = NULL;
        l->n = l->cap = 0;
}

void sl_push(strlist *l, const char *s)
{
        if (l->n == l->cap) {
                l->cap = l->cap ? l->cap * 2 : 8;
                l->items = xrealloc(l->items, l->cap * sizeof(char *));
        }
        l->items[l->n++] = xstrdup(s);
}

void sl_pushf(strlist *l, const char *fmt, ...)
{
        va_list ap, ap2;
        int n;
        char *tmp;

        va_start(ap, fmt);
        va_copy(ap2, ap);
        n = vsnprintf(NULL, 0, fmt, ap2);
        va_end(ap2);
        if (n < 0) { va_end(ap); return; }
        tmp = xmalloc((size_t)n + 1);
        vsnprintf(tmp, (size_t)n + 1, fmt, ap);
        va_end(ap);
        sl_push(l, tmp);
        free(tmp);
}

bool sl_contains(const strlist *l, const char *s)
{
        size_t i;
        for (i = 0; i < l->n; i++)
                if (strcmp(l->items[i], s) == 0) return true;
        return false;
}

static int cmp_str(const void *a, const void *b)
{
        return strcmp(*(char *const *)a, *(char *const *)b);
}

void sl_sort(strlist *l)
{
        if (l->n > 1) qsort(l->items, l->n, sizeof(char *), cmp_str);
}

void sl_uniq(strlist *l)
{
        size_t i, j = 0;
        sl_sort(l);
        for (i = 0; i < l->n; i++) {
                if (j > 0 && strcmp(l->items[j - 1], l->items[i]) == 0) {
                        free(l->items[i]);
                        continue;
                }
                l->items[j++] = l->items[i];
        }
        l->n = j;
}

void sl_clear(strlist *l)
{
        size_t i;
        for (i = 0; i < l->n; i++) free(l->items[i]);
        l->n = 0;
}

/* --------------------------------------------------------------- string -- */

bool str_starts_with(const char *s, const char *pre)
{
        size_t n = strlen(pre);
        return strncmp(s, pre, n) == 0;
}

bool str_ends_with(const char *s, const char *suf)
{
        size_t ls = strlen(s), lf = strlen(suf);
        return ls >= lf && strcmp(s + ls - lf, suf) == 0;
}

bool str_ieq(const char *a, const char *b)
{
        while (*a && *b) {
                if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return false;
                a++; b++;
        }
        return *a == *b;
}

char *str_trim(char *s)
{
        char *end;
        while (*s && isspace((unsigned char)*s)) s++;
        if (!*s) return s;
        end = s + strlen(s) - 1;
        while (end > s && isspace((unsigned char)*end)) *end-- = '\0';
        return s;
}

void str_split_ws(const char *s, strlist *out)
{
        char *copy = xstrdup(s), *saveptr = NULL, *tok;
        for (tok = copy; ; copy = NULL) {
                char *p = strtok_r(copy, " \t\r\n", &saveptr);
                if (!p) break;
                sl_push(out, p);
        }
        free(copy);
        (void)tok;
}

char *path_join(const char *a, const char *b)
{
        if (!a || !*a) return xstrdup(b);
        if (!b || !*b) return xstrdup(a);
        if (b[0] == '/') return xstrdup(b);
        return xasprintf("%s/%s", a, b);
}

const char *path_basename(const char *p)
{
        const char *s = strrchr(p, '/');
        return s ? s + 1 : p;
}

char *normalize_rel_path(const char *p)
{
        while (*p == '/' ) p++;
        while (p[0] == '.' && p[1] == '/') p += 2;
        if (!strcmp(p, ".") || !*p) return xstrdup("");
        return xstrdup(p);
}

/*
 * A path is safe to join under a staging root when it is relative and
 * none of its components is "..".  This is the zip-slip guard: archive
 * entry names (and remap outputs) must pass it before any file is
 * created, linked or removed below the staging root.
 */
bool path_is_safe_rel(const char *p)
{
        const char *s = p;

        if (!p || !*p) return false;
        if (*p == '/') return false;                 /* absolute        */
        while (*s) {
                const char *e = s;
                while (*e && *e != '/') e++;          /* one component   */
                size_t cl = (size_t)(e - s);
                if (cl == 0) return false;            /* "//" empty part */
                if (cl == 2 && s[0] == '.' && s[1] == '.')
                        return false;                 /* ".." escape     */
                if (!*e) break;
                s = e + 1;
        }
        /* trailing component must not be ".." either (checked by loop end) */
        return true;
}

char *sanitize_pkg_name(const char *s)
{
        char *out = xstrdup(s);
        unsigned char *p = (unsigned char *)out;
        for (; *p; p++) {
                if (islower(*p) || isdigit(*p) ||
                    *p == '-' || *p == '+' || *p == '.' || *p == '_')
                        continue;
                if (isupper(*p))
                        *p = (unsigned char)tolower(*p);
                else
                        *p = '-';
        }
        /* strip leading dashes */
        {
                char *q = out;
                while (*q == '-') q++;
                if (q != out) memmove(out, q, strlen(q) + 1);
        }
        return out;
}

char *sanitize_pkg_version(const char *s)
{
        /*
         * pkg versions: letters, digits, and . _ + , -  (no leading '-').
         * Foreign distro revisions map to '_' which ports also use for PORTEPOCH.
         */
        char *out = xstrdup(s);
        unsigned char *p = (unsigned char *)out;
        for (; *p; p++) {
                if (isalnum(*p) || *p == '.' || *p == '_' || *p == '+' || *p == ',')
                        continue;
                *p = '_';
        }
        while (*out == '_' || *out == '-' || *out == '.') memmove(out, out + 1, strlen(out));
        return out;
}

void json_escape(sbuf *out, const char *s)
{
        sb_addch(out, '"');
        for (; s && *s; s++) {
                unsigned char c = (unsigned char)*s;
                switch (c) {
                case '"':  sb_add(out, "\\\""); break;
                case '\\': sb_add(out, "\\\\"); break;
                case '\b': sb_add(out, "\\b"); break;
                case '\f': sb_add(out, "\\f"); break;
                case '\n': sb_add(out, "\\n"); break;
                case '\r': sb_add(out, "\\r"); break;
                case '\t': sb_add(out, "\\t"); break;
                default:
                        if (c < 0x20) sb_addf(out, "\\u%04x", c);
                        else sb_addch(out, (char)c);
                }
        }
        sb_addch(out, '"');
}

char *human_size(off_t bytes)
{
        static char buf[48];
        double b = (double)bytes;
        if (bytes < 1024) snprintf(buf, sizeof(buf), "%lldB", (long long)bytes);
        else if (bytes < 1024 * 1024) snprintf(buf, sizeof(buf), "%.1fK", b / 1024);
        else if (bytes < 1024LL * 1024 * 1024) snprintf(buf, sizeof(buf), "%.1fM", b / (1024 * 1024));
        else snprintf(buf, sizeof(buf), "%.1fG", b / (1024.0 * 1024 * 1024));
        return buf;
}

int hex_from_byte(char hi, char lo)
{
        int v = 0, d;
        d = isdigit((unsigned char)hi) ? hi - '0' : (tolower(hi) - 'a' + 10);
        if (d < 0 || d > 15) return -1;
        v = d << 4;
        d = isdigit((unsigned char)lo) ? lo - '0' : (tolower(lo) - 'a' + 10);
        if (d < 0 || d > 15) return -1;
        return v | d;
}

/* ----------------------------------------------------------- filesystem -- */

bool fs_exists(const char *p) { return access(p, F_OK) == 0; }
bool fs_is_dir(const char *p) { struct stat st; return stat(p, &st) == 0 && S_ISDIR(st.st_mode); }
bool fs_is_file(const char *p) { struct stat st; return stat(p, &st) == 0 && S_ISREG(st.st_mode); }

bool fs_is_exec(const char *p)
{
        struct stat st;
        return stat(p, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & S_IXUSR);
}

int fs_mkdir_p(const char *path, mode_t mode)
{
        char *copy = xstrdup(path);
        char *p;
        int rc = 0;

        for (p = copy + 1; *p; p++) {
                if (*p == '/') {
                        *p = '\0';
                        if (mkdir(copy, mode) != 0 && errno != EEXIST) { rc = -1; goto out; }
                        *p = '/';
                }
        }
        if (mkdir(copy, mode) != 0 && errno != EEXIST) rc = -1;
out:
        free(copy);
        return rc;
}

static int rm_rf_cb(const char *path)
{
        struct stat st;
        if (lstat(path, &st) != 0) return 0;
        if (S_ISDIR(st.st_mode)) {
                DIR *d = opendir(path);
                struct dirent *de;
                if (d) {
                        while ((de = readdir(d))) {
                                char *child;
                                if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
                                child = path_join(path, de->d_name);
                                rm_rf_cb(child);
                                free(child);
                        }
                        closedir(d);
                }
                if (rmdir(path) != 0 && errno != ENOENT) return -1;
        } else {
                if (unlink(path) != 0 && errno != ENOENT) return -1;
        }
        return 0;
}

int fs_rm_rf(const char *path)
{
        if (!path || !*path) return -1;
        return rm_rf_cb(path);
}

int fs_cp_file(const char *src, const char *dst, mode_t mode)
{
        int in, out;
        char buf[65536];
        ssize_t n;
        struct stat st;

        in = open(src, O_RDONLY);
        if (in < 0) return -1;
        if (mode == (mode_t)-1) {
                if (fstat(in, &st) == 0) mode = st.st_mode & 07777;
                else mode = 0644;
        }
        /* never propagate setuid/setgid bits: payloads are untrusted */
        mode &= ~(mode_t)(S_ISUID | S_ISGID);
        /* O_NOFOLLOW: refuse to write through a pre-planted symlink */
        out = open(dst, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, mode);
        if (out < 0) { close(in); return -1; }
        while ((n = read(in, buf, sizeof(buf))) > 0) {
                ssize_t off = 0;
                while (off < n) {
                        ssize_t w = write(out, buf + off, (size_t)(n - off));
                        if (w < 0) { close(in); close(out); return -1; }
                        off += w;
                }
        }
        close(in);
        if (fchmod(out, mode) != 0) { /* not fatal */ }
        close(out);
        return (n == 0) ? 0 : -1;
}

static int mkdir_parent_of(const char *path)
{
        char *copy = xstrdup(path);
        char *slash = strrchr(copy, '/');
        int rc = 0;
        if (!slash || slash == copy) { free(copy); return 0; }
        *slash = '\0';
        if (!fs_is_dir(copy)) rc = fs_mkdir_p(copy, 0755);
        free(copy);
        return rc;
}

static int cp_tree_cb(const char *src, const char *dst)
{
        struct stat st;
        if (lstat(src, &st) != 0) return -1;

        if (S_ISDIR(st.st_mode)) {
                DIR *d;
                struct dirent *de;
                if (fs_mkdir_p(dst, st.st_mode & 07777) != 0) return -1;
                d = opendir(src);
                if (!d) return -1;
                while ((de = readdir(d))) {
                        int rc;
                        char *s2, *d2;
                        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
                        s2 = path_join(src, de->d_name);
                        d2 = path_join(dst, de->d_name);
                        rc = cp_tree_cb(s2, d2);
                        free(s2); free(d2);
                        if (rc != 0) { closedir(d); return -1; }
                }
                closedir(d);
                return 0;
        }
        if (S_ISLNK(st.st_mode)) {
                char target[4096];
                ssize_t n = readlink(src, target, sizeof(target) - 1);
                if (n < 0) return -1;
                target[n] = '\0';
                fs_rm_rf(dst);
                if (symlink(target, dst) != 0) return -1;
                return 0;
        }
        if (S_ISREG(st.st_mode)) {
                if (mkdir_parent_of(dst) != 0) return -1;
                return fs_cp_file(src, dst, st.st_mode & 07777);
        }
        /* devices, sockets, fifos: skipped */
        return 0;
}

int fs_cp_tree(const char *src, const char *dst)
{
        return cp_tree_cb(src, dst);
}

/* copy regular files / dirs from src_dir into dst_dir, merging (dst exists) */
int copy_all_entries(const char *src_dir, const char *dst_dir)
{
        DIR *d = opendir(src_dir);
        struct dirent *de;
        int rc = 0;
        if (!d) return -1;
        fs_mkdir_p(dst_dir, 0755);
        while ((de = readdir(d))) {
                char *s, *t;
                if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
                s = path_join(src_dir, de->d_name);
                t = path_join(dst_dir, de->d_name);
                if (cp_tree_cb(s, t) != 0) rc = -1;
                free(s); free(t);
        }
        closedir(d);
        return rc;
}

int fs_write_file(const char *path, const void *data, size_t len, mode_t mode)
{
        FILE *f = fs_fopen_write_nofollow(path);
        if (!f) return -1;
        if (len && fwrite(data, 1, len, f) != len) { fclose(f); return -1; }
        if (fclose(f) != 0) return -1;
        if (chmod(path, mode) != 0) { /* not fatal */ }
        return 0;
}

FILE *fs_fopen_write_nofollow(const char *path)
{
        int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW, 0644);
        if (fd < 0) return NULL;
        return fdopen(fd, "wb");
}

char *fs_read_file(const char *path, size_t *len_out)
{
        FILE *f = fopen(path, "rb");
        sbuf b;
        char buf[65536];
        size_t n;

        if (!f) return NULL;
        sb_init(&b);
        while ((n = fread(buf, 1, sizeof(buf), f)) > 0)
                sb_addn(&b, buf, n);
        if (ferror(f)) { fclose(f); sb_free(&b); return NULL; }
        fclose(f);
        sb_addch(&b, '\0'); /* ensure NUL for text use */
        if (len_out) *len_out = b.len ? b.len - 1 : 0;   /* data without NUL */
        return sb_steal(&b);
}

char *fs_read_file_cap(const char *path, size_t max, size_t *len_out)
{
        off_t sz = fs_file_size(path);
        if (sz < 0 || (size_t)sz > max) return NULL;
        return fs_read_file(path, len_out);
}

off_t fs_file_size(const char *path)
{
        struct stat st;
        return stat(path, &st) == 0 ? st.st_size : -1;
}

int fs_symlink(const char *target, const char *linkpath)
{
        fs_rm_rf(linkpath);
        return symlink(target, linkpath);
}

int fs_copy_mode(const char *src, const char *dst)
{
        struct stat st;
        if (stat(src, &st) != 0) return -1;
        return chmod(dst, st.st_mode & 07777);
}

bool fs_dir_empty(const char *path)
{
        DIR *d = opendir(path);
        struct dirent *de;
        bool empty = true;
        if (!d) return true;
        while ((de = readdir(d))) {
                if (strcmp(de->d_name, ".") && strcmp(de->d_name, "..")) { empty = false; break; }
        }
        closedir(d);
        return empty;
}

/* -------------------------------------------------------------- process -- */

int run_argv(char *const argv[], sbuf *capture_out)
{
        pid_t pid;
        int status;
        int pipefd[2] = { -1, -1 };
        bool capture = capture_out != NULL;

        if (G_opts.dry_run && capture) { sb_add(capture_out, ""); return 0; }

        if (capture && pipe(pipefd) != 0) capture = false;

        pb_debug("exec:");
        for (char *const *a = argv; a && *a; a++) pb_debug(" %s", *a);

        pid = fork();
        if (pid < 0) { if (capture) { close(pipefd[0]); close(pipefd[1]); } return -1; }

        if (pid == 0) {
                if (capture) {
                        dup2(pipefd[1], STDOUT_FILENO);
                        close(pipefd[0]); close(pipefd[1]);
                }
                /* children keep stderr */
                execvp(argv[0], argv);
                /* exec failed */
                if (capture) _exit(127);
                fprintf(stderr, PB_TAG " cannot execute %s: %s\n", argv[0], strerror(errno));
                _exit(127);
        }

        if (capture) close(pipefd[1]);

        if (capture) {
                char buf[65536];
                ssize_t n;
                while ((n = read(pipefd[0], buf, sizeof(buf))) > 0)
                        sb_addn(capture_out, buf, (size_t)n);
                close(pipefd[0]);
        }

        while (waitpid(pid, &status, 0) < 0) {
                if (errno != EINTR) return -1;
        }
        if (WIFEXITED(status)) return WEXITSTATUS(status);
        if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
        return -1;
}

int run_sh(const char *cmd, sbuf *capture_out)
{
        char *argv[4];
        argv[0] = (char *)"/bin/sh";
        argv[1] = (char *)"-c";
        argv[2] = (char *)cmd;
        argv[3] = NULL;
        return run_argv(argv, capture_out);
}

char *which_bin(const char *name)
{
        static const char *dirs[] = {
                "/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin",
                "/sbin", "/bin", NULL
        };
        const char *env = getenv("PATH");
        char *copy, *saveptr = NULL, *result = NULL;

        for (const char **d = dirs; *d; d++) {
                char *p = xasprintf("%s/%s", *d, name);
                if (fs_is_exec(p)) return p;
                free(p);
        }
        if (!env) return NULL;
        copy = xstrdup(env);
        for (char *part = copy; ; part = NULL) {
                char *piece = strtok_r(part, ":", &saveptr);
                char *p;
                if (!piece) break;
                p = xasprintf("%s/%s", piece, name);
                if (fs_is_exec(p) && !result) result = p;
                else free(p);
                if (result) break;
        }
        free(copy);
        return result;
}

bool am_root(void) { return geteuid() == 0; }
bool have_cmd(const char *name)
{
        char *p = which_bin(name);
        bool have = p != NULL;
        free(p);
        return have;
}

long now_ms(void)
{
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        return (long)(ts.tv_sec * 1000 + ts.tv_nsec / 1000000);
}

/* --------------------------------------------------------------- logging -- */

static const char *level_tag(int level)
{
        switch (level) {
        case PB_L_DEBUG: return "debug";
        case PB_L_INFO:  return "";
        case PB_L_WARN:  return "Warning:";
        case PB_L_ERROR: return "Error:";
        }
        return "";
}

void pb_logv(int level, const char *fmt, va_list ap)
{
        va_list ap2;
        FILE *f = level >= PB_L_WARN ? stderr : stdout;

        if (level == PB_L_DEBUG && G_opts.verbose < 1) return;

        va_copy(ap2, ap);
        if (level == PB_L_INFO) {
                vfprintf(f, fmt, ap2);
        } else {
                fprintf(f, PB_TAG " %s ", level_tag(level));
                vfprintf(f, fmt, ap2);
        }
        fputc('\n', f);
        fflush(f);
        va_end(ap2);
}

void pb_log(int level, const char *fmt, ...)
{
        va_list ap;
        va_start(ap, fmt);
        pb_logv(level, fmt, ap);
        va_end(ap);
}

bool ask_yesno(const char *q, bool defval)
{
        char buf[64];
        char *line;
        int tries;

        if (G_opts.yes) return true;
        if (!isatty(0)) return defval;

        for (tries = 0; tries < 3; tries++) {
                printf("%s [%s] ", q, defval ? "Y/n" : "y/N");
                fflush(stdout);
                if (!fgets(buf, sizeof(buf), stdin)) return defval;
                line = str_trim(buf);
                if (!*line) return defval;
                if (*line == 'y' || *line == 'Y') return true;
                if (*line == 'n' || *line == 'N') return false;
                printf("Please answer y or n.\n");
        }
        return defval;
}

void print_line(char c, int n)
{
        for (int i = 0; i < n; i++) putchar(c);
        putchar('\n');
}

/* -------------------------------------------------------------- staging -- */

static strlist g_stage_dirs;

char *stage_new_dir(const char *hint)
{
        char base[PATH_MAX];
        const char *root = G_opts.stage_base && *G_opts.stage_base ?
                G_opts.stage_base : G_cfg.o_stage_dir;
        char *san = sanitize_pkg_name(hint ? hint : "job");
        char *dir;

        snprintf(base, sizeof(base), "%s/%ld-%s", root, (long)getpid(), san);
        free(san);
        dir = xstrdup(base);
        int i = 0;
        while (fs_exists(dir)) {
                free(dir);
                dir = xasprintf("%s.%d", base, ++i);
        }
        /* 0700: staging may run as root with untrusted payloads; keep
         * other local users out of the staged tree */
        if (fs_mkdir_p(dir, 0700) != 0) {
                pb_err("cannot create staging dir %s: %s", dir, strerror(errno));
                free(dir);
                return NULL;
        }
        chmod(dir, 0700);
        sl_push(&g_stage_dirs, dir);
        return dir;
}

void stage_cleanup_all(void)
{
        if (G_opts.keep) {
                if (g_stage_dirs.n)
                        pb_info("staging kept under %s (--keep)", G_cfg.o_stage_dir);
                return;
        }
        SL_FOREACH(&g_stage_dirs, i) {
                pb_debug("removing staging dir %s", g_stage_dirs.items[i]);
                fs_rm_rf(g_stage_dirs.items[i]);
        }
        sl_free(&g_stage_dirs);
}
