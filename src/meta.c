/*
 * meta.c -- the common package-metadata model plus parsers for the
 *           Debian "control" file and the Arch/Alpine ".PKGINFO" file.
 */
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#include "pkgbridge.h"

const char *pb_format_name(pb_format f)
{
        switch (f) {
        case FMT_DEB:  return "deb";
        case FMT_RPM:  return "rpm";
        case FMT_APK:  return "apk";
        case FMT_ARCH: return "arch";
        case FMT_APPIMAGE_T1:
        case FMT_APPIMAGE_T2:
        case FMT_APPIMAGE_T3: return "appimage";
        case FMT_APPDIR: return "appdir";
        default: return "unknown";
        }
}

void meta_init(pkg_meta *m, pb_format f)
{
        memset(m, 0, sizeof(*m));
        m->fmt = f;
        m->size = -1;
}

void meta_free(pkg_meta *m)
{
        free(m->name); free(m->version); free(m->release);
        free(m->arch); free(m->summary); free(m->description);
        free(m->url); free(m->license); free(m->maintainer); free(m->distro);
        for (size_t i = 0; i < m->ndeps; i++) dep_atom_free(&m->deps[i]);
        free(m->deps);
        for (size_t i = 0; i < m->nprovides; i++) dep_atom_free(&m->provides[i]);
        free(m->provides);
        memset(m, 0, sizeof(*m));
}

void dep_atom_free(dep_atom *a)
{
        free(a->name); free(a->op); free(a->ver);
        memset(a, 0, sizeof(*a));
}

/*
 * Parse a dependency atom from any supported distro:
 *   Debian:  "libc6 (>= 2.14)"   "python3:any"
 *   Arch:    "openssl>=3"        "glibc"
 *   Alpine:  "so:libc.musl-x86_64.so.1"  "!busybox>=1.36"  "zlib=1.3"
 */
void parse_dep_atom(const char *raw, dep_atom *out)
{
        const char *p = raw;
        char name[512] = "";
        size_t nl = 0;

        memset(out, 0, sizeof(*out));
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '!') p++;                 /* apk pin marker: ignore */

        while (*p && *p != '(' && *p != '<' && *p != '>' && *p != '=' &&
               nl + 1 < sizeof(name)) {
                name[nl++] = *p++;
        }
        while (nl > 0 && (name[nl - 1] == ' ' || name[nl - 1] == '\t')) nl--;
        name[nl] = '\0';

        /* Debian arch qualifiers: "python3:any" */
        {
                char *colon = strchr(name, ':');
                if (colon && (strcmp(colon, ":any") == 0 || strcmp(colon, ":native") == 0))
                        *colon = '\0';
        }

        out->name = xstrdup(name);
        out->op = xstrdup("");
        out->ver = xstrdup("");

        if (*p == '(') {                     /* Debian style "(>= 1.2)" */
                char op[8] = "", ver[256] = "";
                size_t ol = 0, vl = 0;
                p++;
                while (*p == ' ') p++;
                while (*p && (*p == '<' || *p == '>' || *p == '=') && ol < sizeof(op) - 1)
                        op[ol++] = *p++;
                while (*p == ' ') p++;
                while (*p && *p != ')' && vl < sizeof(ver) - 1) ver[vl++] = *p++;
                /* trim */
                while (vl > 0 && ver[vl - 1] == ' ') ver[--vl] = '\0';
                free(out->op);
                free(out->ver);
                out->op = xstrdup(op);
                out->ver = xstrdup(ver);
        } else if (*p == '<' || *p == '>' || *p == '=') { /* Arch/Alpine style */
                char op[8] = "";
                size_t ol = 0;
                const char *v = p;
                while (*p && (*p == '<' || *p == '>' || *p == '=') && ol < sizeof(op) - 1)
                        op[ol++] = *p++;
                free(out->op);
                free(out->ver);
                out->op = xstrdup(op);
                /* strip epoch "1:" from version */
                {
                        char *c = strchr(p, ':');
                        if (c && c - p < 8) v = c + 1;
                }
                out->ver = xstrdup(v);
        }
}

void meta_add_dep_full(pkg_meta *m, const char *name, const char *op, const char *ver)
{
        m->deps = xrealloc(m->deps, (m->ndeps + 1) * sizeof(dep_atom));
        memset(&m->deps[m->ndeps], 0, sizeof(dep_atom));
        m->deps[m->ndeps].name = xstrdup(name);
        m->deps[m->ndeps].op   = xstrdup(op ? op : "");
        m->deps[m->ndeps].ver  = xstrdup(ver ? ver : "");
        m->ndeps++;
}

void meta_add_dep(pkg_meta *m, const char *raw)
{
        dep_atom a;
        if (!raw || !*raw) return;
        parse_dep_atom(raw, &a);
        if (!*a.name) { dep_atom_free(&a); return; }
        m->deps = xrealloc(m->deps, (m->ndeps + 1) * sizeof(dep_atom));
        m->deps[m->ndeps++] = a;
}

void meta_add_provide(pkg_meta *m, const char *name)
{
        m->provides = xrealloc(m->provides, (m->nprovides + 1) * sizeof(dep_atom));
        memset(&m->provides[m->nprovides], 0, sizeof(dep_atom));
        m->provides[m->nprovides].name = xstrdup(name);
        m->nprovides++;
}

char *meta_full_version(const pkg_meta *m)
{
        sbuf b;
        const char *v = (m->version && *m->version) ? m->version : "1.0.0";

        sb_init(&b);
        sb_add(&b, v);
        if (m->release && *m->release) {
                char rel[64];
                snprintf(rel, sizeof(rel), "%s", m->release);
                for (char *p = rel; *p; p++)
                        if (*p == '-' || *p == '+') *p = '_';
                /* leading r (alpine) is dropped: 1.2.3-r2 -> 1.2.3_2 */
                const char *r = rel;
                if (rel[0] == 'r' && rel[1]) r = rel + 1;
                sb_addf(&b, "_%s", r);
        }
        {
                char *s = sanitize_pkg_version(sb_cstr(&b));
                char *ret = xstrdup(s);
                free(s);
                sb_free(&b);
                if (!*ret) { free(ret); return xstrdup("1.0.0"); }
                return ret;
        }
}

/* ------------------------------------------------------------------ */

static void meta_set(char **field, const char *val)
{
        free(*field);
        *field = xstrdup(val);
}

/* Debian control file: "Field: value" with continuation lines */
int parse_deb_control(const char *text, pkg_meta *m)
{
        sbuf key, val;
        char *copy = xstrdup(text), *save = NULL, *line;
        int nf = 0;

        sb_init(&key);
        sb_init(&val);

        for (line = strtok_r(copy, "\n", &save); line;
             line = strtok_r(NULL, "\n", &save)) {
                char *s = line;

                if (!*s || *s == '\r') { /* blank line: end of paragraph; ignore rest */
                        continue;
                }
                if (isspace((unsigned char)*s)) {  /* continuation */
                        sb_addch(&val, '\n');
                        sb_add(&val, str_trim(s));
                        continue;
                }
                /* new field: flush previous */
                if (sb_len(&key) > 0) {
                        const char *k = sb_cstr(&key), *v = sb_cstr(&val);
                        if (!strcmp(k, "Package"))      { meta_set(&m->name, v); nf++; }
                        else if (!strcmp(k, "Version")) { meta_set(&m->version, v); nf++; }
                        else if (!strcmp(k, "Architecture")) meta_set(&m->arch, v);
                        else if (!strcmp(k, "Maintainer"))   meta_set(&m->maintainer, v);
                        else if (!strcmp(k, "Homepage"))     meta_set(&m->url, v);
                        else if (!strcmp(k, "Description"))  { meta_set(&m->summary, v); }
                        else if (!strcmp(k, "Depends")) {
                                char *c = xstrdup(v), *sv = NULL, *tok;
                                for (tok = c; ; c = NULL) {
                                        char *item = strtok_r(tok, ",", &sv);
                                        tok = NULL;
                                        if (!item) break;
                                        item = str_trim(item);
                                        if (*item) meta_add_dep(m, item);
                                }
                                free(c);
                        }
                }
                sb_reset(&key);
                sb_reset(&val);
                {
                        char *colon = strchr(s, ':');
                        if (!colon) continue;
                        *colon = '\0';
                        sb_add(&key, str_trim(s));
                        sb_add(&val, str_trim(colon + 1));
                }
        }
        /* flush last field */
        if (sb_len(&key) > 0) {
                const char *k = sb_cstr(&key), *v = sb_cstr(&val);
                if (!strcmp(k, "Package"))      { meta_set(&m->name, v); nf++; }
                else if (!strcmp(k, "Version")) { meta_set(&m->version, v); nf++; }
                else if (!strcmp(k, "Architecture")) meta_set(&m->arch, v);
                else if (!strcmp(k, "Maintainer"))   meta_set(&m->maintainer, v);
                else if (!strcmp(k, "Homepage"))     meta_set(&m->url, v);
                else if (!strcmp(k, "Description"))  { meta_set(&m->summary, v); }
                else if (!strcmp(k, "Depends")) {
                        char *c = xstrdup(v), *sv = NULL;
                        for (char *tok = c; ; c = NULL) {
                                char *item = strtok_r(tok, ",", &sv);
                                tok = NULL;
                                if (!item) break;
                                item = str_trim(item);
                                if (*item) meta_add_dep(m, item);
                        }
                        free(c);
                }
        }

        sb_free(&key);
        sb_free(&val);
        free(copy);

        if (!m->distro || !*m->distro) meta_set(&m->distro, "debian");
        /* deb "Version: 1.2-3" -> version 1.2, release 3 */
        if (m->version && !m->release) {
                char *dash = strrchr(m->version, '-');
                if (dash && dash != m->version) {
                        *dash = '\0';
                        meta_set(&m->release, dash + 1);
                }
        }
        /* build description from summary if none */
        if (!m->description && m->summary)
                meta_set(&m->description, m->summary);
        return (m->name && *m->name && m->version && *m->version) ? 0 : -1;
}

/* Arch .PKGINFO: "key = value"; Alpine .PKGINFO: "key = value" too */
static int parse_pkginfo_common(const char *text, pkg_meta *m, int alpine)
{
        char *copy = xstrdup(text), *save = NULL, *line;
        int nf = 0;

        for (line = strtok_r(copy, "\n", &save); line;
             line = strtok_r(NULL, "\n", &save)) {
                char *s = str_trim(line);
                char *eq, *key, *val;

                if (!*s || *s == '#') continue;
                eq = strstr(s, " = ");
                if (!eq) {
                        eq = strchr(s, '=');
                        if (!eq) continue;
                        key = str_trim(xstrndup(s, (size_t)(eq - s)));
                        val = str_trim(xstrdup(eq + 1));
                } else {
                        key = xstrndup(s, (size_t)(eq - s));
                        val = xstrdup(eq + 3);
                }
                if (!*key) { free(key); free(val); continue; }

                if (!strcmp(key, "pkgname"))       { meta_set(&m->name, val); nf++; }
                else if (!strcmp(key, "pkgver"))   {
                        /* "1.2.3-1" (arch) or "1.2.3-r2" (alpine) */
                        char *dash = strrchr(val, '-');
                        if (dash && dash != val) {
                                *dash = '\0';
                                meta_set(&m->release, dash + 1);
                        }
                        meta_set(&m->version, val);
                        nf++;
                }
                else if (!strcmp(key, "pkgdesc"))  {
                        meta_set(&m->summary, val);
                        if (!m->description) meta_set(&m->description, val);
                }
                else if (!strcmp(key, "url"))       meta_set(&m->url, val);
                else if (!strcmp(key, "arch"))      meta_set(&m->arch, val);
                else if (!strcmp(key, "license"))   meta_set(&m->license, val);
                else if (!strcmp(key, "packager") && alpine) meta_set(&m->maintainer, val);
                else if (!strcmp(key, "size"))      m->size = atoll(val);
                else if (!strcmp(key, "depend") || !strcmp(key, "makedepend") ||
                         !strcmp(key, "checkdepend")) {
                        if (!alpine || !strcmp(key, "depend"))
                                meta_add_dep(m, val);
                }
                else if (!strcmp(key, "provides"))  meta_add_provide(m, val);
                else if (!strcmp(key, "install_if")) { /* informational */ }
                free(key);
                free(val);
        }
        free(copy);
        if (!m->distro || !*m->distro)
                meta_set(&m->distro, alpine ? "alpine" : "arch");
        return (m->name && *m->name && m->version && *m->version) ? 0 : -1;
}

int parse_pkginfo(const char *text, pkg_meta *m)
{
        return parse_pkginfo_common(text, m, 0);
}

int parse_apk_pkginfo(const char *text, pkg_meta *m)
{
        return parse_pkginfo_common(text, m, 1);
}
