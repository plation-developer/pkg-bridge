/*
 * config.c -- /usr/local/etc/pkg-bridge.conf handling (INI-ish,
 *             [section] key = value, '#' comments) plus defaults.
 */
#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#include "pkgbridge.h"

pb_config G_cfg;

void cfg_defaults(pb_config *c)
{
        memset(c, 0, sizeof(*c));
        c->m_freebsd        = xstrdup("pkg+https://pkg.freebsd.org/${ABI}/quarterly");
        c->m_freebsd_branch = xstrdup("quarterly");
        c->m_debian         = xstrdup("https://deb.debian.org/debian");
        c->m_debian_suite   = xstrdup("bookworm");
        c->m_fedora         = xstrdup("https://download.fedoraproject.org/pub/fedora/linux");
        c->m_fedora_release = xstrdup("41");
        c->m_alpine         = xstrdup("https://dl-cdn.alpinelinux.org/alpine");
        c->m_alpine_repo    = xstrdup("v3.21/main");
        c->m_arch           = xstrdup("https://geo.mirror.pkgbuild.com");
        c->m_aur            = xstrdup("https://aur.archlinux.org");
        c->o_prefix         = xstrdup("/usr/local");
        c->o_stage_dir      = xstrdup("/var/tmp/pkg-bridge");
        c->o_cache_dir      = xstrdup("/var/cache/pkg-bridge");
        c->o_compat_dir     = xstrdup("/compat/linux");
        c->o_fallback       = xstrdup("ask");
        c->o_linux_base     = xstrdup("linux_base-c7");
        c->o_linux_base_origin = xstrdup("emulators/linux_base-c7");
        c->o_pkg_bin        = xstrdup("");
        c->o_shim_path      = xstrdup("/usr/local/sbin/pkg");
        c->o_pkg_real       = xstrdup("/usr/local/sbin/pkg.real");
        c->o_attached       = 0;
        c->o_run_scripts    = 0;
        c->path             = NULL;
}

void cfg_free(pb_config *c)
{
        free(c->m_freebsd); free(c->m_freebsd_branch);
        free(c->m_debian); free(c->m_debian_suite);
        free(c->m_fedora); free(c->m_fedora_release);
        free(c->m_alpine); free(c->m_alpine_repo);
        free(c->m_arch); free(c->m_aur);
        free(c->o_prefix); free(c->o_stage_dir); free(c->o_cache_dir);
        free(c->o_compat_dir); free(c->o_fallback);
        free(c->o_linux_base); free(c->o_linux_base_origin);
        free(c->o_pkg_bin); free(c->o_shim_path); free(c->o_pkg_real);
        free(c->path);
        memset(c, 0, sizeof(*c));
}

const char *cfg_path_default(void)
{
        const char *env = getenv("PKG_BRIDGE_CONF");
        if (env && *env) return env;
        return "/usr/local/etc/pkg-bridge.conf";
}

static void assign(pb_config *c, const char *sec, const char *key, char *val)
{
        char *lk = xstrdup(key);
        for (char *p = lk; *p; p++) *p = (char)tolower((unsigned char)*p);
        bool is_mirror = strcmp(sec, "mirrors") == 0;
        bool is_opt = strcmp(sec, "options") == 0;
        bool is_gen = strcmp(sec, "general") == 0;

#define SET(field) do { free(field); (field) = val; free(lk); return; } while (0)
#define SETI(field) do { (field) = atoi(val); free(val); free(lk); return; } while (0)

        if (is_mirror) {
                if (!strcmp(lk, "freebsd"))         SET(c->m_freebsd);
                if (!strcmp(lk, "freebsd_branch"))  SET(c->m_freebsd_branch);
                if (!strcmp(lk, "debian"))          SET(c->m_debian);
                if (!strcmp(lk, "debian_suite"))    SET(c->m_debian_suite);
                if (!strcmp(lk, "fedora"))          SET(c->m_fedora);
                if (!strcmp(lk, "fedora_release"))  SET(c->m_fedora_release);
                if (!strcmp(lk, "alpine"))          SET(c->m_alpine);
                if (!strcmp(lk, "alpine_repository")) SET(c->m_alpine_repo);
                if (!strcmp(lk, "arch"))            SET(c->m_arch);
                if (!strcmp(lk, "aur"))             SET(c->m_aur);
        }
        if (is_opt) {
                if (!strcmp(lk, "prefix"))            SET(c->o_prefix);
                if (!strcmp(lk, "stage_dir"))         SET(c->o_stage_dir);
                if (!strcmp(lk, "cache_dir"))         SET(c->o_cache_dir);
                if (!strcmp(lk, "compat_dir"))        SET(c->o_compat_dir);
                if (!strcmp(lk, "fallback"))          SET(c->o_fallback);
                if (!strcmp(lk, "linux_base"))        SET(c->o_linux_base);
                if (!strcmp(lk, "linux_base_origin")) SET(c->o_linux_base_origin);
                if (!strcmp(lk, "pkg_bin"))           SET(c->o_pkg_bin);
                if (!strcmp(lk, "shim_path"))         SET(c->o_shim_path);
                if (!strcmp(lk, "pkg_real"))          SET(c->o_pkg_real);
                if (!strcmp(lk, "attached"))          SETI(c->o_attached);
                if (!strcmp(lk, "run_scripts"))       SETI(c->o_run_scripts);
        }
        if (is_gen) {
                if (!strcmp(lk, "prefix"))    SET(c->o_prefix);
                if (!strcmp(lk, "stage_dir")) SET(c->o_stage_dir);
                if (!strcmp(lk, "cache_dir")) SET(c->o_cache_dir);
        }
#undef SET
#undef SETI
        free(val);
        free(lk);
}

bool cfg_load(const char *path, pb_config *c)
{
        size_t len;
        char *text = fs_read_file(path, &len);
        char sec[64] = "";

        if (!text) return false;
        c->path = xstrdup(path);

        char *save = NULL;
        for (char *line = strtok_r(text, "\n", &save); line;
             line = strtok_r(NULL, "\n", &save)) {
                char *s = str_trim(line);
                char *hash;

                if (!*s || *s == '#' || *s == ';') continue;

                if (*s == '[') {
                        char *e = strchr(s, ']');
                        if (!e) continue;
                        *e = '\0';
                        snprintf(sec, sizeof(sec), "%s", str_trim(s + 1));
                        for (char *p = sec; *p; p++) *p = (char)tolower((unsigned char)*p);
                        continue;
                }

                hash = strchr(s, '#');
                /* strip trailing comments not inside URLs (simple heuristic) */
                (void)hash;

                char *eq = strchr(s, '=');
                if (!eq) continue;
                *eq = '\0';
                char *key = str_trim(s);
                char *val = str_trim(eq + 1);
                /* strip surrounding quotes */
                size_t vl = strlen(val);
                if (vl >= 2 && ((val[0] == '"' && val[vl - 1] == '"') ||
                                (val[0] == '\'' && val[vl - 1] == '\''))) {
                        val[vl - 1] = '\0';
                        val++;
                }
                /* remove inline comment only if value not quoted and ' #' appears */
                assign(c, sec, key, xstrdup(val));
        }
        free(text);
        return true;
}

bool cfg_save(const char *path, const pb_config *c)
{
        sbuf b;

        sb_init(&b);
        sb_addf(&b, "# %s configuration -- written by %s %s\n",
                PB_PROG, PB_PROG, PB_VERSION);
        sb_add(&b, "# Edit freely; run '" PB_PROG " setup' for a guided tour.\n\n");
        sb_add(&b, "[mirrors]\n");
        sb_addf(&b, "freebsd = %s\n", c->m_freebsd);
        sb_addf(&b, "freebsd_branch = %s\n", c->m_freebsd_branch);
        sb_addf(&b, "debian = %s\n", c->m_debian);
        sb_addf(&b, "debian_suite = %s\n", c->m_debian_suite);
        sb_addf(&b, "fedora = %s\n", c->m_fedora);
        sb_addf(&b, "fedora_release = %s\n", c->m_fedora_release);
        sb_addf(&b, "alpine = %s\n", c->m_alpine);
        sb_addf(&b, "alpine_repository = %s\n", c->m_alpine_repo);
        sb_addf(&b, "arch = %s\n", c->m_arch);
        sb_addf(&b, "aur = %s\n", c->m_aur);
        sb_add(&b, "\n[options]\n");
        sb_addf(&b, "prefix = %s\n", c->o_prefix);
        sb_addf(&b, "stage_dir = %s\n", c->o_stage_dir);
        sb_addf(&b, "cache_dir = %s\n", c->o_cache_dir);
        sb_addf(&b, "compat_dir = %s\n", c->o_compat_dir);
        sb_addf(&b, "fallback = %s\n", c->o_fallback);
        sb_addf(&b, "linux_base = %s\n", c->o_linux_base);
        sb_addf(&b, "linux_base_origin = %s\n", c->o_linux_base_origin);
        if (c->o_pkg_bin && *c->o_pkg_bin)
                sb_addf(&b, "pkg_bin = %s\n", c->o_pkg_bin);
        sb_addf(&b, "shim_path = %s\n", c->o_shim_path);
        sb_addf(&b, "pkg_real = %s\n", c->o_pkg_real);
        sb_addf(&b, "attached = %d\n", c->o_attached);
        sb_addf(&b, "run_scripts = %d\n", c->o_run_scripts);

        bool ok = fs_write_file(path, sb_cstr(&b), sb_len(&b), 0644) == 0;
        sb_free(&b);
        return ok;
}
