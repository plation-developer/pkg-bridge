/*
 * elf.c -- read-only ELF inspection: class, endianness, OS ABI, machine,
 *          PT_INTERP interpreter and DT_NEEDED/DT_SONAME names.
 *
 * Used to decide whether a foreign payload can work natively on FreeBSD
 * and to check AppImage library dependencies.
 */
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>

#include "pkgbridge.h"

typedef struct {
        const uint8_t *d;
        size_t len;
        int bits;              /* 32 / 64 */
        int le;                /* little endian */
        off_t   phoff;
        uint16_t phentsize, phnum;
        off_t   shoff;
        uint16_t shentsize, shnum;
        uint16_t type, machine;
} elfhdr;

static uint64_t rd(const uint8_t *p, int n, int le)
{
        uint64_t v = 0;
        for (int i = 0; i < n; i++) {
                if (le) v |= (uint64_t)p[i] << (8 * i);
                else    v |= (uint64_t)p[n - 1 - i] << (8 * i);
        }
        return v;
}

static bool rd_ok(const elfhdr *h, off_t off, size_t n)
{
        return off >= 0 && (size_t)off + n <= h->len && n <= 8;
}

static uint64_t rd_at(const elfhdr *h, off_t off, int n)
{
        if (!rd_ok(h, off, (size_t)n)) return 0;
        return rd(h->d + off, n, h->le);
}

void elf_info_init(elf_info *e)
{
        memset(e, 0, sizeof(*e));
        e->is_elf = false;
        sl_init(&e->needed);
}

void elf_info_free(elf_info *e)
{
        sl_free(&e->needed);
}

static int parse_header(const uint8_t *d, size_t len, elfhdr *h)
{
        if (len < 64 || d[0] != 0x7f || d[1] != 'E' || d[2] != 'L' || d[3] != 'F')
                return -1;
        memset(h, 0, sizeof(*h));
        h->d = d;
        h->len = len;
        h->bits = d[4] == 1 ? 32 : (d[4] == 2 ? 64 : 0);
        h->le = d[5] == 1;
        if (!h->bits) return -1;

        if (h->bits == 64) {
                h->type    = (uint16_t)rd_at(h, 16, 2);
                h->machine = (uint16_t)rd_at(h, 18, 2);
                h->phoff   = (off_t)rd_at(h, 32, 8);
                h->shoff   = (off_t)rd_at(h, 40, 8);
                h->phentsize = (uint16_t)rd_at(h, 54, 2);
                h->phnum     = (uint16_t)rd_at(h, 56, 2);
                h->shentsize = (uint16_t)rd_at(h, 58, 2);
                h->shnum     = (uint16_t)rd_at(h, 60, 2);
        } else {
                h->type    = (uint16_t)rd_at(h, 16, 2);
                h->machine = (uint16_t)rd_at(h, 18, 2);
                h->phoff   = (off_t)rd_at(h, 28, 4);
                h->shoff   = (off_t)rd_at(h, 32, 4);
                h->phentsize = (uint16_t)rd_at(h, 42, 2);
                h->phnum     = (uint16_t)rd_at(h, 44, 2);
                h->shentsize = (uint16_t)rd_at(h, 46, 2);
                h->shnum     = (uint16_t)rd_at(h, 48, 2);
        }
        return 0;
}

static void machine_name(uint16_t m, char *out, size_t sz)
{
        const char *n = "unknown";
        switch (m) {
        case 3:   n = "x86"; break;
        case 8:   n = "mips"; break;
        case 20:  n = "powerpc"; break;
        case 40:  n = "arm"; break;
        case 50:  n = "ia64"; break;
        case 62:  n = "x86-64"; break;
        case 183: n = "aarch64"; break;
        case 243: n = "riscv64"; break;
        default: break;
        }
        snprintf(out, sz, "%s", n);
}

/* vaddr -> file offset using PT_LOAD segments */
static off_t vaddr_to_off(const elfhdr *h, uint64_t vaddr)
{
        for (uint16_t i = 0; i < h->phnum; i++) {
                off_t ph = h->phoff + (off_t)i * h->phentsize;
                uint32_t ptype = (uint32_t)rd_at(h, ph, 4);
                if (ptype != 1 /* PT_LOAD */) continue;
                uint64_t p_offset, p_vaddr, p_filesz;
                if (h->bits == 64) {
                        p_offset = rd_at(h, ph + 8, 8);
                        p_vaddr  = rd_at(h, ph + 16, 8);
                        p_filesz = rd_at(h, ph + 32, 8);
                } else {
                        p_offset = rd_at(h, ph + 4, 4);
                        p_vaddr  = rd_at(h, ph + 8, 4);
                        p_filesz = rd_at(h, ph + 16, 4);
                }
                if (vaddr >= p_vaddr && vaddr < p_vaddr + p_filesz)
                        return (off_t)(p_offset + (vaddr - p_vaddr));
        }
        /* not covered: might be a raw file offset already */
        return (off_t)vaddr;
}

static char *read_cstr_at(const elfhdr *h, off_t off)
{
        sbuf s;
        sb_init(&s);
        if (off < 0 || (size_t)off >= h->len) return sb_steal(&s);
        for (off_t i = off; (size_t)i < h->len; i++) {
                char c = (char)h->d[i];
                if (c == '\0') break;
                sb_addch(&s, c);
        }
        sb_addch(&s, '\0');
        return sb_steal(&s);
}

int elf_scan_file(const char *path, elf_info *out)
{
        FILE *f;
        uint8_t *buf;
        size_t len, cap = 1 << 20;
        elfhdr h;
        char *s;
        off_t fsz;

        elf_info_init(out);
        /* sane cap: no real ELF is anywhere near 512 MiB; without it a
         * crafted "ELF" could exhaust memory */
        fsz = fs_file_size(path);
        if (fsz < 0 || fsz > (512LL << 20)) return -1;
        f = fopen(path, "rb");
        if (!f) return -1;
        buf = xmalloc(cap);
        len = 0;
        for (;;) {
                size_t n = fread(buf + len, 1, cap - len, f);
                len += n;
                if (len < cap) break;
                cap *= 2;
                buf = xrealloc(buf, cap);
        }
        fclose(f);

        if (parse_header(buf, len, &h) != 0) {
                free(buf);
                elf_info_free(out);
                return -1;
        }

        out->is_elf = true;
        out->bits = h.bits;
        out->little_endian = h.le;
        out->osabi = buf[7];
        machine_name(h.machine, out->machine, sizeof(out->machine));

        /* program headers: PT_INTERP + collect dynamic section location */
        off_t dyn_off = -1;
        uint64_t dyn_size = 0;
        for (uint16_t i = 0; i < h.phnum; i++) {
                off_t ph = h.phoff + (off_t)i * h.phentsize;
                uint32_t ptype = (uint32_t)rd_at(&h, ph, 4);
                if (ptype == 3 /* PT_INTERP */) {
                        uint64_t p_offset = (h.bits == 64) ? rd_at(&h, ph + 8, 8) : rd_at(&h, ph + 4, 4);
                        s = read_cstr_at(&h, (off_t)p_offset);
                        snprintf(out->interp, sizeof(out->interp), "%s", s);
                        free(s);
                } else if (ptype == 2 /* PT_DYNAMIC */) {
                        uint64_t p_offset = (h.bits == 64) ? rd_at(&h, ph + 8, 8) : rd_at(&h, ph + 4, 4);
                        uint64_t p_filesz = (h.bits == 64) ? rd_at(&h, ph + 32, 8) : rd_at(&h, ph + 16, 4);
                        dyn_off = (off_t)p_offset;
                        dyn_size = p_filesz;
                }
        }

        /* dynamic entries */
        if (dyn_off >= 0 && dyn_size) {
                uint64_t strtab = 0, strsz = 0;
                uint64_t *needed_offs = NULL;
                size_t nneeded = 0, cneeded = 0;
                uint64_t soname_off = 0;
                int entsz = (h.bits == 64) ? 16 : 8;

                for (uint64_t o = 0; o + (uint64_t)entsz <= dyn_size; o += (uint64_t)entsz) {
                        uint64_t tag, val;
                        if (h.bits == 64) {
                                tag = rd_at(&h, dyn_off + (off_t)o, 8);
                                val = rd_at(&h, dyn_off + (off_t)o + 8, 8);
                        } else {
                                tag = rd_at(&h, dyn_off + (off_t)o, 4);
                                val = rd_at(&h, dyn_off + (off_t)o + 4, 4);
                        }
                        if (tag == 0) break;
                        if (tag == 1 /* DT_NEEDED */) {
                                if (nneeded == cneeded) {
                                        cneeded = cneeded ? cneeded * 2 : 8;
                                        needed_offs = xrealloc(needed_offs, cneeded * sizeof(uint64_t));
                                }
                                needed_offs[nneeded++] = val;
                        } else if (tag == 5 /* DT_STRTAB */) {
                                strtab = val;
                        } else if (tag == 10 /* DT_STRSZ */) {
                                strsz = val;
                        } else if (tag == 14 /* DT_SONAME */) {
                                soname_off = val;
                        }
                }

                if (strtab) {
                        off_t stroff = vaddr_to_off(&h, strtab);
                        for (size_t i = 0; i < nneeded; i++) {
                                s = read_cstr_at(&h, stroff + (off_t)needed_offs[i]);
                                sl_push(&out->needed, s);
                                free(s);
                        }
                        if (soname_off && !strsz) { /* strsz unused, kept for completeness */ }
                        if (soname_off) {
                                s = read_cstr_at(&h, stroff + (off_t)soname_off);
                                snprintf(out->soname, sizeof(out->soname), "%s", s);
                                free(s);
                        }
                }
                free(needed_offs);
        }

        free(buf);
        return 0;
}

/* sonames shipped by the FreeBSD base system (subset, version-stable) */
static const char *fbsd_sonames[] = {
        "libc.so.7", "libm.so.5", "libthr.so.3", "libutil.so.9", "librt.so.1",
        "libdl.so.1", "libc++.so.1", "libz.so.6", "libgcc_s.so.5",
        "libssp.so.0", "libprocstat.so.1", "libelf.so.2", "libjail.so.1",
        "libcasper.so.1", "ld-elf.so.1", NULL
};

/* classic glibc/musl-world sonames */
static const char *linux_sonames[] = {
        "libc.so.6", "libm.so.6", "libpthread.so.0", "libdl.so.2", "libresolv.so.2",
        "librt.so.1", "libnsl.so.1", "libutil.so.1", "ld-linux.so.2",
        "ld-linux-x86-64.so.2", "ld-musl-x86_64.so.1", "ld-musl-aarch64.so.1",
        "libgcc_s.so.1", "libc.musl-x86_64.so.1", "libc.musl-aarch64.so.1",
        "libanl.so.1", "libBrokenLocale.so.1", "libcrypt.so.1", NULL
};

static bool any_needed_in(const elf_info *e, const char **set)
{
        for (const char **s = set; *s; s++)
                if (sl_contains(&e->needed, *s)) return true;
        return false;
}

bool elf_is_freebsd(const elf_info *e)
{
        if (!e->is_elf) return false;
        if (e->osabi == 9) return true;                 /* ELFOSABI_FREEBSD */
        if (strstr(e->interp, "ld-elf")) return true;
        return any_needed_in(e, fbsd_sonames);
}

bool elf_is_linux(const elf_info *e)
{
        if (!e->is_elf) return false;
        if (elf_is_freebsd(e)) return false;
        if (strstr(e->interp, "ld-linux") || strstr(e->interp, "ld-musl") ||
            strstr(e->interp, "lib/ld.so"))
                return true;
        if (any_needed_in(e, linux_sonames)) return true;
        /*
         * Unclassified ELF (no FreeBSD marks): foreign payloads must be
         * treated as Linux binaries -- the safe assumption on FreeBSD.
         */
        return true;
}
