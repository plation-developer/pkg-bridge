# pkg-bridge

**pkg-bridge** converts Linux packages — Debian `.deb`, Fedora/RHEL `.rpm`,
Alpine `.apk`, Arch/AUR `.pkg.tar.*` and [AppImages][appimage] — into real
FreeBSD packages, and installs them through the standard pkg(8) tooling.

It "attaches" to pkg(8): after running `pkg-bridge attach` (once, as root),
the ordinary `pkg` command itself understands foreign packages:

```sh
pkg --appimage ~/Downloads/Something.AppImage
pkg install ./somepackage.deb ./other.rpm ./third.apk
```

Everything it installs is a genuine FreeBSD package: `pkg info` shows it,
`pkg delete` removes it cleanly, and dependencies are recorded in the
manifest just like any other package.

[appimage]: https://appimage.org/

## How it works

```
 .deb / .rpm / .apk / .pkg.tar.*          AppImage (type 1/2/3) or AppDir
        |                                          |
        v                                          v
  extract payload                          extract squashfs/ISO payload
  (ar + tar + cpio + gzip segments,       find AppRun, .desktop, icons,
   via libarchive + zlib)                 scan every ELF for DT_NEEDED
        |                                          |
        v                                          v
  map file paths to /usr/local            generate launcher + .desktop
  (usr/bin -> bin, multiarch flattening)  + icon, install payload under
        |                                 /usr/local/share/pkg-bridge/...
        v                                          |
  resolve dependencies (alias tables,                |
   soname tables, live pkg(8) probes)               |
        |                                           |
        v                                           v
  +----------------------- native conversion possible? ----------------+
  |                                  |                                 |
  | yes (scripts / data / no          | no (Linux ELF binaries in the   |
  |      Linux ELF, deps mappable)    |     payload, or unmappable deps)|
  v                                   v                                 |
 FreeBSD manifest (UCL/JSON)   Linuxulator fallback:                    |
 pkg create -> .pkg             - enable linux64 / linux_base           |
 pkg add -> installed           - fetch the dependency chain from the   |
                                  configured Debian/Fedora/Alpine/Arch  |
                                  mirror (repo indexes are parsed)      |
                                - stage under /compat/linux as          |
                                  linux-<name> packages                 |
                                                                        v
                                                       pkg create -> .pkg
                                                       pkg add -> installed
```

Foreign maintainer scripts (postinst and friends) are **never** executed —
by design.  Running Debian/Fedora shell hooks against a FreeBSD system
would be actively harmful.  The payload itself is what gets converted.

## Building

pkg-bridge needs only what a FreeBSD base system already provides:
libarchive and zlib (both in base) plus a C99 compiler.

```sh
make
sudo make install          # installs to /usr/local/sbin/pkg-bridge
pkg-bridge setup           # interactive first-run configuration
```

The Makefile uses only portable make syntax -- no GNU- or BSD-only
directives -- so the stock `make` works everywhere: FreeBSD and
DragonFly `make`, NetBSD `bmake`, and GNU `make` on Linux or macOS.
No `gmake` port is needed.

Building against a libarchive that lives outside the default search
paths (for example a locally extracted one)?  Pass the paths on the
command line:

```sh
make CFLAGS="-O2 -pipe -I/path/to/extract/usr/include" \
     LDFLAGS="-L/path/to/extract/usr/lib/x86_64-linux-gnu"
```

No ports required.  Optional helpers:

```sh
pkg install squashfs-tools # needed for AppImages (type 2/3)
pkg install bash           # needed for AUR builds
pkg install curl           # optional downloader (base fetch(1) also works)
```

## Usage

```
pkg-bridge [options] <command> [arguments]
pkg-bridge --appimage <file.AppImage | directory>
```

| command | description |
| --- | --- |
| `setup` | guided configuration: pick mirrors, choose fallback policy, attach to pkg(8) |
| `install <file\|name>...` | convert and install foreign files; plain names are forwarded to pkg(8) |
| `appimage <file\|dir>` | install an AppImage (or an already-extracted AppDir) as a real package |
| `--appimage <path>` | the flag form, also available as `pkg --appimage` after attach |
| `aur <name>...` | look up on the AUR, fetch the snapshot, build with bash, install |
| `convert [-o dir] <file>...` | convert without installing (produces `.pkg` files) |
| `mirror [set <k> <url>\|test]` | show / change / test the configured mirrors |
| `attach` / `detach` | install or remove the pkg(8) shim |
| `doctor [--net]` | environment diagnostics |
| `list` | list everything installed through pkg-bridge |
| `clean` | remove staging directories and download caches |
| `selftest` | internal consistency checks |
| *anything else* | forwarded verbatim to pkg(8) |

Options: `-y` assume-yes, `-n` dry-run, `-v` verbose, `--linux` force the
Linuxulator fallback, `--native` forbid it, `--name NAME` override the
resulting package name, `--keep` keep staging dirs, `--skip-checksums`
(for AUR), `--conf FILE`, `-o DIR`.

### Examples

```sh
# convert a Debian package and install it natively
pkg-bridge install ./hello-data_1.5-2_all.deb

# AppImage as a real package (with dependency checking)
pkg-bridge --appimage ~/MyApp.AppImage

# after 'pkg-bridge attach', the same works through pkg itself:
pkg install ./hello-data_1.5-2_all.deb
pkg --appimage ~/MyApp.AppImage

# build something from the AUR
pkg-bridge aur hello-aur-git

# convert without installing
pkg-bridge convert -o /tmp/out ./thing.rpm

# plain package names still work and go to the real pkg
pkg-bridge install openssl
```

## The setup wizard

`pkg-bridge setup` asks a handful of plain questions with sensible
defaults (pressing Enter everywhere is fine) and writes
`/usr/local/etc/pkg-bridge.conf`:

* the FreeBSD repository branch (quarterly/latest)
* the **Debian** mirror used to fetch Linux-compat dependencies
* the **Fedora** mirror + release (for `.rpm` chains)
* the **Alpine** mirror + branch (for `.apk` chains)
* the **Arch** mirror (AUR build dependencies)
* the fallback policy: ask / always Linuxulator / never
* whether to attach the `pkg` shim

Every mirror list has a *test all and pick the fastest* option, and a
custom-URL escape hatch.  Mirrors can be changed later with
`pkg-bridge mirror set debian https://...`.

## The `pkg` shim (attach)

pkg(8) plugins can add subcommands but cannot add global flags like
`--appimage`, so pkg-bridge uses a small shim instead:

* `pkg-bridge attach` (as root) backs up `/usr/local/sbin/pkg` to
  `/usr/local/sbin/pkg.real` and installs the pkg-bridge binary as
  `/usr/local/sbin/pkg`.
* The shim recognizes `--appimage`, `--bridge-probe`, `--bridge-detach`
  and `pkg install ./foreign-package...`; **everything else is exec'd
  straight through to the real pkg(8)** with the same arguments.
* `pkg-bridge detach` (or `pkg --bridge-detach`) restores the original.

Note that a `pkg upgrade` of the pkg port itself can overwrite the shim;
`pkg-bridge doctor` detects that, and re-running `pkg-bridge attach`
fixes it in a second.

## Conversion semantics

* **Paths**: the foreign `usr/` prefix is mapped onto `/usr/local`
  (`usr/bin/foo` -> `/usr/local/bin/foo`), Debian multiarch library dirs
  (`usr/lib/x86_64-linux-gnu/...`) are flattened into `lib/...`,
  `etc/`/`var/`/`opt/` land under `/usr/local/etc`, `/usr/local/var`,
  `/usr/local/opt`.  systemd/udev units are skipped with a warning.
* **Shebangs**: `/bin/bash` -> `/usr/local/bin/bash`, python/perl/make
  paths are rewritten when the interpreter exists; otherwise the script
  is left untouched with a warning.
* **Set[ug]id bits** are stripped from foreign files.
* **Dependencies**: glibc/musl/zlib/openssl-core and friends are
  recognized as base-system; common libraries map through curated
  Debian/RPM/Alpine/Arch -> FreeBSD tables; anything else is probed
  live against pkg(8) (`pkg query` / `pkg rquery`) with fuzzy variants
  (`libfoo4` -> `foo`).  Unmappable or Linux-only dependencies (systemd,
  alsa, ...) force the Linuxulator fallback.
* **Naming**: converted packages keep their original name; if that name
  collides with a real FreeBSD package the tool automatically converts
  as `<name>-foreign` and tells you.  Linuxulator packages are named
  `linux-<name>` with origin `pkg-bridge/linux-<distro>-<name>`.

## Linuxulator fallback

When the payload contains Linux ELF binaries (detected by reading
PT_INTERP / DT_NEEDED / ELF OS-ABI — not by file name), or when
dependencies cannot be satisfied natively, pkg-bridge offers the
fallback:

1. enables the Linuxulator (`kldload linux64`, or instructions to set
   `linux_enable="YES"`), and installs the configured base
   (`linux_base-c7` by default);
2. parses the matching distro repository index (Debian `Packages.xz`,
   Alpine `APKINDEX.tar.gz`, Arch `core.db`/`extra.db`, Fedora
   `primary.xml.gz`), resolves the full dependency chain, and downloads
   the needed packages from the configured mirror;
3. installs each dependency — dependencies first — as `linux-<name>`
   packages with prefix `/compat/linux`, then the main package itself.

Binaries needing a newer glibc than the base provides will still fail
at runtime; choosing an older distro suite (e.g. `bullseye` instead of
`bookworm`) in `pkg-bridge mirror` usually helps.

## AppImage support

`pkg-bridge --appimage <file-or-dir>`:

1. detects the AppImage type (1 = ISO9660, 2 = squashfs after the ELF
   runtime, 3 = squashfs without magic; the squashfs offset is computed
   from the runtime's ELF section/program headers and page-aligned to
   4096);
2. extracts the payload (`unsquashfs` for squashfs, bsdtar/tar for ISO);
3. **checks every ELF binary**: needed sonames are resolved against the
   bundled libraries, `/compat/linux`, and the Linux base; missing ones
   are reported before anything is installed;
4. installs the payload under
   `/usr/local/share/pkg-bridge/appimages/<name>/`, writes a launcher
   into `/usr/local/bin/<name>` (setting `APPDIR`, `LD_LIBRARY_PATH`,
   and exec'ing AppRun — via the Linuxulator loader when AppRun is a
   Linux ELF), a `.desktop` entry, and an icon;
5. packages all of that as `appimage-<name>` with `pkg create` and
   installs it with `pkg add` — so the usual `pkg delete` removes
   everything, including the launcher.

Passing a directory installs an already-extracted AppDir the same way.

## AUR support

`pkg-bridge aur <name>` queries the [AUR RPC v5 API][rpc], downloads the
source snapshot, verifies `sha256sums`, and runs the PKGBUILD with bash,
emulating the parts of makepkg(1) that matter (srcdir/pkgdir, prepare /
build / package functions, split `package_<name>` functions, CFLAGS
defaults).  A small shim directory maps `make` -> `gmake` and provides
GNU-style `install -D` so Arch-centric build scripts behave.  Build
dependencies are mapped to FreeBSD packages and installed on demand.

Straightforward PKGBUILDs build fine; ones that depend on
Arch-specific tooling may not — build those on an Arch machine and
install the resulting `.pkg.tar.zst` with `pkg-bridge install <file>`.

[rpc]: https://wiki.archlinux.org/title/Aurweb_RPC_interface

## Configuration

`/usr/local/etc/pkg-bridge.conf` (override with `--conf` or
`$PKG_BRIDGE_CONF`):

```ini
[mirrors]
freebsd = pkg+https://pkg.freebsd.org/${ABI}/quarterly
debian = https://deb.debian.org/debian
debian_suite = bookworm
fedora = https://download.fedoraproject.org/pub/fedora/linux
fedora_release = 41
alpine = https://dl-cdn.alpinelinux.org/alpine
alpine_repository = v3.21/main
arch = https://geo.mirror.pkgbuild.com
aur = https://aur.archlinux.org

[options]
prefix = /usr/local
stage_dir = /var/tmp/pkg-bridge
cache_dir = /var/cache/pkg-bridge
compat_dir = /compat/linux
fallback = ask
linux_base = linux_base-c7
```

## Testing

The test-suite exercises the entire pipeline without a FreeBSD system:
a stub pkg(8), local `file://` mirrors, real rpmbuild/AppImage fixtures
and a local AUR API server.

```sh
make test
```

## Security model

Installing foreign packages means handling untrusted input as root.
pkg-bridge treats every payload as hostile until proven otherwise:

* **Path traversal (zip-slip) is refused.**  Archive entries whose
  names escape the staging root (`../../etc/passwd`) are rejected
  with a warning, for every format (.deb, .rpm, .apk, Arch, AUR
  snapshots) and in both native and Linuxulator mode.
* **Writes never follow symlinks.**  A package that first ships a
  symlink and then a regular file at the same path cannot write
  through it to the system outside the staging tree (`O_NOFOLLOW`).
* **setuid/setgid bits are stripped** from every staged file, in every
  code path (including AppImages and AUR build output).
* **No shell, no injection.**  Downloads and helper programs are
  executed via `execvp` with explicit argument vectors; the one
  historic shell invocation (`git clone` for AUR sources) now uses
  argv form, and paths embedded into generated build scripts are
  single-quote-escaped.
* **Argument-injection guards.**  Dependency and package names that
  begin with `-` are rejected before they can reach `pkg(8)` argv.
* **Untrusted metadata is size-capped** (whole-file reads, RPM tag
  counts, ELF scans) so a crafted package cannot exhaust memory, and
  `.desktop`/icon values from AppImages are sanitized against
  desktop-file and launcher injection.
* Foreign **maintainer scripts are never executed** (postinst, rpm
  %post, apk hooks) — the payload is converted, the hooks are not.

The AUR caveat: building an AUR package runs its PKGBUILD with bash,
like makepkg(1) does on Arch.  That is inherent to the AUR; source
checksums are verified (sha256) before the build unless
`--skip-checksums` is given.

## Limitations, honestly

* Converted **Linux binaries never run natively** — the Linuxulator
  fallback exists precisely because they cannot.  Only script/data
  packages convert to true native packages.
* Maintainer scripts of foreign packages are not run (by design).
* `pkg upgrade` of the pkg port can overwrite the attached shim.
* AUR packages that need Arch-specific build tooling may fail to build.
* The Fedora `primary.xml.gz` index is large (~50-100 MB) and only the
  release repository (not updates) is consulted.

## License

BSD-2-Clause.  See [LICENSE](LICENSE).
