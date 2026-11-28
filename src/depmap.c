/*
 * depmap.c -- translate foreign dependency names (Debian / Fedora / Alpine /
 *             Arch / sonames / pkg-config names) into FreeBSD package names.
 *
 * Resolution order:
 *   1. skip rules   (glibc, libc, base-system stuff, virtual deps)
 *   2. exact tables (curated alias lists below)
 *   3. soname table (rpm auto-deps like "libssl.so.3()(64bit)")
 *   4. live probe   (pkg query / pkg rquery: is there a port with this name?)
 *   5. fuzzy probe  (libfoo / foo, -dev/-devel swaps)
 */
#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#include "pkgbridge.h"

/* ---------------------------------------------------------------- tables -- */

/* exact alias -> FreeBSD package name; "." = skip (base system) */
typedef struct { const char *from, *to; } alias_entry;
static const alias_entry alias_map[] = {
        /* --- essential / base-system equivalents --- */
        { "libc6", "." }, { "libc-bin", "." }, { "glibc", "." }, { "libc", "." },
        { "musl", "." }, { "ldconfig", "." },
        { "libgcc-s1", "." }, { "libgcc1", "." }, { "gcc-libs", "." },
        { "libgcc", "." }, { "lib32-glibc", "." },
        { "libstdc++6", "." }, { "libstdc++", "." },
        { "gcc-12-base", "." }, { "gcc-13-base", "." }, { "gcc-14-base", "." },
        { "base-files", "." }, { "coreutils", "coreutils" },
        { "debianutils", "." }, { "dpkg", "." }, { "debconf", "." },
        { "install-info", "." }, { "tzdata", "." },
        { "tar", "." }, { "gzip", "." }, { "bzip2", "bzip2" },
        { "xz-utils", "." }, { "xz", "." }, { "zstd", "." },
        { "zlib", "." }, { "zlib1g", "." }, { "zlib1g-dev", "." },
        { "util-linux", "." }, { "util-linux-libs", "." },
        { "libattr1", "LINUXONLY" }, { "libacl1", "LINUXONLY" },
        { "libcap2", "LINUXONLY" }, { "libcap", "LINUXONLY" },
        { "libselinux1", "LINUXONLY" }, { "libselinux", "LINUXONLY" },
        { "libsepol2", "LINUXONLY" }, { "libaudit1", "LINUXONLY" },
        { "libbsd0", "." },  /* FreeBSD provides BSD symbols natively */
        { "libeconf0", "LINUXONLY" },
        { "setup", "." }, { "filesystem", "." }, { "chkconfig", "." },
        { "initscripts", "LINUXONLY" },
        { "systemd", "LINUXONLY" }, { "systemd-libs", "LINUXONLY" },
        { "systemd-sysv", "LINUXONLY" }, { "udev", "LINUXONLY" },
        { "libsystemd0", "LINUXONLY" }, { "libudev1", "LINUXONLY" },
        { "dbus-user-session", "dbus" },

        /* --- crypto / TLS --- */
        { "libssl3", "." }, { "libssl1.1", "." }, { "libssl1.0.0", "." },
        { "libcrypto3", "." }, { "libcrypto1.1", "." },
        { "openssl-libs", "." }, { "libgcrypt20", "libgcrypt" },
        { "libgcrypt", "libgcrypt" }, { "libgpg-error0", "libgpg-error" },
        { "libgpg-error", "libgpg-error" }, { "libsodium23", "libsodium" },
        { "libsodium", "libsodium" }, { "libnettle8", "nettle" },
        { "nettle", "nettle" }, { "libhogweed6", "nettle" },
        { "libgnutls30", "gnutls" }, { "gnutls", "gnutls" },
        { "libgnutls", "gnutls" }, { "ca-certificates", "ca_root_nss" },
        { "ca-certificates-mozilla", "ca_root_nss" },
        { "libcom-err2", "." }, { "libk5crypto3", "krb5" },
        { "libkrb5-3", "krb5" }, { "libkrb5support0", "krb5" },
        { "libgssapi-krb5-2", "krb5" }, { "krb5-locales", "krb5" },
        { "krb5-libs", "krb5" }, { "krb5", "krb5" },
        { "libkeyutils1", "LINUXONLY" },
        { "nss", "nss" }, { "nspr", "nspr" }, { "p11-kit", "p11-kit" },

        /* --- compression / data formats --- */
        { "libbz2-1.0", "bzip2" }, { "libbz2", "bzip2" },
        { "liblzma5", "." }, { "liblzma", "." },
        { "libzstd1", "." }, { "zstd-libs", "." },
        { "brotli", "brotli" }, { "libbrotli1", "brotli" },
        { "libarchive13", "libarchive" }, { "libarchive", "libarchive" },
        { "libzip", "libzip" },

        /* --- text / parsing --- */
        { "libxml2", "libxml2" }, { "libexpat1", "expat" }, { "expat", "expat" },
        { "libpcre2-8-0", "pcre2" }, { "pcre2", "pcre2" },
        { "libpcre3", "pcre" }, { "pcre", "pcre" },
        { "libffi8", "libffi" }, { "libffi", "libffi" },
        { "libunistring2", "libunistring" }, { "libunistring", "libunistring" },
        { "libicu72", "icu" }, { "libicu74", "icu" }, { "icu", "icu" },
        { "json-c", "json-c" }, { "libjson-c5", "json-c" },
        { "jansson", "jansson" }, { "libjansson4", "jansson" },
        { "libyaml-0-2", "libyaml" }, { "libyaml", "libyaml" },
        { "yaml-cpp", "yaml-cpp" },

        /* --- terminals / readline --- */
        { "libncurses6", "ncurses" }, { "libncursesw6", "ncurses" },
        { "libncurses5", "ncurses" }, { "ncurses", "ncurses" },
        { "libncursesw5", "ncurses" }, { "libtinfo6", "ncurses" },
        { "libtinfo", "ncurses" },
        { "libreadline8", "readline" }, { "readline", "readline" },

        /* --- databases --- */
        { "libsqlite3-0", "sqlite3" }, { "sqlite3", "sqlite3" },
        { "sqlite", "sqlite3" }, { "sqlite-libs", "sqlite3" },
        { "libdb5.3", "db5" }, { "liblmdb0", "lmdb" },
        { "libpq5", "postgresql-client" }, { "libmysqlclient21", "mysql80-client" },

        /* --- networking --- */
        { "libcurl4", "curl" }, { "libcurl4t64", "curl" }, { "curl", "curl" },
        { "libcurl", "curl" }, { "wget", "wget" },
        { "libnghttp2-14", "libnghttp2" }, { "libnghttp2", "libnghttp2" },
        { "libidn2-0", "libidn2" }, { "libidn2", "libidn2" },
        { "libssh2-1", "libssh2" }, { "libssh2", "libssh2" },
        { "libssh", "libssh" },
        { "libldap-2.5-0", "openldap26-client" }, { "libldap-2.4-2", "openldap26-client" },
        { "libldap-common", "openldap26-client" },
        { "libsasl2-2", "cyrus-sasl2" }, { "cyrus-sasl", "cyrus-sasl2" },
        { "libldap", "openldap26-client" },
        { "geoip", "geoip" }, { "libuv1", "libuv" }, { "libuv", "libuv" },
        { "libevent-2.1-7", "libevent" }, { "libevent", "libevent" },
        { "libzmq5", "zeromq" }, { "zeromq", "zeromq" },

        /* --- GUI / X / fonts --- */
        { "libpng16-16", "png" }, { "libpng", "png" },
        { "libjpeg62-turbo", "jpeg-turbo" }, { "libjpeg8", "jpeg-turbo" },
        { "libjpeg-turbo8", "jpeg-turbo" }, { "libjpeg", "jpeg-turbo" },
        { "libjpeg-turbo", "jpeg-turbo" },
        { "libtiff6", "tiff" }, { "libtiff5", "tiff" }, { "libtiff", "tiff" },
        { "libfreetype6", "freetype2" }, { "freetype2", "freetype2" },
        { "libfontconfig1", "fontconfig" }, { "fontconfig", "fontconfig" },
        { "libglib2.0-0", "glib" }, { "glib2", "glib" }, { "glib", "glib" },
        { "libglib-2-0-0", "glib" },
        { "libgtk-3-0", "gtk3" }, { "gtk3", "gtk3" }, { "libgtk-4-1", "gtk4" },
        { "gtk4", "gtk4" },
        { "libgdk-pixbuf-2.0-0", "gdk-pixbuf2" }, { "gdk-pixbuf2", "gdk-pixbuf2" },
        { "libpango-1.0-0", "pango" }, { "pango", "pango" },
        { "libcairo2", "cairo" }, { "cairo", "cairo" },
        { "libatk1.0-0", "atk" }, { "atk", "atk" },
        { "libatk-bridge2.0-0", "at-spi2-core" }, { "at-spi2-core", "at-spi2-core" },
        { "libwayland-client0", "wayland" }, { "wayland", "wayland" },
        { "libwayland-cursor0", "wayland" }, { "libwayland-egl1", "wayland" },
        { "libxkbcommon0", "libxkbcommon" }, { "libxkbcommon", "libxkbcommon" },
        { "libxkbcommon-x11-0", "libxkbcommon" },
        { "libx11-6", "libX11" }, { "libx11", "libX11" }, { "libx11-xcb1", "libX11" },
        { "libxcb1", "libxcb" }, { "libxcb", "libxcb" },
        { "libxext6", "libXext" }, { "libxrender1", "libXrender" },
        { "libxinerama1", "libXinerama" }, { "libxcursor1", "libXcursor" },
        { "libxdamage1", "libXdamage" }, { "libxfixes3", "libXfixes" },
        { "libxrandr2", "libXrandr" }, { "libxi6", "libXi" },
        { "libxcomposite1", "libXcomposite" }, { "libxau6", "libXau" },
        { "libxdmcp6", "libXdmcp" },
        { "mesa-libGL", "libGL" }, { "mesa-libEGL", "libEGL" },
        { "mesa-libgbm", "mesa-libs" }, { "mesa-libGLw", "libGLw" },
        { "libgl1", "libGL" }, { "libglvnd", "libGL" },
        { "libglx0", "libGL" }, { "libegl1", "libEGL" }, { "libgbm1", "mesa-libs" },
        { "libglu1-mesa", "libGLU" }, { "libglu", "libGLU" },
        { "libglapi-mesa", "mesa-libs" }, { "mesa-vulkan-drivers", "vulkan-loader" },
        { "libvulkan1", "vulkan-loader" }, { "vulkan-icd-loader", "vulkan-loader" },
        { "freeglut3", "freeglut" }, { "glew", "glew" },
        { "libsecret-1-0", "libsecret" }, { "libsecret", "libsecret" },
        { "libdbus-1-3", "dbus" }, { "dbus-libs", "dbus" }, { "dbus", "dbus" },
        { "libdbusmenu-glib4", "dbusmenu-qt" },
        { "libsoup-3.0-0", "libsoup3" }, { "libsoup2.4-1", "libsoup" },
        { "libwebkit2gtk-4.1-0", "webkit2-gtk4" },
        { "libwebkit2gtk-4.0-37", "webkit2-gtk4" },
        { "libjson-glib-1.0-0", "json-glib" },
        { "libgtksourceview-4-0", "gtksourceview4" },

        /* --- Qt --- */
        { "libqt5core5a", "qt5-core" }, { "libqt5gui5", "qt5-gui" },
        { "libqt5widgets5", "qt5-widgets" }, { "libqt5network5", "qt5-network" },
        { "libqt5sql5", "qt5-sql" }, { "libqt5dbus5", "qt5-dbus" },
        { "libqt5xml5", "qt5-xml" }, { "libqt5concurrent5", "qt5-concurrent" },
        { "libqt5printsupport5", "qt5-printsupport" },
        { "libqt5opengl5", "qt5-opengl" }, { "libqt5x11extras5", "qt5-x11extras" },
        { "qt5-base", "qt5-core" }, { "qt5-declarative", "qt5-quick" },

        /* --- audio / video --- */
        { "libsdl2-2.0-0", "sdl2" }, { "sdl2", "sdl2" },
        { "sdl", "sdl" }, { "sdl3", "sdl3" },
        { "libasound2", "LINUXONLY" }, { "alsa-lib", "LINUXONLY" },
        { "pipewire", "LINUXONLY" }, { "wireplumber", "LINUXONLY" },
        { "libpulse0", "pulseaudio" }, { "pulseaudio-libs", "pulseaudio" },
        { "libpulse", "pulseaudio" },
        { "libflac12", "flac" }, { "flac", "flac" },
        { "libvorbis0a", "libvorbis" }, { "libvorbis", "libvorbis" },
        { "libvorbisenc2", "libvorbis" }, { "libogg0", "libogg" },
        { "libopus0", "opus" }, { "opus", "opus" },
        { "libmpg123-0", "mpg123" }, { "mpg123", "mpg123" },
        { "libsndfile1", "libsndfile" }, { "libsndfile", "libsndfile" },
        { "libsoxr0", "soxr" },
        { "libavcodec59", "ffmpeg" }, { "libavcodec60", "ffmpeg" },
        { "libavformat59", "ffmpeg" }, { "libavutil57", "ffmpeg" },
        { "libavutil58", "ffmpeg" }, { "libswscale6", "ffmpeg" },
        { "ffmpeg", "ffmpeg" }, { "ffmpeg-libs", "ffmpeg" },
        { "libass9", "libass" }, { "libass", "libass" },
        { "libfribidi0", "fribidi" }, { "fribidi", "fribidi" },
        { "libharfbuzz0b", "harfbuzz" }, { "harfbuzz", "harfbuzz" },
        { "libharfbuzz-subset0", "harfbuzz" },
        { "graphite2", "graphite2" }, { "libgraphite2-3", "graphite2" },
        { "openal", "openal-soft" }, { "libopenal1", "openal-soft" },

        /* --- languages / runtimes --- */
        { "python3", "python3" }, { "python3.9", "python3" }, { "python3.10", "python3" },
        { "python3.11", "python3" }, { "python3.12", "python3" },
        { "python3.13", "python3" }, { "python", "python3" },
        { "libpython3.11-stdlib", "python3" }, { "libpython3.12-stdlib", "python3" },
        { "perl-base", "perl5" }, { "perl", "perl5" },
        { "ruby", "ruby" }, { "ruby-libs", "ruby" },
        { "libglib2.0-data", "." },
        { "bash", "bash" }, { "dash", "." }, { "zsh", "zsh" },
        { "tcl", "tcl86" }, { "tk", "tk86" },
        { "liblua5.4-0", "lua54" }, { "lua", "lua54" }, { "luajit", "luajit" },
        { "libgccjit0", "LINUXONLY" },

        /* --- math / big numbers --- */
        { "libgmp10", "gmp" }, { "gmp", "gmp" },
        { "libmpfr6", "mpfr" }, { "mpfr", "mpfr" },
        { "libmpc3", "mpc" },

        /* --- misc libraries --- */
        { "libgdbm6", "gdbm" }, { "libgdbm-compat4", "gdbm" },
        { "libnsl2", "LINUXONLY" }, { "libtirpc3", "LINUXONLY" },
        { "libwrap0", "tcp_wrappers" },
        { "liblzo2-2", "lzo2" }, { "lzo", "lzo2" },
        { "libsnappy1", "snappy" }, { "snappy", "snappy" },
        { "libbrotli", "brotli" },
        { "boost", "boost-libs" }, { "boost-libs", "boost-libs" },
        { "libboost-filesystem1.83.0", "boost-libs" },
        { "libboost-system1.83.0", "boost-libs" },
        { "libboost-thread1.83.0", "boost-libs" },
        { "libboost-iostreams1.83.0", "boost-libs" },
        { "libboost-regex1.83.0", "boost-libs" },

        /* --- tools --- */
        { "git", "git" }, { "pkg-config", "pkgconf" }, { "pkgconf", "pkgconf" },
        { "make", "gmake" }, { "gmake", "gmake" }, { "cmake", "cmake" },
        { "ninja", "ninja" }, { "ninja-build", "ninja" },
        { "gcc", "gcc" }, { "binutils", "binutils" },
        { "autoconf", "autoconf" }, { "automake", "automake" }, { "libtool", "libtool" },
        { "gdb", "gdb" }, { "valgrind", "valgrind" },
        { "libtool-bin", "libtool" },
        { "shared-mime-info", "shared-mime-info" },
        { "desktop-file-utils", "desktop-file-utils" },
        { "hicolor-icon-theme", "hicolor-icon-theme" },
        { "adwaita-icon-theme", "adwaita-icon-theme" },
        { "librsvg2-common", "librsvg2" }, { "librsvg", "librsvg2" },
        { "gtk-update-icon-cache", "gtk3" },
        { "gnome-icon-theme", "gnome-icon-theme" },
        { "tango-icon-theme", "tango-icon-theme" },

        { NULL, NULL }
};

/* rpm auto-generated soname deps: "libfoo.so.N" (possibly with ()(64bit)) */
typedef struct { const char *soname, *to; } soname_entry;
static const soname_entry soname_map[] = {
        { "libc.so.6", "." }, { "libm.so.6", "." }, { "libpthread.so.0", "." },
        { "libdl.so.2", "." }, { "libresolv.so.2", "." }, { "librt.so.1", "." },
        { "libutil.so.1", "." }, { "libnsl.so.1", "." }, { "libanl.so.1", "." },
        { "ld-linux-x86-64.so.2", "." }, { "ld-linux.so.2", "." },
        { "ld-linux-aarch64.so.1", "." },
        { "libgcc_s.so.1", "." }, { "libstdc++.so.6", "." },
        { "libz.so.1", "." }, { "libzstd.so.1", "." }, { "liblzma.so.5", "." },
        { "libssl.so.3", "." }, { "libcrypto.so.3", "." },
        { "libssl.so.1.1", "." }, { "libcrypto.so.1.1", "." },
        { "libc.musl-x86_64.so.1", "." }, { "libc.musl-aarch64.so.1", "." },
        { "ld-musl-x86_64.so.1", "." },
        { "libcurl.so.4", "curl" }, { "libxml2.so.2", "libxml2" },
        { "libexpat.so.1", "expat" }, { "libbz2.so.1.0", "bzip2" },
        { "libzstd.so", "." },
        { "libncursesw.so.6", "ncurses" }, { "libncurses.so.6", "ncurses" },
        { "libtinfo.so.6", "ncurses" },
        { "libreadline.so.8", "readline" },
        { "libpcre2-8.so.0", "pcre2" }, { "libpcre.so.1", "pcre" },
        { "libsqlite3.so.0", "sqlite3" }, { "libffi.so.8", "libffi" },
        { "libglib-2.0.so.0", "glib" }, { "libgobject-2.0.so.0", "glib" },
        { "libgio-2.0.so.0", "glib" }, { "libgmodule-2.0.so.0", "glib" },
        { "libjson-c.so.5", "json-c" },
        { "libpng16.so.16", "png" }, { "libjpeg.so.8", "jpeg-turbo" },
        { "libfreetype.so.6", "freetype2" }, { "libfontconfig.so.1", "fontconfig" },
        { "libdbus-1.so.3", "dbus" }, { "libsystemd.so.0", "LINUXONLY" },
        { "libudev.so.1", "LINUXONLY" }, { "libasound.so.2", "LINUXONLY" },
        { "libwayland-client.so.0", "wayland" }, { "libX11.so.6", "libX11" },
        { "libxcb.so.1", "libxcb" }, { "libGL.so.1", "libGL" },
        { "libEGL.so.1", "libEGL" },
        { "libSDL2-2.0.so.0", "sdl2" }, { "libgmp.so.10", "gmp" },
        { "libnettle.so.8", "nettle" }, { "libgnutls.so.30", "gnutls" },
        { "libhogweed.so.6", "nettle" }, { "libidn2.so.0", "libidn2" },
        { "libnghttp2.so.14", "libnghttp2" }, { "libssh2.so.1", "libssh2" },
        { "libarchive.so.13", "libarchive" }, { "libharfbuzz.so.0", "harfbuzz" },
        { "libfribidi.so.0", "fribidi" }, { "libcairo.so.2", "cairo" },
        { "libpango-1.0.so.0", "pango" }, { "libgtk-3.so.0", "gtk3" },
        { "libgdk-3.so.0", "gtk3" }, { "libgdk_pixbuf-2.0.so.0", "gdk-pixbuf2" },
        { "libatk-1.0.so.0", "atk" }, { "libatspi.so.0", "at-spi2-core" },
        { "libQt5Core.so.5", "qt5-core" }, { "libQt5Gui.so.5", "qt5-gui" },
        { "libQt5Widgets.so.5", "qt5-widgets" }, { "libQt5Network.so.5", "qt5-network" },
        { "libQt5DBus.so.5", "qt5-dbus" }, { "libQt5Sql.so.5", "qt5-sql" },
        { "libboost_filesystem.so.", "boost-libs" },
        { "libboost_system.so.", "boost-libs" },
        { "libboost_thread.so.", "boost-libs" },
        { "libboost_iostreams.so.", "boost-libs" },
        { "libboost_regex.so.", "boost-libs" },
        { "libicuuc.so.", "icu" }, { "libicui18n.so.", "icu" }, { "libicudata.so.", "icu" },
        { "libavcodec.so.", "ffmpeg" }, { "libavformat.so.", "ffmpeg" },
        { "libavutil.so.", "ffmpeg" }, { "libswscale.so.", "ffmpeg" },
        { "libswresample.so.", "ffmpeg" },
        { NULL, NULL }
};

/* pkg-config module names: pkgconfig(foo) */
static const alias_entry pc_map[] = {
        { "libcurl", "curl" }, { "openssl", "." }, { "zlib", "." },
        { "libxml-2.0", "libxml2" }, { "expat", "expat" },
        { "sqlite3", "sqlite3" }, { "libpcre2-8", "pcre2" },
        { "freetype2", "freetype2" }, { "fontconfig", "fontconfig" },
        { "glib-2.0", "glib" }, { "gio-2.0", "glib" }, { "gobject-2.0", "glib" },
        { "gtk+-3.0", "gtk3" }, { "gtk+-2.0", "gtk2" },
        { "cairo", "cairo" }, { "pango", "pango" }, { "gdk-pixbuf-2.0", "gdk-pixbuf2" },
        { "sdl2", "sdl2" }, { "libpng", "png" }, { "libjpeg", "jpeg-turbo" },
        { "libzstd", "." }, { "liblzma", "." }, { "libbzip2", "bzip2" },
        { "json-c", "json-c" }, { "jansson", "jansson" }, { "libuv", "libuv" },
        { "ncursesw", "ncurses" }, { "readline", "readline" },
        { "libssh2", "libssh2" }, { "nettle", "nettle" }, { "gnutls", "gnutls" },
        { "harfbuzz", "harfbuzz" }, { "fribidi", "fribidi" },
        { "Qt5Core", "qt5-core" }, { "Qt5Gui", "qt5-gui" }, { "Qt5Widgets", "qt5-widgets" },
        { NULL, NULL }
};

/* ------------------------------------------------------------ resolution -- */

static dep_action finish(const char *mapped, char **out, const char *reason)
{
        if (mapped == NULL) return DEP_UNKNOWN;
        if (strcmp(mapped, "LINUXONLY") == 0) {
                if (out) *out = NULL;
                (void)reason;
                return DEP_LINUXONLY;
        }
        if (strcmp(mapped, ".") == 0) {
                if (out) *out = NULL;
                (void)reason;
                return DEP_BASE;
        }
        if (out) *out = xstrdup(mapped);
        return DEP_MAPPED;
}

dep_action depmap_resolve(const char *raw, pb_format from, char **mapped_out,
                          const char **reason_out)
{
        char name[512];
        size_t n = 0;
        const char *p = raw;
        dep_atom atom;

        (void)from;
        if (reason_out) *reason_out = "unmapped";

        if (!raw || !*raw) return DEP_INVALID;

        /* strip pkgconfig(...) */
        if (str_starts_with(p, "pkgconfig(")) {
                char inner[256];
                const char *close = strchr(p + 10, ')');
                size_t il;
                if (!close) return DEP_INVALID;
                il = (size_t)(close - (p + 10));
                if (il >= sizeof(inner)) il = sizeof(inner) - 1;
                memcpy(inner, p + 10, il);
                inner[il] = '\0';
                for (const alias_entry *e = pc_map; e->from; e++)
                        if (strcmp(inner, e->from) == 0)
                                return finish(e->to, mapped_out, "pkg-config module");
                /* unknown pc module: try the bare name */
                return depmap_resolve(inner, from, mapped_out, reason_out);
        }

        /* apk namespaces: so: cmd: pc: abifile: */
        if (str_starts_with(p, "so:")) {
                dep_action a = depmap_soname(p + 3, mapped_out, reason_out);
                if (a != DEP_UNKNOWN) return a;
                return DEP_LINUXONLY;  /* a soname we cannot map is Linux territory */
        }
        if (str_starts_with(p, "cmd:")) {
                char cmd[256];
                snprintf(cmd, sizeof(cmd), "%s", p + 4);
                /* commands live all over; leave to live probe */
                return depmap_resolve(cmd, from, mapped_out, reason_out);
        }
        if (str_starts_with(p, "pc:")) {
                char pc[256];
                snprintf(pc, sizeof(pc), "pkgconfig(%s)", p + 3);
                return depmap_resolve(pc, from, mapped_out, reason_out);
        }
        if (str_starts_with(p, "abi:")) return DEP_BASE;

        parse_dep_atom(p, &atom);
        n = strlen(atom.name);
        if (n >= sizeof(name)) n = sizeof(name) - 1;
        memcpy(name, atom.name, n);
        name[n] = '\0';
        dep_atom_free(&atom);
        if (!*name) return DEP_INVALID;

        /* names starting with '-' would be parsed as options by pkg(8) */
        if (name[0] == '-') {
                if (reason_out) *reason_out = "invalid dependency name";
                return DEP_INVALID;
        }

        /* virtual / file deps we always skip */
        if (name[0] == '/') {
                if (reason_out) *reason_out = "file dependency";
                return DEP_FILE;
        }

        /* well-known meta packages */
        if (!strcmp(name, "sh") || !strcmp(name, "bash-completion"))
                return finish(".", mapped_out, "shell built-in");

        /* exact table */
        for (const alias_entry *e = alias_map; e->from; e++)
                if (strcmp(name, e->from) == 0)
                        return finish(e->to, mapped_out, "alias table");

        /* sonames (rpm-style deps) */
        if (strstr(name, ".so.")) {
                dep_action a = depmap_soname(name, mapped_out, reason_out);
                if (a != DEP_UNKNOWN) return a;
        }

        /* libicuNN / libicuNN-t64 pattern (Debian versioned ICU libs) */
        if (str_starts_with(name, "libicu")) {
                const char *rest = name + 6;
                size_t digits = 0;
                while (rest[digits] && isdigit((unsigned char)rest[digits])) digits++;
                if (digits > 0 &&
                    (rest[digits] == '\0' || str_starts_with(rest + digits, "-t64")))
                        return finish("icu", mapped_out, "icu pattern");
        }

        return DEP_UNKNOWN;
}

dep_action depmap_soname(const char *soname, char **mapped_out,
                         const char **reason_out)
{
        char clean[256];
        size_t n;

        if (reason_out) *reason_out = "unmapped soname";
        if (!soname) return DEP_INVALID;

        /* strip "()(64bit)" and friends */
        for (n = 0; soname[n] && soname[n] != '(' && n < sizeof(clean) - 1; n++)
                clean[n] = soname[n];
        clean[n] = '\0';

        for (const soname_entry *e = soname_map; e->soname; e++) {
                size_t el = strlen(e->soname);
                if (el > 0 && e->soname[el - 1] == '.') {   /* prefix entries */
                        if (str_starts_with(clean, e->soname))
                                return finish(e->to, mapped_out, "soname prefix");
                } else if (strcmp(clean, e->soname) == 0) {
                        return finish(e->to, mapped_out, "soname table");
                }
        }
        return DEP_UNKNOWN;
}

/* live pkg(8) probe + fuzzy variants */
dep_action depmap_full(const char *raw, pb_format from, char **mapped_out,
                       const char **reason_out)
{
        dep_action a = depmap_resolve(raw, from, mapped_out, reason_out);
        char *ver = NULL, *origin = NULL;
        char cands[8][256];
        int ncand = 0;

        if (a != DEP_UNKNOWN) return a;

        {
                dep_atom atom;
                parse_dep_atom(raw, &atom);
                const char *name = atom.name;

                if (name && *name && name[0] != '-') {
                        /* direct */
                        if (ncand < 8)
                                snprintf(cands[ncand++], 256, "%s", name);
                        /* libfoo -> foo (deb/rpm naming) */
                        if (str_starts_with(name, "lib")) {
                                if (ncand < 8)
                                        snprintf(cands[ncand++], 256, "%s", name + 3);
                                /* libfooNN -> foo */
                                size_t l = strlen(name + 3);
                                while (l > 0 && isdigit((unsigned char)name[3 + l - 1])) l--;
                                if (l > 0 && l < 255 && ncand < 8) {
                                        char t[256];
                                        memcpy(t, name + 3, l);
                                        t[l] = '\0';
                                        snprintf(cands[ncand++], 256, "%s", t);
                                }
                        }
                        /* foo -> libfoo (arch naming) */
                        if (!str_starts_with(name, "lib") && ncand < 8)
                                snprintf(cands[ncand++], 256, "lib%s", name);
                        /* libfooNN -> libfoo */
                        {
                                size_t l = strlen(name);
                                while (l > 0 && isdigit((unsigned char)name[l - 1])) l--;
                                if (l > 0 && l < 255 && l != strlen(name) && ncand < 8) {
                                        char t[256];
                                        memcpy(t, name, l);
                                        t[l] = '\0';
                                        snprintf(cands[ncand++], 256, "%s", t);
                                }
                        }
                        /* libfoo-dev/libfoo-devel -> libfoo */
                        {
                                static const char *sufs[] = { "-dev", "-devel", "-bin", "-t64", NULL };
                                for (const char **s = sufs; *s; s++) {
                                        size_t sl = strlen(*s);
                                        if (str_ends_with(name, *s) && strlen(name) > sl &&
                                            ncand < 8) {
                                                snprintf(cands[ncand++], 256, "%.*s",
                                                         (int)(strlen(name) - sl), name);
                                        }
                                }
                        }
                }
                dep_atom_free(&atom);
        }

        for (int i = 0; i < ncand && i < 8; i++) {
                if (pkgi_probe(cands[i], &ver, &origin)) {
                        if (mapped_out) *mapped_out = xstrdup(cands[i]);
                        if (reason_out) *reason_out = "matched via pkg(8)";
                        free(ver); free(origin);
                        return DEP_MAPPED;
                }
                free(ver); free(origin);
                ver = NULL; origin = NULL;
        }
        return DEP_UNKNOWN;
}
