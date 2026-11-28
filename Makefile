# pkg-bridge -- foreign package & AppImage bridge for FreeBSD pkg(8)
#
# This Makefile deliberately uses only the portable intersection of
# GNU make, bmake(1) (NetBSD/DragonFly/pkgsrc) and FreeBSD make(1):
# no `ifdef'/`.if' directives, no `$(var:.c=.o)' substitutions, no
# pattern rules, no include files.  Any of `make', `gmake' or `bmake'
# will build it unchanged.
#
# SPDX-License-Identifier: BSD-2-Clause

PROG    = pkg-bridge
PREFIX  ?= /usr/local
DESTDIR ?=
CC      ?= cc

# Base flags.  CFLAGS given on the command line replaces the default
# below, while the C99 dialect flags always apply.  To build against a
# libarchive that lives outside the default search paths (for example a
# locally extracted one), pass the paths explicitly:
#
#     make CFLAGS="-O2 -pipe -I$HOME/debs/extract/usr/include" \
#          LDFLAGS="-L$HOME/debs/extract/usr/lib/x86_64-linux-gnu"
#
CSTD       = -std=c99 -Wall -Wextra -D_POSIX_C_SOURCE=200809L \
	     -D_DEFAULT_SOURCE -Iinclude
CFLAGS     = -O2 -pipe
ALL_CFLAGS = $(CFLAGS) $(CSTD)

LDLIBS = -larchive -lz

# Objects are listed explicitly (no substitution rules) so that every
# make flavour can expand them.  When adding a source file, add it to
# OBJS and give it a rule below.
OBJS = \
	src/main.o \
	src/util.o \
	src/sha256.o \
	src/json.o \
	src/elf.o \
	src/config.o \
	src/extract.o \
	src/rpm.o \
	src/meta.o \
	src/depmap.o \
	src/convert.o \
	src/install.o \
	src/linuxulator.o \
	src/repoindex.o \
	src/appimage.o \
	src/aur.o \
	src/setup.o \
	src/doctor.o

all: $(PROG)

$(PROG): $(OBJS)
	$(CC) $(ALL_CFLAGS) $(LDFLAGS) -o $@ $(OBJS) $(LDLIBS)

# One explicit rule per object (no pattern or suffix rules).  Every
# source includes pkgbridge.h, so it is a prerequisite of each object.
src/main.o: src/main.c include/pkgbridge.h
	$(CC) $(ALL_CFLAGS) -c -o $@ $<
src/util.o: src/util.c include/pkgbridge.h
	$(CC) $(ALL_CFLAGS) -c -o $@ $<
src/sha256.o: src/sha256.c include/pkgbridge.h
	$(CC) $(ALL_CFLAGS) -c -o $@ $<
src/json.o: src/json.c include/pkgbridge.h
	$(CC) $(ALL_CFLAGS) -c -o $@ $<
src/elf.o: src/elf.c include/pkgbridge.h
	$(CC) $(ALL_CFLAGS) -c -o $@ $<
src/config.o: src/config.c include/pkgbridge.h
	$(CC) $(ALL_CFLAGS) -c -o $@ $<
src/extract.o: src/extract.c include/pkgbridge.h
	$(CC) $(ALL_CFLAGS) -c -o $@ $<
src/rpm.o: src/rpm.c include/pkgbridge.h
	$(CC) $(ALL_CFLAGS) -c -o $@ $<
src/meta.o: src/meta.c include/pkgbridge.h
	$(CC) $(ALL_CFLAGS) -c -o $@ $<
src/depmap.o: src/depmap.c include/pkgbridge.h
	$(CC) $(ALL_CFLAGS) -c -o $@ $<
src/convert.o: src/convert.c include/pkgbridge.h
	$(CC) $(ALL_CFLAGS) -c -o $@ $<
src/install.o: src/install.c include/pkgbridge.h
	$(CC) $(ALL_CFLAGS) -c -o $@ $<
src/linuxulator.o: src/linuxulator.c include/pkgbridge.h
	$(CC) $(ALL_CFLAGS) -c -o $@ $<
src/repoindex.o: src/repoindex.c include/pkgbridge.h
	$(CC) $(ALL_CFLAGS) -c -o $@ $<
src/appimage.o: src/appimage.c include/pkgbridge.h
	$(CC) $(ALL_CFLAGS) -c -o $@ $<
src/aur.o: src/aur.c include/pkgbridge.h
	$(CC) $(ALL_CFLAGS) -c -o $@ $<
src/setup.o: src/setup.c include/pkgbridge.h
	$(CC) $(ALL_CFLAGS) -c -o $@ $<
src/doctor.o: src/doctor.c include/pkgbridge.h
	$(CC) $(ALL_CFLAGS) -c -o $@ $<

install: all
	mkdir -p $(DESTDIR)$(PREFIX)/sbin
	mkdir -p $(DESTDIR)$(PREFIX)/etc
	mkdir -p $(DESTDIR)$(PREFIX)/man/man8
	install -m 0755 $(PROG) $(DESTDIR)$(PREFIX)/sbin/$(PROG)
	ln -sf $(PROG) $(DESTDIR)$(PREFIX)/sbin/pkgb
	install -m 0644 conf/pkg-bridge.conf.sample $(DESTDIR)$(PREFIX)/etc/pkg-bridge.conf.sample
	install -m 0644 man/pkg-bridge.8 $(DESTDIR)$(PREFIX)/man/man8/pkg-bridge.8

deinstall:
	rm -f $(DESTDIR)$(PREFIX)/sbin/$(PROG) \
	      $(DESTDIR)$(PREFIX)/sbin/pkgb \
	      $(DESTDIR)$(PREFIX)/etc/pkg-bridge.conf.sample \
	      $(DESTDIR)$(PREFIX)/man/man8/pkg-bridge.8

test: all
	cd tests && ./run_tests.sh

clean:
	rm -f $(PROG) $(OBJS)

.PHONY: all install deinstall test clean
