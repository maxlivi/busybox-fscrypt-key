#!/bin/sh
# Build fskey as a static binary (musl by default).
#   ./build.sh
#   CC=gcc ./build.sh                                   # glibc static
#   EXTRA_CFLAGS="-isystem /path/to/kernel-headers" ./build.sh
# musl-gcc often does not see the kernel headers (linux/fscrypt.h): point
# EXTRA_CFLAGS at a directory with linux/, asm/ and asm-generic/.
# No -march=native on purpose: the binary must run on any x86-64.
set -e
cd "$(dirname "$0")"
CC=${CC:-musl-gcc}
Y=yescrypt
$CC -static -O2 -Wall -std=gnu11 $EXTRA_CFLAGS \
	-o fskey fskey.c sha512.c $Y/yescrypt-opt.c $Y/yescrypt-common.c $Y/sha256.c $Y/insecure_memzero.c
strip fskey
ls -l fskey
