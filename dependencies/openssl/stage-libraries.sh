#!/bin/sh
# Link the distribution libraries with the same compiler, dropping debug sections.
set -eu
test "$#" -eq 3
zig_dir=$1
build=$2
output=$3
test ! -e "$output"
mkdir -p "$output"
export PATH="$zig_dir:$PATH" ZIG_GLOBAL_CACHE_DIR="$(dirname "$build")/zig-cache"
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796083200
cd "$build"
# Treat one existing shared object from each target as newer to relink both.
make -W crypto/aes/libcrypto-shlib-aes-x86_64.o -W ssl/statem/libssl-shlib-statem_srvr.o LDFLAGS=-Wl,-s libssl.so.3
for name in libcrypto.so.3 libssl.so.3; do
    test -s "$name"
    cp "$name" "$output/$name"
done
