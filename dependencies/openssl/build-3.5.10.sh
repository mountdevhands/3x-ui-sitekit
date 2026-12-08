#!/bin/sh
set -eu
# Inputs are the signature-verified archive, a pinned Zig installation, and a fresh build directory.
test "$#" -eq 3
archive=$1
zig_dir=$2
build=$3
test ! -e "$build"
expected=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
actual=$(shasum -a 256 < "$archive")
test "${actual%% *}" = "$expected"
test "$("$zig_dir/zig" version)" = 0.17.1
mkdir -p "$build"
tar -xzf "$archive" -C "$build" --strip-components=1
cd "$build"
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1796083200
export ZIG_GLOBAL_CACHE_DIR="$(dirname "$build")/zig-cache"
export PATH="$zig_dir:$PATH"
export CC="zig cc -target x86_64-linux-gnu.2.34" AR="zig ar" RANLIB="zig ranlib"
export CFLAGS="-O2 -g0"
./Configure linux-x86_64 shared no-tests no-docs no-apps --prefix=/opt/https-node/certbot/openssl --openssldir=/etc/ssl --libdir=lib
make -j6 build_libs
shasum -a 256 libcrypto.so.3 libssl.so.3
