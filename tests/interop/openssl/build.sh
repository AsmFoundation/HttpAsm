#!/usr/bin/env bash
# =============================================================================
# tests/interop/openssl/build.sh - builds OpenSSL 3.5.9 (the LTS line) with zlib 1.3.1, Brotli
# 1.1.0 and zstd 1.5.7 linked in, statically, as an interop peer: RFC 8879's certificate
# compression (M2 step 4g: TlsCompressionInteropTests) needs an OpenSSL of 3.2 or later built
# with the codecs, and the WSL image's and CI's OpenSSL is 3.0. Every source is tests/tools.sh's
# pinned archive (run it first); nothing is fetched here.
#
#   zlib    its own configure, --static
#   Brotli  its C sources compiled by hand into libbrotlicommon.a, libbrotlidec.a and
#           libbrotlienc.a (the image has no CMake)
#   zstd    its library's makefile, libzstd.a
#   OpenSSL ./Configure linux-x86_64 no-shared no-tests no-docs zlib enable-brotli enable-zstd,
#           each codec's include and lib directories given: one binary, apps/openssl, carrying
#           everything (no LD_LIBRARY_PATH).
#
# Usage: tests/interop/openssl/build.sh [work dir]   (default ~/.cache/httpasm/openssl-3.5.9: a
#        Linux filesystem, not /mnt - the build reads tens of thousands of files)
# Prints the openssl binary's path. A work dir whose stamp names these archives' hashes is
# reused as it is; anything else is rebuilt from scratch. Runs on Linux (natively, or in WSL).
# =============================================================================
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
tools="$repo/tests/.tools"
work="${1:-$HOME/.cache/httpasm/openssl-3.5.9}"
bin="$work/prefix/bin/openssl"
archives=("$tools/openssl-3.5.9.tar.gz" "$tools/zlib-1.3.1.tar.gz" "$tools/brotli-1.1.0.tar.gz" "$tools/zstd-1.5.7.tar.gz")
for a in "${archives[@]}"; do
  [ -f "$a" ] || { echo "build.sh: $a is missing: run tests/tools.sh first" >&2; exit 2; }
done
# the archives' hashes, together: a new pin rebuilds
key="$(sha256sum "${archives[@]}" | cut -d' ' -f1 | sha256sum | cut -d' ' -f1)"
if [ -x "$bin" ] && [ -f "$work/stamp" ] && [ "$(cat "$work/stamp")" = "$key" ]; then
  echo "$bin"
  exit 0
fi

rm -rf "${work:?}"
mkdir -p "$work/src" "$work/obj" "$work/deps/include" "$work/deps/lib"
jobs="$(nproc)"
log="$work/build.log"
fail() { echo "build.sh: $1 failed; its log: $log" >&2; tail -30 "$log" >&2; exit 1; }

# zlib
tar -xzf "$tools/zlib-1.3.1.tar.gz" -C "$work/src"
(cd "$work/src/zlib-1.3.1" && CFLAGS="-O2 -fPIC" ./configure --static --prefix="$work/deps" && make -j"$jobs" install) >>"$log" 2>&1 \
  || fail "zlib"

# Brotli: common, dec and enc, each a static library of its directory's sources
tar -xzf "$tools/brotli-1.1.0.tar.gz" -C "$work/src"
brotli="$work/src/brotli-1.1.0/c"
for part in common dec enc; do
  mkdir -p "$work/obj/$part"
  for source in "$brotli/$part"/*.c; do
    cc -O2 -fPIC -I "$brotli/include" -c "$source" -o "$work/obj/$part/$(basename "$source" .c).o" >>"$log" 2>&1 || fail "Brotli's $part"
  done
  ar rcs "$work/deps/lib/libbrotli$part.a" "$work/obj/$part"/*.o
done
cp -r "$brotli/include/brotli" "$work/deps/include/"

# zstd
tar -xzf "$tools/zstd-1.5.7.tar.gz" -C "$work/src"
make -C "$work/src/zstd-1.5.7/lib" -j"$jobs" libzstd.a >>"$log" 2>&1 || fail "zstd"
cp "$work/src/zstd-1.5.7/lib/libzstd.a" "$work/deps/lib/"
cp "$work/src/zstd-1.5.7/lib/zstd.h" "$work/src/zstd-1.5.7/lib/zstd_errors.h" "$work/deps/include/"

# OpenSSL
tar -xzf "$tools/openssl-3.5.9.tar.gz" -C "$work/src"
(cd "$work/src/openssl-3.5.9" \
  && ./Configure linux-x86_64 no-shared no-tests no-docs zlib enable-brotli enable-zstd \
       --with-zlib-include="$work/deps/include" --with-zlib-lib="$work/deps/lib" \
       --with-brotli-include="$work/deps/include" --with-brotli-lib="$work/deps/lib" \
       --with-zstd-include="$work/deps/include" --with-zstd-lib="$work/deps/lib" \
       --prefix="$work/prefix" --openssldir="$work/prefix/ssl" \
  && make -j"$jobs" && make install_sw) >>"$log" 2>&1 || fail "OpenSSL"
[ -x "$bin" ] || fail "OpenSSL's install"
echo "$key" > "$work/stamp"
echo "$bin"
