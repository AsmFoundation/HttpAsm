#!/usr/bin/env bash
# =============================================================================
# tests/interop/curl/build.sh - builds curl 8.23.0 speaking HTTP/3 (docs/DESIGN.md M4 step 12d), as
# an interop peer of our server's HTTP/3: neither the WSL image's curl (8.5, Ubuntu 24.04's) nor CI's
# speaks it. curl's HTTP/3 that most people run is ngtcp2's (its other backend, quiche, is
# experimental), so that is the one built: nghttp3 1.19.0 (HTTP/3 and QPACK), ngtcp2 1.26.0 (QUIC,
# its crypto on OpenSSL 3.5's QUIC interface - libngtcp2_crypto_ossl, SSL_set_quic_tls_cbs) and curl
# on them, every library static and linked against tests/interop/openssl/build.sh's OpenSSL 3.5.9
# (static itself, its codecs - zlib, Brotli, zstd - after it): one binary, prefix/bin/curl, that
# needs no LD_LIBRARY_PATH. Every source is tests/tools.sh's pinned archive (run it first); nothing
# is fetched here.
#
#   nghttp3  its configure, --enable-lib-only, static
#   ngtcp2   its configure, --enable-lib-only --with-openssl, static - OPENSSL_CFLAGS and
#            OPENSSL_LIBS given rather than read from openssl.pc, whose Libs line names no codec:
#            a static libcrypto.a needs them on every link, configure's own tests' included (its
#            check for SSL_set_quic_tls_cbs fails to link without them, and ngtcp2 then builds no
#            OpenSSL crypto at all)
#   curl     its configure: --with-openssl, --with-ngtcp2, --with-nghttp3; --enable-ssls-export
#            (curl's --ssl-sessions: the TLS sessions one run saves and the next resumes, with
#            0-RTT under --tls-earlydata - the only way two curl runs share a session); everything
#            that could find a library of the system's off (nghttp2, zlib, Brotli, zstd, libpsl,
#            libidn2, libssh, libssh2, LDAP): the binary speaks HTTP/1.1 and HTTP/3 alone, on
#            nothing but these four builds and glibc
#
# Usage: tests/interop/curl/build.sh [work dir] [OpenSSL's work dir]   (defaults
#        ~/.cache/httpasm/curl-8.23.0 and ~/.cache/httpasm/openssl-3.5.9: Linux filesystems, not
#        /mnt - the builds read thousands of files)
# Prints the curl binary's path. Needs OpenSSL 3.5.9 built first (tests/interop/openssl/build.sh:
# exit 2 otherwise, as for a missing archive). A work dir whose stamp names these archives' hashes
# and OpenSSL's own stamp is reused as it is - a new pin, or a rebuilt OpenSSL, builds afresh;
# anything else is rebuilt from scratch. Runs on Linux (natively, or in WSL).
# =============================================================================
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
tools="$repo/tests/.tools"
work="${1:-$HOME/.cache/httpasm/curl-8.23.0}"
ossl_work="${2:-$HOME/.cache/httpasm/openssl-3.5.9}"
bin="$work/prefix/bin/curl"
archives=("$tools/nghttp3-1.19.0.tar.xz" "$tools/ngtcp2-1.26.0.tar.xz" "$tools/curl-8.23.0.tar.xz")
for a in "${archives[@]}"; do
  [ -f "$a" ] || { echo "build.sh: $a is missing: run tests/tools.sh first" >&2; exit 2; }
done
# OpenSSL's static libraries (lib64 on x86-64 Linux, lib elsewhere) and its codecs' libraries
ossl="$ossl_work/prefix"
ossl_lib="$ossl/lib64"
[ -f "$ossl_lib/libssl.a" ] || ossl_lib="$ossl/lib"
deps="$ossl_work/deps/lib"
if [ ! -f "$ossl_lib/libssl.a" ] || [ ! -f "$ossl_work/stamp" ]; then
  echo "build.sh: OpenSSL 3.5.9 is not built in $ossl_work: run tests/interop/openssl/build.sh first" >&2
  exit 2
fi
# the archives' hashes and OpenSSL's stamp, together: a new pin or a new OpenSSL rebuilds
key="$( { sha256sum "${archives[@]}" | cut -d' ' -f1; cat "$ossl_work/stamp"; } | sha256sum | cut -d' ' -f1)"
if [ -x "$bin" ] && [ -f "$work/stamp" ] && [ "$(cat "$work/stamp")" = "$key" ]; then
  echo "$bin"
  exit 0
fi

rm -rf "${work:?}"
mkdir -p "$work/src" "$work/prefix"
jobs="$(nproc)"
log="$work/build.log"
fail() { echo "build.sh: $1 failed; its log: $log" >&2; tail -30 "$log" >&2; exit 1; }
# what a static libcrypto.a needs after it on every link (its own pkg-config file's Libs.private)
codecs="-L$deps -lzstd -lbrotlienc -lbrotlidec -lbrotlicommon -lz -ldl -pthread -lm"
# the libraries built here are found before any of the system's (pkg-config's own search included)
export PKG_CONFIG_PATH="$work/prefix/lib/pkgconfig"

# nghttp3
tar -xJf "$tools/nghttp3-1.19.0.tar.xz" -C "$work/src"
(cd "$work/src/nghttp3-1.19.0" \
  && ./configure --prefix="$work/prefix" --enable-lib-only --disable-shared --enable-static \
  && make -j"$jobs" && make install) >>"$log" 2>&1 || fail "nghttp3"

# ngtcp2, its OpenSSL crypto (libngtcp2_crypto_ossl) - which configure builds only when the QUIC
# interface links, so its absence afterwards is a failure here, not a curl without HTTP/3 later
tar -xJf "$tools/ngtcp2-1.26.0.tar.xz" -C "$work/src"
(cd "$work/src/ngtcp2-1.26.0" \
  && ./configure --prefix="$work/prefix" --enable-lib-only --disable-shared --enable-static --with-openssl \
       OPENSSL_CFLAGS="-I$ossl/include" OPENSSL_LIBS="$ossl_lib/libssl.a $ossl_lib/libcrypto.a $codecs" \
  && make -j"$jobs" && make install) >>"$log" 2>&1 || fail "ngtcp2"
[ -f "$work/prefix/lib/libngtcp2_crypto_ossl.a" ] || fail "ngtcp2's OpenSSL crypto (libngtcp2_crypto_ossl.a)"

# curl: OpenSSL's headers and libraries ahead of the system's (Ubuntu's 3.0 has no QUIC interface),
# the codecs after the libraries configure adds
tar -xJf "$tools/curl-8.23.0.tar.xz" -C "$work/src"
(cd "$work/src/curl-8.23.0" \
  && ./configure --prefix="$work/prefix" --disable-shared --enable-static \
       --with-openssl="$ossl" --with-ngtcp2="$work/prefix" --with-nghttp3="$work/prefix" --enable-ssls-export \
       --without-nghttp2 --without-zlib --without-brotli --without-zstd --without-libpsl --without-libidn2 \
       --without-libssh --without-libssh2 --disable-ldap --disable-ldaps --disable-docs --disable-manual \
       CPPFLAGS="-I$ossl/include" LDFLAGS="-L$ossl_lib" LIBS="$codecs" \
       PKG_CONFIG_PATH="$work/prefix/lib/pkgconfig:$ossl_lib/pkgconfig" \
  && make -j"$jobs" && make install) >>"$log" 2>&1 || fail "curl"
[ -x "$bin" ] || fail "curl's install"
# the binary is what was asked for: HTTP3 among its features, on these versions
"$bin" --version >>"$log" 2>&1 || fail "curl --version"
"$bin" --version | grep -q -w HTTP3 || fail "curl's HTTP/3 (no HTTP3 among its features)"
"$bin" --version | grep -q "OpenSSL/3.5.9 .*ngtcp2/1.26.0 nghttp3/1.19.0" || fail "curl's versions"
echo "$key" > "$work/stamp"
echo "$bin"
