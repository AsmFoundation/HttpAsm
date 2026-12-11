#!/usr/bin/env bash
# =============================================================================
# benchmarks/h3/build.sh - the rivals of M4 step 12's HTTP/3 benchmark (docs/DESIGN.md M4 step 12f), built from pinned
# sources into a cache of their own, and the load that measures every one of them alike:
#
#   h2load     nghttp2 1.71.0's load generator with HTTP/3 (--enable-http3): ngtcp2 1.26.0's QUIC with its crypto on
#              OpenSSL 3.5.9's QUIC interface and nghttp3 1.19.0 - tests/interop/curl/build.sh's libraries, reused - so
#              one load, written apart from every server, drives each of them (HttpAsm's own HTTP/3 load, quicbench's,
#              would be our stack measuring itself beside its rivals)
#   osslserver ngtcp2 1.26.0's example HTTP/3 server on the same crypto (examples/osslserver: ngtcp2's own engine
#              serving files), built with its examples this time (libev)
#   nginx      1.30.8 with its HTTP/3 module, on the pinned OpenSSL 3.5.9 that nginx builds itself (--with-openssl)
#   h2o        master at d3e43fcf (h2o tags no releases): quicly and picotls, vendored, with its own AES-GCM (fusion)
#   quiche     0.30.1: Cloudflare's QUIC and HTTP/3 in Rust, its example server (quiche-server) by cargo
#   msquic     v2.6.4: Microsoft's QUIC in C, its interop server (quicinteropserver: HTTP/0.9 over QUIC, as msquic has no
#              HTTP/3 of its own) - measured by benchmarks/h3.sh against HttpAsm's hq-interop under quicbench's load
# (OpenSSL's own demo HTTP/3 server, the sixth rival, is tests/interop/run.sh's ossl_server build, not this script's.)
#
# Every source is a pinned archive: tests/tools.sh's (nghttp2, ngtcp2 and nghttp3 are the interop's pins already); the
# OpenSSL and the libraries tests/interop/openssl/build.sh and tests/interop/curl/build.sh build. Each part keeps its
# own stamp - the archives' hashes and what it was built on - so a part whose pins did not change is not built again.
#
# The system's tools and libraries the builds take: GCC 14's g++ (nghttp2 1.71's applications are C++23: std::expected,
# <print>), libev (h2load, osslserver), zlib and c-ares (nghttp2's applications) - Ubuntu's g++-14, libev-dev,
# zlib1g-dev and libc-ares-dev.
#
# Usage: benchmarks/h3/build.sh [work dir]   (default ~/.cache/httpasm/h3rivals: a Linux filesystem, not /mnt)
# Prints one line per part: its name and its program's path. Exit 2 when a prerequisite is missing (an archive, the
# OpenSSL or curl build), 1 when a build fails (its log's tail on stderr). Runs on Linux (natively, or in WSL).
# =============================================================================
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
tools="$repo/tests/.tools"
work="${1:-$HOME/.cache/httpasm/h3rivals}"
# (rustup's cargo for quiche, which a non-login shell's PATH lacks)
export PATH="$HOME/.cargo/bin:$PATH"
ossl_work="$HOME/.cache/httpasm/openssl-3.5.9"
curl_work="$HOME/.cache/httpasm/curl-8.23.0"
mkdir -p "$work"
jobs="$(nproc)"

# OpenSSL's static libraries and its codecs (what every link with a static libcrypto.a needs after it), and the curl
# build's prefix: nghttp3 and ngtcp2 (with libngtcp2_crypto_ossl), static, with their pkg-config files
ossl="$ossl_work/prefix"
ossl_lib="$ossl/lib64"
[ -f "$ossl_lib/libssl.a" ] || ossl_lib="$ossl/lib"
deps="$ossl_work/deps/lib"
codecs="-L$deps -lzstd -lbrotlienc -lbrotlidec -lbrotlicommon -lz -ldl -pthread -lm"
[ -f "$ossl_lib/libssl.a" ] && [ -f "$ossl_work/stamp" ] \
  || { echo "build.sh: OpenSSL 3.5.9 is not built: run tests/interop/openssl/build.sh first" >&2; exit 2; }
[ -f "$curl_work/prefix/lib/libngtcp2_crypto_ossl.a" ] && [ -f "$curl_work/stamp" ] \
  || { echo "build.sh: curl's libraries are not built: run tests/interop/curl/build.sh first" >&2; exit 2; }
for a in nghttp2-1.71.0.tar.xz ngtcp2-1.26.0.tar.xz; do
  [ -f "$tools/$a" ] || { echo "build.sh: $tools/$a is missing: run tests/tools.sh first" >&2; exit 2; }
done

# fail PART LOG: a part's build failed - its log's tail, exit 1
fail() { echo "build.sh: $1 failed; its log: $2" >&2; tail -30 "$2" >&2; exit 1; }

# fetch NAME URL SHA256: a rival's own archive, into the work dir's src/ unless a file with that hash is there - the
# pins live here, not in tests/tools.sh, since nothing in CI builds the benchmark's rivals (benchmarks/README.md: the
# benchmarks run on a machine, never in CI). A download whose hash differs is deleted and the build stops.
fetch() {
  local file="$work/src/$1"
  mkdir -p "$work/src"
  if [ -f "$file" ] && [ "$(sha256sum "$file" | cut -d' ' -f1)" = "$3" ]; then
    return 0
  fi
  curl -fsSL -o "$file.part" "$2" || { echo "build.sh: $2 did not download" >&2; exit 2; }
  if [ "$(sha256sum "$file.part" | cut -d' ' -f1)" != "$3" ]; then
    rm -f "$file.part"
    echo "build.sh: $1 from $2 does not have the pinned SHA-256 $3" >&2
    exit 1
  fi
  mv "$file.part" "$file"
}

# fresh PART KEY: 0 (a build is due) unless the part's stamp names KEY; the part's folder made empty when due
fresh() {
  local d="$work/$1"
  if [ -f "$d/stamp" ] && [ "$(cat "$d/stamp")" = "$2" ]; then
    return 1
  fi
  rm -rf "${d:?}"
  mkdir -p "$d"
  return 0
}

# ---- h2load: nghttp2's applications with HTTP/3, on curl's ngtcp2 and nghttp3 and the static OpenSSL. Only h2load is
# made (src/h2load): nghttpx and the others are not this benchmark's. (OpenSSL's own pkg-config folder on the path
# too: libngtcp2_crypto_ossl.pc requires "openssl", and configure refuses the crypto library without it. And C++23 by
# GCC 14 - Ubuntu 24.04's g++-14: the applications use std::expected and <print>, which GCC 13's library lacks - in
# C++23 mode by hand, configure's own C++23 probe asking for more than they use.)
key="$( { sha256sum "$tools/nghttp2-1.71.0.tar.xz" | cut -d' ' -f1; cat "$curl_work/stamp"; } | sha256sum | cut -d' ' -f1)"
if fresh h2load "$key"; then
  d="$work/h2load"
  tar -xJf "$tools/nghttp2-1.71.0.tar.xz" -C "$d"
  (cd "$d/nghttp2-1.71.0" \
    && ./configure --enable-app --enable-http3 --disable-shared --enable-static \
         --with-libngtcp2 --with-libnghttp3 --with-openssl --with-libev --without-jemalloc --without-libbpf \
         --without-systemd --without-libxml2 --disable-python-bindings --disable-examples \
         CXX=g++-14 CXXFLAGS="-O2 -std=gnu++23" \
         OPENSSL_CFLAGS="-I$ossl/include" OPENSSL_LIBS="$ossl_lib/libssl.a $ossl_lib/libcrypto.a $codecs" \
         PKG_CONFIG_PATH="$curl_work/prefix/lib/pkgconfig:$ossl_lib/pkgconfig" \
    && make -j"$jobs" -C lib && make -j"$jobs" -C third-party && make -j"$jobs" -C src h2load) > "$d/build.log" 2>&1 \
    || fail h2load "$d/build.log"
  [ -x "$d/nghttp2-1.71.0/src/h2load" ] || fail "h2load's program" "$d/build.log"
  "$d/nghttp2-1.71.0/src/h2load" --version >> "$d/build.log" 2>&1 || fail "h2load --version" "$d/build.log"
  echo "$key" > "$d/stamp"
fi
echo "h2load $work/h2load/nghttp2-1.71.0/src/h2load"

# ---- osslserver: ngtcp2 1.26.0 configured with its examples (not lib-only, as curl's), its OpenSSL crypto and curl's
# nghttp3; only examples/osslserver is made. By GCC 14: the examples are C++23, and configure builds none under GCC 13,
# whose C++23 mode still reports a pre-standard __cplusplus ("Examples: no", and make then links an empty program).
key="$( { sha256sum "$tools/ngtcp2-1.26.0.tar.xz" | cut -d' ' -f1; cat "$curl_work/stamp"; } | sha256sum | cut -d' ' -f1)"
if fresh osslserver "$key"; then
  d="$work/osslserver"
  tar -xJf "$tools/ngtcp2-1.26.0.tar.xz" -C "$d"
  (cd "$d/ngtcp2-1.26.0" \
    && ./configure --disable-shared --enable-static --with-openssl --with-libnghttp3 --with-libev CXX=g++-14 \
         OPENSSL_CFLAGS="-I$ossl/include" OPENSSL_LIBS="$ossl_lib/libssl.a $ossl_lib/libcrypto.a $codecs" \
         PKG_CONFIG_PATH="$curl_work/prefix/lib/pkgconfig:$ossl_lib/pkgconfig" \
    && make -j"$jobs" -C lib && make -j"$jobs" -C crypto && make -j"$jobs" -C third-party \
    && make -j"$jobs" -C examples osslserver) > "$d/build.log" 2>&1 || fail osslserver "$d/build.log"
  [ -x "$d/ngtcp2-1.26.0/examples/osslserver" ] || fail "osslserver's program" "$d/build.log"
  echo "$key" > "$d/stamp"
fi
echo "osslserver $work/osslserver/ngtcp2-1.26.0/examples/osslserver"

# ---- nginx 1.30.8 (2026-11-23, the stable line's: 1.30.9 came out two days before this was pinned) with its HTTP/3
# module. The archive is nginx.org's, its hash taken once its detached signature verified (2026-12-11) against Sergey
# Kandaurov's key D6786CE303D9A9022998DC6CC8464D549AF75C0A, which nginx.org/keys/pluknet.key publishes. Its OpenSSL is
# built by nginx itself from the same pinned OpenSSL 3.5.9 source (--with-openssl): nginx's configure puts the linker
# options before -lcrypto, where a static libcrypto's codecs cannot be named after it, and its own OpenSSL build is the
# way it links one statically. (Without zlib, Brotli or zstd: nothing here compresses certificates.)
fetch nginx-1.30.8.tar.gz https://nginx.org/download/nginx-1.30.8.tar.gz \
  f867314ada32e717b949930859656c48a72dc6657aec598db58af2f98a40e1c1
[ -f "$tools/openssl-3.5.9.tar.gz" ] || { echo "build.sh: $tools/openssl-3.5.9.tar.gz is missing: run tests/tools.sh" >&2; exit 2; }
key="$( sha256sum "$work/src/nginx-1.30.8.tar.gz" "$tools/openssl-3.5.9.tar.gz" | cut -d' ' -f1 | sha256sum | cut -d' ' -f1)"
if fresh nginx "$key"; then
  d="$work/nginx"
  tar -xzf "$work/src/nginx-1.30.8.tar.gz" -C "$d"
  tar -xzf "$tools/openssl-3.5.9.tar.gz" -C "$d"
  (cd "$d/nginx-1.30.8" \
    && ./configure --prefix="$d/prefix" --with-http_v3_module --with-http_ssl_module --with-threads \
         --with-openssl="$d/openssl-3.5.9" --with-openssl-opt="no-tests no-docs" --with-cc-opt="-O2" \
    && make -j"$jobs") > "$d/build.log" 2>&1 || fail nginx "$d/build.log"
  [ -x "$d/nginx-1.30.8/objs/nginx" ] || fail "nginx's program" "$d/build.log"
  "$d/nginx-1.30.8/objs/nginx" -V >> "$d/build.log" 2>&1 || fail "nginx -V" "$d/build.log"
  echo "$key" > "$d/stamp"
fi
echo "nginx $work/nginx/nginx-1.30.8/objs/nginx"

# ---- h2o at master d3e43fcf (2026-11-14): h2o tags no releases since its "tag-no-more-releases" (2026-01-19), so a
# commit of master two weeks old or more is the pin. Its HTTP/3 is quicly over picotls, both vendored in the archive
# (deps/); its submodules - documentation tools, a fuzzing library, QPACK's corpus - are not needed. GitHub builds the
# commit's archive on demand and does not promise its octets: if they change this fetch fails rather than build anything
# else (re-pin then). Built with CMake and Ninja on the static OpenSSL 3.5.9 - its codecs named last on every link
# (CMAKE_<LANG>_STANDARD_LIBRARIES, which CMake appends after the libraries) - without mruby; h2o's own AES-GCM for QUIC
# (fusion, its default on x86-64) kept: each rival at its best.
fetch h2o-d3e43fcf.tar.gz https://codeload.github.com/h2o/h2o/tar.gz/d3e43fcf00c3e6b17826b95d2d362d646185918a \
  23706494c2ad840ff4786c4d18fd8438e369399afc98e5f6038c42cca71cf838
key="$( { sha256sum "$work/src/h2o-d3e43fcf.tar.gz" | cut -d' ' -f1; cat "$ossl_work/stamp"; } | sha256sum | cut -d' ' -f1)"
if fresh h2o "$key"; then
  d="$work/h2o"
  tar -xzf "$work/src/h2o-d3e43fcf.tar.gz" -C "$d"
  src="$d/h2o-d3e43fcf00c3e6b17826b95d2d362d646185918a"
  (cmake -S "$src" -B "$d/build" -G Ninja -DCMAKE_BUILD_TYPE=Release -DWITH_MRUBY=OFF -DWITH_BUNDLED_SSL=OFF \
       -DOPENSSL_ROOT_DIR="$ossl" -DOPENSSL_USE_STATIC_LIBS=TRUE \
       -DCMAKE_C_STANDARD_LIBRARIES="$codecs" -DCMAKE_CXX_STANDARD_LIBRARIES="$codecs" \
     && ninja -C "$d/build" h2o) > "$d/build.log" 2>&1 || fail h2o "$d/build.log"
  [ -x "$d/build/h2o" ] || fail "h2o's program" "$d/build.log"
  "$d/build/h2o" --version >> "$d/build.log" 2>&1 || fail "h2o --version" "$d/build.log"
  echo "$key" > "$d/stamp"
fi
echo "h2o $work/h2o/build/h2o"

# ---- quiche 0.30.1 (2026-11-10; its tag's commit 7ccccc7b, the archive pinned as h2o's): Cloudflare's QUIC and HTTP/3
# in Rust, its example server apps/src/bin/quiche-server.rs, on BoringSSL from the `boring` crate (quiche's default
# feature). The archive carries no Cargo.lock, so cargo resolves the crates when it builds (crates.io: the network) -
# what it chose is kept beside the program (Cargo.lock, and `cargo tree`'s boring line in the log); `cargo build
# --release`, as its README builds the apps.
fetch quiche-7ccccc7b.tar.gz https://codeload.github.com/cloudflare/quiche/tar.gz/7ccccc7b7f4bd4ec6bc70219fdbe491024f5cb0b \
  209b5b1cf4158fc636945fd6825209ba1b3f74586c76276f8f545e6c08247051
key="$( { sha256sum "$work/src/quiche-7ccccc7b.tar.gz" | cut -d' ' -f1; rustc --version; } | sha256sum | cut -d' ' -f1)"
if fresh quiche "$key"; then
  d="$work/quiche"
  tar -xzf "$work/src/quiche-7ccccc7b.tar.gz" -C "$d"
  src="$d/quiche-7ccccc7b7f4bd4ec6bc70219fdbe491024f5cb0b"
  (cd "$src" && cargo build --release --bin quiche-server && cargo tree -p quiche -i boring-sys -e normal) \
    > "$d/build.log" 2>&1 || fail quiche "$d/build.log"
  [ -x "$src/target/release/quiche-server" ] || fail "quiche-server's program" "$d/build.log"
  echo "$key" > "$d/stamp"
fi
echo "quiche $work/quiche/quiche-7ccccc7b7f4bd4ec6bc70219fdbe491024f5cb0b/target/release/quiche-server"

# ---- msquic v2.6.4 (2026-11-10; v2.6.5 was three days old when this was pinned): Microsoft's QUIC, which has no HTTP/3
# of its own - its quicinteropserver (src/tools/interopserver: the QUIC interop runner's msquic server) serves files over
# hq-interop, HTTP/0.9 on QUIC, so it is measured against HttpAsm's hq-interop rather than HTTP/3. Its build needs its
# git submodules (CLOG, its TLS - quictls by default, kept: each rival as it ships), which no release archive carries,
# so the source is a clone at the tag, its commit checked against the pin. CMake and Ninja; logging off (the default
# build's LTTng tracing is a Linux package of its own), its tests and perf tool not built.
msquic_commit=4504c53564948c8075d6854a08c77e574c5cd3f9
key="$( { echo "$msquic_commit"; cmake --version | head -1; } | sha256sum | cut -d' ' -f1)"
if fresh msquic "$key"; then
  d="$work/msquic"
  (git clone -q --depth 1 --branch v2.6.4 --recurse-submodules --shallow-submodules https://github.com/microsoft/msquic.git \
       "$d/msquic" \
     && [ "$(git -C "$d/msquic" rev-parse HEAD)" = "$msquic_commit" ] \
     && cmake -S "$d/msquic" -B "$d/build" -G Ninja -DCMAKE_BUILD_TYPE=Release -DQUIC_BUILD_TOOLS=ON -DQUIC_BUILD_TEST=OFF \
          -DQUIC_BUILD_PERF=OFF -DQUIC_ENABLE_LOGGING=OFF \
     && ninja -C "$d/build" quicinteropserver) > "$d/build.log" 2>&1 || fail msquic "$d/build.log"
  program="$(find "$d/build" -name quicinteropserver -type f -perm -u+x | head -1)"
  [ -n "$program" ] || fail "msquic's quicinteropserver" "$d/build.log"
  ln -sf "$program" "$d/quicinteropserver"
  echo "$key" > "$d/stamp"
fi
echo "msquic $work/msquic/quicinteropserver"
