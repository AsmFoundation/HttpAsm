#!/usr/bin/env bash
# =============================================================================
# openssl.sh - builds the pinned OpenSSL 3.5.9 (tests/tools.sh's archive: the LTS line, the
# newest the project pins) as shared libraries, a rival for the benchmarks (M2 step 6g): the
# WSL image's and CI's OpenSSL is 3.0.13, which lacks X25519MLKEM768 and newer code paths, and
# tests/interop/openssl/build.sh's 3.5.9 is static (one interop binary, codecs linked in), which
# a benchmark's dlopen("libssl.so.3") cannot load. bench.sh's HTTPASM_BENCH_OPENSSL=3.5.9 runs
# the runner with this build first on LD_LIBRARY_PATH, so every OpenSSL rival row is 3.5.9's (a
# row's name says which: OpenSSL_version). Built as OpenSSL's defaults build it (its assembly,
# every CPU path it has), no tests or docs.
#
# Usage (on Linux, natively or in WSL): benchmarks/openssl.sh [work dir]
#        (default ~/.cache/httpasm/openssl-3.5.9-shared: a Linux filesystem, not /mnt)
# Prints the directory holding libssl.so.3 and libcrypto.so.3. A work dir whose stamp names the
# archive's hash is reused as it is; anything else is rebuilt from scratch.
# =============================================================================
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
archive="$repo/tests/.tools/openssl-3.5.9.tar.gz"
work="${1:-$HOME/.cache/httpasm/openssl-3.5.9-shared}"
lib="$work/prefix/lib64"
[ -f "$archive" ] || { echo "openssl.sh: $archive is missing: run tests/tools.sh first" >&2; exit 2; }
key="$(sha256sum "$archive" | cut -d' ' -f1)"
if [ -f "$lib/libssl.so.3" ] && [ -f "$work/stamp" ] && [ "$(cat "$work/stamp")" = "$key" ]; then
  echo "$lib"
  exit 0
fi

rm -rf "${work:?}"
mkdir -p "$work/src"
log="$work/build.log"
tar -xzf "$archive" -C "$work/src"
(cd "$work/src/openssl-3.5.9" \
  && ./Configure linux-x86_64 shared no-tests no-docs --prefix="$work/prefix" --openssldir="$work/prefix/ssl" \
  && make -j"$(nproc)" && make install_sw) >"$log" 2>&1 \
  || { echo "openssl.sh: the build failed; its log: $log" >&2; tail -30 "$log" >&2; exit 1; }
[ -f "$lib/libssl.so.3" ] || { echo "openssl.sh: no $lib/libssl.so.3 after the install" >&2; exit 1; }
echo "$key" > "$work/stamp"
echo "$lib"
