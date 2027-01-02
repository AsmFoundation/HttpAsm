#!/usr/bin/env bash
# =============================================================================
# replay.sh - builds each fuzzer's harness with tests/fuzz/replay.c instead of libFuzzer and runs
# it on the fuzzer's committed seeds and minimized corpus: the fuzzers' invariants as
# deterministic tests. Linux only: tests/run-linux.sh calls it on the Linux side.
#
#   CONFIG Release: against the Release build's objects - a regression run of every input the
#     fuzzers ever kept, with every check, on each test run.
#   CONFIG Coverage: against the Coverage build's objects, with coverage_rt.o, so each replay's
#     exit writes its marks to HTTPASM_COVERAGE_DIR and the blocks the fuzzers reached count
#     in tests/coverage/run.sh's report.
#
# The references the differential fuzzers compare against (tests/tools.sh fetches them) are
# compiled plainly (-O1, no sanitizer) once into OUT/refs/.
#
# Usage: tests/fuzz/replay.sh CONFIG OUT [fuzzer names...]     (default: every fuzzer)
# Exit status: 0 when every replay passed; else the first failure's (a broken invariant aborts
# its replay, which names the input).
# =============================================================================
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
config="$1"
out="$2"
shift 2
names=("$@")
if [ "${#names[@]}" -eq 0 ]; then
  for f in "$repo"/tests/fuzz/*.c; do
    n="$(basename "$f" .c)"
    [ "$n" = replay ] || names+=("$n")
  done
fi
mkdir -p "$out/refs"
cd "$repo"
tools="$repo/tests/.tools"

# ref_objects NAME DIR SOURCES...: tests/.tools/DIR/SOURCE.c compiled once into OUT/refs/NAME/;
# prints the objects. Extra flags come from REFFLAGS.
ref_objects() {
  local name="$1" dir="$2" src
  shift 2
  mkdir -p "$out/refs/$name"
  for src in "$@"; do
    if [ ! -f "$out/refs/$name/$(basename "$src").o" ]; then
      cc -O1 -g -w ${REFFLAGS:-} -I "$dir" -c "$dir/$src.c" -o "$out/refs/$name/$(basename "$src").o" >&2
    fi
    printf '%s\n' "$out/refs/$name/$(basename "$src").o"
  done
}

# The certificate compression codecs' references (zlib, brotli, zstd), as one.sh builds them.
# shellcheck source=codecs.sh
. "$repo/tests/fuzz/codecs.sh"
TOOLS="$tools"
# uriparser, the redirects' reference (M5's client, C5), as one.sh builds it.
# shellcheck source=uriparser.sh
. "$repo/tests/fuzz/uriparser.sh"

mapfile -t core < <(find "src/HttpAsm.Core/obj/$config" -name '*.o' | sort)
[ "${#core[@]}" -gt 0 ] || { echo "replay.sh: no $config objects: build $config first" >&2; exit 2; }
status=0
for name in "${names[@]}"; do
  refs=()
  includes=()
  twin="$name"
  # The library: cpu_abi.o (the tiers) for the codec fuzzers, every object but the SDK's libc
  # stubs for the server's, the client's, the fetcher's (M3 step 7d), the online
  # verification's (7d's second part), the QUIC server's, its timer heap's and its ID table's (M4 step
  # 6b), the HTTP/3 client's (M4 step 9d), the upstream client's over HTTP/3 (M5's client, C4f), through a proxy, with a pinned connection, with many upstreams and with readers over HTTP/1.1 (C5),
  # the cookie store's (C5); and coverage_rt.o whenever the build has it (Coverage).
  if [ "$name" = server ] || [ "$name" = client ] || [ "$name" = server_tls ] || [ "$name" = client_tls ] || [ "$name" = fetch ] \
    || [ "$name" = crl_load ] || [ "$name" = online ] || [ "$name" = quic_server ] || [ "$name" = quic_heap ] \
    || [ "$name" = quic_table ] || [ "$name" = quic_client ] || [ "$name" = h2_client ] || [ "$name" = h2_reads ] \
    || [ "$name" = h3_client ] || [ "$name" = cookies ] || [ "$name" = tunnel ] || [ "$name" = pinned ] || [ "$name" = pools ] || [ "$name" = h1_reads ]; then
    mapfile -t lib < <(find "src/HttpAsm/obj/$config" -name '*.o' -not -path '*/stubs/*' | sort)
  else
    mapfile -t lib < <(find "src/HttpAsm/obj/$config" \( -name 'cpu_abi.o' -o -name 'coverage_rt.o' \) | sort)
  fi
  case "$name" in
    hpack_nghttp2)
      ng="$out/refs/nghttp2-1.71.0"
      if [ ! -d "$ng/lib" ]; then
        mkdir -p "$ng"
        tar -xJf "$tools/nghttp2-1.71.0.tar.xz" -C "$ng" --strip-components=1
      fi
      mapfile -t refs < <(REFFLAGS="-DHAVE_ARPA_INET_H -DHAVE_NETINET_IN_H -I $ng/lib/includes" ref_objects nghttp2 "$ng/lib" \
        nghttp2_hd nghttp2_hd_huffman nghttp2_hd_huffman_data nghttp2_buf nghttp2_rcbuf nghttp2_mem nghttp2_helper nghttp2_debug nghttp2_version)
      includes=(-I "$ng/lib/includes")
      twin=hpack
      ;;
    qpack_nghttp3)
      # (M4 step 7a) nghttp3 1.19.0's QPACK and what it needs (one.sh's list), its own seeds; built
      # with what its configure finds on glibc Linux (one.sh's NGHTTP3_DEFS, which say why: gcc
      # would take the undeclared htonl with -w and build something configure never would).
      ng3="$out/refs/nghttp3-1.19.0"
      if [ ! -d "$ng3/lib" ]; then
        mkdir -p "$ng3"
        tar -xJf "$tools/nghttp3-1.19.0.tar.xz" -C "$ng3" --strip-components=1
      fi
      mapfile -t refs < <(REFFLAGS="-DHAVE_ARPA_INET_H -DHAVE_NETINET_IN_H -DHAVE_BYTESWAP_H -DHAVE_ENDIAN_H -DHAVE_UNISTD_H \
-DHAVE_DECL_BE64TOH=1 -DHAVE_DECL_BSWAP_64=1 -I $ng3/lib/includes" ref_objects nghttp3 "$ng3/lib" \
        nghttp3_qpack nghttp3_qpack_huffman nghttp3_qpack_huffman_data nghttp3_rcbuf nghttp3_map nghttp3_ksl nghttp3_pq \
        nghttp3_buf nghttp3_ringbuf nghttp3_str nghttp3_debug nghttp3_mem nghttp3_unreachable nghttp3_balloc \
        nghttp3_objalloc nghttp3_opl nghttp3_err)
      includes=(-I "$ng3/lib/includes")
      ;;
    h1_request_diff)
      mapfile -t refs < <(ref_objects llhttp "$tools/llhttp-9.4.4" llhttp api http; ref_objects pico "$tools/picohttpparser-dd573d8" picohttpparser)
      includes=(-I "$tools/llhttp-9.4.4" -I "$tools/picohttpparser-dd573d8")
      twin=h1_request
      export HTTPASM_FUZZ_TRIAGE="$repo/tests/fuzz/h1_request_diff.triage"
      ;;
    zlib|brotli|zstd|coding_deflate|coding_brotli|coding_zstd)
      mapfile -t refs < <(codec_objects "$(codec_of "$name")" "$out/refs" cc -O1 -g -w)
      includes=(-I "$(codec_include "$(codec_of "$name")" "$out/refs")")
      ;;
    redirect)
      # (M5's client, C5) uriparser resolves the same references (uriparser.sh).
      mapfile -t refs < <(uriparser_objects "$tools" "$out/refs" cc -O1 -g -w)
      includes=(-DURI_NO_UNICODE -DURI_STATIC_BUILD -I "$out/refs/uriparser-1.0.3/include")
      ;;
    h2_client|h2_reads)
      # (M5's client, C3d step 3) the whole library (above) and nghttp2's HPACK, hpack_nghttp2's objects: the
      # independent reading of the answers the client accepts, (C4h) h2_reads' of its requests. Each its own seeds.
      ng="$out/refs/nghttp2-1.71.0"
      if [ ! -d "$ng/lib" ]; then
        mkdir -p "$ng"
        tar -xJf "$tools/nghttp2-1.71.0.tar.xz" -C "$ng" --strip-components=1
      fi
      mapfile -t refs < <(REFFLAGS="-DHAVE_ARPA_INET_H -DHAVE_NETINET_IN_H -I $ng/lib/includes" ref_objects nghttp2 "$ng/lib" \
        nghttp2_hd nghttp2_hd_huffman nghttp2_hd_huffman_data nghttp2_buf nghttp2_rcbuf nghttp2_mem nghttp2_helper nghttp2_debug nghttp2_version)
      includes=(-I "$ng/lib/includes")
      ;;
    server_tls|client_tls)
      # the HTTPS twins (M2 step 5) replay their cleartext twin's seeds (one.sh's rule)
      twin="${name%_tls}"
      ;;
    quic_table)
      includes=(-Wl,--wrap=calloc)      # (its calloc, which finds no memory where an input says so, as one.sh links it)
      ;;
  esac
  program="$out/replay-$name"
  cc -O1 -g -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -Wl,-z,noexecstack -I src/HttpAsm/include "${includes[@]}" \
    "tests/fuzz/$name.c" tests/fuzz/replay.c "${core[@]}" "${lib[@]}" "${refs[@]}" -lpthread -lm -o "$program"
  inputs=()
  [ -d "tests/fuzz/seeds/$twin" ] && inputs+=("tests/fuzz/seeds/$twin")
  [ -d "tests/fuzz/corpus/$name" ] && inputs+=("tests/fuzz/corpus/$name")
  if [ "${#inputs[@]}" -eq 0 ]; then
    echo "replay.sh: $name has no seeds or corpus" >&2
    continue
  fi
  printf 'replay.sh: %s: ' "$name"
  "$program" "${inputs[@]}" || { code=$?; echo "replay.sh: $name failed ($code)" >&2; [ "$status" -ne 0 ] || status=$code; }
done
exit "$status"
