#!/usr/bin/env bash
# =============================================================================
# one.sh - builds one fuzzer and runs it: tests/fuzz/run.sh's Linux half, run on Linux (natively,
# or in WSL from Windows). run.sh builds the Fuzz configuration and fetches the tools first.
#
#   1. The reference implementations a differential fuzzer compares against (tests/tools.sh
#      fetches them, pinned): compiled once into WORK/refs/, with libFuzzer's coverage, so the
#      fuzzer explores their paths too, and the sanitizers, so their faults surface as well.
#      They are never part of HttpAsm. -w: their own warnings are not ours to fix.
#   2. The fuzzer: tests/fuzz/NAME.c with clang -fsanitize=fuzzer,address,undefined, linked
#      with the core's Fuzz objects (their markers are libFuzzer's extra counters), cpu_abi.o
#      (httpasm_cpu_limit and the constructor applying HTTPASM_CPU) and its references.
#   3. The run: SECONDS long, -timeout=10 (a parser call takes microseconds: 10 s is a hang),
#      the dictionary tests/fuzz/NAME.dict when there is one, the committed seeds and the
#      working corpus WORK/corpus/NAME. A finding lands in WORK/findings/STAMP-NAME-* and is
#      printed in base64, so a CI log alone reproduces it.
#
# Usage: one.sh WORK NAME SECONDS STAMP        (SECONDS "merge": minimize into the committed
#        corpus, tests/fuzz/corpus/NAME/, instead of fuzzing; see below)
# Exit status: the fuzzer's (0: no finding; 77 for a crash, 70 for a hang, as libFuzzer
# reports them), or the build's failure.
# =============================================================================
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work="$1"
name="$2"
seconds="$3"
stamp="$4"
mkdir -p "$work/corpus/$name" "$work/bin" "$work/findings" "$work/refs"
cd "$repo"

refcflags=(-g -O1 -w -fsanitize=fuzzer-no-link,address,undefined)

# nghttp2_objects: nghttp2 1.71.0's HPACK sources, compiled once; prints the objects. The
# tarball is unpacked here, on Linux, beside its objects.
nghttp2_objects() {
  local dir="$work/refs/nghttp2-1.71.0" src obj
  if [ ! -d "$dir/lib" ]; then
    mkdir -p "$dir"
    tar -xJf "$repo/tests/.tools/nghttp2-1.71.0.tar.xz" -C "$dir" --strip-components=1
  fi
  mkdir -p "$dir/obj"
  for src in nghttp2_hd nghttp2_hd_huffman nghttp2_hd_huffman_data nghttp2_buf nghttp2_rcbuf nghttp2_mem \
             nghttp2_helper nghttp2_debug nghttp2_version; do
    obj="$dir/obj/$src.o"
    if [ ! -f "$obj" ]; then
      # The two HAVE_ macros are what nghttp2's configure would find on Linux: htons and its
      # kin come from <arpa/inet.h>, which nghttp2_net.h includes only when told so.
      clang "${refcflags[@]}" -DHAVE_ARPA_INET_H -DHAVE_NETINET_IN_H -I "$dir/lib/includes" -c "$dir/lib/$src.c" -o "$obj" >&2
    fi
    printf '%s\n' "$obj"
  done
}

# nghttp3_objects: (M4 step 7a) nghttp3 1.19.0's QPACK sources and what they need, compiled once;
# prints the objects. The tarball is unpacked here, on Linux, beside its objects; its
# lib/includes/nghttp3/version.h comes generated in the release, and no config.h is needed (none
# of the sources includes it unless HAVE_CONFIG_H is defined). NGHTTP3_DEFS are what nghttp3's
# configure finds on glibc Linux, so it is built as its own Linux build is: without them
# nghttp3_conv.h includes neither <arpa/inet.h> nor <endian.h>, and clang refuses
# nghttp3_qpack_huffman.c's then-undeclared htonl (an error since clang 16, whatever -w says) -
# which, inside the process substitution below, cut the object list short and failed the link.
NGHTTP3_DEFS=(-DHAVE_ARPA_INET_H -DHAVE_NETINET_IN_H -DHAVE_BYTESWAP_H -DHAVE_ENDIAN_H -DHAVE_UNISTD_H
              -DHAVE_DECL_BE64TOH=1 -DHAVE_DECL_BSWAP_64=1)
nghttp3_objects() {
  local dir="$work/refs/nghttp3-1.19.0" src obj
  if [ ! -d "$dir/lib" ]; then
    mkdir -p "$dir"
    tar -xJf "$repo/tests/.tools/nghttp3-1.19.0.tar.xz" -C "$dir" --strip-components=1
  fi
  mkdir -p "$dir/obj"
  for src in nghttp3_qpack nghttp3_qpack_huffman nghttp3_qpack_huffman_data nghttp3_rcbuf nghttp3_map nghttp3_ksl \
             nghttp3_pq nghttp3_buf nghttp3_ringbuf nghttp3_str nghttp3_debug nghttp3_mem nghttp3_unreachable \
             nghttp3_balloc nghttp3_objalloc nghttp3_opl nghttp3_err; do
    obj="$dir/obj/$src.o"
    if [ ! -f "$obj" ]; then
      clang "${refcflags[@]}" "${NGHTTP3_DEFS[@]}" -I "$dir/lib/includes" -I "$dir/lib" -c "$dir/lib/$src.c" -o "$obj" >&2
    fi
    printf '%s\n' "$obj"
  done
}

# source_objects DIR NAME SOURCES...: the pinned sources tests/.tools/DIR/SOURCE.c compiled once
# into WORK/refs/NAME/; prints the objects.
source_objects() {
  local dir="$repo/tests/.tools/$1" out="$work/refs/$2" src
  shift 2
  mkdir -p "$out"
  for src in "$@"; do
    if [ ! -f "$out/$src.o" ]; then
      clang "${refcflags[@]}" -I "$dir" -c "$dir/$src.c" -o "$out/$src.o" >&2
    fi
    printf '%s\n' "$out/$src.o"
  done
}

# The certificate compression codecs' references (zlib, brotli, zstd): their archives, sources
# and flags, shared with replay.sh.
# shellcheck source=codecs.sh
. "$repo/tests/fuzz/codecs.sh"
TOOLS="$repo/tests/.tools"
# uriparser, the redirects' reference (M5's client, C5), shared with replay.sh.
# shellcheck source=uriparser.sh
. "$repo/tests/fuzz/uriparser.sh"

# The fuzzer's references: objects to link and the include directories its source needs; and
# the fuzzer whose seeds and dictionary it shares (a differential fuzzer reads its plain
# twin's input format, so the twin's seeds and words serve it unchanged).
refs=()
includes=()
twin="$name"
case "$name" in
  hpack_nghttp2)
    mapfile -t refs < <(nghttp2_objects)
    includes=(-I "$work/refs/nghttp2-1.71.0/lib/includes")
    twin=hpack
    ;;
  qpack_nghttp3)
    # (M4 step 7a) Its own input format (field lists): its own seeds.
    mapfile -t refs < <(nghttp3_objects)
    includes=(-I "$work/refs/nghttp3-1.19.0/lib/includes")
    ;;
  h1_request_diff)
    mapfile -t refs < <(source_objects llhttp-9.4.4 llhttp-9.4.4 llhttp api http; source_objects picohttpparser-dd573d8 picohttpparser-dd573d8 picohttpparser)
    includes=(-I "$repo/tests/.tools/llhttp-9.4.4" -I "$repo/tests/.tools/picohttpparser-dd573d8")
    twin=h1_request
    ;;
  zlib|brotli|zstd|coding_deflate|coding_brotli|coding_zstd)
    # the certificate compression codecs, and (M5's client, C5) the content codings undone piece by piece
    mapfile -t refs < <(codec_objects "$(codec_of "$name")" "$work/refs" clang "${refcflags[@]}")
    includes=(-I "$(codec_include "$(codec_of "$name")" "$work/refs")")
    ;;
  redirect)
    # (M5's client, C5) uriparser resolves the same references.
    mapfile -t refs < <(uriparser_objects "$TOOLS" "$work/refs" clang "${refcflags[@]}")
    includes=(-DURI_NO_UNICODE -DURI_STATIC_BUILD -I "$work/refs/uriparser-1.0.3/include")
    ;;
  h2_client|h2_reads)
    # (M5's client, C3d step 3) the upstream client's HTTP/2 against a hostile server in the process: the whole
    # library, as client's (the drivers, the upstream client, uh2.asm), and nghttp2's HPACK inflater - the
    # independent reading of every answer the client accepts. (C4h) h2_reads, its readers against a server that keeps to
    # their windows, reads the client's requests with it.
    mapfile -t refs < <(find src/HttpAsm/obj/Fuzz -name '*.o' -not -path '*/stubs/*' -not -name 'cpu_abi.o' | sort; nghttp2_objects)
    includes=(-I "$work/refs/nghttp2-1.71.0/lib/includes")
    ;;
  server|client|server_tls|client_tls|fetch|crl_load|online|quic_server|quic_heap|quic_table|quic_client|h1_reads|h3_client|cookies|tunnel|pinned|pools)
    # The whole library, not only cpu_abi.o: the drivers (server.c), the client (client.c), the
    # fetcher over it and the CRL file loader (fetch.c, crl_load.c: M3 step 7d), the online
    # verification over the fetcher (online.c: 7d's second part) are what these fuzzers are for. The SDK's
    # libc stubs (asm/stubs/) stay out: the real libc is linked. The HTTPS twins (M2 step 5:
    # server.c and client.c compiled with FUZZ_TLS) take their cleartext twin's seeds and
    # dictionary: the inputs are the same plaintext, the first octet's two more bits aside. (M4 step 6b)
    # quic_server, the server's QUIC datapath through a UDP socket, as server's is through TCP; quic_heap,
    # the driver's timer heap called directly (timers.o: internal to the library); quic_table, the driver's
    # connection ID table through its hidden test entry points (quic_driver.o). (M4 step 9d) quic_client,
    # the HTTP/3 client (client_quic.o over client.o) against a hostile server of the library's own QUIC; (M5's
    # client, C4f) h3_client, the upstream client over HTTP/3 (uh3.o over uh2.o) against the same; (C5) cookies, the
    # cookie store (cookies.o); tunnel, the upstream client's way through a proxy (tunnel.o over socks.o) against a hostile one; pinned,
    # its connections that one caller keeps (pinned.o) against a hostile origin; pools, what its workers keep of many upstreams (pools.o);
    # h1_reads, what the readers of its streamed answers get over HTTP/1.1 (upstream.o over chunked.o and the core's TLS).
    mapfile -t refs < <(find src/HttpAsm/obj/Fuzz -name '*.o' -not -path '*/stubs/*' -not -name 'cpu_abi.o' | sort)
    case "$name" in
      server_tls) twin=server ;;
      client_tls) twin=client ;;
      quic_table) includes=(-Wl,--wrap=calloc) ;;       # (its calloc, which finds no memory where an input says so)
    esac
    ;;
esac

# A differential fuzzer's triaged differences (tests/fuzz/NAME.triage), read through
# HTTPASM_FUZZ_TRIAGE: each line a class of verdict difference and the RFC's reason it is right.
if [ -f "$repo/tests/fuzz/$name.triage" ]; then export HTTPASM_FUZZ_TRIAGE="$repo/tests/fuzz/$name.triage"; fi

mapfile -t core < <(find src/HttpAsm.Core/obj/Fuzz -name '*.o' | sort)
mapfile -t lib < <(find src/HttpAsm/obj/Fuzz -name 'cpu_abi.o')
clang -g -O1 -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -fsanitize=fuzzer,address,undefined \
  -Wl,-z,noexecstack -I src/HttpAsm/include "${includes[@]}" "tests/fuzz/$name.c" "${core[@]}" "${lib[@]}" \
  "${refs[@]}" -lm -o "$work/bin/$name"

seeds=()
if [ -d "$repo/tests/fuzz/seeds/$twin" ]; then seeds=("$repo/tests/fuzz/seeds/$twin"); fi
dict=()
if [ -f "$repo/tests/fuzz/$twin.dict" ]; then dict=("-dict=$repo/tests/fuzz/$twin.dict"); fi

code=0
if [ "$seconds" = merge ]; then
  # The committed corpus, minimized: libFuzzer's merge keeps, from the committed corpus, the
  # working corpus and the seeds, the smallest set of inputs that reaches every feature any of
  # them reaches, into an empty directory, which then replaces tests/fuzz/corpus/NAME/.
  # tests/fuzz/replay.sh runs it as tests; refreshing it is a commit of its own.
  fresh="$work/merge-$name"
  rm -rf "${fresh:?}"
  mkdir -p "$fresh" "$repo/tests/fuzz/corpus/$name"
  (cd "$work/bin" && "./$name" -merge=1 -max_len=65536 -timeout=10 "${dict[@]}" "$fresh" "$repo/tests/fuzz/corpus/$name" \
    "$work/corpus/$name" "${seeds[@]}") || code=$?
  if [ "$code" -eq 0 ]; then
    rm -rf "${repo:?}/tests/fuzz/corpus/$name"
    mv "$fresh" "$repo/tests/fuzz/corpus/$name"
    echo "one.sh: tests/fuzz/corpus/$name: $(ls "$repo/tests/fuzz/corpus/$name" | wc -l) inputs"
  fi
  exit "$code"
fi
(cd "$work/bin" && "./$name" -max_len=65536 -max_total_time="$seconds" -timeout=10 -print_final_stats=1 "${dict[@]}" \
  "-artifact_prefix=$work/findings/$stamp-$name-" "$work/corpus/$name" "${seeds[@]}") || code=$?
for f in "$work/findings/$stamp-$name-"*; do
  if [ -f "$f" ]; then
    echo "one.sh: finding $f, $(stat -c %s "$f") octets, in base64:"
    base64 -w 0 "$f"
    echo
  fi
done
# This script runs as a child of WSL's login shell, not as it, so ~/.bash_logout never runs at
# this exit and the status passes through (run.sh's on_linux keeps set -e out of that shell).
exit "$code"
