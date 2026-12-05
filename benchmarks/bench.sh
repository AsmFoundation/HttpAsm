#!/usr/bin/env bash
# =============================================================================
# bench.sh - HttpAsm's benchmark framework from the command line: builds the runner
# (benchmarks/bench: bench.c and its suites, with the rivals compiled in) against the tree's
# libhttpasm.so, and runs it (benchmarks/README.md: the method, the instruments, how to read a
# verdict). Local only: benchmarks run on the developer's machine, never in CI.
#
#   bench.sh [run] [bench options]       time the selected cases (default: every suite)
#   bench.sh ab COMMIT [bench options]   the same, with COMMIT's libhttpasm.so loaded beside the
#                                        tree's as build COMMIT, interleaved in one process: the
#                                        verdict on a change against the commit before it
#   bench.sh icount [bench options]      exact instructions per call under Intel SDE instead of
#                                        times (the CPU SDE presents follows this machine's)
#   bench.sh mca ROUTINE [MODEL...]      llvm-mca's prediction for each version's loops of
#                                        httpasm_ROUTINE (benchmarks/bench/mca.sh)
#
# The bench options (bench.c's header lists them all): --suite tiers|parsers|rivals|tls|quic|all,
# --filter GLOB over "suite/name/input", --quick, --rounds N, --sample-us N, --json PATH,
# --meta KEY=VALUE, --list. Examples:
#   bench.sh --quick --filter 'tiers/field_value_scan/*'
#   bench.sh ab HEAD~1 --suite parsers
#   bench.sh icount --filter 'parsers/h1_chunked_decode/*'
#   bench.sh mca field_value_scan
#
# How it builds (on Linux: natively, or in WSL from Windows, HTTPASM_RUNNER=wsl|native as for
# tests/run-linux.sh): tests/tools.sh fetches the rivals' pinned sources; they are compiled once
# with -O3 -march=native (their best: picohttpparser's and llhttp's SSE4.2 paths need it) into a
# cache outside the repository; bench.c and the suites with -O2, warnings as errors, against
# libhttpasm.so of CONFIG (Release; HTTPASM_BENCH_CONFIG to change it), which must be built
# first (dotnet build HttpAsm.slnx -c Release). The runner finds that library through its
# RUNPATH; an ab build is a git worktree of COMMIT under benchmarks/.ab/, built with dotnet.
# The rivals' OpenSSL is the machine's libssl.so.3 and libcrypto.so.3 (3.0.13 here and on CI);
# HTTPASM_BENCH_OPENSSL=3.5.9 makes it benchmarks/openssl.sh's shared build of the pinned 3.5.9
# (built on first use), put first on the runner's LD_LIBRARY_PATH - every OpenSSL row is then
# 3.5.9's, X25519MLKEM768's handshake among them (3.0 has no ML-KEM).
# HTTPASM_BENCH_LIMBO=1 adds the rivals/x509_limbo rows (M3 step 6g): x509-limbo's 9,807 cases
# judged by both libraries, a call a pass over a group of them - opt-in, as a pass takes seconds
# (ours about 3, OpenSSL's about 10); tests/tools.sh's pinned limbo.json packed by
# benchmarks/bench/limbo.py into the cache.
# =============================================================================
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
config="${HTTPASM_BENCH_CONFIG:-Release}"
bench_openssl="${HTTPASM_BENCH_OPENSSL:-}"
case "$bench_openssl" in
  ""|3.5.9) ;;
  *) echo "bench.sh: HTTPASM_BENCH_OPENSSL=$bench_openssl: only 3.5.9 (benchmarks/openssl.sh) can be asked for" >&2; exit 2 ;;
esac
case "$(uname -s)" in
  MINGW*|MSYS*|CYGWIN*) runner="${HTTPASM_RUNNER:-wsl}" ;;
  *) runner="${HTTPASM_RUNNER:-native}" ;;
esac
command="run"
case "${1:-}" in
  run|ab|icount|mca) command="$1"; shift ;;
esac

native_path() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi; }
# lpath PATH: the path as the Linux side sees it (K:/source/... is /mnt/k/source/... in WSL).
lpath() {
  local p="$1" drive
  if [ "$runner" != wsl ]; then printf '%s' "$p"; return; fi
  p="$(native_path "$p")"
  drive="$(printf '%s' "${p:0:1}" | tr 'A-Z' 'a-z')"
  printf '/mnt/%s%s' "$drive" "${p:2}"
}
# on_linux SCRIPT: runs a bash script on the Linux side, as one string: no double quotes inside
# (wsl.exe's command line), and no set -e around an explicit exit in WSL's login shell.
on_linux() {
  if [ "$runner" = wsl ]; then
    wsl.exe -d "${HTTPASM_WSL_DISTRO:-Ubuntu}" -e bash -lc "$1"
  else
    bash -c "$1"
  fi
}
# quote ARGS...: the arguments as one single-quoted shell word each, for on_linux's string.
quote() {
  local out="" a
  for a in "$@"; do out="$out '${a//\'/\'\\\'\'}'"; done
  printf '%s' "$out"
}

lib="$here/src/HttpAsm/bin/$config/libc/linux-x64/libhttpasm.so"
[ -f "$lib" ] || { echo "bench.sh: build $config first (dotnet build HttpAsm.slnx -c $config)" >&2; exit 2; }
repo="$(lpath "$here")"

if [ "$command" = mca ]; then
  [ $# -ge 1 ] || { echo "usage: bench.sh mca ROUTINE [MODEL...]" >&2; exit 2; }
  on_linux "bash '$repo/benchmarks/bench/mca.sh' '$(lpath "$lib")'$(quote "$@")"
  exit $?
fi

extra=()
repeat=1
if [ "$command" = ab ]; then
  [ $# -ge 1 ] || { echo "usage: bench.sh ab COMMIT [--repeat N] [bench options]" >&2; exit 2; }
  commit="$(git -C "$here" rev-parse --short "$1")"
  shift
  # --repeat N (default 3): the processes the A/B runs in. Each loads the two builds at fresh
  # random addresses, and identical code at another address can run up to 12% faster or slower
  # in one process (branch-predictor and cache-set aliasing: measured 2026-11-26 against an
  # identical copy, where 2.7% of single-process verdicts were wrong, in random directions), so
  # a verdict on a change counts only when every process gives it (0 wrong in that data).
  repeat=3
  if [ "${1:-}" = --repeat ]; then
    [ $# -ge 2 ] && [ "$2" -ge 1 ] 2>/dev/null || { echo "bench.sh: --repeat needs a count" >&2; exit 2; }
    repeat="$2"
    shift 2
  fi
  tree="$here/benchmarks/.ab/$commit"
  # COMMIT's own build, in a worktree of its own (kept: the next A/B against it starts at once).
  if [ ! -f "$tree/src/HttpAsm/bin/$config/libc/linux-x64/libhttpasm.so" ]; then
    [ -d "$tree" ] || git -C "$here" worktree add --detach "$tree" "$commit" >/dev/null
    echo "bench.sh: building $commit's libhttpasm.so ($config) in $tree" >&2
    dotnet build "$tree/src/HttpAsm/HttpAsm.asmproj" -c "$config" -nologo -v q >&2
  fi
  extra=(--build "$commit=$(lpath "$tree/src/HttpAsm/bin/$config/libc/linux-x64/libhttpasm.so")")
fi
# icount: SDE as tests/tools.sh pins it, unpacked where run-linux.sh unpacks it (WSL: the Linux
# home; natively: tests/.tools/sde), here if no test run has yet. The path goes into the Linux
# side's script unquoted ($s expands there).
icount=""
sde_setup=":"
if [ "$command" = icount ]; then
  sde_archive="$(grep -m1 '^sde_archive=' "$here/tests/tools.sh" | cut -d= -f2)"
  if [ "$runner" = wsl ]; then
    sde_setup="s=\$HOME/.cache/httpasm/sde; [ -x \$s/sde64 ] || { mkdir -p \$s && tar -xJf \$t/$sde_archive -C \$s --strip-components=1; } || exit 1"
  else
    sde_setup="s='$here/tests/.tools/sde'"
  fi
  icount=" --icount \$s/sde64"
fi

bash "$here/tests/tools.sh" >/dev/null
build='$HOME/.cache/httpasm/bench'
[ "$runner" = native ] && build="$here/benchmarks/.build"
output="$(mktemp)"
trap 'rm -f "$output"' EXIT
set +e
on_linux "b=$build; r='$repo'; t=\$r/tests/.tools; lib=\$r/src/HttpAsm/bin/$config/libc/linux-x64
  mkdir -p \$b/rivals \$b/ng
  [ -d \$b/ng/lib ] || tar -xJf \$t/nghttp2-1.71.0.tar.xz -C \$b/ng --strip-components=1
  ng=\$b/ng/lib
  if [ ! -f \$b/rivals/done ]; then
    cc -O3 -march=native -w -c \$t/picohttpparser-dd573d8/picohttpparser.c -o \$b/rivals/pico.o &&
    cc -O3 -march=native -w -I \$t/llhttp-9.4.4 -c \$t/llhttp-9.4.4/llhttp.c -o \$b/rivals/llhttp.o &&
    cc -O3 -march=native -w -I \$t/llhttp-9.4.4 -c \$t/llhttp-9.4.4/api.c -o \$b/rivals/llapi.o &&
    cc -O3 -march=native -w -I \$t/llhttp-9.4.4 -c \$t/llhttp-9.4.4/http.c -o \$b/rivals/llhttp_http.o || exit 1
    for s in nghttp2_hd nghttp2_hd_huffman nghttp2_hd_huffman_data nghttp2_buf nghttp2_rcbuf nghttp2_mem nghttp2_helper nghttp2_debug nghttp2_version; do
      cc -O3 -march=native -w -DHAVE_ARPA_INET_H -DHAVE_NETINET_IN_H -I \$ng/includes -c \$ng/\$s.c -o \$b/rivals/\$s.o || exit 1
    done
    touch \$b/rivals/done
  fi
  mk=\$b/mlkem-native
  [ -d \$mk/mlkem ] || { mkdir -p \$mk && tar -xzf \$t/mlkem-native-2.1.0.tar.gz -C \$mk --strip-components=1; } || exit 1
  ex=\$mk/examples/monolithic_build_multilevel_native
  if [ ! \$b/rivals/mlkem.done -nt \$r/benchmarks/bench/rival_mlkem.c ]; then
    cc -O3 -march=native -w -DMLK_FORCE_X86_64 -I \$ex -I \$ex/mlkem_native -c \$r/benchmarks/bench/rival_mlkem.c \
      -o \$b/rivals/mlkem_native.o &&
    cc -O3 -march=native -w -DMLK_FORCE_X86_64 -DMLK_CONFIG_MULTILEVEL_WITH_SHARED -I \$ex -I \$ex/mlkem_native \
      -c \$ex/mlkem_native/mlkem_native_asm.S -o \$b/rivals/mlkem_native_asm.o || exit 1
    touch \$b/rivals/mlkem.done
  fi
  cc -O2 -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -I \$r/src/HttpAsm/include -I \$t/llhttp-9.4.4 \
    -I \$t/picohttpparser-dd573d8 -I \$ng/includes \$r/benchmarks/bench/bench.c \$r/benchmarks/bench/suite_*.c \
    \$b/rivals/*.o -ldl -Wl,-rpath,\$lib -o \$b/bench || exit 1
  # the tls suite's keys and self-signed certificates for localhost (made once with openssl)
  k=\$b/tls
  if [ ! -f \$k/done ]; then
    mkdir -p \$k &&
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out \$k/p256.key 2>/dev/null &&
    openssl req -new -x509 -key \$k/p256.key -out \$k/p256.crt -days 3650 -subj /CN=localhost 2>/dev/null &&
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out \$k/rsa2048.key 2>/dev/null &&
    openssl req -new -x509 -key \$k/rsa2048.key -out \$k/rsa2048.crt -days 3650 -subj /CN=localhost 2>/dev/null &&
    touch \$k/done || exit 1
  fi
  # (M3 step 6f) the validated handshakes' chain, as the path cases' ECDSA chain: a P-384 root, a
  # P-256 CA under it, a P-256 leaf for localhost (serverAuth, digitalSignature); chain.crt is what
  # the server sends (leaf, CA), root.crt what the clients trust. Its own marker: a cache made
  # before it has the keys above and not these.
  if [ ! -f \$k/chain.done ]; then
    printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n' > \$k/ca.ext &&
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n' > \$k/leaf.ext &&
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out \$k/root.key 2>/dev/null &&
    openssl req -new -x509 -key \$k/root.key -out \$k/root.crt -days 3650 -subj '/CN=HttpAsm Bench TLS Root' 2>/dev/null &&
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out \$k/ca.key 2>/dev/null &&
    openssl req -new -key \$k/ca.key -subj '/CN=HttpAsm Bench TLS CA' -out \$k/ca.csr 2>/dev/null &&
    openssl x509 -req -in \$k/ca.csr -CA \$k/root.crt -CAkey \$k/root.key -days 3650 -extfile \$k/ca.ext -out \$k/ca.crt 2>/dev/null &&
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out \$k/chain.key 2>/dev/null &&
    openssl req -new -key \$k/chain.key -subj /CN=localhost -out \$k/leaf.csr 2>/dev/null &&
    openssl x509 -req -in \$k/leaf.csr -CA \$k/ca.crt -CAkey \$k/ca.key -days 3650 -extfile \$k/leaf.ext -out \$k/leaf.crt 2>/dev/null &&
    cat \$k/leaf.crt \$k/ca.crt > \$k/chain.crt &&
    openssl verify -CAfile \$k/root.crt -untrusted \$k/ca.crt -purpose sslserver \$k/leaf.crt >/dev/null &&
    touch \$k/chain.done || exit 1
  fi
  # (M3 step 7c) the stapled handshake's response: the CA's good OCSP answer about the leaf (a
  # SHA-256 CertID, the responder by its key hash, no nonce, no certificates), made afresh every
  # run - current for a day from now, as both clients judge it by the real clock. (The serial is
  # hex digits alone: unquoted, as on_linux's string takes no double quotes.)
  printf 'V\t351231235959Z\t\t%s\tunknown\t/CN=localhost\n' \$(openssl x509 -in \$k/leaf.crt -noout -serial | cut -d= -f2) > \$k/ocsp.index &&
  openssl ocsp -sha256 -issuer \$k/ca.crt -cert \$k/leaf.crt -no_nonce -reqout \$k/ocsp.req >/dev/null 2>&1 &&
  openssl ocsp -index \$k/ocsp.index -rsigner \$k/ca.crt -rkey \$k/ca.key -CA \$k/ca.crt -reqin \$k/ocsp.req \
    -respout \$k/staple.der -ndays 1 -resp_no_certs -resp_key_id >/dev/null 2>&1 || exit 1
  export BENCH_TLS_DIR=\$k
  # the rivals' PKCS #12 cases read the committed fixtures (M3 step 5)
  export BENCH_PKCS12_DIR=\$r/tests/HttpAsm.Tests/data/pkcs12
  # and the certificate signature cases OpenSSL's self-signed certificates (M3 step 6a)
  export BENCH_CERTSIG_DIR=\$r/tests/HttpAsm.Tests/data/certsig
  # and the trust store cases the machine's bundle (M3 step 6b; BENCH_TRUST_BUNDLE chooses another)
  export BENCH_TRUST_BUNDLE=\${BENCH_TRUST_BUNDLE:-/etc/ssl/certs/ca-certificates.crt}
  # and the path validation cases the committed chains (M3 step 6c: PathTests.WritesTheBenchmarksChains)
  export BENCH_PATH_DIR=\$r/tests/HttpAsm.Tests/data/path
  # and the revocation cases the committed CRLs (M3 step 7a: RevocationTests.WritesTheBenchmarksCrls)
  export BENCH_REVOCATION_DIR=\$r/tests/HttpAsm.Tests/data/revocation
  # and the OCSP cases the committed responses (M3 step 7b: OcspValidationTests.WritesTheBenchmarksOcsp)
  export BENCH_OCSP_DIR=\$r/tests/HttpAsm.Tests/data/ocsp
  # HTTPASM_BENCH_LIMBO=1: x509-limbo's suite as rows too (M3 step 6g; opt-in - a pass over its
  # 9,807 cases takes seconds, ours about 3, OpenSSL's about 10), packed once per pin by
  # benchmarks/bench/limbo.py (the system's python3: a python3 earlier on PATH may be a Windows
  # one under WSL)
  if [ '${HTTPASM_BENCH_LIMBO:-}' = 1 ]; then
    py=/usr/bin/python3; [ -x \$py ] || py=python3
    lt=\$r/tests/HttpAsm.Tests/data/limbo
    if [ ! \$b/limbo.bin -nt \$t/limbo/limbo.json ] || [ ! \$b/limbo.bin -nt \$r/benchmarks/bench/limbo.py ] \
      || [ ! \$b/limbo.bin -nt \$lt/deviations.tsv ] || [ ! \$b/limbo.bin -nt \$lt/openssl-3.5.9.tsv ]; then
      \$py -I \$r/benchmarks/bench/limbo.py \$t/limbo/limbo.json \$lt/deviations.tsv \$lt/openssl-3.5.9.tsv \$b/limbo.bin || exit 1
    fi
    export BENCH_LIMBO=\$b/limbo.bin
  fi
  # HTTPASM_BENCH_OPENSSL=3.5.9: the rivals' libssl and libcrypto from benchmarks/openssl.sh's build
  if [ '$bench_openssl' = 3.5.9 ]; then o=\$(bash \$r/benchmarks/openssl.sh) || exit 1; export LD_LIBRARY_PATH=\$o; fi
  $sde_setup
  for i in \$(seq 1 $repeat); do
    [ $repeat -gt 1 ] && echo && echo == process \$i of $repeat
    \$b/bench$icount$(quote "${extra[@]}" "$@") || exit \$?
  done" | tee "$output"
status=${PIPESTATUS[0]}
set -e
[ "$status" -eq 0 ] || exit "$status"

# The A/B's verdict over the processes: per case and tier, each process's "speedup of current
# over COMMIT" line; the change is proven faster (or slower) only when all of them say so.
if [ "$command" = ab ] && [ "$repeat" -gt 1 ]; then
  echo
  echo "== A/B over $repeat processes: speedup of the tree (current) over $commit, a verdict only when every process gives it"
  awk -v n="$repeat" '
    /^[a-z]+\/[^ ]+\/.*  \(/ { c = $0; sub(/  \(.*/, "", c); next }
    /speedup of current over/ {
      # "speedup of current over COMMIT at TIER: RATIOx [LOW-HIGH] VERDICT"
      tier = $7; sub(/:$/, "", tier); key = c "  " tier
      if (!(key in count)) order[++keys] = key
      count[key]++; ratios[key] = ratios[key] " " $8; verdicts[key] = verdicts[key] " " $NF
      seen[key, $NF]++
    }
    END {
      for (i = 1; i <= keys; i++) {
        k = order[i]
        if (seen[k, "faster"] == n) say = "FASTER (proven)"
        else if (seen[k, "slower"] == n) say = "SLOWER (proven)"
        else if (seen[k, "noise"] == n) say = "no difference"
        else say = "not proven (the processes disagree)"
        printf "  %-56s %-36s %s\n", k, ratios[k], say
      }
    }' "$output"
fi
