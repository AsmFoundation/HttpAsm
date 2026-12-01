#!/usr/bin/env bash
# =============================================================================
# run.sh - tlsfuzzer, the TLS suite of scripted probes (each script a set of conversations, each
# probe one connection whose every message tlsfuzzer writes and whose every answer it checks),
# against httpasm-serve (docs/DESIGN.md M2 step 6d).
#
#   1. builds tests/interop/serve.c against the built libhttpasm.so (RPATH to it, warnings as
#      errors): the server every script talks to;
#   2. fetches tlsfuzzer and tlslite-ng (its TLS implementation in Python) at the pinned commits
#      below into the cache (a shallow fetch of each commit);
#   3. makes a venv with tlslite-ng from that checkout and the pinned packages: ecdsa (its EC
#      arithmetic), brotli, zstandard and zstd (certificate compression: the scripts import both
#      zstd bindings), kyber-py (ML-KEM's shares);
#   4. runs tlsfuzzer's tests/scripts_retention.py with tests/tlsfuzzer/httpasm.json: twelve
#      configurations of httpasm-serve (the RSA certificate with the defaults and with
#      max_message 131,396; certificate compression; client authentication; RSASSA-PSS, ECDSA on
#      three curves, Ed25519 and Ed448 certificates; the echo server with post-handshake
#      authentication and our own KeyUpdate), 59 script runs, every probe of each (-n 0) unless
#      its entry says otherwise - each expected failure (-x, with the text its failure must
#      carry: -X) and each exclusion (-e) explained in the entry's "comment";
#   5. prints the counts and the failing scripts (the whole output kept: the log below).
#
# The scripts not run, and why:
#   test-tls13-ecdhe-brainpool-curves.py, test-tls13-ecdsa-brainpool-in-certificate-verify.py:
#     the brainpool groups and schemes (RFC 8734) are not built;
#   test-tls13-mldsa-in-certificate-verify.py: ML-DSA certificates are not built;
#   test-tls13-psk_dhe_ke.py, test-tls13-psk_ke.py: external PSKs (4.2.11's out-of-band keys) are
#     not in the API: a PSK is a ticket of ours;
#   test-tls13-non-support.py: for servers without TLS 1.3;
#   test-tls13-minerva.py: a timing measurement (ECDSA nonce leakage) that wants a statistical
#     campaign of its own - the constant-time checks of tests/ct cover the signing.
#
# The pins: a new tlsfuzzer brings new probes and new expectations; a new pin is reviewed (its
# new probes run, httpasm.json's comments re-read) like tests/tools.sh's and the BoGo pin.
#
# Usage: tests/tlsfuzzer/run.sh [Release|Debug] [SCRIPT]   e.g. test-tls13-finished.py (that
#   script alone, in each configuration that runs it). Output: ~/.cache/httpasm/tlsfuzzer-run/
#   (serve, run.log). Exit status: scripts_retention.py's (0 when every script passed). Runs on
#   Linux (natively, or in WSL); needs cc, git and python3 with its venv module.
# =============================================================================
set -euo pipefail

tlsfuzzer_commit=51aad6e9ae42f5b045fa9b76129fe0746631784d     # master, 2026-11-18
tlslite_commit=7e95ea1a86c0d42d8d931ff14134d31f01ce1d76       # master, 2026-08-03
packages="ecdsa==0.19.2 six==1.17.0 brotli==1.2.1 zstandard==0.25.0 zstd==1.5.7.2 kyber-py==1.2.0"

config="Release"
if [ "${1:-}" = "Release" ] || [ "${1:-}" = "Debug" ]; then
  config="$1"
  shift
fi
only="${1:-}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cache="${HTTPASM_CACHE:-$HOME/.cache/httpasm}"
work="$cache/tlsfuzzer-run"
lib="$here/src/HttpAsm/bin/$config/libc/linux-x64"
[ -f "$lib/libhttpasm.so" ] || { echo "run.sh: $lib/libhttpasm.so is missing: build $config first" >&2; exit 2; }
mkdir -p "$work"

# 1. the server
cc -O2 -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -I "$here/src/HttpAsm/include" \
  "$here/tests/interop/serve.c" -L "$lib" -l:libhttpasm.so -Wl,-rpath,"$lib" -lpthread -o "$work/serve"

# 2. the sources at their pins (a shallow fetch of each commit; a checkout already there is kept)
fetch() {
  local dir="$1" url="$2" commit="$3"
  if [ ! -d "$dir/.git" ]; then
    git init -q "$dir"
    git -C "$dir" remote add origin "$url"
  fi
  if [ "$(git -C "$dir" rev-parse -q --verify HEAD 2>/dev/null || true)" != "$commit" ]; then
    git -C "$dir" fetch -q --depth 1 origin "$commit"
    git -C "$dir" checkout -q --detach FETCH_HEAD
  fi
}
fetch "$cache/tlsfuzzer-src" https://github.com/tlsfuzzer/tlsfuzzer.git "$tlsfuzzer_commit"
fetch "$cache/tlslite-ng-src" https://github.com/tlsfuzzer/tlslite-ng.git "$tlslite_commit"

# 3. the venv, made again when the pins change (its name carries them)
venv="$cache/tlsfuzzer-venv-$(printf '%s %s' "$tlslite_commit" "$packages" | sha256sum | cut -c1-12)"
if [ ! -x "$venv/bin/python" ]; then
  python3 -m venv "$venv"
  # shellcheck disable=SC2086  # the package list splits into its words on purpose
  "$venv/bin/pip" install -q $packages
  "$venv/bin/pip" install -q "$cache/tlslite-ng-src"
fi

# 4. the run, from tlsfuzzer's checkout (the scripts are scripts/..., the certificates tests/...):
# scripts_retention.py starts each configuration's server (its "{command}" is our serve), waits
# for port 4433, runs its scripts, stops it (SIGTERM: serve ends cleanly)
status=0
(cd "$cache/tlsfuzzer-src" && PYTHONPATH=. "$venv/bin/python" -u tests/scripts_retention.py \
  "$here/tests/tlsfuzzer/httpasm.json" "$work/serve" 0 ${only:+"$only"}) > "$work/run.log" 2>&1 || status=$?

# 5. the counts (scripts_retention.py's last lines), the failing scripts' command lines
sed -n '/^Ran [0-9]* test cases/,$p' "$work/run.log"
grep -E ":failure:" "$work/run.log" | sed 's/^/tlsfuzzer: /' | head -40 || true
echo "tlsfuzzer: the whole output: $work/run.log; exit status $status"
exit "$status"
