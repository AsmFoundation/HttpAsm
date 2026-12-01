#!/usr/bin/env bash
# =============================================================================
# run.sh - BoGo, BoringSSL's TLS test runner, against HttpAsm (docs/DESIGN.md M2 step 6c).
#
#   1. builds tests/bogo/shim.c against the built libhttpasm.so (RPATH to it, warnings as errors);
#   2. fetches BoringSSL's source at the pinned commit below into the cache (the runner lives in
#      ssl/test/runner, a Go test package; nothing of BoringSSL's C is built);
#   3. compiles the runner (go test -c; its go.mod's toolchain, GOTOOLCHAIN=auto fetching it);
#   4. runs it with the shim: -allow-unimplemented (the tests the shim answers 89 to - TLS 1.2,
#      DTLS, QUIC, features the engine lacks - are counted apart, not failed), -loose-errors (the
#      runner's expected BoringSSL error strings are not ours; the alerts the runner itself sees
#      are still checked exactly), tests/bogo/config.json (the tests disabled, each with its
#      reason, and HalfRTTTickets: our server sends its tickets after the client's Finished);
#   5. prints the counts from the runner's JSON results (also kept: the output directory below).
#
# The pin: BoringSSL's runner changes with BoringSSL; a new pin is reviewed (its new tests run,
# config.json's reasons re-read) like tools.sh's pins.
#
# Usage: tests/bogo/run.sh [Release|Debug] [runner flags...]   e.g. -test 'TLS13-*;Resume-*'
#   Output: ~/.cache/httpasm/bogo/ (the shim, results.json, runner.log). Exit status: the
#   runner's (0 when every test that ran passed). Runs on Linux (natively, or in WSL); needs cc,
#   git and go (any version: the toolchain the runner names is fetched).
# =============================================================================
set -euo pipefail

boringssl_commit=e9c7cc6aa4d3b755410958b2b9432b3e1e770956     # main, 2026-11-30

config="Release"
if [ "${1:-}" = "Release" ] || [ "${1:-}" = "Debug" ]; then
  config="$1"
  shift
fi
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cache="${HTTPASM_CACHE:-$HOME/.cache/httpasm}"
work="$cache/bogo"
lib="$here/src/HttpAsm/bin/$config/libc/linux-x64"
[ -f "$lib/libhttpasm.so" ] || { echo "run.sh: $lib/libhttpasm.so is missing: build $config first" >&2; exit 2; }
mkdir -p "$work"
rm -f "$work/results.json"

# 1. the shim
cc -O2 -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror \
  -I "$here/src/HttpAsm/include" "$here/tests/bogo/shim.c" \
  -L "$lib" -l:libhttpasm.so -Wl,-rpath,"$lib" -o "$work/shim"

# 2. BoringSSL's source at the pin (a shallow fetch of that one commit)
src="$cache/boringssl"
if [ ! -d "$src/.git" ]; then
  git init -q "$src"
  git -C "$src" remote add origin https://boringssl.googlesource.com/boringssl
fi
if [ "$(git -C "$src" rev-parse -q --verify HEAD 2>/dev/null || true)" != "$boringssl_commit" ]; then
  git -C "$src" fetch -q --depth 1 origin "$boringssl_commit"
  git -C "$src" checkout -q --detach FETCH_HEAD
fi

# 3. the runner, rebuilt when the pin moves
runner="$work/runner-$boringssl_commit"
if [ ! -x "$runner" ]; then
  (cd "$src/ssl/test/runner" && GOTOOLCHAIN=auto go test -c -o "$runner" .)
fi

# 4. the run (from the runner's own directory: it reads files beside it)
status=0
(cd "$src/ssl/test/runner" && "$runner" -shim-path "$work/shim" -shim-config "$here/tests/bogo/config.json" \
  -allow-unimplemented -loose-errors -pipe -json-output "$work/results.json" "$@") > "$work/runner.log" 2>&1 || status=$?

# 5. the counts (no results: the runner stopped before its tests - its log says why)
if [ ! -f "$work/results.json" ]; then
  tail -20 "$work/runner.log" >&2
  echo "bogo: no results; the runner's exit status $status" >&2
  exit 1
fi
python3 - "$work/results.json" <<'PY'
import json, sys
from collections import Counter
results = json.load(open(sys.argv[1]))
tests = results.get("tests", {})
counts = Counter(t.get("actual", "?") for t in tests.values())
print("bogo: " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())) + f" ({len(tests)} tests)")
failed = sorted(name for name, t in tests.items() if t.get("actual") == "FAIL")
for name in failed[:60]:
    print("bogo: FAIL " + name)
if len(failed) > 60:
    print(f"bogo: ... {len(failed) - 60} more failures (results.json)")
PY
echo "bogo: the runner's output: $work/runner.log; exit status $status"
exit "$status"
