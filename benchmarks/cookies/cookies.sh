#!/usr/bin/env bash
# =============================================================================
# cookies.sh - what a client pays for cookies and redirects (cookies-bench, Program.cs): the cookie store and the
# redirect rules against .NET's CookieContainer and Uri, and against two other designs of the store, whose readers wait:
#   spin     a request's cookies are read under the lock that the writers take
#   rwlock   under a pthread_rwlock_t: readers together, a writer alone
# Each rival is the library built from a copy of the sources as they are, its cookies.asm changed by rivals.py, which
# stops when the text it changes is no longer there.
#
# Usage: benchmarks/cookies/cookies.sh build            the program, the library and the rivals (a minute or two)
#        benchmarks/cookies/cookies.sh run [OPTIONS]    cookies-bench over what was built; its options are in Program.cs's head
# In two steps, so that a machine can be left alone for the second. CPUS=4,5,6,7 confines it to those (taskset): it puts one
# thread on each. RIVALS=none leaves the two out. The copies lie in ~/.cache/httpasm/cookies. Linux only.
# =============================================================================
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work="$HOME/.cache/httpasm/cookies"
bin="$here/benchmarks/cookies/bin/Release/net10.0"
rivals=(spin rwlock)
[ "${RIVALS:-}" = none ] && rivals=()
step="${1:-}"
shift || true

case "$step" in
  build)
    dotnet build "$here/benchmarks/cookies/Cookies.csproj" -c Release -v q --nologo
    for kind in "${rivals[@]}"; do
      copy="$work/$kind"
      rm -rf "${copy:?}"
      mkdir -p "$copy"
      tar -C "$here" -cf - --exclude=bin --exclude=obj Directory.Build.props global.json LICENSE README.md src/HttpAsm src/HttpAsm.Core | tar -C "$copy" -xf -
      python3 -I "$here/benchmarks/cookies/rivals.py" "$copy/src/HttpAsm/cookies.asm" "$kind"
      dotnet build "$copy/src/HttpAsm/HttpAsm.asmproj" -c Release -v q --nologo
    done
    ;;
  run)
    libraries=(--library "httpasm=$(find "$bin" -name libhttpasm.so | head -1)")
    for kind in "${rivals[@]}"; do
      libraries+=(--library "$kind=$(find "$work/$kind/src/HttpAsm/bin" -name libhttpasm.so | head -1)")
    done
    # .NET optimizes a method some calls after a pause in which it compiled nothing new: with none, the warm-up is enough for
    # the container's code to be at its best.
    export DOTNET_TC_CallCountingDelayMs=0
    ${CPUS:+taskset -c "$CPUS"} dotnet "$bin/cookies-bench.dll" "${libraries[@]}" "$@"
    ;;
  *)
    sed -n '2,18p' "${BASH_SOURCE[0]}" >&2
    exit 2
    ;;
esac
