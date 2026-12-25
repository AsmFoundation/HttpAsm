#!/usr/bin/env bash
# =============================================================================
# run.sh - grpc-dotnet's own functional tests, run over HttpAsmHandler. gRPC is what asks the most of an HttpClient handler: a content that goes on beside its answer, an outcome that comes in a trailer, a cancel or a
# deadline at any moment of a call. These tests start services on Kestrel and call them through grpc-dotnet's own client, which stands on the handler and knows its exceptions; what it makes of one that it does not know,
# a program gets.
#
# They are compiled as they are, out of a clone at a released tag; no file of grpc-dotnet's is in this repository. Aliases.cs puts the shims of tests/dotnet-suite, HttpAsmHandler under .NET's names, where the tests make a
# handler. One condition of theirs is another here: their servers offer HTTP/3 on Windows 11 alone, once the only system with QUIC, and are to ask whether there is QUIC. verdicts.tsv has the reason of each test that does not
# pass over HttpAsmHandler (judge.py reads it).
#
# Usage (on Linux, from anywhere): tests/grpc-suite/run.sh [FILTER]      FILTER: dotnet test's own, "FullyQualifiedName~StreamingTests" say; default: every test
# Environment: OVER (default "h2 h3"), the versions of HTTP that a test uses where it names none, one run each; HANDLER (default httpasm; dotnet: .NET's own handler, the control, whose failures are told and judged by nobody);
#   WORKERS, how many workers ours has (default 1); AGAIN=N (default 0): what fails without a reason is run N times more, alone, over ours and over .NET's handler, and is a fault only where it fails again and .NET's never does;
#   GRPC, the clone (default: refs/grpc-dotnet in this repository's root, cloned there when it is not); DOTNET (default: dotnet). libmsquic has to be installed (Microsoft's package of that name), for the services' HTTP/3.
# Output: the report on standard output; results/HANDLER-OVER.trx, what each test said, beside this file (git ignores them).
# Exit status: 0 when every failure has its reason (with AGAIN: or is no fault), 1 when one has not, 2 for what kept the tests from running.
#
# Not run: LinkerTests, which publish two programs of grpc-dotnet's, trimmed, and start them: a minute each, and nothing of the handler in it.
# =============================================================================
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; root="$(cd "$here/../.." && pwd)"
tag=v2.85.0; commit=a7767e28a2c2f4e89a17e9efb95f75e8a82637d0        # (a tag can be moved, a commit cannot)
grpc="${GRPC:-$root/refs/grpc-dotnet}"; dotnet="${DOTNET:-dotnet}"; handler="${HANDLER:-httpasm}"; again="${AGAIN:-0}"
only="FullyQualifiedName!~LinkerTests${1:+&($1)}"
case "$handler" in dotnet|httpasm) ;; *) echo "run.sh: HANDLER is dotnet or httpasm, not $handler" >&2; exit 2 ;; esac
work="$(mktemp -d)"; trap 'rm -rf "${work:?}"' EXIT
mkdir -p "$here/results"

[ -d "$grpc/.git" ] || git -c advice.detachedHead=false clone -q --depth 1 --branch "$tag" https://github.com/grpc/grpc-dotnet.git "$grpc" || exit 2
[ "$(git -C "$grpc" rev-parse HEAD 2>/dev/null)" = "$commit" ] || { echo "run.sh: $grpc is not at $tag, $commit" >&2; exit 2; }
git -C "$grpc" checkout -q -- . || exit 2                              # (what an earlier run changed)
project="$grpc/test/FunctionalTests/Grpc.AspNetCore.FunctionalTests.csproj"
out="$grpc/test/FunctionalTests/bin/Release/net10.0"

# replace FILE OLD NEW: one line's part, which has to be there once: a newer grpc-dotnet may have moved it.
replace() {
  [ "$(grep -cF -- "$2" "$grpc/$1")" = 1 ] || { echo "run.sh: $1 is another than it was at $tag: no single \"$2\"" >&2; exit 2; }
  OLD="$2" NEW="$3" python3 - "$grpc/$1" <<'PY'
import os, sys
path = sys.argv[1]
text = open(path, encoding="utf-8", newline="").read()
open(path, "w", encoding="utf-8", newline="").write(text.replace(os.environ["OLD"], os.environ["NEW"]))
PY
}
# (grpc-dotnet's own global.json asks for one version of the SDK; without one the dotnet command would take this repository's, above the clone, which names another test runner than these tests')
printf '{ "test": { "runner": "VSTest" } }\n' > "$grpc/global.json"
replace test/FunctionalTests/Grpc.AspNetCore.FunctionalTests.csproj '<TargetFrameworks>net8.0;net9.0;net10.0</TargetFrameworks>' '<TargetFrameworks>net10.0</TargetFrameworks>'
replace test/FunctionalTests/Infrastructure/RequireHttp3Attribute.cs 'if (osVersion.Platform == PlatformID.Win32NT &&' 'if (System.Net.Quic.QuicListener.IsSupported || osVersion.Platform == PlatformID.Win32NT &&'

# The servers' certificate. grpc-dotnet's own is for another name than the address they listen at, which only a client overlooks that accepts any: HttpAsmHandler has no such way, so theirs gives way to one for that address, under a
# root that the shims trust.
(
  cd "$work" || exit 2
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj "/CN=grpc-suite root" -keyout root.key -out root.pem -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign 2>/dev/null &&
  openssl req -newkey rsa:2048 -nodes -subj "/CN=localhost" -keyout leaf.key -out leaf.csr 2>/dev/null &&
  printf 'subjectAltName=DNS:localhost,IP:127.0.0.1,IP:::1\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\n' > leaf.ext &&
  openssl x509 -req -in leaf.csr -CA root.pem -CAkey root.key -CAcreateserial -days 30 -extfile leaf.ext -out leaf.pem 2>/dev/null &&
  openssl pkcs12 -export -inkey leaf.key -in leaf.pem -certfile root.pem -passout pass:1111 -out server1.pfx
) || { echo "run.sh: openssl made no certificate" >&2; exit 2; }
export HTTPASM_GRPC_ROOT="$work/root.pem" HTTPASM_SUITE_WORKERS="${WORKERS:-1}"

# compile WHAT PROJECT [PROPERTY]...: a build whose errors are said; the rest of what it says is in build-WHAT.log.
compile() {
  local what="$1" built="$2"; shift 2
  "$dotnet" build "$built" -c Release -v q --nologo -p:RunAnalyzers=false -p:NuGetAudit=false -p:TreatWarningsAsErrors=false "$@" > "$here/build-$what.log" 2>&1 \
    || { grep -E 'error' "$here/build-$what.log" | sort -u | cut -c1-400 | head -30; echo "run.sh: the build of $what failed" >&2; exit 2; }
}
# tests HANDLER OVER NAME FILTER: the tests that FILTER names, over that handler and that version, into results/NAME.trx. Compiled first: which handler and which version it is, the compiler decides.
tests() {
  compile "$1-$2" "$project" -f net10.0 -p:GrpcHandler="$1" -p:GrpcOver="$2" -p:HttpAsmRoot="$root/" -p:CustomAfterMicrosoftCommonTargets="$here/grpc.targets"
  cp "$work/server1.pfx" "$out/server1.pfx" || exit 2
  rm -f "$here/results/$3.trx"
  ( cd "$grpc" && exec "$dotnet" test "$project" -c Release -f net10.0 --no-build --nologo -v q --filter "$4" --logger "trx;LogFileName=$here/results/$3.trx" --blame-hang-timeout 4m ) > "$here/results/$3.log" 2>&1
  [ -f "$here/results/$3.trx" ] || { tail -30 "$here/results/$3.log"; echo "run.sh: the tests of $3 did not run" >&2; exit 2; }
}
[ "$handler" = dotnet ] && [ "$again" = 0 ] || compile handler "$root/src/HttpAsm.Net.Http/HttpAsm.Net.Http.csproj"

status=0
for over in ${OVER:-h2 h3}; do
  tests "$handler" "$over" "$handler-$over" "$only"
  python3 -X utf8 "$here/judge.py" report "$here/verdicts.tsv" "$handler" "$over" "$here/results/$handler-$over.trx" && continue
  [ "$handler" = httpasm ] || continue
  open="$(python3 -X utf8 "$here/judge.py" open "$here/verdicts.tsv" "$here/results/$handler-$over.trx")"
  if [ "$again" = 0 ] || [ -z "$open" ]; then status=1; continue; fi
  # Once more, alone, and as often over .NET's own handler: a few of these tests fail now and then by themselves.
  for by in "$handler" dotnet; do
    for try in $(seq 1 "$again"); do tests "$by" "$over" "again-$by-$over-$try" "$open"; done
  done
  python3 -X utf8 "$here/judge.py" again "$here/verdicts.tsv" "$here"/results/again-"$handler-$over"-*.trx -- "$here"/results/again-dotnet-"$over"-*.trx || status=1
done
exit "$status"
