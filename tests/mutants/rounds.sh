#!/bin/bash
# rounds.sh WHAT IO MINUTES - temporary, on one of GitHub's machines: tests again and again until the time is over. Never on main.
#   WHAT: eager    every test class of the ASP.NET Core server, over a build whose caretaker looks all the time, so that what an app flushes leaves in the next moment: what fails hangs on its machine's speed
#         busy     what 2a brought, beside busy loops on all processors but one
#         parts    the library's own tests of answers in parts, beside the same
#   IO: epoll or uring
what=$1 io=$2 minutes=$3
export HTTPASM_REQUIRE_LINUX=1
[ "$io" = uring ] && export HTTPASM_TEST_IO=uring HTTPASM_REQUIRE_URING=1
cd "$(dirname "$0")/../.." || exit 1
loops=0
case "$what" in
  eager)
    sed -i 's/internal const int Every = 10;/internal const int Every = 0;/; s/private const int Patience = 5;/private const int Patience = 1_000_000;/' src/HttpAsm.AspNetCore.Kestrel/Internal/Caretaker.cs
    sed -i 's/if (_flushed \&\& look - _keptSince >= 2)/if (_flushed \&\& look - _keptSince >= 0)/' src/HttpAsm.AspNetCore.Kestrel/Internal/RequestContext.Answer.cs
    grep -n "const int" src/HttpAsm.AspNetCore.Kestrel/Internal/Caretaker.cs
    grep -n "look - _keptSince" src/HttpAsm.AspNetCore.Kestrel/Internal/RequestContext.Answer.cs
    dotnet build src/HttpAsm.AspNetCore.Kestrel/HttpAsm.AspNetCore.Kestrel.csproj -c Release --no-restore --no-dependencies -nodeReuse:false -p:UseSharedCompilation=false | tail -3
    cp src/HttpAsm.AspNetCore.Kestrel/bin/Release/net10.0/HttpAsm.AspNetCore.Kestrel.dll tests/HttpAsm.Tests/bin/Release/net10.0/
    classes=$(cd tests/HttpAsm.Tests && grep -lE "class (AspNetCore|AnswerBuffers|AnswerFields|RequestTarget|EventWords|FlowlessTimer|Lane|AppRuns|Caretaker|ShortLock)[A-Za-z0-9]*Tests\b" *.cs | sed 's/\..*$//' | sort -u) ;;
  busy) loops=$(($(nproc) - 1)); classes="AppRunsTests ShortLockTests CaretakerTests EventWordsTests AspNetCoreStreamingTests AspNetCoreAbortsTests AspNetCoreSlowClientsTests AspNetCoreFlowTests" ;;
  parts) loops=$(($(nproc) - 1)); classes="PartsTests" ;;
esac
args=()
for name in $classes; do args+=(-class "HttpAsm.Tests.$name"); done
for ((i = 0; i < loops; i++)); do (while :; do :; done) & done
end=$((SECONDS + minutes * 60)) round=0 bad=0
while [ $SECONDS -lt $end ]; do
  round=$((round + 1)) begun=$SECONDS
  timeout 1500 dotnet tests/HttpAsm.Tests/bin/Release/net10.0/HttpAsm.Tests.dll "${args[@]}" -longRunning 90 > /tmp/round.log 2>&1
  code=$?
  sed -i 's/\x1b\[[0-9;]*m//g' /tmp/round.log
  echo "round $round: exit $code, $((SECONDS - begun)) s, $(grep -a "Total:" /tmp/round.log | tail -1)"
  if [ $code -ne 0 ]; then
    bad=$((bad + 1))
    grep -a -A14 "\[FAIL\]" /tmp/round.log | cut -c1-420 | head -240
    grep -qa "Total:" /tmp/round.log || tail -40 /tmp/round.log | cut -c1-420
  fi
done
for job in $(jobs -p); do kill "$job"; done
echo "$round rounds of $what over $io, $bad with failures"
