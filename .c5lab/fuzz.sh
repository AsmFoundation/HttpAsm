#!/bin/bash
# fuzz.sh SECONDS FUZZER... - fuzzers on a runner of GitHub's, one after the other (tests/fuzz/run.sh, native), with clang's runtimes installed where the image lacks them, as CI's fuzzing job does it.
set -u
seconds="$1"; shift
probe="$(mktemp -d)/probe"
printf 'int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long n) { (void)d; (void)n; return 0; }\n' > "$probe.c"
if ! clang -fsanitize=fuzzer,address,undefined "$probe.c" -o "$probe" 2>/dev/null; then
  major="$(clang -dumpversion | cut -d. -f1)"; sudo apt-get update -q > /dev/null; sudo apt-get install -y -q "libclang-rt-$major-dev" > /dev/null
  clang -fsanitize=fuzzer,address,undefined "$probe.c" -o "$probe" || exit 3
fi
dotnet build src/HttpAsm/HttpAsm.asmproj -c Release -nologo -v q | tail -3      # (its packages bring the assembler)
HTTPASM_RUNNER=native bash tests/fuzz/run.sh "$seconds" "$@" > fuzz.log 2>&1; status=$?
grep -E 'cov:|DONE|Done|finding|FINDING|ERROR|SUMMARY|base64' fuzz.log | grep -E 'DONE|Done|finding|FINDING|ERROR|SUMMARY' | cut -c1-300 | tail -60
# (A finding whole, wherever in the log it stands: another fuzzer's end may lie behind it.)
[ $status = 0 ] || grep -a -v '^#[0-9]*[[:space:]]\+\(NEW\|REDUCE\|RELOAD\|pulse\|INITED\)\|# Uses: ' fuzz.log | grep -a -B6 -A60 '^fuzz: \|runtime error\|^==[0-9]*== *ERROR\|in base64:' | cut -c1-2000 | head -300
exit $status
