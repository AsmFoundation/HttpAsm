#!/bin/bash
# mutants.sh SPEC [WORKERS] - mutation testing of the library on a runner of GitHub's: WORKERS (3) copies of the library's sources and of the built tests; every mutant of SPEC applied to one, built,
# the spec's tests run on that library, the file put back. The unmutated library must pass first, or nothing is judged. SLICE=I/N: every N-th mutant alone, from the I-th on.
# SPEC is a Python file with TESTS (xunit's arguments), MUTANTS [(name, path, old text, new text)], and at will NATIVE (programs of tests/native) and ENV.
# A line a mutant: caught (by which tests), SURVIVED, DOES NOT BUILD, or THE SAME LIBRARY (the change is not in the code at all). Status 1 where one survived or was not judged.
set -u
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; repo="$PWD"; spec="$1"; workers="${2:-3}"; root="$repo/.c5mut"
slice="${SLICE:-0/1}"; first="${slice%/*}"; step="${slice#*/}"
export NuGetAudit=false MALLOC_PERTURB_=165 MUT_SRC="$repo"
rm -rf "${root:?}"; mkdir -p "$root"
mapfile -t args < <(python3 "$here/mutants.py" "$spec" tests)
mapfile -t more < <(python3 "$here/mutants.py" "$spec" env)
mapfile -t native < <(python3 "$here/mutants.py" "$spec" native)
# the classes that the tests are of: what has to be compiled
classes=(); for a in "${args[@]}"; do case "$a" in -*) ;; *) c="${a#HttpAsm.Tests.}"; c="${c%%.*}"; c="${c%%+*}"; case "$c" in *\**|"") classes=(); break ;; *) classes+=("$c") ;; esac ;; esac; done
mapfile -t classes < <(printf '%s\n' "${classes[@]}" | sort -u)
if [ -n "${classes[0]:-}" ]; then BUILD_ONLY=1 bash "$here/test.sh" "${classes[@]}" || { echo "the tests do not build"; exit 3; }
else dotnet build tests/HttpAsm.Tests/HttpAsm.Tests.csproj -c Release -nologo -v q -p:RunAnalyzers=false > "$root/build.log" 2>&1 || { grep -m5 error "$root/build.log"; echo "the tests do not build"; exit 3; }; fi
plain() { sed 's/\x1b\[[0-9;]*m//g' "$1"; }
run() { (cd "$1" && { env "${more[@]}" timeout "${EACH:-240}" dotnet HttpAsm.Tests.dll "${args[@]}" > "$2" 2>&1; code=$?
  for p in "${native[@]}"; do [ -n "$p" ] && [ $code = 0 ] || continue
    LD_LIBRARY_PATH="$1/runtimes/linux-x64/native" timeout "${NATIVE_EACH:-400}" "$root/native/$p" > "$2.$p" 2>&1 || { code=$?; { grep "FAILED" "$2.$p" | head -2; echo "HttpAsm.Tests.tests/native/$p [FAIL]"; } >> "$2"; }; done
  echo "exit $code" >> "$2"; }); }
for w in $(seq 0 $((workers - 1))); do
  mkdir -p "$root/w$w"
  tar cf - --exclude=bin src $(ls -d Directory.Build.* Directory.Packages.* global.json nuget.config NuGet.config LICENSE README.md 2>/dev/null) | tar xf - -C "$root/w$w"
  cp -r tests/HttpAsm.Tests/bin/Release/net10.0 "$root/t$w"
done
# (the code and the constants alone: the file itself names the folder it was built in)
same() { local a b; a=$(mktemp); b=$(mktemp); objcopy -O binary -j .text -j .rodata -j .data "$1" "$a"; objcopy -O binary -j .text -j .rodata -j .data "$2" "$b"; cmp -s "$a" "$b"; local s=$?; rm -f "$a" "$b"; return $s; }
library() { echo "$1/src/HttpAsm/bin/Release/libc/linux-x64/libhttpasm.so"; }
for w in $(seq 0 $((workers - 1))); do
  dotnet build "$root/w$w/src/HttpAsm" -c Release -nologo -v q > "$root/base$w.log" 2>&1 || { echo "copy $w does not build"; grep -m3 error "$root/base$w.log"; exit 3; }
done
mkdir -p "$root/native"; for p in "${native[@]}"; do [ -z "$p" ] || cc -O2 -std=c11 -D_DEFAULT_SOURCE -I src/HttpAsm/include "tests/native/$p.c" -L "$(dirname "$(library "$root/w0")")" -l:libhttpasm.so -lpthread -ldl -o "$root/native/$p" || exit 3; done
cp "$(library "$root/w0")" "$root/base.so"; cp "$root/base.so" "$root/t0/runtimes/linux-x64/native/libhttpasm.so"
start=$(date +%s); run "$root/t0" "$root/base.log"
echo "unmutated: $(plain "$root/base.log" | grep 'Total:' | tail -1 | sed 's/^ *//'), $(tail -1 "$root/base.log"), $(( $(date +%s) - start )) s a run"
if ! tail -1 "$root/base.log" | grep -q 'exit 0$' || ! plain "$root/base.log" | grep -q 'Total: [1-9]'; then plain "$root/base.log" | grep -A12 '\[FAIL\]' | head -40; echo "no ground to judge a mutant on"; exit 3; fi
n=$(python3 "$here/mutants.py" "$spec" count)
mine=(); for ((k = first; k < n; k += step)); do mine+=("$k"); done
work() {
  local w="$1" i k out log
  for ((i = w; i < ${#mine[@]}; i += workers)); do
    k="${mine[$i]}"
    out="$root/r-$(printf %03d "$k").txt"; log="$root/run$w.log"
    if ! python3 "$here/mutants.py" "$spec" apply "$k" "$root/w$w" > "$out" 2>&1; then echo "DID NOT APPLY" >> "$out"; { printf '%03d ' "$k"; tr '\n' '|' < "$out"; echo; }; continue; fi
    if timeout 300 dotnet build "$root/w$w/src/HttpAsm" -c Release -nologo -v q > "$root/b$w.log" 2>&1; then
      cp "$(library "$root/w$w")" "$root/t$w/runtimes/linux-x64/native/libhttpasm.so"
      same "$root/t$w/runtimes/linux-x64/native/libhttpasm.so" "$root/base.so" && echo "THE SAME LIBRARY" >> "$out"
      run "$root/t$w" "$log"
      if tail -1 "$log" | grep -q 'exit 0$'; then echo "SURVIVED" >> "$out"
      else echo "caught ($(tail -1 "$log"), $(plain "$log" | grep -c '\[FAIL\]') failing): $(plain "$log" | grep '\[FAIL\]' | sed 's/^ *HttpAsm.Tests.//; s/ *\[FAIL\]//' | sort -u | head -2 | tr '\n' ' ' | cut -c1-160)" >> "$out"; fi
    else echo "DOES NOT BUILD: $(grep -m1 error "$root/b$w.log" | cut -c1-160)" >> "$out"; fi
    python3 "$here/mutants.py" "$spec" restore "$k" "$root/w$w" >> "$out" 2>&1
    { printf '%03d ' "$k"; tr '\n' '|' < "$out"; echo; }
  done
}
for w in $(seq 0 $((workers - 1))); do work "$w" & done; wait
tell() { cat "$root"/r-*.txt | grep -c "$1"; }
echo "== ${#mine[@]} of $n mutants in $(( $(date +%s) - start )) s: $(tell '^caught') caught, $(tell '^SURVIVED') survived, $(tell '^DOES NOT BUILD') did not build, $(tell '^DID NOT APPLY') did not apply"
grep -l '^SURVIVED' "$root"/r-*.txt 2>/dev/null | while read -r f; do echo "SURVIVOR: $(basename "$f" .txt | cut -c3-) $(head -1 "$f")$(grep -q 'THE SAME LIBRARY' "$f" && echo ' (the same library)')"; done
[ "$(tell '^caught')" = "${#mine[@]}" ]
