#!/usr/bin/env bash
# =============================================================================
# verify.sh - the knowledge base's Examples, tested: every program of docs/examples/*.md (the code
# block right after a "<!-- file: NAME -->" line) is extracted, built against httpasm.h and a built
# libhttpasm.so with warnings as errors, run, and driven as its page says - curl over HTTP/1.1, HTTP/2
# and HTTPS, HttpAsm's own client over HTTP/1.1 and HTTP/3. So a page cannot show a program that does
# not build or does not answer as the page says. The guide's pages have pieces of C and no programs:
# those are compiled, each inside a function of guide.c that has what its page says before it.
#
# Usage: docs/examples/verify.sh [Release|Debug] [work directory]
#   the configuration whose library is used (Release by default: src/HttpAsm/bin/<it>/libc/linux-x64);
#   the work directory receives the programs, a copy of the library, the test certificates and each
#   program's output (default: a new one from mktemp -d, removed at the end; a given one is kept).
#   HTTPASM_PACKAGE names the folder of an unpacked HttpAsm package: its headers and its library are taken
#   then, and nothing of the tree's (tests/packages/run.sh).
# Needs: Linux x64 (WSL2 too), gcc, nasm, curl with HTTP/2, openssl's command line.
# Exit: 0 every example answered as its page says; 1 one did not (each failure named); 2 usage, a
# missing tool or no built library.
# =============================================================================
set -uo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../.." && pwd)
config=${1:-Release}
library="$root/src/HttpAsm/bin/$config/libc/linux-x64/libhttpasm.so"
include_c="$root/src/HttpAsm/include"
include_asm="$root/src/HttpAsm.Core/include"
if [ -n "${HTTPASM_PACKAGE:-}" ]; then
    library="$HTTPASM_PACKAGE/runtimes/linux-x64/native/libhttpasm.so"
    include_c="$HTTPASM_PACKAGE/include"
    include_asm=$include_c
fi

for tool in gcc nasm curl openssl awk; do
    command -v "$tool" > /dev/null || { echo "verify: $tool is missing" >&2; exit 2; }
done
[ -f "$library" ] || { echo "verify: no $library - build first: dotnet build HttpAsm.slnx -c $config" >&2; exit 2; }

if [ $# -ge 2 ]; then
    work=$2
    mkdir -p "$work" || exit 2
else
    work=$(mktemp -d) || exit 2
    trap 'rm -rf -- "$work"' EXIT
fi

# A copy of the library: a rebuild while the programs run cannot change it under them.
cp "$library" "$work/libhttpasm.so" || exit 2

failures=0
fail() { echo "FAIL $*" >&2; failures=$((failures + 1)); }
pass() { echo "ok   $*"; }

# --- Extraction: each marked block into its file -------------------------------------------------
for page in "$here"/*.md; do
    awk -v dir="$work" '
        inside == 1 { if ($0 == "```") { inside = 0; close(path); next } print > path; next }
        /^<!-- file: [A-Za-z0-9._-]+ -->$/ { name = $3; want = 1; next }
        want == 1 && /^```/ { inside = 1; want = 0; path = dir "/" name; printf "" > path; next }
    ' "$page" || exit 2
done
for program in hello.c client.c defer.c parts.c rings.c https.c http3.c h3get.c hello.asm; do
    [ -s "$work/$program" ] || fail "extract: $program is on no page"
done

# --- Building: C with every warning an error, NASM linked by gcc ----------------------------------
build_c() {
    gcc -O2 -Wall -Wextra -Werror -I "$include_c" "$work/$1.c" -L "$work" -lhttpasm -lpthread \
        -Wl,-rpath,"$work" -o "$work/$1" 2> "$work/$1.build" && pass "build $1.c" || { cat "$work/$1.build" >&2; fail "build $1.c"; }
}
for name in hello client defer parts rings https http3 h3get; do
    build_c "$name"
done
if nasm -f elf64 -I "$include_c/" -I "$include_asm/" "$work/hello.asm" -o "$work/hello-asm.o" 2> "$work/hello-asm.build" \
    && gcc "$work/hello-asm.o" -L "$work" -lhttpasm -Wl,-rpath,"$work" -o "$work/hello-asm" 2>> "$work/hello-asm.build"; then
    pass "build hello.asm"
else
    cat "$work/hello-asm.build" >&2
    fail "build hello.asm"
fi

# --- The guide's pieces: every C block of docs/guide (and the one of the CPU tiers' page), numbered in its page's order.
for page in "$root"/docs/guide/*.md "$root"/docs/architecture/cpu-tiers.md; do
    awk -v dir="$work" -v name="$(basename "$page" .md)" '
        inside == 1 { if ($0 == "```") { inside = 0; close(path); next } print > path; next }
        $0 == "```c" { inside = 1; path = dir "/" name "-" ++number ".inc"; printf "" > path; next }
    ' "$page" || exit 2
done
for piece in "$work"/*.inc; do
    grep -q "\"$(basename "$piece")\"" "$here/guide.c" || fail "guide: no function of guide.c takes $(basename "$piece")"
done
gcc -std=c11 -O2 -Wall -Wextra -Werror -I "$include_c" -I "$work" -c "$here/guide.c" -o "$work/guide.o" 2> "$work/guide.build" \
    && pass "build the guide's $(ls "$work"/*.inc | wc -l) pieces" || { cat "$work/guide.build" >&2; fail "build the guide's pieces"; }

# --- Running -------------------------------------------------------------------------------------
# start PROGRAM ARGS...: runs it in the background with its output in a file, waits up to 10 s for
# its "listening on port N" line, and sets pid and port. Returns 1 when the line never comes.
start() {
    local program=$1
    shift
    # The output file exists before the program does: the first look for its line can come before
    # the background job has opened it (slow on WSL's /mnt drives).
    : > "$work/$program.out"
    "$work/$program" "$@" >> "$work/$program.out" 2>&1 &
    pid=$!
    port=
    for _ in $(seq 100); do
        port=$(sed -n 's/^listening on port \([0-9]*\).*/\1/p' "$work/$program.out" | head -n 1)
        [ -n "$port" ] && return 0
        kill -0 "$pid" 2> /dev/null || break
        sleep 0.1
    done
    cat "$work/$program.out" >&2
    kill -KILL "$pid" 2> /dev/null
    return 1
}

# finish NAME: SIGINT to the running program, then its exit status must be 0 (a clean stop).
finish() {
    kill -INT "$pid"
    if wait "$pid"; then pass "$1 stopped cleanly"; else fail "$1 did not stop cleanly"; cat "$work/$1.out" >&2; fi
}

# expect WHAT ACTUAL WANTED: one check.
expect() {
    if [ "$2" == "$3" ]; then pass "$1"; else fail "$1: got '$2', wanted '$3'"; fi
}

if [ -x "$work/hello" ] && start hello 0; then
    expect "hello: HTTP/1.1" "$(curl -s --http1.1 "http://127.0.0.1:$port/")" "Hello from HttpAsm"
    expect "hello: HTTP/2" "$(curl -s --http2-prior-knowledge "http://127.0.0.1:$port/")" "Hello from HttpAsm"
    if [ -x "$work/client" ]; then
        out=$("$work/client" 127.0.0.1 "$port" /)
        expect "client: status" "$(printf '%s\n' "$out" | head -n 1)" "200"
        expect "client: body" "$(printf '%s\n' "$out" | tail -n 1)" "Hello from HttpAsm"
        printf '%s\n' "$out" > "$work/client.out"
    fi
    finish hello
else
    fail "hello did not start"
fi

if [ -x "$work/defer" ] && start defer 0; then
    expect "defer" "$(curl -s "http://127.0.0.1:$port/hello")" "answered later: /hello"
    finish defer
else
    fail "defer did not start"
fi

if [ -x "$work/parts" ] && start parts 0; then
    # Ten events, and the first is there long before the last is told: nine tenths of a second, of which a busy machine may take a part away.
    for way in "--http1.1" "--http2-prior-knowledge"; do
        expect "parts: ten events ($way)" "$(curl -sN "$way" "http://127.0.0.1:$port/ticks" | grep -c '^data: ')" "10"
        expect "parts: as they happen ($way)" "$(curl -sN "$way" -o /dev/null -w '%{time_starttransfer} %{time_total}' "http://127.0.0.1:$port/ticks" \
            | awk '{ print ($2 - $1 >= 0.5) ? "yes" : "no: " $0 }')" "yes"
        expect "parts: 64 MiB ($way)" "$(curl -s "$way" -o /dev/null -w '%{size_download}' "http://127.0.0.1:$port/large")" "67108864"
    done
    expect "parts: a client without a length to go by" "$(curl -sNi --http1.1 "http://127.0.0.1:$port/ticks" | tr -d '\r' | sed -n 's/^transfer-encoding: //Ip')" "chunked"
    expect "parts: HEAD" "$(curl -sI --http1.1 "http://127.0.0.1:$port/large" | tr -d '\r' | sed -n 's/^content-length: //Ip')" "67108864"
    # A stop in the middle of a download that nobody reads to its end: the program has to find out, and to end.
    curl -s --limit-rate 1M -o /dev/null "http://127.0.0.1:$port/large" &
    reader=$!
    sleep 0.5
    finish parts
    wait "$reader"
else
    fail "parts did not start"
fi

if [ -x "$work/rings" ] && start rings 0; then
    expect "rings: HTTP/1.1" "$(curl -s "http://127.0.0.1:$port/")" "taken from a ring"
    expect "rings: HTTP/2" "$(curl -s --http2-prior-knowledge "http://127.0.0.1:$port/")" "taken from a ring"
    finish rings
else
    fail "rings did not start"
fi

# The test certificates, as the HTTPS page makes them: a CA and a leaf for localhost.
(
    cd "$work" || exit 1
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
        -keyout ca.key -out ca.pem -subj "/CN=Example CA" \
        -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign &&
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout key.pem -out leaf.csr -subj /CN=localhost &&
    printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n' > leaf.ext &&
    openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile leaf.ext -out leaf.pem &&
    cat leaf.pem ca.pem > chain.pem
) > "$work/certificates.out" 2>&1 || { cat "$work/certificates.out" >&2; fail "the test certificates were not made"; }

if [ -x "$work/https" ] && start https "$work/key.pem" "$work/chain.pem" 0; then
    url="https://localhost:$port/"
    tls=(-s --cacert "$work/ca.pem" --resolve "localhost:$port:127.0.0.1")
    expect "https: HTTP/2" "$(curl "${tls[@]}" "$url")" "Hello from HttpAsm over TLS"
    expect "https: HTTP/2 negotiated" "$(curl "${tls[@]}" -o /dev/null -w '%{http_version}' "$url")" "2"
    expect "https: HTTP/1.1" "$(curl "${tls[@]}" --http1.1 "$url")" "Hello from HttpAsm over TLS"
    finish https
else
    fail "https did not start"
fi

if [ -x "$work/http3" ] && start http3 "$work/key.pem" "$work/chain.pem" 0; then
    if [ -x "$work/h3get" ]; then
        out=$("$work/h3get" 127.0.0.1 "$port" localhost "$work/ca.pem" /)
        expect "h3get: status" "$(printf '%s\n' "$out" | head -n 1)" "200"
        expect "h3get: body" "$(printf '%s\n' "$out" | tail -n 1)" "Hello over HTTP version 30"
        printf '%s\n' "$out" > "$work/h3get.out"
    fi
    alt=$(curl -si --cacert "$work/ca.pem" --resolve "localhost:$port:127.0.0.1" "https://localhost:$port/" \
        | tr -d '\r' | sed -n 's/^alt-svc: //Ip')
    expect "http3: Alt-Svc" "$alt" "h3=\":$port\"; ma=86400"
    finish http3
else
    fail "http3 did not start"
fi

if [ -x "$work/hello-asm" ] && start hello-asm 0; then
    expect "hello-asm: HTTP/1.1" "$(curl -s --http1.1 "http://127.0.0.1:$port/")" "Hello from HttpAsm"
    expect "hello-asm: HTTP/2" "$(curl -s --http2-prior-knowledge "http://127.0.0.1:$port/")" "Hello from HttpAsm"
    finish hello-asm
else
    fail "hello-asm did not start"
fi

if [ "$failures" -ne 0 ]; then
    echo "verify: $failures checks failed" >&2
    exit 1
fi
echo "verify: every example answered as its page says"
