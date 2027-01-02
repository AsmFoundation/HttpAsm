#!/usr/bin/env bash
# =============================================================================
# build.sh - builds HttpAsm's C programs against a built libhttpasm.so, on Linux:
#   tiers     tests/native/tiers.c: every multi-version routine at every tier, against oracles
#   fallback  tests/native/fallback.c: io_uring refused by seccomp, a server asking for it on epoll
#   signals   tests/native/signals.c: client connects under a 100 us timer signal
#   cpu       tests/native/cpu.c: CPU detection against an independent reading of CPUID/XGETBV
#   faults    tests/native/faults.c: allocations and system calls failed in turn; descriptor
#             exhaustion
#   floods    tests/native/floods.c: the published HTTP/2 floods, each one's outcome, CPU per
#             octet and heap measured
#   dates     tests/native/dates.c: the Date field on every day the realtime clock can hold,
#             against gmtime_r (the clock faked through clock_gettime)
#   random    tests/native/random.c: httpasm_random's fills, under timer signals (short reads and
#             EINTR), and behind seccomp's refusals (EPERM, ENOSYS, no octets and no error)
#   stack     tests/native/stack.c: the large frames (ML-KEM's) touch their stack a page at a time:
#             on a stack too small, a fault in the guard page and nothing written below it; and a worker's
#             own stack is 1.5 MiB where the C library would give 128 KiB, as musl does
#   forks     tests/native/forks.c: a child holding copies of the server's descriptors (what
#             every fork does until its exec): no event for a connection or listener closed, a
#             stopped listener (or a failed start's) refusing, a restart's taking every
#             connection (its pthread_create interposed: dlsym, in the C library since glibc
#             2.34, in libdl before - hence -ldl, a stub now)
#   keylog    tests/native/keylog.c (4f): the TLS key log logs both sides' secrets ("keylog on");
#             keylog-off, the same program against the NoKeyLog configuration's library (built
#             when that library is there: run-linux.sh builds it), whose inits refuse a key log
#             ("keylog-off off": RFC 9850 1.1's conditional compilation)
#   resolve   tests/native/resolve.c (M3 step 7d): the fetcher's default resolver against
#             getaddrinfo's answers scripted (its own getaddrinfo interposed): an address twice,
#             another family, more than the room, a failure - each list freed once
#   deadline  tests/native/deadline.c (M3 step 7d): the client's deadline where no test class takes
#             it - EINTR and EAGAIN failed once at every send, read and wait (seccomp's user
#             notification), each answer whole; a stopped server under an 8 KiB send buffer, each
#             request ended by its total, not the connect's timeout
#   cancel    tests/native/cancel.c (M5's client, C5): a client cancelled from another thread before
#             its socket is there, before its connect has begun and while its socket is closed: one
#             thread held in a system call (seccomp's user notification) while the other goes on
#   registers tests/native/registers.c (M3 step 7d): rbx, rbp, r12-r15, rsp and DF kept by the
#             fetch's entry points (sentinels around each call): a target built flush against a
#             frame's top must not spill onto a saved register
#   residue   tests/native/residue.c (M5's client, C5): what HTTP's Basic and Digest leave of a user name and a password, and the writers of a head of its Authorization
#             on the stack and in the registers: each call run with two secrets, and nothing left that differs
#   leftovers tests/native/leftovers.c (M5's client, C5): a proxy's credentials, and a request's own, looked for in
#             everything the process can read and write once their upstream is gone, or the request over: no copy may be left
#   cookies   tests/native/cookies.c (M5's client, C5): the cookie store under a reader and a writer who stand before each
#             instruction of theirs in turn: every answer one state of the store, no octet touched behind its memory
#   edges     tests/native/edges.c (M5's client, C5): answers that find no memory where the output must grow, at each of their
#             octets, over HTTP/1.1 and HTTP/2: each goes whole or not at all, and the connection's next answers are their own
#   cuts      tests/native/cuts.c: a socket that takes a part of what it is offered, cut wherever a message of lent content has a seam (seccomp's user notification takes the kernel's
#             place): the client reads the very octets that it reads uncut, a stream that is reset in the middle of a frame ends with that frame, and no memory for a frame's rest ends the connection there;
#             and a client that is always ready for more gets a mebibyte in a turn of the worker's, and no more; and what a kernel without memory did not take of an io_uring goes before
#             anything else happens, so that nothing is sent to a stranger who has a closed socket's number by then
#   buffers   tests/native/buffers.c: a server's connection holds a buffer of its worker's only while something is in it, and none ever has another's octets: connections that idle, that stand in the
#             middle of something while hundreds of others are served, that are cut anywhere and mixed, without memory, and answers of another thread that come at once; and over HTTP/3 the
#             memory of a handshake, which a worker lends for a round trip or two and of which nothing may be left for the next connection
#   relay     tests/native/relay.c (M5's client, C5): a reverse proxy whose worker finds no memory for what it has to tell its client,
#             once, twice or for good, over HTTP/1.1 and HTTP/2: the client has an answer or the connection's end, and never waits
#   claims    tests/native/claims.c (M5's client, C5): posts that go for idle connections, and the workers that tell of them, one of them made to stand before each of its instructions
#             in turn while others go on: no connection that was not needed, and the counts are what idles
#   untold    tests/native/untold.c (M5's client, C5): timeouts over a kernel that refuses TCP_INFO, or answers it as gVisor's does, without
#             a word on what moved: whoever is silent is given up one window behind the last thing that moved here, and none waits for ever;
#             or says that nothing is on its way, as a client that has just taken all leaves it: one that reads on is not cut for that; by windows,
#             and where a server's answers have a rate
#   standstill  tests/native/standstill.c: a server that is stopped (SIGSTOP) for longer than its clients have for what they owe, and goes on: who paid
#             meanwhile is served, on both backends, and who never pays is cut
#   whose     tests/native/whose.c: a thread that asks at which of the server's addresses a request came, held in its system
#             call (seccomp's user notification) while the connection closes and its descriptor's number becomes another client's
#   takers    tests/native/takers.c: whoever takes from a ring as its server stops, made to stand before each of its instructions in turn
#             while requests are published and the server stops: it gets them all, and then hears of the stop
#   unwind.so  tests/native/unwind.c: no program, but what steps through the library in the others (LD_PRELOAD) and looks whether a debugger could walk the stack
#             out of each of its instructions; tests/native/unwind.sh runs some of them with it. For a library that has a table for that: Coverage's has none
#   serve     tests/interop/serve.c (M2 step 6): httpasm-serve, the server as a program for
#             tlsfuzzer, interop with curl and browsers, and the benchmarks (built here so the
#             C ABI it uses is compiled with every build of these programs)
#   h3get     tests/interop/h3get.c (M4 step 9d): httpasm-h3get, the HTTP/3 client as a program -
#             (M4 step 11c) here beside serve, the two tests/native/xdp.sh runs as root
# (The benchmarks build apart, with their rivals: benchmarks/bench.sh.)
#
# Usage: tests/native/build.sh [Debug|Release] [output dir]   (default Release, tests/native/bin)
# Prints the output directory. The programs find libhttpasm.so through an RPATH to the build's
# output folder (src/HttpAsm/bin/<config>/libc/linux-x64), so they run without LD_LIBRARY_PATH.
#
# Warnings are errors, as everywhere in HttpAsm. Needs cc (gcc or clang) on the Linux side.
# =============================================================================
set -euo pipefail

config="${1:-Release}"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
out="${2:-$here/tests/native/bin}"
lib="$here/src/HttpAsm/bin/$config/libc/linux-x64"
[ -f "$lib/libhttpasm.so" ] || { echo "build.sh: $lib/libhttpasm.so is missing: build $config first" >&2; exit 2; }
mkdir -p "$out"

for source in tests/native/tiers.c tests/native/fallback.c tests/native/signals.c tests/native/cpu.c tests/native/faults.c tests/native/floods.c tests/native/dates.c tests/native/random.c tests/native/stack.c tests/native/forks.c tests/native/keylog.c tests/native/resolve.c tests/native/deadline.c tests/native/cancel.c tests/native/registers.c tests/native/residue.c tests/native/leftovers.c tests/native/cookies.c tests/native/claims.c tests/native/takers.c tests/native/edges.c tests/native/cuts.c tests/native/buffers.c tests/native/relay.c tests/native/untold.c tests/native/standstill.c tests/native/whose.c tests/interop/serve.c tests/interop/h3get.c; do
  program="$(basename "$source" .c)"
  # leftovers binds its functions when it is loaded, as libhttpasm.so does: the dynamic linker's resolver, which runs at a
  # function's first call else, saves every vector register on the stack - with what the program's own proxy had just opened
  # (found by a watchpoint on the octets, 2026-12-24).
  now=(); [ "$program" = leftovers ] && now=(-Wl,-z,now)
  cc -O2 -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror \
    -I "$here/src/HttpAsm/include" \
    "$here/$source" \
    -L "$lib" -l:libhttpasm.so -Wl,-rpath,"$lib" "${now[@]}" -lpthread -ldl \
    -o "$out/$program"
done
# unwind_names.h has a NAME(...) for each name that the library exports: the program's calls come to unwind.so first, by these. (The sections are read whole: "readelf | grep -q" ends readelf by a signal now and then, which
# pipefail takes for a library without a table.)
rm -f "$out/unwind.so"
sections="$(readelf -SW "$lib/libhttpasm.so")"
case "$sections" in *.eh_frame_hdr*)
  nm -D --defined-only "$lib/libhttpasm.so" | awk '$2 == "T" { sub(/@.*/, "", $3); print "NAME(" $3 ")" }' | sort -u > "$out/unwind_names.h"
  cc -O2 -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -fPIC -shared -I "$out" "$here/tests/native/unwind.c" -ldl -lpthread -o "$out/unwind.so"
esac
nokeylog="$here/src/HttpAsm/bin/NoKeyLog/libc/linux-x64"
if [ -f "$nokeylog/libhttpasm.so" ]; then
  cc -O2 -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror \
    -I "$here/src/HttpAsm/include" \
    "$here/tests/native/keylog.c" \
    -L "$nokeylog" -l:libhttpasm.so -Wl,-rpath,"$nokeylog" \
    -o "$out/keylog-off"
fi
echo "$out"
