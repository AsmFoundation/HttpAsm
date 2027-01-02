#!/usr/bin/env bash
# =============================================================================
# run-linux.sh - HttpAsm's tests on Linux x64, from any host: the .NET suite at every CPU tier
# on both I/O backends, and the native tier program natively and under Intel SDE.
#
# Usage: tests/run-linux.sh [Debug|Release] [test-app arguments...]   (default Debug)
#        HTTPASM_RUNNER=docker|wsl|native tests/run-linux.sh ...       (default: the first that works)
#        HTTPASM_TEST_CPUS="v1 v3" tests/run-linux.sh ...              (tiers; default "v1 v2 v3 v4")
#        HTTPASM_TEST_PARTS="heap native" tests/run-linux.sh ...       (default "suites heap native faults", everything below:
#                                                                        step 1, the Heap=checked tests, step 2, step 3. CI has
#                                                                        them on machines of their own; an unknown part fails)
#        HTTPASM_TEST_LIMIT=3000 tests/run-linux.sh ...                (the seconds that one process of the suite may take, 1200
#                                                                        by itself, three times what the longest one takes on CI:
#                                                                        tests/hung.sh ends it then, and says where it stood)
#        HTTPASM_COVERAGE_DIR=<dir> tests/run-linux.sh Coverage         (tests/coverage/run.sh does this:
#                                                                        every process writes its marks there)
#
# How: the host builds everything (AsmFoundation.Sdk assembles and links libhttpasm.so for
# linux-x64 on Windows, macOS or Linux alike), then the test app runs from its output folder on
# Linux. The test app is a portable .NET app whose deps.json names
# runtimes/linux-x64/native/libhttpasm.so, so the same folder runs unchanged in either place:
#   native  on a Linux x64 host: the folder itself
#   docker  mcr.microsoft.com/dotnet/aspnet:10.0 (ASP.NET Core: ClientTests runs Kestrel), the
#           folder mounted read-only (Docker Desktop on Windows; its default seccomp profile
#           refuses io_uring, so the io_uring run's servers fall back to epoll there). It has no
#           C compiler and no SDE: the tier program does not run there, and the run says so and
#           fails (exit 3), so a partial run never passes for a whole one
#   wsl     the WSL distribution $HTTPASM_WSL_DISTRO (default Ubuntu), with the .NET 10 runtime
#           in ~/.dotnet and a C compiler. WSL needs no Docker Desktop, and its kernel allows
#           io_uring.
#
# What runs (docs/DESIGN.md section 2, "every tier and both backends"):
#   1. The .NET suite once per tier and backend: HTTPASM_CPU=<tier> caps the library's choice
#      (cpu.inc), and each tier runs on epoll and then with every server asking for io_uring.
#      A tier above what the CPU has would only repeat the best one it has: v4 on a CPU without
#      AVX-512 is left to step 2, which can emulate it, since the .NET runtime hangs under SDE.
#      Each such pass is three processes (run_suite says why), each line of theirs behind its
#      process' name; with arguments of one's own, which choose what runs, it is one.
#   2. tests/native/fallback: a seccomp filter refuses io_uring_setup, as Docker's does; a server
#      asking for io_uring must run on epoll and serve. Then tests/native/tiers: every
#      multi-version routine at every tier in one process, against oracles and guard pages;
#      natively, and under Intel SDE as a Sapphire Rapids (AVX-512) when the CPU has no AVX-512
#      of its own.
#   3. tests/native/faults: every allocation and every system call of one scenario failing in its turn, some ten thousand runs
#      of it: 18 minutes on CI's runners, twice as much as the other native programs together, so a part of its own.
#   (M4 step 6b) Between the first two, the tests tagged Heap=checked - answers and zombie connections
#   left to a stop, a restart or a destroy - once more on each backend under glibc's checked
#   allocator (run_heap: libc_malloc_debug.so, MALLOC_CHECK_=3), where a double free or a free
#   of a pointer the allocator never gave aborts the run instead of corrupting the heap quietly - and
#   (M5's client, C4e) under tests/native/leaks.c, where a block of the library's left at the end fails it.
#
# Why Linux at all: libhttpasm.so is a Linux ELF file. The native tests skip themselves
# elsewhere, and HTTPASM_REQUIRE_LINUX=1 makes such a skip a failure here, so this run can only
# pass by running them.
#
# External tools: tests/tools.sh fetches them (pinned by SHA-256) into tests/.tools/: h2spec
# (HTTPASM_H2SPEC, with HTTPASM_REQUIRE_H2SPEC=1: Http2Tests.PassesH2spec must run its 146
# cases), h3spec (M4 step 12b: HTTPASM_H3SPEC, with HTTPASM_REQUIRE_H3SPEC=1:
# H3ServerTests.PassesH3spec must run its cases), Intel SDE (unpacked into ~/.cache/httpasm/sde inside WSL), and the crypto's official
# test vectors (HTTPASM_VECTORS = the tools directory, with HTTPASM_REQUIRE_VECTORS=1: a vector
# test that finds no vectors fails instead of skipping). The ECH interop peer (4f5:
# tests/interop/echpeer, Go's crypto/tls at the release its go.mod pins) is built here on the
# Linux side into the tools directory - GOTOOLCHAIN=go1.24.4 makes any Go 1.21 or later fetch that
# release and check it against Go's checksum database - and named in HTTPASM_ECHPEER with
# HTTPASM_REQUIRE_ECHPEER=1 (TlsEchInteropTests then fails instead of skipping); Go must be on the
# Linux side (PATH, or a runner's toolcache). Docker's image has no Go: its run skips them. The
# certificate compression peer (4g: OpenSSL 3.5.9 with zlib, Brotli and zstd linked in, from
# tests/tools.sh's pinned archives) is built likewise by tests/interop/openssl/build.sh (once: its
# work dir, ~/.cache/httpasm/openssl-3.5.9, is reused while the archives' hashes match) and named
# in HTTPASM_OPENSSL35 with HTTPASM_REQUIRE_OPENSSL35=1 (TlsCompressionInteropTests); docker's run
# skips it too.
#
# Exit status: 0 when every run passes, else the first failing run's (3: a docker run, which
# cannot run step 2).
# =============================================================================
set -euo pipefail

config="${1:-Debug}"
shift || true
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cpus="${HTTPASM_TEST_CPUS:-v1 v2 v3 v4}"
# The parts asked for. Checked before anything is built: a name mistyped, or none at all, would run nothing and pass.
parts="${HTTPASM_TEST_PARTS:-suites heap native faults}"
for part in $parts; do
  case "$part" in suites|heap|native|faults) ;; *) echo "run-linux.sh: HTTPASM_TEST_PARTS knows suites, heap, native and faults, not \"$part\"" >&2; exit 2;; esac
done
[ -n "${parts// /}" ] || { echo "run-linux.sh: HTTPASM_TEST_PARTS names no part" >&2; exit 2; }
limit="${HTTPASM_TEST_LIMIT:-1200}"
# asked PART: whether PART is one of them.
asked() { case " $parts " in *" $1 "*) return 0;; *) return 1;; esac; }
sde_archive=sde-external-10.13.1-2026-07-28-lin.tar.xz

dotnet build "$here/tests/HttpAsm.Tests/HttpAsm.Tests.csproj" -c "$config" -nologo -v q
# the NoKeyLog configuration's library (4f): tests/native/keylog proves its inits refuse a key log
dotnet build "$here/src/HttpAsm/HttpAsm.asmproj" -c NoKeyLog -nologo -v q
# and H1Only's, the control of a measurement (docs/architecture/sharing.md), which nothing ships and nobody else builds: that it builds (2027-01-02: for a day it had not, and nobody knew)
if asked native; then dotnet build "$here/src/HttpAsm/HttpAsm.asmproj" -c H1Only -nologo -v q; fi
tools="$(bash "$here/tests/tools.sh")"

out="$here/tests/HttpAsm.Tests/bin/$config/net10.0"
runner="${HTTPASM_RUNNER:-}"
if [ -z "$runner" ]; then
  if [ "$(uname -s)" = "Linux" ]; then
    runner=native
  elif docker info >/dev/null 2>&1; then
    runner=docker
  else
    runner=wsl
  fi
fi
case "$runner" in native|docker|wsl) ;; *) echo "run-linux.sh: HTTPASM_RUNNER must be docker, wsl or native" >&2; exit 2;; esac

# lpath PATH: the path as the Linux side sees it (K:/source/... is /mnt/k/source/... in WSL).
lpath() {
  local p="$1" drive
  if [ "$runner" != wsl ]; then printf '%s' "$p"; return; fi
  if command -v cygpath >/dev/null 2>&1; then p="$(cygpath -m "$p")"; fi
  drive="$(printf '%s' "${p:0:1}" | tr 'A-Z' 'a-z')"
  printf '/mnt/%s%s' "$drive" "${p:2}"
}

# on_linux COMMAND: runs a shell command on the Linux side (natively or in WSL; not docker).
on_linux() {
  if [ "$runner" = wsl ]; then
    wsl.exe -d "${HTTPASM_WSL_DISTRO:-Ubuntu}" -e bash -lc "$1"
  else
    bash -c "$1"
  fi
}

# The ECH interop peer (see the header), built once for every run below.
echpeer_env=""
if [ "$runner" != docker ]; then
  # (go: the PATH's, else the newest of a runner's toolcache or /usr/local/go: GOTOOLCHAIN
  # switches it to the pinned release either way, which it fetches: three times, as a network's
  # hiccup is not the code's failure)
  on_linux "cd '$(lpath "$here/tests/interop/echpeer")' && go=\$(command -v go || ls -d /opt/hostedtoolcache/go/*/x64/bin/go /usr/local/go/bin/go 2>/dev/null | sort -V | tail -1) && [ -n \"\$go\" ] \
    && for try in 1 2 3; do GOTOOLCHAIN=go1.24.4 CGO_ENABLED=0 \"\$go\" build -trimpath -o '$(lpath "$tools")/echpeer' . && exit 0; sleep 10; done; exit 1" \
    || { echo "run-linux.sh: the ECH interop peer did not build: Go 1.21 or later must be on the Linux side" >&2; exit 2; }
  echpeer_env="HTTPASM_ECHPEER='$(lpath "$tools")/echpeer' HTTPASM_REQUIRE_ECHPEER=1"
  # (4g) OpenSSL 3.5.9, the certificate compression peer: its path is the build's last line
  openssl35="$(on_linux "bash '$(lpath "$here/tests/interop/openssl/build.sh")'" | tail -1)" \
    || { echo "run-linux.sh: OpenSSL 3.5.9 did not build (tests/interop/openssl/build.sh)" >&2; exit 2; }
  echpeer_env="$echpeer_env HTTPASM_OPENSSL35='$openssl35' HTTPASM_REQUIRE_OPENSSL35=1"
fi

# A coverage run (tests/coverage/run.sh) names the directory its processes write their markers
# to; every Linux-side command gets it, as the Linux side sees that path.
linux_env=""
if [ -n "${HTTPASM_COVERAGE_DIR:-}" ]; then linux_env="export HTTPASM_COVERAGE_DIR='$(lpath "$HTTPASM_COVERAGE_DIR")';"; fi

# Whether the Linux side's CPU has AVX-512 (BW is the part every v4 routine relies on).
avx512=0
if [ "$runner" = docker ]; then
  docker run --rm mcr.microsoft.com/dotnet/aspnet:10.0 grep -qw avx512bw /proc/cpuinfo && avx512=1 || true
else
  on_linux "grep -qw avx512bw /proc/cpuinfo" && avx512=1 || true
fi

# How many of the suite's tests run side by side (run_suite): eight, or one for each CPU of the Linux side where it has more.
if [ "$runner" = docker ]; then side_by_side="$(docker run --rm mcr.microsoft.com/dotnet/aspnet:10.0 nproc)"; else side_by_side="$(on_linux nproc)"; fi
[ "$side_by_side" -ge 8 ] || side_by_side=8

# suite_process IO CPU [args]: one process of the .NET suite. IO: "epoll" (the default) or "uring" (every
# server asks for io_uring: HTTPASM_TEST_IO=uring). WSL's and a Linux host's kernels allow
# io_uring, so a server asking for it and silently falling back to epoll fails either run there
# (HTTPASM_REQUIRE_URING=1); Docker's seccomp refuses it, so there they fall back by design.
# A test that takes longer than two minutes is named, and again every two minutes; a process that is not
# over within the limit is ended by tests/hung.sh, its threads' places in the log.
suite_process() {
  local io="$1" cpu="$2" require_uring=0 test_io=""
  shift 2
  if [ "$io" = uring ]; then test_io=uring; fi
  if [ "$runner" != docker ]; then require_uring=1; fi
  case "$runner" in
    native|wsl)
      local dotnet=dotnet
      if [ "$runner" = wsl ]; then dotnet='$HOME/.dotnet/dotnet'; fi
      on_linux "$linux_env cd '$(lpath "$out")' && HTTPASM_CPU=$cpu HTTPASM_REQUIRE_LINUX=1 HTTPASM_H2SPEC='$(lpath "$tools")/h2spec' HTTPASM_REQUIRE_H2SPEC=1 HTTPASM_H3SPEC='$(lpath "$tools")/h3spec' HTTPASM_REQUIRE_H3SPEC=1 HTTPASM_VECTORS='$(lpath "$tools")' HTTPASM_REQUIRE_VECTORS=1 HTTPASM_REQUIRE_URING=$require_uring HTTPASM_TEST_IO=$test_io $echpeer_env DOTNET_NOLOGO=1 bash '$(lpath "$here/tests/hung.sh")' $limit $dotnet HttpAsm.Tests.dll $* -longRunning 120"
      ;;
    docker)
      # Docker Desktop on Windows needs a Windows path; Git Bash's /k/... form means nothing to it.
      local dout="$out" dtools="$tools"
      if command -v cygpath >/dev/null 2>&1; then dout="$(cygpath -m "$out")"; dtools="$(cygpath -m "$tools")"; fi
      # MSYS_NO_PATHCONV keeps Git Bash from rewriting /t into a Windows path.
      MSYS_NO_PATHCONV=1 docker run --rm \
        -v "$dout:/t:ro" -w /t -v "$dtools:/tools:ro" \
        -e HTTPASM_CPU="$cpu" -e HTTPASM_REQUIRE_LINUX=1 -e DOTNET_NOLOGO=1 -e DOTNET_CLI_TELEMETRY_OPTOUT=1 \
        -e HTTPASM_H2SPEC=/tools/h2spec -e HTTPASM_REQUIRE_H2SPEC=1 \
        -e HTTPASM_H3SPEC=/tools/h3spec -e HTTPASM_REQUIRE_H3SPEC=1 \
        -e HTTPASM_VECTORS=/tools -e HTTPASM_REQUIRE_VECTORS=1 \
        -e HTTPASM_REQUIRE_URING="$require_uring" -e HTTPASM_TEST_IO="$test_io" \
        mcr.microsoft.com/dotnet/aspnet:10.0 \
        dotnet HttpAsm.Tests.dll "$@" -longRunning 120
      ;;
  esac
}

# labelled NAME: its standard input, NAME in front of each line, as it comes: of two processes that write at once every line says whose
# it is, and one that hangs has said how far it came. Fails where no test ran: a trait renamed in the tests alone would otherwise leave
# a process without any, and a pass that is green for it.
labelled() {
  local line ran=1
  while IFS= read -r line || [ -n "$line" ]; do
    printf '%s: %s\n' "$1" "$line"
    case "$line" in *"Total: "[1-9]*) ran=0;; esac
  done
  [ "$ran" = 0 ] || echo "$1: run-linux.sh: no test ran in this process"
  return "$ran"
}

# run_suite IO CPU [args]: the .NET suite once (suite_process), whole: in three processes, told apart by the trait "Runs" of the tests'
# collections (RingBudgetTests.cs). Most of its time is waiting - for a timeout to pass, for a server's grace to end -, so
# what it lasts is decided by what may wait side by side:
#   - all tests that may run beside others, eight at a time at least: at one for each CPU a pass kept about one of a runner's four busy;
#   - beside them, in a process of their own, those that have to be alone in theirs, one after the other ("alone"): behind the others
#     they were a third of every pass;
#   - then those that need the machine to themselves ("quiet"): a quarter of a minute.
# (Measured on CI's runners, 2026-12-27: 278 to 297 s a pass, where one process took 608 to 661. Twelve at a time gained nothing more.)
# The three are all tests there are, whatever the traits say: the first takes what has neither. Arguments of the caller's choose tests
# themselves, and are one process.
run_suite() {
  local io="$1" cpu="$2" code=0 c alone others
  shift 2
  echo "run-linux.sh: the suite at $cpu, servers on $io" >&2
  if [ $# -gt 0 ]; then
    suite_process "$io" "$cpu" "$@"
    return
  fi
  # (each in a subshell: "wait" has its pipeline's status then, the tests' own and labelled's)
  (suite_process "$io" "$cpu" -trait- Runs=alone -trait- Runs=quiet -maxThreads "$side_by_side" 2>&1 < /dev/null | labelled "side by side") & others=$!
  (suite_process "$io" "$cpu" -trait Runs=alone 2>&1 < /dev/null | labelled "alone in its process") & alone=$!
  wait "$others" || code=$?
  wait "$alone" || { c=$?; [ "$code" -ne 0 ] || code=$c; }
  suite_process "$io" "$cpu" -trait Runs=quiet 2>&1 < /dev/null | labelled "alone on the machine" || { c=$?; [ "$code" -ne 0 ] || code=$c; }
  return "$code"
}

# run_heap IO: (M4 step 6b) the tests tagged Heap=checked once more, at the first tier, servers
# on IO ("epoll" or "uring"), under glibc's checked allocator: libc_malloc_debug.so preloaded with
# MALLOC_CHECK_=3, so every free is checked and a misuse aborts the process. The plain allocator
# lets a double free pass with the heap corrupted and the test green: drain_queues freed an
# HTTP/2 zombie at the first of its two queued answers - the second read the freed connection
# and freed it again - and the suite passed so until 2026-12-07 (ServerTests.FreesAnHttp2Zombie-
# OnceAfterItsLastAnswerAtDestroy). The tagged tests are the ones whose server frees what a
# teardown left: the answers that outlived a stop and the zombies they were for - and (M5's client,
# 2026-12-19) the upstream client's HTTP/2 and streamed-answer classes (UpstreamH2Tests,
# UpstreamStreamTests), whose records outlive their connections and cross the posts' stack: CI
# 50395704487's coverage pass aborted once with "double free or corruption (out)", no test named,
# where only this allocator names the free at fault. Native and WSL
# runners only (docker's run is incomplete already, and its image's C library is not this one's);
# a Linux side without the checked allocator fails the run rather than skip it. (M4 step 7c) Freed
# memory is also filled with MALLOC_PERTURB_'s octet (165, 0xA5), so what reads memory after its
# free reads that, not the old contents a large freed block keeps: the QUIC core sends a lost
# write again from the caller's memory, and an HTTP/3 decoder stream chunk freed before all its
# octets were acknowledged would go out as 0xA5s (H3ServerTests' loss test; mutation testing's A1).
# (M5's client, C4e) In front of that allocator goes the leak tracker (tests/native/leaks.sh): every block the library asked for must
# be free when the tests end, all of whose servers, clients and upstreams are destroyed by then.
run_heap() {
  local io="$1" test_io="" dotnet=dotnet first="${cpus%% *}"
  if [ "$io" = uring ]; then test_io=uring; fi
  if [ "$runner" = wsl ]; then dotnet='$HOME/.dotnet/dotnet'; fi
  echo "run-linux.sh: the Heap=checked tests at $first under glibc's checked allocator, servers on $io" >&2
  on_linux "$linux_env m=''; for f in /lib/x86_64-linux-gnu/libc_malloc_debug.so.0 /usr/lib/x86_64-linux-gnu/libc_malloc_debug.so.0 /usr/lib64/libc_malloc_debug.so.0; do [ -f \$f ] && m=\$f && break; done; \
    if [ -z \"\$m\" ]; then echo 'run-linux.sh: no libc_malloc_debug.so.0 (glibc 2.34 or later) on the Linux side' >&2; exit 1; fi; \
    cd '$(lpath "$out")' && HTTPASM_LEAKS_OVER=\$m MALLOC_CHECK_=3 MALLOC_PERTURB_=165 HTTPASM_CPU=$first HTTPASM_REQUIRE_LINUX=1 HTTPASM_REQUIRE_URING=1 HTTPASM_TEST_IO=$test_io DOTNET_NOLOGO=1 bash '$(lpath "$here/tests/hung.sh")' $limit bash '$(lpath "$here/tests/native/leaks.sh")' $dotnet HttpAsm.Tests.dll -trait Heap=checked -longRunning 120"
}

# run_native: the native programs but tests/native/faults (run_faults). tests/native/fallback (a seccomp filter refuses io_uring;
# a server asking for it must run on epoll and serve), then tests/native/tiers natively, and
# under SDE when the CPU has no AVX-512. The SDE run must report v4 among its tiers, or it
# proved nothing about the AVX-512 versions. Last (M4 step 11c), tests/native/xdp.sh as root.
run_native() {
  # The status is kept by hand: run_native runs as "run_native || note", where bash ignores
  # set -e inside the function, and a function's status is its last command's. Before this,
  # on a CPU with AVX-512 the last command was an "if" whose condition was false, so a failing
  # fallback or tier program returned 0 (found while adding the replays, 2026-11-26).
  local repo bin sde replay code=0 c
  repo="$(lpath "$here")"
  bin='$HOME/.cache/httpasm/native'
  [ "$runner" = native ] && bin="$here/tests/native/bin"
  sde='$HOME/.cache/httpasm/sde'
  [ "$runner" = native ] && sde="$tools/sde"
  replay='$HOME/.cache/httpasm/replay-'"$config"
  [ "$runner" = native ] && replay="$here/tests/fuzz/.work/replay-$config"
  # tests/native/floods measures the published HTTP/2 floods on both backends. Its CPU ratios
  # are only reported in the Coverage configuration, whose instrumented blocks distort them.
  local floods_env=''
  [ "$config" = Coverage ] && floods_env='HTTPASM_FLOODS_CPU=report'
  # tests/native/dates checks the Date on every day the realtime clock can hold, on both backends
  # (each refreshes the worker's clock in its own loop).
  # tests/native/random: httpasm_random under timer signals and behind seccomp's refusals.
  # tests/native/stack: on a stack too small, ML-KEM's frames fault in the guard page and write
  # nothing below it (no stack clash), at v1 and the best tier.
  # tests/native/forks: a child holding copies of the server's descriptors (every fork does until
  # its exec): a closed connection and a stopping server's listener report nothing more, on both
  # backends (epoll once kept their registrations: a spinning worker and freed memory used); a
  # stopped listener and a failed start's refuse connections, and a restart's takes them all (a
  # listener the child held once kept listening: connections queued nowhere, then reset).
  # tests/native/leftovers (M5's client, C5): a proxy's credentials looked for in all the process's memory once their upstream is
  # gone, on both backends.
  # tests/native/keylog (4f): the key log logs both sides (this configuration's library), and the
  # NoKeyLog configuration's refuses one (keylog-off: RFC 9850 1.1's conditional compilation).
  # tests/native/cookies: a reader and a writer of the cookie store, each made to stand before every instruction of the
  # other's: one of every seven of the four million orders, half a minute.
  # tests/native/claims (M5's client, C5): where a posted request goes, on both backends: a post, and a worker, each made to stand
  # before every instruction of its own while others post, close and count.
  # tests/native/edges (M5's client, C5): answers that find no memory where a connection's output must grow, on both backends.
  # tests/native/cuts: a lent answer's sends cut at every kind of place that a message has, by a seccomp filter that carries them out itself, on both backends; what one of them may have of a turn; and a kernel that has no memory for what a ring brings.
  # tests/native/buffers: a worker's buffers, lent to connections that have something in them, over HTTP/3 to their handshakes: never too early back, never too late, on both backends.
  # tests/native/relay (M5's client, C5): a reverse proxy that finds no memory for its answer, nor for the 503 instead, on both backends.
  # tests/native/untold (M5's client, C5): windows that end over a kernel that does not say what moved, on both backends at once.
  # tests/native/standstill: a server that is stopped for longer than its clients' times, and whose clients paid meanwhile, on both backends at once.
  # tests/native/whose: whose address a descriptor's number tells once it has changed hands, on both backends.
  # tests/native/takers: a ring's taker, made to stand before every instruction of its take while requests are published and the server stops.
  echo "run-linux.sh: tests/native/fallback, signals, floods, dates and forks (epoll, io_uring), random, stack, keylog, resolve, deadline, cancel, registers, residue, leftovers, cookies, claims, edges, cuts, buffers, relay, untold, standstill, whose, takers, cpu and tiers, natively" >&2
  on_linux "$linux_env set -e; b=$bin; bash '$repo/tests/native/build.sh' $config \$b >/dev/null; \$b/fallback; \$b/signals; \
    $floods_env \$b/floods; $floods_env HTTPASM_TEST_IO=uring \$b/floods; \$b/dates; HTTPASM_TEST_IO=uring \$b/dates; \
    \$b/forks; HTTPASM_TEST_IO=uring \$b/forks; \$b/random; \$b/stack; \$b/keylog on; \$b/keylog-off off; \$b/resolve; \$b/deadline; \$b/cancel; \$b/registers; \$b/residue; \$b/leftovers; \$b/leftovers uring; \$b/cookies; \$b/claims; \$b/claims uring; \$b/edges; \$b/cuts; \$b/buffers; \$b/relay; \$b/untold; \$b/standstill; \$b/whose; \$b/takers; \$b/cpu; \$b/tiers" || code=$?
  # (2027-01-02) The table by which a debugger and a profiler walk the stack out of the library (src/HttpAsm/debug.cs makes it): held once to what the code says, and once to
  # what happens, by stepping through the library in some of these programs. Coverage's library, whose code is another, has none.
  if [ "$config" != Coverage ]; then
    echo "run-linux.sh: the library's stacks: src/HttpAsm/debug.cs check, and tests/native/unwind.sh" >&2
    dotnet run --file "$here/src/HttpAsm/debug.cs" -- check "$here/src/HttpAsm/bin/$config/libc/linux-x64/libhttpasm.so" || { c=$?; [ "$code" -ne 0 ] || code=$c; }
    on_linux "$linux_env bash '$repo/tests/native/unwind.sh' \"$bin\"" || { c=$?; [ "$code" -ne 0 ] || code=$c; }
  fi
  # The CPU detection on CPUs this machine is not: tests/native/cpu under SDE's models, each
  # with the x86-64 level it must reach exactly, from SSE3-only (p4p) to AVX-512 with SHA512
  # (future), the AVX-512-less hybrids (adl, arl) included; then under the synthetic CPUs of
  # tests/native/cpuid (README.md there), which a hypervisor's CPU model can offer and no
  # real processor does: v2's leaf-1 features without LAHF, v3 without AVX2 or without LZCNT,
  # AVX-512F without BW/DQ/VL, and a full v4 as their control. Every branch of cpu.asm's
  # detection meets a CPU that takes it, on every runner (SDE runs on AVX-512 hardware too).
  echo "run-linux.sh: tests/native/cpu under Intel SDE's CPU models and HttpAsm's synthetic CPUs" >&2
  on_linux "$linux_env set -e; s=$sde; if [ ! -x \$s/sde64 ]; then mkdir -p \$s; tar -xJf '$(lpath "$tools")/$sde_archive' -C \$s --strip-components=1; fi; \
    for m in p4p:v1 pnr:v1 nhm:v2 wsm:v2 snb:v2 hsw:v3 bdw:v3 skx:v4 icl:v4 adl:v3 spr:v4 arl:v3 future:v4; do \
      \$s/sde64 -\${m%%:*} -- $bin/cpu \${m##*:} >/dev/null || { echo run-linux.sh: the CPU detection failed under SDE -\$m >&2; exit 1; }; \
    done; echo run-linux.sh: the CPU detection matched on 13 SDE models; \
    for d in v2-no-lahf:v1 v3-no-avx2:v2 v3-no-lzcnt:v2 v4-no-bw-dq-vl:v3 v4:v4; do \
      \$s/sde64 -cpuid_in '$repo/tests/native/cpuid/'\${d%%:*}.def -- $bin/cpu \${d##*:} >/dev/null || { echo run-linux.sh: the CPU detection failed on the synthetic CPU \${d%%:*} >&2; exit 1; }; \
    done; echo run-linux.sh: the CPU detection matched on 5 synthetic CPUs" || { c=$?; [ "$code" -ne 0 ] || code=$c; }
  # (2027-01-01) The whole library on the oldest processor that SDE knows, a Pentium 4 (Prescott): x86-64-v1, and nothing above it. Every
  # routine at the tier that it has, then the fault program's scenario with nothing failing: a server and its clients over HTTP/1.1,
  # HTTP/2, HTTP/3 and TLS. SDE ends a program at the first instruction that the processor does not have, and names it. The suite's
  # HTTPASM_CPU=v1 cannot show such a one: it narrows what the library chooses, not what the processor can do. (A popcnt that asked nobody
  # ended every HTTP/3 server and client on such processors, 0.1.0-prerelease1's too.)
  echo "run-linux.sh: tests/native/tiers and faults' whole scenario under Intel SDE's Pentium 4: x86-64-v1 and nothing above it" >&2
  on_linux "$linux_env set -e; s=$sde; for p in tiers 'faults sites'; do \
      o=\$(\$s/sde64 -p4p -- $bin/\$p 2>&1) || { printf '%s\n' \"\$o\" | tail -20; echo \"run-linux.sh: tests/native/\$p failed on SDE's Pentium 4\" >&2; exit 1; }; \
    done; echo run-linux.sh: every routine and the whole scenario ran on x86-64-v1" || { c=$?; [ "$code" -ne 0 ] || code=$c; }
  if [ "$avx512" = 0 ]; then
    echo "run-linux.sh: tests/native/tiers under Intel SDE (Sapphire Rapids: AVX-512)" >&2
    # The output is captured whole, so the program's own exit status is kept (a pipe into grep
    # would report grep's), and only then searched for the v4 tier.
    on_linux "$linux_env set -e; s=$sde; if [ ! -x \$s/sde64 ]; then mkdir -p \$s; tar -xJf '$(lpath "$tools")/$sde_archive' -C \$s --strip-components=1; fi; \
      o=\$(\$s/sde64 -spr -- $bin/tiers); echo \"\$o\"; \
      printf '%s\n' \"\$o\" | grep -Eq ' v4=0x[0-9a-f]*7$' || { echo 'run-linux.sh: the SDE run did not reach v4' >&2; exit 1; }" \
      || { c=$?; [ "$code" -ne 0 ] || code=$c; }
  fi
  # Every input the fuzzers kept (seeds and minimized corpora), replayed with every check of
  # theirs against this configuration's objects: deterministic tests from the fuzzing, and in
  # the Coverage configuration their share of the coverage report.
  echo "run-linux.sh: tests/fuzz/replay.sh: every fuzzer's seeds and corpus, against the $config objects" >&2
  on_linux "$linux_env bash '$repo/tests/fuzz/replay.sh' $config $replay" || { c=$?; [ "$code" -ne 0 ] || code=$c; }
  # (M4 step 11c) tests/native/xdp.sh: AF_XDP's datapath end to end - two network namespaces over veth, the server's
  # XDP program and sockets, built above as serve and h3get - which needs root: run as root, or through sudo when
  # sudo asks no password (CI's runners; a WSL distribution's default user too). Else said and skipped - unless
  # HTTPASM_REQUIRE_XDP=1 (CI), which fails the run instead, as the script itself does for a kernel without AF_XDP
  # (WSL2's 5.15 has none). The coverage run's HTTPASM_COVERAGE_DIR goes through sudo with it, so the datapath's
  # blocks are counted (its processes write their marks as root; the report only reads them) - and only when set:
  # an instrumented library given the variable empty would write its marks to "/cov-...", as root.
  echo "run-linux.sh: tests/native/xdp.sh: AF_XDP's datapath over veth between two network namespaces, as root" >&2
  on_linux "$linux_env b=$bin; r='${HTTPASM_REQUIRE_XDP:-}'; \
    if [ \"\$(id -u)\" = 0 ]; then s=; elif sudo -n true 2>/dev/null; then s='sudo -n'; \
    elif [ \"\$r\" = 1 ]; then echo 'run-linux.sh: tests/native/xdp.sh needs root, and sudo asks a password (HTTPASM_REQUIRE_XDP=1)' >&2; exit 1; \
    else echo 'run-linux.sh: tests/native/xdp.sh skipped: not root, and sudo asks a password'; exit 0; fi; \
    \$s env HTTPASM_REQUIRE_XDP=\"\$r\" \${HTTPASM_COVERAGE_DIR:+HTTPASM_COVERAGE_DIR=\$HTTPASM_COVERAGE_DIR} bash '$repo/tests/native/xdp.sh' \$b" \
    || { c=$?; [ "$code" -ne 0 ] || code=$c; }
  return "$code"
}

# run_faults: tests/native/faults (docs/proof/faults.md): what the library does where its memory or a system call fails it.
run_faults() {
  local repo bin
  repo="$(lpath "$here")"
  bin='$HOME/.cache/httpasm/native'
  [ "$runner" = native ] && bin="$here/tests/native/bin"
  echo "run-linux.sh: tests/native/faults: every allocation and every system call failing in its turn" >&2
  on_linux "$linux_env set -e; b=$bin; bash '$repo/tests/native/build.sh' $config \$b >/dev/null; \$b/faults"
}

# Every tier on both backends, then the native programs, as far as asked for; the exit status is the first failure's.
status=0
note() { local code=$?; [ "$status" -ne 0 ] || status=$code; }
for cpu in $cpus; do
  asked suites || break
  if [ "$cpu" = v4 ] && [ "$avx512" = 0 ]; then
    echo "run-linux.sh: no AVX-512 on this CPU: v4 is proven by tests/native/tiers under SDE" >&2
    continue
  fi
  run_suite epoll "$cpu" "$@" || note
  run_suite uring "$cpu" "$@" || note
done
if [ "$runner" = docker ]; then
  echo "run-linux.sh: INCOMPLETE - the docker runner has no C compiler or SDE for tests/native; use the wsl or native runner" >&2
  [ "$status" -ne 0 ] || status=3
else
  if asked heap; then
    run_heap epoll || note
    run_heap uring || note
  fi
  if asked native; then run_native || note; fi
  if asked faults; then run_faults || note; fi
fi
exit "$status"
