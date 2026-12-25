# The upstream client's probe, smoke test and cost

Phase G's asynchronous upstream client (`src/HttpAsm/upstream.asm`; DESIGN.md section 7, phase G) is proven by the
.NET suite (`tests/HttpAsm.Tests/UpstreamTests.cs`, on both backends). This folder holds three tools that run it
outside the suite:

- **`upprobe.c`**: a C program on the public API. HttpAsm's server forwards every request to an upstream with
  `httpasm_exchange_send` and relays the answer in `done()`; `/local` is answered by the handler itself. Optional
  TLS 1.3 from a PEM chain and key. `UPPROBE_URING=1` asks every worker for io_uring. `UPPROBE_PROXY=1` (phase
  G2) runs the library's proxy module instead of the probe's handler: `httpasm_proxy_handler` with one default
  route to the upstream, so every request (`/local` too) takes the proxy's access check, forwarding rules and
  table read - what the gateway program will run.
- **`smoke.sh`** with **`upstream_server.py`**: the probe end to end against a Python HTTP/1.1 keep-alive upstream
  and curl, in one Debian 13 container. Its 12 cases:
  - a plain answer, five requests on one upstream connection, `/local`;
  - a POST body, a chunked answer with a trailer, a 20 MiB answer, a close-delimited answer;
  - HEAD and 204, HTTP/2 to the server;
  - fail-over past a dead first member;
  - every member dead (502 after `try_duration`);
  - a clean stop.
- **`cost.sh`** with **`cost.c`**: what one request costs the client, this tree's library beside those of other commits, over HTTP/1.1,
  HTTP/2 and HTTP/3, on an open connection and as a dial. `count` tells instructions, exact on a busy machine too; `time` tells
  microseconds in paired rounds. For a change to a path that every request takes: whoever needs nothing of it should not pay for it.
  `KINDS=proxies` tells what a proxy costs (**`relay.c`** is one): a request and a dial without one, and through each kind of it.

```sh
# the library (any host), then the smoke test in a container (Git Bash shown; cygpath -wa makes Docker paths)
dotnet build src/HttpAsm/HttpAsm.asmproj -c Release
L=src/HttpAsm/bin/Release/libc/linux-x64
MSYS_NO_PATHCONV=1 docker run --rm -v "$(cygpath -wa benchmarks/upstream):/w" \
  -v "$(cygpath -wa src/HttpAsm/include):/h/include:ro" -v "$(cygpath -wa $L):/h/lib:ro" debian:trixie sh /w/smoke.sh
# io_uring: add --security-opt seccomp=unconfined -e UPPROBE_URING=1 (Docker's profile refuses io_uring)
```

```sh
# on Linux: the commit before a change beside the tree
benchmarks/upstream/cost.sh count before=HEAD~1 now=here
```

The homelab measurements against Caddy ran the probe with TLS in Caddy's own container: G1's handler
(`benchmarks/results/2026-12-01-1044-upstream.md`), then the proxy module (`UPPROBE_PROXY=1`, phase G2's record of
2026-12-01 in the same folder). The comparison script and the earlier probes it is compared with
(`gwprobe.c`: inline and deferred forwarding on today's blocking client) are in ContainersAsm's
`benchmarks/results/2026-12-01-request-costs/`.
