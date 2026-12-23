#!/usr/bin/env bash
# =============================================================================
# run.sh - (M4 step 12c) the QUIC interop runner (github.com/quic-interop/quic-interop-runner at the commit pinned
# below) with HttpAsm as the implementation "httpasm" (the image build.sh makes, httpasm-qns:latest), in one role
# against the runner's other implementations - every one of that role's peers, or those named:
#   server   our server against the clients   (run.py -s httpasm -c PEERS)
#   client   our client against the servers   (run.py -c httpasm -s PEERS)
#   upstream (M5's client, C4f) our asynchronous upstream client, the image httpasm-qns-up:latest, against the servers:
#            the runner's http3 case and its other cases over HTTP/3 (http3_cases.py -c httpasm -s PEERS)
# On a Linux host with Docker (the runner drives docker compose: a network simulator between the two endpoints'
# containers, each test case's capture decrypted with the endpoints' key logs by tshark, 4.4 or later), Python 3 and
# git. The runner's own clone, its virtual environment and every run's logs live in the work directory
# (HTTPASM_QNS_WORK, default ~/.cache/httpasm/qns); the runner itself is never modified but for "httpasm"'s entry in
# its implementations_quic.json - the pinned file's 18 implementations stay as they are.
#
# The host: Docker 28.1 or later with its compose plugin (the runner's compose file names each container's interfaces,
# interface_name, which older Compose refuses), and - wherever the kernel's bridge netfilter is on (br_netfilter,
# net.bridge.bridge-nf-call-iptables 1) - Docker's "allow-direct-routing": true in /etc/docker/daemon.json. Docker 28's
# direct-routing protection drops, in iptables' raw table, every packet for a container's address that arrives from
# another bridge than that container's own; with br_netfilter a client's datagrams for the server, bridged on the
# client's network to the simulator that routes them, are such packets, and every case fails with nothing captured
# (2026-12-11, VM 920, Docker 29.10.2: quic-go against quic-go failed so until the setting was made). The check below
# refuses such a host. ip6table_filter loaded, as the runner's own CI does (modprobe ip6table_filter). And containers
# allowed many open files: containerd 2.x (Docker 29's) gives a container a soft RLIMIT_NOFILE of 1,024, where the
# runner's CI (Docker 28) gives far more, and the multiplexing case's clients keep a file open for each of their 1,999
# downloads - quiche's and mvfst's stopped at 1,024 against ours on 2026-12-11 ("Too many open files") - so the host
# sets "default-ulimits": {"nofile": {"Name": "nofile", "Soft": 1048576, "Hard": 1048576}} in the same daemon.json; the
# check below refuses a soft limit under 65,536 inside the runner's endpoint image.
#
# The peers' images are the runner's own (its implementations_quic.json names each by a moving tag, :latest mostly):
# docker compose pulls one the host lacks, and every image's digest is written beside the run's results
# (images.txt), so a result names exactly the peer it met - pull again (docker pull) to meet a newer one.
# The Python packages the runner needs are pinned here by version (its requirements.txt pins none).
#
# Usage: tests/interop/qns/run.sh server|client|upstream [PEERS] [TESTS]
#   PEERS  comma-separated implementation names (default: every implementation of the other role)
#   TESTS  comma-separated test case names (default: the runner's every QUIC test case; for upstream, http3 and every case
#          of http3_cases.py)
# Writes WORK/runs/<role>-<time>/: result.json (run.py -j), logs/ (run.py -l: each case's endpoints' output, the
# simulator's captures, the key logs), images.txt, output.txt. Exit status: run.py's (it exits 0 whatever the
# matrix holds: read result.json), or 2 for a usage or setup error.
# =============================================================================
set -euo pipefail

runner_url=https://github.com/quic-interop/quic-interop-runner
runner_commit=6eefc1cd8ee7bf00a31ea902ffbfd420a6b83c2a      # 2026-11-27, "install tshark from Ubuntu instead of ..."
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
role="${1:-}"
case "$role" in
  server|client|upstream) ;;
  *) echo "usage: run.sh server|client|upstream [PEERS] [TESTS]" >&2; exit 2 ;;
esac
peers="${2:-}"
tests="${3:-}"
work="${HTTPASM_QNS_WORK:-$HOME/.cache/httpasm/qns}"
mkdir -p "$work"

# The host check (the header's): bridge netfilter on and direct routing not allowed drops every routed datagram.
if [ "$(cat /proc/sys/net/bridge/bridge-nf-call-iptables 2>/dev/null)" = 1 ] \
   && ! grep -q '"allow-direct-routing"[[:space:]]*:[[:space:]]*true' /etc/docker/daemon.json 2>/dev/null; then
  echo "run.sh: bridge netfilter is on and /etc/docker/daemon.json does not set \"allow-direct-routing\": true -" \
       "Docker would drop the simulator's routed traffic (this file's header)" >&2
  exit 2
fi
nofile="$(docker run --rm --entrypoint sh martenseemann/quic-network-simulator-endpoint@sha256:78d81987a522d543e0781f89c46954a6427588f891b52456f744391ac2b9909b \
  -c 'ulimit -n' 2>/dev/null)"
if [ -z "$nofile" ] || { [ "$nofile" != unlimited ] && [ "$nofile" -lt 65536 ]; }; then
  echo "run.sh: a container may open ${nofile:-?} files - the multiplexing case's clients need 2,000 and more: set" \
       "\"default-ulimits\" in /etc/docker/daemon.json (this file's header)" >&2
  exit 2
fi

# The runner at its commit (fetched once, then checked out again every run: a run never meets a moved checkout).
if [ ! -d "$work/runner/.git" ]; then
  git clone -q "$runner_url" "$work/runner"
fi
git -C "$work/runner" fetch -q origin "$runner_commit" 2>/dev/null || git -C "$work/runner" fetch -q origin
git -C "$work/runner" checkout -q --force "$runner_commit"

# "httpasm" in its implementations: our image, both roles.
python3 - "$work/runner/implementations_quic.json" <<'PY'
import json, sys
path = sys.argv[1]
with open(path) as f:
    impls = json.load(f)
impls["httpasm"] = {"image": "httpasm-qns:latest", "url": "https://github.com/AsmFoundation/HttpAsm", "role": "both"}
with open(path, "w") as f:
    json.dump(impls, f, indent=2)
PY

# Its Python environment, pinned.
if [ ! -x "$work/venv/bin/python" ]; then
  python3 -m venv "$work/venv"
fi
# (2026-12-11: the newest of each at least two weeks old - pycryptodome 4.6.0 of 2026-11-22, random-slugs 1.0.4,
# termcolor 3.3.0, prettytable 3.19.0 of 2026-11-17)
"$work/venv/bin/pip" install -q --disable-pip-version-check \
  pycryptodome==4.6.0 random-slugs==1.0.4 termcolor==3.3.0 prettytable==3.19.0

# The peers: every implementation of the other role but ours, unless named.
if [ -z "$peers" ]; then
  peers="$(python3 - "$work/runner/implementations_quic.json" "$role" <<'PY'
import json, sys
impls = json.load(open(sys.argv[1]))
want = "client" if sys.argv[2] == "server" else "server"
print(",".join(n for n, v in impls.items() if n != "httpasm" and v["role"] in (want, "both")))
PY
)"
fi

run="$work/runs/$role-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$run"
# (-n: no implementation's failures turned into "unsupported". The runner marks a test unsupported for a client that
# failed it against every server, and for a server that failed it against every client - and in a run of one role of
# ours, ours is every server (or every client) its peers meet, so each of their failures against us would read as
# "unsupported", hiding exactly what the run is for.)
args=(-l "$run/logs" -j "$run/result.json" -n "$peers,httpasm")
if [ "$role" = server ]; then args+=(-s httpasm -c "$peers"); else args+=(-c httpasm -s "$peers"); fi
program=run.py
if [ "$role" = upstream ]; then
  # (the runner's own program, its list of cases longer by ours, and our image the upstream client's)
  program="$here/http3_cases.py"
  args+=(-r httpasm=httpasm-qns-up:latest)
  [ -n "$tests" ] || tests="$(cd "$work/runner" && "$work/venv/bin/python" "$program" --names)"
fi
[ -n "$tests" ] && args+=(-t "$tests")
echo "run.sh: $role against $peers; logs in $run" >&2
status=0
(cd "$work/runner" && "$work/venv/bin/python" "$program" "${args[@]}") 2>&1 | tee "$run/output.txt" || status=$?

# The images the run met, by digest (ours included).
python3 - "$work/runner/implementations_quic.json" > "$run/images.txt" <<'PY'
import json, subprocess, sys
for name, v in json.load(open(sys.argv[1])).items():
    image = v["image"]
    out = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}} {{join .RepoDigests \" \"}}", image],
                         capture_output=True, text=True)
    print(name, image, out.stdout.strip() if out.returncode == 0 else "(not pulled)")
PY
exit "$status"
