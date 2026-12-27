#!/usr/bin/env bash
# =============================================================================
# xdp.sh - what AF_XDP's copy mode costs the server against the kernel's UDP (M4 step 11d; docs/DESIGN.md, M4 step 11):
# the library's own datapath, not step 11's C prototype - httpasm-serve (tests/interop/serve.c) serving HTTP/3 large
# answers from one network namespace over a veth pair of 4 queues to httpasm-h3get loads in another, once with --xdp
# (copy mode: veth has no zero-copy) and once without, in paired rounds (the two modes' order alternating round to
# round, so drift hits both alike). The server's CPU time (utime + stime from /proc, its threads included) over each
# run, per octet of the answers' bodies: meaningful whatever limits the run. Nothing is claimed from it - copy mode is
# the tests' alone (httpasm.h's xdp_ifindex: a NIC without zero-copy is refused); the figure documents why.
#
# Each run: LOADS h3get processes at once, each one connection asking REQUESTS times for SIZE octets (64 MiB at most:
# serve's /bytes). The client's checksum offload is off (as tests/native/xdp.sh's: veth would hand AF_XDP frames whose
# UDP checksum is unfilled), in both modes alike.
#
# Usage (Linux, as root - the namespaces, veth, the XDP program; VM 920, never a machine whose NIC carries its link):
#   benchmarks/xdp.sh BIN [rounds, default 5]       (BIN: tests/native/build.sh's output, serve and h3get built)
# Environment: WORKERS (default 4), LOADS (default 8), REQUESTS (default 4), SIZE (default 16000000), SERVER_CPUS
# (default 0-3), CLIENT_CPUS (default 4-11).
#
# Output: every run, then the medians and the paired ratios, as markdown on stdout. Reading it: the ratio xdp/kernel of
# CPU per octet, each round's and the median's - above 1 is copy mode dearer.
# =============================================================================
set -euo pipefail
bin="${1:-}"
rounds="${2:-5}"
[ -n "$bin" ] && [ -x "$bin/serve" ] && [ -x "$bin/h3get" ] || { echo "usage: benchmarks/xdp.sh BIN [rounds]" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "xdp.sh: needs root (namespaces, veth, XDP)" >&2; exit 2; }
workers="${WORKERS:-4}"
loads="${LOADS:-8}"
requests="${REQUESTS:-4}"
size="${SIZE:-16000000}"
server_cpus="${SERVER_CPUS:-0-3}"
client_cpus="${CLIENT_CPUS:-4-11}"
ticks="$(getconf CLK_TCK)"

tag="$$"
srv="hbsrv$tag"
cli="hbcli$tag"
dev="hbs${tag: -6}"
peer="hbc${tag: -6}"
work="$(mktemp -d)"
server_pid=""

# cleanup: the server if running, the namespaces (the veth pair with them), the run's files. Always returns 0.
cleanup() {
  if [ -n "$server_pid" ]; then kill -KILL "$server_pid" 2>/dev/null; wait "$server_pid" 2>/dev/null; fi
  ip netns del "$srv" 2>/dev/null
  ip netns del "$cli" 2>/dev/null
  rm -rf "$work"
  return 0
}
trap cleanup EXIT

ip netns add "$srv"
ip netns add "$cli"
ip link add "$dev" numrxqueues 4 numtxqueues 4 netns "$srv" type veth peer name "$peer" numrxqueues 4 numtxqueues 4 netns "$cli"
ip -n "$srv" addr add 10.99.9.1/24 dev "$dev"
ip -n "$cli" addr add 10.99.9.2/24 dev "$peer"
ip -n "$srv" link set lo up
ip -n "$cli" link set lo up
ip -n "$srv" link set "$dev" up
ip -n "$cli" link set "$peer" up
ip netns exec "$srv" ethtool -K "$dev" gro on >/dev/null 2>&1 || true
ip netns exec "$cli" ethtool -K "$peer" gro on >/dev/null 2>&1 || true
ip netns exec "$cli" ethtool -K "$peer" tx off >/dev/null
ip netns exec "$cli" ping -c1 -W2 10.99.9.1 >/dev/null
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$work/key.pem" -out "$work/cert.pem" \
  -days 1 -subj "/CN=localhost" >/dev/null 2>&1

# cpu_ticks PID: the process's user and system clock ticks, its threads included (/proc's stat, fields 14 and 15).
cpu_ticks() {
  awk '{ print $14 + $15 }' "/proc/$1/stat"
}

# run MODE: one server (MODE xdp: --xdp with copy mode; kernel: without), the loads at once, the server's CPU over them;
# prints "MODE ns_per_octet mb_per_s user_share" and appends it to the run's results.
run() {
  local mode="$1" extra=() log="$work/serve.log" before after start end octets ns mbs
  [ "$mode" = xdp ] && extra=(--xdp "$dev" --xdp-copy on)
  # (Emptied here, not by the background job's own ">", which may come behind the first look: that would read the last server's port.)
  : > "$log"
  ip netns exec "$srv" taskset -c "$server_cpus" "$bin/serve" --cert "$work/cert.pem" --key "$work/key.pem" --h3 on \
    --port 0 --bind 10.99.9.1 --workers "$workers" "${extra[@]}" >> "$log" 2>&1 &
  server_pid=$!
  local tries=50
  while ! grep -q "listening on" "$log"; do
    sleep 0.1
    tries=$((tries - 1))
    [ $tries -gt 0 ] || { echo "xdp.sh: the server did not start: $(tail -2 "$log")" >&2; exit 1; }
  done
  local port
  port="$(sed -n 's/.*listening on .*:\([0-9]*\) (.*/\1/p' "$log" | head -1)"
  before="$(cpu_ticks "$server_pid")"
  start="$(date +%s.%N)"
  local k pids=()
  for k in $(seq "$loads"); do
    ip netns exec "$cli" taskset -c "$client_cpus" "$bin/h3get" --host 10.99.9.1 --port "$port" \
      --get "/bytes/$size" --repeat "$requests" --total-ms 120000 > "$work/load$k.log" 2>&1 &
    pids+=($!)
  done
  local failed=0
  for k in "${pids[@]}"; do wait "$k" || failed=1; done
  end="$(date +%s.%N)"
  after="$(cpu_ticks "$server_pid")"
  kill -TERM "$server_pid"
  wait "$server_pid" 2>/dev/null || true
  server_pid=""
  [ $failed -eq 0 ] || { echo "xdp.sh: a load failed ($mode): $(tail -2 "$work/load1.log")" >&2; exit 1; }
  octets=$(( loads * requests * size ))
  ns="$(awk -v t=$(( after - before )) -v hz="$ticks" -v o="$octets" 'BEGIN { printf "%.3f", t / hz * 1e9 / o }')"
  mbs="$(awk -v o="$octets" -v s="$start" -v e="$end" 'BEGIN { printf "%.0f", o / (e - s) / 1e6 }')"
  echo "$mode $ns $mbs" >> "$work/results"
  echo "| $round | $mode | $ns | $mbs |"
}

echo "## AF_XDP copy mode against the kernel's UDP: server CPU per octet"
echo
echo "$workers workers on CPUs $server_cpus; $loads loads of $requests x $size octets on CPUs $client_cpus; $rounds rounds."
echo
echo "| Round | Mode | Server CPU ns/octet | MB/s |"
echo "|---:|---|---:|---:|"
for round in $(seq "$rounds"); do
  if [ $((round % 2)) -eq 1 ]; then run xdp; run kernel; else run kernel; run xdp; fi
done
echo
awk '
  { v[$1, ++n[$1]] = $2; m[$1, n[$1]] = $3 }
  function median(mode, arr,   k, a, c, i, j, t) {
    c = n[mode]
    for (k = 1; k <= c; k++) a[k] = (arr == "v") ? v[mode, k] : m[mode, k]
    for (i = 1; i <= c; i++) for (j = i + 1; j <= c; j++) if (a[j] < a[i]) { t = a[i]; a[i] = a[j]; a[j] = t }
    return (c % 2) ? a[(c + 1) / 2] : (a[c / 2] + a[c / 2 + 1]) / 2
  }
  END {
    printf "| Mode | Median ns/octet | Median MB/s |\n|---|---:|---:|\n"
    printf "| kernel UDP | %.3f | %.0f |\n", median("kernel", "v"), median("kernel", "m")
    printf "| AF_XDP copy | %.3f | %.0f |\n", median("xdp", "v"), median("xdp", "m")
    # the paired figure: each round'"'"'s own ratio (its two runs side by side in time), and their median
    c = n["xdp"]
    for (k = 1; k <= c; k++) r[k] = v["xdp", k] / v["kernel", k]
    for (i = 1; i <= c; i++) s[i] = r[i]
    for (i = 1; i <= c; i++) for (j = i + 1; j <= c; j++) if (s[j] < s[i]) { t = s[i]; s[i] = s[j]; s[j] = t }
    paired = (c % 2) ? s[(c + 1) / 2] : (s[c / 2] + s[c / 2 + 1]) / 2
    printf "\nxdp/kernel, CPU per octet, paired: median %.2fx (the medians'"'"' ratio %.2fx); rounds:", paired, median("xdp", "v") / median("kernel", "v")
    for (k = 1; k <= c; k++) printf " %.2fx", r[k]
    printf "\n"
  }' "$work/results"
