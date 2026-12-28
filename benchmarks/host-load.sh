#!/usr/bin/env bash
# =============================================================================
# host-load.sh - tells a virtual machine that measures how busy others keep the host below it. The guest cannot see that: its processors are threads of the host's, and what runs beside
# them there takes half of a core without a word in any counter of the guest (on 2026-12-28 every server cost twice what it had cost that morning, and the guest counted 0.0 busy processors).
# aspnetcore.sh and cycles.py wait by it, and measure again what others walked into (their QUIET_ASK).
#
# Usage: benchmarks/host-load.sh feed HOST VMID FILE SECONDS GUEST...
#            From a machine that reaches both. Every second FILE on the guest gets the most processors that others than guest VMID kept busy on HOST in any second of the last SECONDS: as many as
#            one measurement lasts and one more, so that a look right behind it knows all of it. GUEST... is the command that runs another one on the guest (ssh lab). Runs until it is ended or a
#            connection is lost, prints nothing, and changes nothing on the host, which it reads two counters of.
#        benchmarks/host-load.sh said FILE
#            On the guest: that number. Nothing, and status 1, when it is older than 5 seconds or was never there: then nobody knows, and who asks has to take it for busy.
#
#   benchmarks/host-load.sh feed worker 830 /tmp/host-load 5 ssh lab &                                                    here
#   QUIET=4 QUIET_ASK="benchmarks/host-load.sh said /tmp/host-load" PATIENCE=5000 benchmarks/aspnetcore/aspnetcore.sh 3    on the guest
#
# HOST is a Proxmox host; its root's shell is not needed, only somebody who may read /proc/stat and the guest's control group. "Others" are its other guests, its containers and itself: its busy
# time less what guest VMID took. That includes what the host does for the guest beside running it (some hundredths of a processor), so an idle host does not read 0.
# =============================================================================
set -uo pipefail

case "${1:-}" in
  feed)
    [ $# -ge 6 ] || { sed -n '2,20p' "$0"; exit 2; }
    host="$2"; id="$3"; file="$4"; seconds="$5"; shift 5
    # On the host, a line a second: the time in ns; the busy ticks of all processors (user, nice, system, irq, softirq; a guest's time is in user), a hundredth of a second each; the guest's microseconds.
    # (The loop ends by itself once nobody reads it: a failed echo ends it.)
    counters="while :; do
      read -r t < <(date +%s%N)
      b=\$(awk '/^cpu /{print \$2+\$3+\$4+\$7+\$8}' /proc/stat); v=\$(awk '/^usage_usec/{print \$2}' /sys/fs/cgroup/qemu.slice/$id.scope/cpu.stat)
      echo \"\$t \$b \$v\" || exit; sleep 1
    done"
    # shellcheck disable=SC2029 # the loop is made here on purpose
    ssh -o BatchMode=yes -o ServerAliveInterval=15 "$host" "$counters" |
      awk -v n="$seconds" '
        NR > 1 {
          s = ($1 - t) / 1e9; last[NR % n] = (($2 - b) / 100 - ($3 - v) / 1e6) / s; most = 0
          for (i in last) if (last[i] > most) most = last[i]
          if (NR > n) { printf "%.2f\n", most; fflush() }       # (before that nobody knows the whole of the last seconds)
        }
        { t = $1; b = $2; v = $3 }' |
      # (written beside it and moved: a reader finds the old number or the new one, and never half of one)
      "$@" "while read -r x; do echo \"\$x\" > '$file.new' && mv '$file.new' '$file'; done" ;;
  said)
    [ $# -eq 2 ] || { sed -n '2,20p' "$0"; exit 2; }
    [ -e "$2" ] && [ $(($(date +%s) - $(stat -c %Y "$2"))) -le 5 ] && cat "$2" ;;
  *) sed -n '2,20p' "$0"; exit 2 ;;
esac
