#!/usr/bin/env bash
# =============================================================================
# host-pin.sh - gives the processors of a virtual machine that measures places of their own on its host, for as long as a measurement takes. They are threads of the host's, which its scheduler
# moves about over all of its processors, and two of them may share one core: "four processors" of a guest are four cores only while something holds them there. What may follow from a run
# without it is how one side does beside the other, and not what either does on four cores.
#
# Usage: benchmarks/host-pin.sh pin HOST VMID SECONDS GUEST=PROCESSOR...
#            Holds each of the guest's processors named (0, 1 ...) to that processor of HOST. What lscpu -e says of HOST tells which two are one core. They go back to where they were by
#            themselves after SECONDS, whatever has become of whoever asked by then.
#        benchmarks/host-pin.sh free HOST VMID
#            They go back now.
#
#   # a host of ten cores, whose processors n and n + 10 are one core: the guest's 0 to 3 are four whole cores, whose other halves stay empty as far as the guest can see to it; 4 to 13 are the
#   # ten processors of five more, for the load; the last two are out of the way on the tenth core, which the host's own work can have
#   benchmarks/host-pin.sh pin worker 830 3600 0=0 1=1 2=2 3=3 4=4 5=5 6=6 7=7 8=8 9=14 10=15 11=16 12=17 13=18 14=9 15=19
#
# HOST is a Proxmox host, reached by ssh as root, for the threads are root's. Nothing of the machine's configuration changes, and its next start knows nothing of it. It holds the guest where it is
# told, and keeps nobody else away from there: ask how busy others are as well (host-load.sh).
# Exit status: 0; 1 if there is no such machine or processor, or it is held already; 2 for a wrong call.
# =============================================================================
set -uo pipefail

case "${1:-}" in
  pin)
    [ $# -ge 5 ] || { sed -n '2,25p' "$0"; exit 2; }
    host="$2"; shift 2
    # shellcheck disable=SC2029 # the arguments are numbers and pairs of them, made into words here on purpose
    ssh -o BatchMode=yes "$host" bash -s -- "$@" <<'PIN'
set -euo pipefail
id="$1"; seconds="$2"; shift 2
kept="/run/httpasm-pin-$id"
[ ! -e "$kept" ] || { echo "host-pin.sh: the processors of $id are held already: free them first" >&2; exit 1; }
[ -e "/run/qemu-server/$id.pid" ] || { echo "host-pin.sh: no machine $id runs here" >&2; exit 1; }
pid="$(cat "/run/qemu-server/$id.pid")"
declare -A thread
for task in /proc/"$pid"/task/*; do
  name="$(cat "$task/comm")"
  case "$name" in "CPU "*/KVM) name="${name#CPU }"; thread["${name%/KVM}"]="${task##*/}" ;; esac
done
# Every pair is looked at, and where each thread may run now is written down, before the first one is moved.
for pair in "$@"; do
  [ -n "${thread["${pair%%=*}"]:-}" ] && [ -d "/sys/devices/system/cpu/cpu${pair#*=}" ] || { echo "host-pin.sh: $pair: no such processor of the guest or of the host" >&2; rm -f "$kept.new"; exit 1; }
  echo "${thread["${pair%%=*}"]} $(taskset -pc "${thread["${pair%%=*}"]}" | sed 's/.*: //')" >> "$kept.new"
done
mv "$kept.new" "$kept"
# The way back first: a timer of the host's own, for a connection may break and a machine at home be switched off.
systemd-run --quiet --collect --unit="httpasm-pin-$id" --on-active="$seconds" /bin/bash -c "while read -r task places; do taskset -pc \"\$places\" \"\$task\"; done < $kept; rm -f $kept"
for pair in "$@"; do taskset -pc "${pair#*=}" "${thread["${pair%%=*}"]}" > /dev/null; done
echo "host-pin.sh: $# processors of $id held for $seconds s"
PIN
    ;;
  free)
    [ $# -eq 3 ] || { sed -n '2,25p' "$0"; exit 2; }
    # shellcheck disable=SC2029
    ssh -o BatchMode=yes "$2" bash -s -- "$3" <<'FREE'
set -uo pipefail
kept="/run/httpasm-pin-$1"
systemctl stop "httpasm-pin-$1.timer" 2> /dev/null
[ -e "$kept" ] || { echo "host-pin.sh: the processors of $1 are not held"; exit 0; }
# (a thread that is gone went with its machine: nothing is left to put back)
while read -r task places; do taskset -pc "$places" "$task" > /dev/null 2>&1; done < "$kept"
rm -f "$kept"
echo "host-pin.sh: the processors of $1 are free again"
FREE
    ;;
  *) sed -n '2,25p' "$0"; exit 2 ;;
esac
