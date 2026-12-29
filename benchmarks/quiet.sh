#!/usr/bin/env bash
# =============================================================================
# quiet.sh - how a measurement keeps out of the way of others on a machine that they use too: it waits for a quiet moment, and is made again when somebody walked into it. Sourced by
# aspnetcore/aspnetcore.sh and httpclient/httpclient.sh, not run by itself. (Until 2026-12-28 it was aspnetcore.sh's own.)
#
# Environment (nothing set: nothing waits, and nothing is made again):
#   QUIET       every measurement waits until the rest of the machine keeps fewer than so many processors busy, and the report says how quiet it was
#   PATIENCE    the seconds that all these waits, and the measurements made again, may take together (default 900); behind them a measurement starts in whatever noise there is
#   QUIET_ASK   a command that prints how many processors others keep busy where this machine cannot see it: on the host of a virtual machine (host-load.sh), or in its own other control
#               groups. It should tell the most of the last seconds, as many as a measurement takes and one more. Nothing printed counts as busy. A measurement waits for this one too, and
#               is made again when it says so right behind it
#   QUIET_HOST  how many processors QUIET_ASK may name before that counts as busy (default 3: server/README.md has what each of them costs a measurement)
#
# The script that sources this has a folder of its own in $work. What the functions keep, they keep in files there: a measurement often runs in a subshell, where a variable's change is lost.
# =============================================================================
# shellcheck disable=SC2154 # work is set by the script that sources this

# host_busy: whether others keep QUIET_HOST processors busy where only QUIET_ASK can see it, or nobody knows. Without a QUIET_ASK never. What it was told goes to $work/told, a - for nothing.
host_busy() {
  [ -n "${QUIET_ASK:-}" ] || return 1
  local said
  said="$(eval "$QUIET_ASK" 2>/dev/null)"
  echo "${said:--}" >"$work/told"
  [ -z "$said" ] || awk -v x="$said" -v q="${QUIET_HOST:-3}" 'BEGIN { exit !(x >= q) }'
}

# quiet: with QUIET, returns once the rest of the machine keeps fewer than so many of its processors busy, and the others that QUIET_ASK knows of as few as QUIET_HOST has it, with a look
# every second, or once the patience is used up. What the last look saw goes to $work/busy, for the report.
quiet() {
  [ -n "${QUIET:-}" ] || return 0
  local left now a b
  left="$(cat "$work/patience" 2>/dev/null || echo "${PATIENCE:-900}")"
  while :; do
    read -r a </proc/stat; sleep 0.1; read -r b </proc/stat
    now="$(printf '%s\n%s\n' "$a" "$b" | awk -v n="$(nproc --all)" '
      { all = 0; for (i = 2; i <= NF; i++) all += $i; idle = $5 + $6 }
      NR == 1 { all1 = all; idle1 = idle }
      END { printf "%.1f", (1 - (idle - idle1) / (all - all1)) * n }')"
    awk -v x="$now" -v q="$QUIET" 'BEGIN { exit !(x < q) }' && ! host_busy && break
    [ "$left" -gt 0 ] || break
    left=$((left - 1)); sleep 1
  done
  echo "$left" >"$work/patience"
  echo "$now" >>"$work/busy"
}

# disturbed SECONDS: asked right behind a measurement that took so long: whether others walked into it and there is patience to make it again, which this counts, and takes its seconds off.
# One that stands has what others did meanwhile written to $work/host.
disturbed() {
  local left
  left="$(cat "$work/patience" 2>/dev/null || echo 0)"
  if host_busy && [ "$left" -gt 0 ]; then
    echo "$((left - $1))" >"$work/patience"
    echo >>"$work/again"
    return 0
  fi
  [ -z "${QUIET_ASK:-}" ] || cat "$work/told" >>"$work/host"
  return 1
}

# quiet_report: the report's lines on all of this; none without QUIET.
quiet_report() {
  [ -n "${QUIET:-}" ] || return 0
  echo "- The machine is shared: each measurement waited until others kept fewer than $QUIET processors busy (${PATIENCE:-900} s altogether at the most). As they began, others kept busy: $(
    sort -g "$work/busy" | awk '{ v[NR] = $1 } END { printf "median %.1f, at the most %.1f", v[int((NR + 1) / 2)], v[NR] }') of $(nproc --all)"
  [ -n "${QUIET_ASK:-}" ] || return 0
  echo "- It is a virtual machine, and its host was asked too: a measurement in which others kept ${QUIET_HOST:-3} of the host's processors busy was made again ($(cat "$work/again" 2>/dev/null | wc -l) were). Through those that stand they kept busy: $(
    sort -g "$work/host" | awk '$1 == "-" { unknown++; next } { v[++n] = $1 } END { printf "median %.1f, at the most %.1f", v[int((n + 1) / 2)], v[n]; if (unknown) printf ", and for %d of them nobody knows", unknown }')"
}
