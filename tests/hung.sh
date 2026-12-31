#!/usr/bin/env bash
# =============================================================================
# hung.sh SECONDS COMMAND [ARG...] - runs a command, and where it is not over by then says what each thread of it and of the processes
# that it started is doing, ends them all, and fails with 124.
#
#   bash tests/hung.sh 1200 dotnet HttpAsm.Tests.dll -class HttpAsm.Tests.ServerTests
#
# Why: a process of the suite that waits for what never comes was over with CI's own limit for a job, and a job that is cut off shows
# nothing of what it wrote. On 2026-12-31 one stood so for 50 minutes (run 52966548938, the Coverage build over io_uring), and nobody
# could say in which test. Which one it is, the test app says by itself now (xunit's -longRunning: tests/run-linux.sh); this says where
# the process stands:
#   - each thread's name, whether it runs or waits, and in which call of the kernel's;
#   - by gdb the stack of each thread that is inside the library (the others are .NET's, of whose own code gdb has the addresses alone);
#   - of a .NET process what each of its threads is doing in C#, by .NET's own tool, but for those of its pool that have nothing to do. That
#     is what told of the process above: two threads, each with the lock that the other one waited for, in ASP.NET Core's code.
# A machine without gdb gets it where sudo asks for no password, as on CI's runners, and .NET's tool comes from nuget.org into a folder
# of its own: that is done with a process that hangs, and only then.
#
# Every line of its own begins with "hung.sh: ", so that a log can be searched for them.
#
# Exit status: the command's; 124 when it was ended here.
# =============================================================================
set -uo pipefail

[ $# -ge 2 ] || { echo "usage: hung.sh SECONDS COMMAND [ARG...]" >&2; exit 2; }
limit=$1
shift

"$@" &
process=$!
# (whoever ends this one means the command)
trap 'kill "$process" 2>/dev/null' TERM INT
begun=$SECONDS
while kill -0 "$process" 2>/dev/null; do
  if [ $((SECONDS - begun)) -ge "$limit" ]; then
    break
  fi
  sleep 1
done
if ! kill -0 "$process" 2>/dev/null; then
  wait "$process"
  exit $?
fi

# family PROCESS: it, and all that it started and what those did, one a line.
family() {
  local child
  echo "$1"
  for child in $(pgrep -P "$1"); do family "$child"; done
}

{
  echo "not over after $limit seconds: $*"
  if ! command -v gdb > /dev/null; then
    sudo -n true 2> /dev/null && sudo -n apt-get install -y -q gdb > /dev/null 2>&1
  fi
  tools=
  for one in $(family "$process"); do
    echo "process $one: $(tr '\0' ' ' < "/proc/$one/cmdline" | cut -c1-300)"
    for thread in "/proc/$one/task"/*; do
      # (the state is the letter behind the name, which may hold blanks and parentheses itself; the call's number leads its line, and "running" where there is none)
      echo "  thread ${thread##*/} $(cat "$thread/comm" 2> /dev/null): $(sed 's/.*) \(.\) .*/\1/' "$thread/stat" 2> /dev/null), call $(cut -d' ' -f1 "$thread/syscall" 2> /dev/null), in $(cat "$thread/wchan" 2> /dev/null)"
    done
    if command -v gdb > /dev/null; then
      # (as root where that costs no password: a process may not look into its sister's else)
      $(sudo -n true 2> /dev/null && echo sudo -n) gdb -p "$one" -batch -nx -ex "set pagination off" -ex "thread apply all backtrace 32" 2> /dev/null \
        | awk '/^Thread/ { if (ours) printf "%s", block; block = ""; ours = 0 } /^(Thread|#)/ { block = block "  " substr($0, 1, 200) "\n" } /libhttpasm/ { ours = 1 } END { if (ours) printf "%s", block }'
    fi
    # (a .NET process has a socket for whoever wants to look at it; the tool finds .NET itself only where it is told)
    if ls "${TMPDIR:-/tmp}"/dotnet-diagnostic-"$one"-*-socket > /dev/null 2>&1; then
      if [ -z "$tools" ]; then
        tools="$(mktemp -d)"
        timeout 120 dotnet tool install --tool-path "$tools" dotnet-stack > /dev/null 2>&1
      fi
      DOTNET_ROOT="${DOTNET_ROOT:-$(dirname "$(readlink -f "$(command -v dotnet)")")}" timeout 120 "$tools/dotnet-stack" report -p "$one" 2>&1 \
        | awk '/^Thread/ { if (!idle) printf "%s", block; block = ""; idle = 0 } NF { block = block "  " substr($0, 1, 260) "\n" } /LowLevelLifoSemaphore[.]WaitForSignal/ { idle = 1 } END { if (!idle) printf "%s", block }'
    fi
  done
  [ -z "$tools" ] || rm -rf "${tools:?}"
} 2>&1 | sed 's/^/hung.sh: /'

# shellcheck disable=SC2046  # (a word for each process)
kill -KILL $(family "$process") 2> /dev/null
wait "$process" 2> /dev/null
exit 124
