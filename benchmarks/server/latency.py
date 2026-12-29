#!/usr/bin/env python3
"""latency.py - how long requests take that come at a rate of their own, at the servers of several builds in turn (server.sh builds them and calls this).

Usage: latency.py [OPTIONS] --client OPENLOAD NAME=PROGRAM... LOAD...      a PROGRAM is workserve, built against its library; OPENLOAD is openload, built

A LOAD is WORK@RATE, RATE requests a second at random moments to a handler that works for WORK us each time; or WORK+SLOW:SHARE@RATE, where of a thousand requests SHARE take SLOW us instead. So 20@20000 keeps a processor busy
for a half or so, and 0+1000:10@20000 has one slow request in a hundred among quick ones: the table tells the two kinds apart.

cycles.py asks a processor that is full what a request costs it. This asks one that is not full how long somebody waits, which is the other half of the truth about a change that puts work together to save cycles: here it
shows whom it keeps waiting. The requests do not wait for the server (openload.c), and the time of each counts from when it was due.

Every run has a new server, on one processor, and the clients on another: the same two for every build, for no two processors of a machine are alike, and in a virtual one two of them may be the threads of one core, which must not be
these two (its host knows: /proc/PID/task/TID/status of the machine's threads). The builds take turns, the order turned round every other time; in one round all of them get the same requests at the same moments, in the next one
others.

Whoever else gets one of the two processors meanwhile spoils a run: ten milliseconds of that are the 99th percentile. So the kernel is asked how long the threads of both programs stood ready while somebody else ran, and in a virtual
machine how long its host had given one of the two processors to others. A run in which both together were more than --lost ms is made again, eight times at the most, and then it stands. Before each run it waits for a quiet machine as
cycles.py does, and for a quiet host with QUIET_ASK and QUIET_HOST in the environment.

One neighbour nobody can see from here: whoever has the second thread of the same core, on the machine below a virtual one. The core is slower by a third for as long as that lasts, and at three quarters of a full load a tenth of a second of
it makes a queue of ten milliseconds. Such a thing makes requests wait longer and never shorter. So a build's figures are the means over that quarter of its runs in which requests waited least on the average, and beside them stands the
mean of the run in the middle of all, which should tell the same story; where it is much larger, the machine was not quiet enough for this load.

Needs Linux with /proc/PID/schedstat.
Exit status: 0; 1 for a load that is none, or when a server or the clients did not do their work, with what they said; 2 for wrong options.
"""
import argparse
import os
import re
import statistics
import subprocess

from cycles import Quiet

AGAIN = 8                       # so often at the most a spoiled run is made again


def load(words):
    """What a load is, taken apart.

    Args:
        words: WORK@RATE or WORK+SLOW:SHARE@RATE, as the module's text has them.

    Returns:
        The rate, and openload's targets: one, or two and the share of the second.

    Raises:
        SystemExit: for anything else (1).
    """
    parts = re.fullmatch(r"(\d+)(?:\+(\d+):(\d+))?@(\d+)", words)
    if parts is None:
        raise SystemExit(f"latency.py: {words} is no load: WORK@RATE or WORK+SLOW:SHARE@RATE")
    work, slow, share, rate = parts.groups()
    return rate, [f"/{work}"] + ([f"/{slow}", share] if slow else [])


def waited(pid):
    """How long a program's threads were ready to run while somebody else had their processor.

    Args:
        pid: a process of this user's, which runs.

    Returns:
        Nanoseconds since each thread began, all of them together.
    """
    threads = os.listdir(f"/proc/{pid}/task")
    return sum(int(open(f"/proc/{pid}/task/{thread}/schedstat").read().split()[1]) for thread in threads)


def stolen(cpus):
    """How long a virtual machine's host has given processors of it to others while the machine had work for them.

    Args:
        cpus: their numbers, as text.

    Returns:
        Nanoseconds since the machine began, all of them together; the kernel counts in hundredths of a second. 0 where there is no host, or one that does not say.
    """
    names = {f"cpu{cpu}" for cpu in cpus}
    return sum(int(line.split()[8]) for line in open("/proc/stat") if line.split()[0] in names) * 1_000_000_000 // os.sysconf("SC_CLK_TCK")


def run(program, words, seed, options):
    """One server under one load, from its start to its end.

    Args:
        program: workserve, against the library that is measured.
        words: the load.
        seed: which row of random moments the requests follow (openload.c); the same for all builds of a round.
        options: main's.

    Returns:
        For each kind of request ("quick", "slow") its figures: how many, then in us the median, the 90th, 99th and 99.9th percentile, the longest and the mean. And how long somebody else had one of the two processors while it was wanted, ms.

    Raises:
        SystemExit: with what was said when the server or the clients ended too early (1).
        subprocess.TimeoutExpired: when the clients still run half a minute after their last request was due, which their own patience should not let happen.
    """
    rate, targets = load(words)
    both = options.server_cpu, options.client_cpu
    server = subprocess.Popen(["taskset", "-c", options.server_cpu, program, "--workers", "1"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        port = re.fullmatch(r"port (\d+)\n", said := server.stdout.readline())
        if port is None:
            raise SystemExit(f"latency.py: {program} is no server: {said}{server.stdout.read()}")
        before = waited(server.pid) + stolen(both)
        clients = subprocess.run(["taskset", "-c", options.client_cpu, options.client, port[1], str(options.connections), rate, str(options.seconds), str(seed), *targets],
                                 capture_output=True, text=True, timeout=options.seconds + 30)
        if server.poll() is not None or clients.returncode != 0:
            raise SystemExit(f"latency.py: {words} at {program}: {clients.stderr.strip()} (the server's status: {server.poll()})")
        lost = waited(server.pid) + stolen(both) - before
    finally:
        server.terminate()
        server.wait()
    lines = {line.split()[0]: [float(word) for word in line.split()[1:]] for line in clients.stdout.splitlines()}
    return lines, (lost + lines.pop("waited", [0])[0]) / 1e6


def least(rounds):
    """What a build does where the machine disturbed it least.

    Args:
        rounds: its runs, each as run() gives the figures; one at the least.

    Returns:
        The quarter of them, one at the least, in which a request waited least on the average, whatever its kind; and for all of them that average, us, the smallest first.
    """
    def average(figures):
        """One run's average over both kinds of requests."""
        return sum(kind[0] * kind[-1] for kind in figures.values()) / sum(kind[0] for kind in figures.values())
    rounds = sorted(rounds, key=average)
    return rounds[:max(len(rounds) // 4, 1)], [average(figures) for figures in rounds]


def main():
    """Runs the loads one after the other and prints a Markdown table, a load's rows as soon as they are known, and behind it how the runs were made and how many were made again.

    Raises:
        SystemExit: when the options are wrong (2), a load is none, or a server or the clients did not do their work (1); no server is left running then either.
    """
    options = argparse.ArgumentParser(description="How long requests take, several builds in turn", usage=__doc__.split("\n")[2][7:])
    options.add_argument("--client", required=True, help="openload, built")
    options.add_argument("--rounds", type=int, default=16)
    options.add_argument("--seconds", type=float, default=2, help="how long requests come in a run")
    options.add_argument("--connections", type=int, default=256)
    options.add_argument("--server-cpu", default="3")
    options.add_argument("--client-cpu", default="10")
    options.add_argument("--lost", type=float, default=3, help="ms for which others may have had the two processors in one run")
    options.add_argument("--quiet", type=float, default=3)
    options.add_argument("--patience", type=float, default=600)
    options.add_argument("words", nargs="+", metavar="NAME=PROGRAM or LOAD")
    options = options.parse_args()
    programs = dict(each.split("=", 1) for each in options.words if "=" in each)
    loads = [each for each in options.words if "=" not in each]
    for words in loads:
        load(words)                                         # (a wrong one ends this before anything has run)
    if not programs or not loads:
        raise SystemExit("latency.py: a NAME=PROGRAM and a LOAD at the least")
    quiet = Quiet(options.quiet, options.patience, os.environ.get("QUIET_ASK", ""), float(os.environ.get("QUIET_HOST", 3)))
    again, stand = 0, 0
    print("| load | build | requests a run | median, µs | 90th percentile | 99th | 99.9th | mean | mean of all kinds, the run in the middle |")
    print("|---|---|" + "---:|" * 7, flush=True)
    for words in loads:
        found = {name: [] for name in programs}
        for number in range(options.rounds):
            for name in list(programs) if number % 2 == 0 else list(programs)[::-1]:
                for attempt in range(AGAIN + 1):
                    quiet.wait()
                    figures, lost = run(programs[name], words, number, options)
                    if not quiet.disturbed(options.seconds) and lost <= options.lost:
                        break
                    again += attempt < AGAIN
                stand += lost > options.lost
                found[name].append(figures)
        for kind in ("quick", "slow"):
            for name, rounds in found.items():
                quietest, averages = least(rounds)
                rows = [figures[kind] for figures in quietest if kind in figures]
                if rows:
                    count, median, p90, p99, p999, _, mean = (statistics.mean(column) for column in zip(*rows))
                    label = f"{words}, the {kind} ones" if "+" in words else words
                    print(f"| {label} | {name} | {count:,.0f} | {median:,.1f} | {p90:,.1f} | {p99:,.1f} | {p999:,.1f} | {mean:,.1f} | {statistics.median(averages):,.1f} |", flush=True)
    print(f"\n{options.rounds} runs of {options.seconds:g} s for each build, whose first tenth is not counted, and the figures of the quietest quarter of them; over {options.connections} connections; the server on processor {options.server_cpu}, the clients on {options.client_cpu}. "
          f"{again} runs were made again, for somebody else had had one of the two for more than {options.lost:g} ms; {stand} such stand. {quiet.said()}")


if __name__ == "__main__":
    main()
