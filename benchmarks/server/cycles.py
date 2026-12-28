#!/usr/bin/env python3
"""cycles.py - what a request costs one server beside another, by the hardware counters of the server's own threads, in paired turns (server.sh builds the two and calls this).

Usage: cycles.py [OPTIONS] NAME=PROGRAM NAME=PROGRAM SCENARIO...      the first is the one that the second is compared with; a PROGRAM is httpasm-serve or ringserve, built against its library

A scenario is PROTOCOL-OCTETS[-tls]: GET /bytes/OCTETS over
  h1    HTTP/1.1, 64 connections (8 from 64 KiB up), one request at a time on each;
  h1p   HTTP/1.1, 32 connections, 16 requests in flight on each;
  h2    HTTP/2, 16 connections, 32 streams on each (4 and 4 from 64 KiB up, with windows that never close);
  h2s   HTTP/2, 16 connections, one request at a time on each: every request finds its connection quiet;
and h3v-128 is a visit over HTTP/3: a client connects (a full handshake), asks for /bytes/128, reads the answer and leaves, and the next one comes, at 32 places (h3client.c, --h3client).

Both servers stay up for a scenario's whole length, one worker each on a processor of its own, and take the load in turn: first, second, second, first, ... What else runs on the machine makes a turn dearer
and never cheaper (the processor's other thread takes its share, memory answers later), so a side's figure is the mean of its cheapest quarter of turns; the paired ratio, the median of the rounds' own, stands
beside it, and the two should say the same. A turn also waits until the rest of the machine keeps fewer than --quiet processors busy, --patience seconds altogether at the most: after that it runs in whatever
noise there is, and the last line says how much there was.

--taker says that another thread than the worker gives the answers (ringserve): both threads are counted, the taker on the fourth processor after its worker's.
Needs Linux, h2load, perf with the right to count the kernel's cycles (sudo is used unless this runs as root) and openssl for the scenarios over TLS.
Exit status: 0; 1 when a server or h2load did not do its work, with what it said.
"""
import argparse
import os
import re
import resource
import statistics
import subprocess
import tempfile
import time

EVENTS = "cycles:u,cycles:k,instructions:u,raw_syscalls:sys_enter"
AS_ROOT = [] if os.geteuid() == 0 else ["sudo"]


def load(scenario, connections):
    """What h2load is told for a scenario.

    Args:
        scenario: PROTOCOL-OCTETS or PROTOCOL-OCTETS-tls, as the module's text has them.
        connections: how many, instead of the scenario's own number; 0 keeps that.

    Returns:
        Three things: h2load's arguments, or for a visit the number of places; the path that is asked for; and what the server is told besides a certificate's place: nothing, "tls" or "h3".

    Raises:
        KeyError: for a protocol that is none of the five.
        ValueError: for a size that is no number.
    """
    protocol, size, *tls = scenario.split("-")
    if scenario == "h3v-128":
        return connections or 32, "/bytes/128", "h3"
    large = int(size) >= 65536
    arguments = {
        "h1": ["--h1", "-t4", f"-c{connections or (8 if large else 64)}", "-m1"],
        "h1p": ["--h1", "-t4", f"-c{connections or 32}", "-m16"],
        "h2": ["-t4", f"-c{connections or (4 if large else 16)}", "-m4" if large else "-m32"] + (["-w24", "-W26"] if large else []),
        "h2s": ["-t4", f"-c{connections or 16}", "-m1"],
    }[protocol]
    return arguments, f"/bytes/{size}", "tls" if tls else ""


def busy(over=0.05):
    """How much of the machine is at work now. Asked between turns, when neither the servers nor h2load do anything, it is everybody else's work.

    Args:
        over: for how many seconds it looks; the kernel counts in hundredths of one, so far less than 0.05 says little.

    Returns:
        Processors' worth of work: 2.5 is two of them and a half.
    """
    def look():
        """The machine's time since it started, in ticks of all processors.

        Returns:
            All of it, and what of it was idle or waited for a disk.
        """
        fields = [int(word) for word in open("/proc/stat").readline().split()[1:]]
        return sum(fields), fields[3] + fields[4]
    whole, idle = look()
    time.sleep(over)
    whole2, idle2 = look()
    return (1 - (idle2 - idle) / max(whole2 - whole, 1)) * os.cpu_count()


class Quiet:
    """The wait for a quiet machine, and the record of how quiet it was.

    One object serves a whole run: its patience is spent across all turns, so a machine that never gets quiet delays a run by that much once, and not at every turn.
    """

    def __init__(self, bound, patience):
        """Nothing was waited for yet.

        Args:
            bound: how many busy processors are quiet enough; 0 and less is never reached, so every turn then waits until the patience is used up.
            patience: how many seconds all the waits together may take.
        """
        self.bound, self.patience, self.seen = bound, patience, []

    def wait(self):
        """Returns once fewer than bound processors are busy, or at once when the patience is used up; what the last look saw is kept for said()."""
        now = busy()
        while now >= self.bound and self.patience > 0:
            time.sleep(1)
            self.patience -= 1.05
            now = busy()
        self.seen.append(now)

    def said(self):
        """The report's word on the noise: a run whose turns began beside many busy processors is one to repeat.

        Returns:
            One sentence.

        Raises:
            statistics.StatisticsError: when wait() was never called.
        """
        return f"Processors that others kept busy as a turn began: median {statistics.median(self.seen):.1f}, at the most {max(self.seen):.1f} of {os.cpu_count()}."


def turn(pid, arguments, url, seconds, cpus, work, h3client):
    """One turn of load on a server, counted by perf while the clients run. Requests that failed are printed and count as none, so a turn with some looks dearer and not cheaper.

    Args:
        pid: the server's process: the counters are those of all its threads, and of nobody else.
        arguments: h2load's, or the number of places for visitors: load()'s first answer.
        url: what is asked for.
        seconds: how long.
        cpus: the clients' processors, as taskset writes them; none of the server's may be among them.
        work: a folder for perf's output, whose last one is overwritten.
        h3client: the program that visits; any value for the other scenarios.

    Returns:
        Five figures: user cycles, kernel cycles, user instructions and system calls for one request, and the requests a second.

    Raises:
        SystemExit: with the client program's own words when it did not finish.
    """
    ms = round(seconds * 1000)
    clients = [h3client, "come", url.split(":")[2].split("/")[0], str(arguments), str(ms)] if isinstance(arguments, int) else ["h2load", *arguments, "-D", f"{ms}ms", url]
    command = [*AS_ROOT, "perf", "stat", "-x,", "-o", f"{work}/stat", "-e", EVENTS, "-p", str(pid), "--",
               "taskset", "-c", cpus, "timeout", "-s", "KILL", str(round(seconds + 20)), *clients]
    ended = subprocess.run(command, capture_output=True, text=True)
    if " succeeded" not in ended.stdout:
        raise SystemExit(f"{clients[0]} said nothing of its requests (status {ended.returncode}): {ended.stdout[-600:]}{ended.stderr[-600:]}")
    done, failed = (int(re.search(rf"(\d+) {word}", ended.stdout).group(1)) for word in ("succeeded", "failed"))
    if failed or not done:
        print(f"({failed} requests failed at {url}, {done} did not)")
    counts = [float(line.split(",")[0]) for line in open(f"{work}/stat") if "cycles" in line or "instructions" in line or "sys_enter" in line]
    return [count / max(done, 1) for count in counts] + [done / seconds]


def cheapest(side):
    """What a side costs where the machine disturbed it least.

    Args:
        side: its turns, each as turn() gives it; one at the least.

    Returns:
        The mean of the cheapest quarter of them (by all cycles, one turn at the least), figure by figure.
    """
    side = sorted(side, key=lambda row: row[0] + row[1])[:max(len(side) // 4, 1)]
    return [statistics.mean(column) for column in zip(*side)]


def main():
    """Runs the scenarios one after the other and prints a Markdown table, a row as soon as it is known, and a last line on how the run was made and how quiet the machine was.

    Raises:
        SystemExit: when the arguments are wrong (2), or a server ended or h2load did not finish (1); no server is left running then either.
    """
    options = argparse.ArgumentParser(description="Cycles a request, one server beside another", usage=__doc__.split("\n")[2][7:])
    options.add_argument("--rounds", type=int, default=16)
    options.add_argument("--turn", type=float, default=0.4, help="seconds")
    options.add_argument("--connections", type=int, default=0, help="instead of each scenario's own number")
    options.add_argument("--taker", action="store_true")
    options.add_argument("--server-cpus", default="3,5", help="one for each server's worker")
    options.add_argument("--load-cpus", default="10-15")
    options.add_argument("--quiet", type=float, default=3)
    options.add_argument("--patience", type=float, default=600)
    options.add_argument("--h3client", help="h3client, built: h3v-128's visitors")
    options.add_argument("servers", nargs=2, metavar="NAME=PROGRAM")
    options.add_argument("scenarios", nargs="+", metavar="SCENARIO")
    options = options.parse_args()
    # As many open files as the system lets a program have: a shell's 1,024 are fewer than --connections may ask for, and the servers and h2load inherit them.
    most = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    resource.setrlimit(resource.RLIMIT_NOFILE, (most, most))
    names, programs = zip(*(each.split("=", 1) for each in options.servers))
    cpus = [int(cpu) for cpu in options.server_cpus.split(",")]
    quiet = Quiet(options.quiet, options.patience)
    one, two = names
    print(f"| scenario | {one}: cycles in user mode | kernel | instructions | system calls | {two}: cycles in user mode | kernel | instructions | system calls | {two} over {one}, cheapest quarter | paired | requests a second, {two} over {one} |")
    print("|---|" + "---:|" * 11, flush=True)
    with tempfile.TemporaryDirectory() as work:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
                        "-subj", "/CN=localhost", "-keyout", f"{work}/key.pem", "-out", f"{work}/cert.pem"], check=True, stderr=subprocess.DEVNULL)
        port = 20000 + os.getpid() % 12000                  # (below 32768: a client's own port may be any above)
        for scenario in options.scenarios:
            arguments, path, over = load(scenario, options.connections)
            if over == "h3" and not options.h3client:
                raise SystemExit(f"{scenario} needs --h3client")
            servers = []
            for program, cpu in zip(programs, cpus):
                port += 1
                secure = ["--cert", f"{work}/cert.pem", "--key", f"{work}/key.pem"] if over else []
                secure += ["--h3", "on"] if over == "h3" else []
                process = subprocess.Popen(["taskset", "-c", f"{cpu},{cpu + 4}" if options.taker else str(cpu), program, "--port", str(port), "--workers", "1", *secure],
                                           stdout=open(f"{work}/said", "a"), stderr=subprocess.STDOUT)
                servers.append((process, f"{'https' if over else 'http'}://127.0.0.1:{port}{path}"))
            rows = ([], [])
            try:
                time.sleep(0.4)
                for process, url in servers:
                    if process.poll() is not None:
                        raise SystemExit(f"{process.args[3]} ended with {process.returncode} at {url}: {open(f'{work}/said').read()[-400:]}")
                for number in range(options.rounds):
                    for which in ((0, 1) if number % 2 == 0 else (1, 0)):
                        quiet.wait()
                        process, url = servers[which]
                        rows[which].append(turn(process.pid, arguments, url, options.turn, options.load_cpus, work, options.h3client))
            finally:
                for process, _ in servers:
                    process.terminate()
                    process.wait()
            paired = statistics.median((b[0] + b[1]) / (a[0] + a[1]) for a, b in zip(*rows))
            base, other = (cheapest(side) for side in rows)
            cells = [f"{side[0]:,.0f} | {side[1]:,.0f} | {side[2]:,.0f} | {side[3]:.2f}" for side in (base, other)]
            print(f"| {scenario} | {cells[0]} | {cells[1]} | {(other[0] + other[1]) / (base[0] + base[1]):.3f} | {paired:.3f} | {other[4] / base[4]:.2f} |", flush=True)
    print(f"\n{options.rounds} rounds of two turns of {options.turn:g} s, the workers on processors {options.server_cpus}, the clients on {options.load_cpus}. {quiet.said()}")


if __name__ == "__main__":
    main()
