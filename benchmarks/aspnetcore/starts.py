#!/usr/bin/env python3
"""starts.py - what a request costs one build of the ASP.NET Core server beside another, both started anew again and again.

Usage: starts.py [OPTIONS] NAME=FOLDER:MODEL NAME=FOLDER:MODEL SCENARIO...      the first is the one that the second is compared with

A FOLDER is what App was built into (App/bin/Release/net10.0; another commit's; or a copy with another libhttpasm.so in its runtimes/linux-x64/native), and MODEL is inlined, ring, ringpool or kestrel (README.md, "The models").
A SCENARIO is one of
  h1      HTTP/1.1, 256 connections, one request at a time on each;
  h1json  the same, for an answer in JSON;
  h1p     HTTP/1.1, 256 connections, 16 requests in flight on each;
  h2      HTTP/2, 64 connections, 32 streams on each;
or PROTOCOL-OCTETS, an answer of so many octets with the connections and requests that ../server/cycles.py has for it (h1-4096, h2-65536), or PROTOCOLjson-N, a list of N messages in JSON of 28 octets each, with
those that it has for as many octets (h2json-600), or PROTOCOL@PATH, anything else that the app has, with the connections and requests of h1, h1p, h2 or h3 (h1@/later, h2@/events/10), or PROTOCOL-OCTETS@PATH, the same with those for so many octets (h2-1048576@/pieces/64: of the 2,048 answers
that h2 has under way, no more than a few of that size would be whole within a turn). Each of these over TLS is called so with -tls behind it (h1-tls, h2-65536-tls), and
  h3, h3-OCTETS, h3json-N    over HTTP/3, with an h2load that speaks it (--h2load: ../h3/build.sh builds one): the first over 4 connections with 32 streams on each, for a request costs Kestrel least over few (on one core of a Xeon E5-2690 v2
                             about 200,000 cycles over 4, 250,000 over 16 and 480,000 over 64), the others with what h2's have;
  h1v-tls and h3v            a visit: a client connects, which is a whole handshake, asks for 128 octets and leaves, and the next one comes; over HTTP/1.1 at 64 places, over HTTP/3 at 32 (../server/h3client.c,
                             --h3client).

Kestrel's HTTP/3 is msquic's, which LD_LIBRARY_PATH has to lead to where the system has none, and msquic gives its threads processors of their own, whatever the process was given (../h3.sh). Only a cpuset holds them. So where a
scenario is over HTTP/3, both servers live in a scope of systemd's with that one processor (cgroup v2, and sudo unless this runs as root).

Why again and again: where a .NET process has its code and its objects is another draw at every start, and it moves what a request costs by up to a tenth either way for as long as the process lives. Of twelve starts of two builds that
cost the same, single ones said anything from 0.91 to 1.09, and all rounds within a start agreed with it (2026-12-29). So rounds tell how sure the figure of a start is, and only starts tell how sure the build's is: some hundredths in a
report of aspnetcore.sh, whose servers start once, may be neither build's.

In each start both servers are on the same processor and take the load in turn, the order turned round every other time; the one that is not asked sleeps. Which of them starts first changes from start to start, and the place does where
--places has several. The cost is that of ../server/cycles.py: the cycles of the server's own threads, counted by the hardware, and the mean of the cheapest quarter of a server's turns, for whoever else works on the machine makes a turn
dearer and never cheaper. QUIET_ASK and QUIET_HOST in the environment are the same as there.

Prints a table: the geometric mean of the starts' ratios, the interval around it that is right 95 times in a hundred (twice its standard error either way), and the least and the most that a single start said; behind it, each start's own.
Needs Linux, .NET's runtime, h2load, and perf with the right to count the kernel's cycles (sudo is used unless this runs as root).
Exit status: 0; 1 for a scenario or a model that is none, or when a server or h2load did not do its work, with what it said; 2 for wrong options.
"""
import argparse
import math
import os
import signal
import socket
import ssl
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "server"))
from cycles import AS_ROOT, Quiet, certificate, cheapest, load, turn  # noqa: E402 (the path comes first)

LOADS = {
    "h1": (["--h1", "-t6", "-c256", "-m1"], "/"),
    "h1json": (["--h1", "-t6", "-c256", "-m1"], "/json"),
    "h1p": (["--h1", "-t6", "-c256", "-m16"], "/"),
    "h2": (["-t6", "-c64", "-m32"], "/"),
    "h3": (["--alpn-list=h3", "-t4", "-c4", "-m32"], "/"),
    "h1v-tls": (["--h1", "-t6", "-c64", "-m1", "-H", "Connection: close"], "/bytes/128"),
    "h3v": (32, "/bytes/128"),
}
MODELS = {                      # App's arguments: its one port, or Kestrel's two, of which the second speaks HTTP/2
    "inlined": "httpasm minimal {0} inlined",
    "ring": "httpasm minimal {0} decoupled ring",
    "ringpool": "httpasm minimal {0} decoupled ringpool",
    "kestrel": "kestrel minimal {0} {1}",
}


def loaded(scenario):
    """What h2load is told for a scenario.

    Args:
        scenario: a name out of LOADS, PROTOCOL-OCTETS, PROTOCOLjson-N, PROTOCOL@PATH or PROTOCOL-OCTETS@PATH.

    Returns:
        Its arguments, or for h3v the number of places; the path that is asked for; and whether over HTTPS.

    Raises:
        SystemExit: for a scenario that is none.
    """
    plain = scenario.removesuffix("-tls")
    secure = plain != scenario or scenario.startswith("h3")
    if scenario in LOADS or (plain in LOADS and not plain.startswith("h3")):
        return *LOADS[scenario if scenario in LOADS else plain], secure
    protocol, _, path = plain.partition("@")
    if path.startswith("/") and protocol in ("h1", "h1p", "h2", "h3"):
        return LOADS[protocol][0], path, secure
    if path.startswith("/") and protocol.partition("-")[0] in ("h1", "h1p", "h2", "h2s", "h3") and protocol.partition("-")[2].isdigit():
        return load(protocol, 0)[0], path, secure
    protocol, _, size = plain.partition("-")
    if not size.isdigit() or protocol.removesuffix("json") not in ("h1", "h1p", "h2", "h2s", "h3") or (protocol.startswith("h3") and plain != scenario):
        raise SystemExit(f"starts.py: {scenario} is no scenario: {', '.join(LOADS)}, PROTOCOL-OCTETS, PROTOCOLjson-N, PROTOCOL@PATH or PROTOCOL-OCTETS@PATH, and those of h1 and h2 with -tls")
    if protocol.endswith("json"):
        return load(f"{protocol.removesuffix('json')}-{int(size) * 28}", 0)[0], f"/json/{size}", secure
    return *load(plain, 0)[:2], secure


def free():
    """A port that nobody listens at. HttpAsm's servers share a port with others of the same user, so one that is guessed may be somebody else's, who then takes half of the connections without a sign.

    Returns:
        A number of 127.0.0.1's. The kernel gives it to a socket that does not share it, and it is free again as this returns: whoever takes it next should be quick.
    """
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def inner(pid):
    """The server's own process, which sudo and systemd-run may have started for us.

    Args:
        pid: the one that was started.

    Returns:
        It or one of its descendants: the first that is called dotnet. None: there is none yet, or none any more.
    """
    try:
        if open(f"/proc/{pid}/comm").read().strip() == "dotnet":
            return pid
        children = [int(child) for task in os.listdir(f"/proc/{pid}/task") for child in open(f"/proc/{pid}/task/{task}/children").read().split()]
    except OSError:
        return None
    return next((found for found in map(inner, children) if found), None)


def ended(process):
    """Ends a server and waits for it.

    Args:
        process: what started returned. SIGTERM goes to the server itself, which runs as this user: sudo, its parent in a scope, belongs to root and takes none from us.
    """
    pid = inner(process.pid)
    if pid:
        os.kill(pid, signal.SIGTERM)
    process.wait()


def started(way, cpu, said, proof=None, scope=False):
    """Starts one server and waits until it answers.

    Args:
        way: FOLDER:MODEL.
        cpu: the processor that all its threads run on.
        said: an open file for what it says.
        proof: its certificate's file and the key's, which give it an endpoint over HTTPS besides; None: it has none.
        scope: whether a cpuset holds it to the processor, which msquic's threads do not leave, and not taskset.

    Returns:
        Its process, and its address over HTTP/1.1, over HTTP/2 and over HTTPS (None without proof).

    Raises:
        SystemExit: when there is no such model, or the server ended or did not answer within ten seconds.
    """
    folder, _, model = way.rpartition(":")
    if model not in MODELS:
        raise SystemExit(f"starts.py: {way}: a FOLDER:MODEL, with a model out of {', '.join(MODELS)}")
    one, two, three = free(), free(), free()
    # (As in aspnetcore.sh: calls are counted from the start, so that the JIT's second tier is there before the first turn; on one processor it would come seconds later.)
    # (And nobody watches the folder that this is started in for other settings: .NET does so by itself, with all folders below it, and has a thread for it that works as often as somebody writes there.)
    tells = {"DOTNET_TC_CallCountingDelayMs": "0", "DOTNET_NOLOGO": "1", "DOTNET_hostBuilder__reloadConfigOnChange": "false"}
    command = ["dotnet", os.path.join(folder, "aspnetcore-bench.dll"), *MODELS[model].format(one, two).split(), *(["--https", str(three), *proof] if proof else [])]
    if scope:
        # (sudo hands no environment on: what .NET and its libraries go by is said once more.)
        tells.update({name: os.environ[name] for name in ("PATH", "HOME", "DOTNET_ROOT", "LD_LIBRARY_PATH") if name in os.environ})
        command = [*AS_ROOT, "systemd-run", "--scope", "-q", "-p", f"AllowedCPUs={cpu}", f"--uid={os.getuid()}", f"--gid={os.getgid()}", "--", "env", *(f"{name}={value}" for name, value in tells.items()), *command]
    else:
        command = ["taskset", "-c", cpu, *command]
    process = subprocess.Popen(command, stdout=said, stderr=subprocess.STDOUT, env={**os.environ, **tells})
    nobody = ssl.create_default_context()                   # (the certificate is signed by nobody that anybody knows)
    nobody.check_hostname, nobody.verify_mode = False, ssl.CERT_NONE
    addresses = f"http://127.0.0.1:{one}", f"http://127.0.0.1:{two if model == 'kestrel' else one}", f"https://127.0.0.1:{three}" if proof else None
    for _ in range(100):
        try:
            for address in (addresses[0], addresses[2]):
                if address:
                    with urllib.request.urlopen(f"{address}/", timeout=5, context=nobody if address.startswith("https") else None) as answer:
                        if answer.status != 200:
                            raise OSError(f"{address} answers {answer.status}")
            return process, *addresses
        except (urllib.error.URLError, OSError):
            if process.poll() is not None:
                break
            time.sleep(0.1)
    if process.poll() is None:
        ended(process)
    said.flush()
    raise SystemExit(f"starts.py: {way} does not answer: {open(said.name).read()[-600:]}")


def start(ways, scenarios, place, options, quiet, work):
    """One start of both servers, all scenarios, and their end.

    Args:
        ways: the two, as main has them: (name, FOLDER:MODEL), in the order in which they are to be started.
        scenarios: names that loaded knows.
        place: the servers' processor and h2load's, as "3:5,10".
        options: main's.
        quiet: cycles.py's Quiet, which every turn waits for.
        work: a folder for what perf writes, and for a certificate.

    Returns:
        For each scenario, for each name, its turns: cycles.turn's figures.

    Raises:
        SystemExit: when a server or h2load did not do its work; the servers are ended then, too.
    """
    cpu, _, load_cpus = place.partition(":")
    servers, found = {}, {}
    proof = certificate(work) if any(loaded(scenario)[2] for scenario in scenarios) else None
    scope = any(scenario.startswith("h3") for scenario in scenarios)
    with open(os.path.join(work, "said"), "a+") as said:
        try:
            for name, way in ways:
                servers[name] = started(way, cpu, said, proof, scope)

            def asked(name, scenario):
                """h2load's arguments and the address, for one server and one scenario."""
                arguments, path, secure = loaded(scenario)
                return arguments, servers[name][3 if secure else 1 if "--h1" in arguments else 2] + path

            def program(scenario):
                """The h2load for a scenario: the one that speaks HTTP/3 for that alone, so the others' figures stand beside earlier ones."""
                return options.h2load if scenario.startswith("h3") else "h2load"

            def run_up(scenario):
                """How long a turn asks before it counts: where connections open with a handshake that is no part of what is measured."""
                return options.run_up if loaded(scenario)[2] and scenario not in ("h1v-tls", "h3v") else 0.0

            def warming(name, scenario):
                """A load that nobody measures, as a command."""
                arguments, url = asked(name, scenario)
                clients = [options.h3client, "come", url.split(":")[2].split("/")[0], str(arguments), str(options.warm * 1000)] if isinstance(arguments, int) else [program(scenario), *arguments, "-D", str(options.warm), url]
                return ["taskset", "-c", load_cpus, *clients]

            for scenario in scenarios:                      # (both at once: what the JIT and the collector do at first is over behind this)
                warm = [subprocess.Popen(warming(name, scenario), stdout=subprocess.DEVNULL) for name in servers]
                for each in warm:
                    each.wait()
            for scenario in scenarios:
                rows = {name: [] for name in servers}
                for number in range(options.rounds):
                    for name in list(servers) if number % 2 == 0 else list(servers)[::-1]:
                        while True:
                            quiet.wait()
                            row = turn(inner(servers[name][0].pid), *asked(name, scenario), options.turn, load_cpus, work, options.h3client, program(scenario), run_up(scenario))
                            if not quiet.disturbed(options.turn):
                                break
                        rows[name].append(row)
                found[scenario] = rows
        finally:
            for process, *_ in servers.values():
                ended(process)
    return found


def together(ratios):
    """Several starts' ratios as one.

    Args:
        ratios: one a start, above 0; two at the least for an interval.

    Returns:
        Their geometric mean, and the interval that is right 95 times in a hundred: twice the standard error either way.
    """
    logs = [math.log(ratio) for ratio in ratios]
    middle, error = statistics.mean(logs), statistics.stdev(logs) / math.sqrt(len(logs)) if len(logs) > 1 else 0.0
    return math.exp(middle), math.exp(middle - 2 * error), math.exp(middle + 2 * error)


def main():
    """Makes the starts one after the other, and then prints the table, for a figure of fewer starts is none.

    Raises:
        SystemExit: when the options are wrong (2), a scenario or a model is none, or a server or h2load did not do its work (1); no server is left running then.
    """
    options = argparse.ArgumentParser(description="One build of the ASP.NET Core server beside another, over many starts", usage=__doc__.split("\n")[2][7:])
    options.add_argument("--starts", type=int, default=12)
    options.add_argument("--rounds", type=int, default=4, help="in each start, of a turn for each server")
    options.add_argument("--turn", type=float, default=0.8, help="seconds")
    options.add_argument("--warm", type=int, default=5, help="seconds for each scenario at the beginning of a start")
    options.add_argument("--places", default="3:8-15", metavar="CPU:CPUS", help="the servers' processor and h2load's; several with spaces between them, in one word for the shell, are taken by turns")
    options.add_argument("--h2load", default="h2load", help="one that speaks HTTP/3, for h3 alone")
    options.add_argument("--h3client", help="h3client, built: h3v's visitors")
    options.add_argument("--run-up", type=float, default=2, help="seconds of load before each turn over TLS or HTTP/3 in which its connections open, and which nobody counts; a visit has none")
    options.add_argument("--quiet", type=float, default=3)
    options.add_argument("--patience", type=float, default=1200)
    options.add_argument("words", nargs="+", metavar="NAME=FOLDER:MODEL or SCENARIO")
    options = options.parse_args()
    ways = [each.split("=", 1) for each in options.words if "=" in each]
    scenarios = [each for each in options.words if "=" not in each]
    if len(ways) != 2 or not scenarios:
        raise SystemExit("starts.py: two NAME=FOLDER:MODEL, and scenarios")
    for scenario in scenarios:
        if isinstance(loaded(scenario)[0], int) and not options.h3client:      # (and a scenario that is none ends this before anything is started)
            raise SystemExit(f"starts.py: {scenario} needs --h3client")
    places = options.places.split()
    quiet = Quiet(options.quiet, options.patience, os.environ.get("QUIET_ASK", ""), float(os.environ.get("QUIET_HOST", 3)))
    (one, _), (two, _) = ways
    each = {scenario: [] for scenario in scenarios}         # for each start: the two's own cycles, and the second over the first by the cheapest quarter, by the pairs, and in instructions
    with tempfile.TemporaryDirectory() as work:
        for number in range(options.starts):
            # (Whoever starts first gets the lower port and its memory first. The order changes when all places had their turn, so each place sees both.)
            turned = number // len(places) % 2 == 1
            found = start(ways[::-1] if turned else ways, scenarios, places[number % len(places)], options, quiet, work)
            for scenario, rows in found.items():
                a, b = (cheapest(rows[name]) for name in (one, two))
                paired = statistics.median((y[0] + y[1]) / (x[0] + x[1]) for x, y in zip(rows[one], rows[two]))
                each[scenario].append((a[0] + a[1], b[0] + b[1], (b[0] + b[1]) / (a[0] + a[1]), paired, b[2] / a[2]))
            print(f"({number + 1} of {options.starts} starts: {', '.join(f'{scenario} {rows[-1][2]:.3f}' for scenario, rows in each.items())})", file=sys.stderr, flush=True)
    print(f"| scenario | {one}: cycles | {two}: cycles | {two} over {one} | 95% of the time within | a single start: least and most | by the pairs | instructions |")
    print("|---|" + "---:|" * 7)
    for scenario, rows in each.items():
        costs = [together([row[at] for row in rows])[0] for at in (0, 1)]
        ratio, least, most = together([row[2] for row in rows])
        print(f"| {scenario} | {costs[0]:,.0f} | {costs[1]:,.0f} | {ratio:.3f} | {least:.3f} to {most:.3f} | {min(row[2] for row in rows):.3f}, {max(row[2] for row in rows):.3f} | {together([row[3] for row in rows])[0]:.3f} | {together([row[4] for row in rows])[0]:.3f} |")
    print(f"\n{options.starts} starts of both servers, {options.rounds} rounds of two turns of {options.turn:g} s in each; the servers' processor and h2load's by turns {' and '.join(places)}. {quiet.said()}\n")
    for scenario, rows in each.items():
        print(f"- {scenario}, each start: " + " ".join(f"{row[2]:.3f}" for row in rows))


if __name__ == "__main__":
    main()
