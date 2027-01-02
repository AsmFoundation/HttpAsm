#!/usr/bin/env python3
"""streams.py - what streams of events cost a server while they are open: the memory of each, and the CPU time of each event.

Usage: streams.py [--streams N] [--every SECONDS] [--look SECONDS] [--starts N] [--over h1,h2] [--cpus LIST] NAME=FOLDER:MODEL...

A FOLDER is what App was built into, and MODEL is inlined, ring, ringpool or kestrel, as for starts.py. Each stream is a GET of App's /ticks/SECONDS: server-sent events of 13 letters, one as it opens and one more each time that
so many seconds are over, for as long as the client listens. Over HTTP/1.1 (h1) each has a connection of its own; over HTTP/2 (h2) a hundred share one.

Every figure is of a server that was started for it, on the processors of --cpus:
  - 200 streams come and go first, for they pay for what a server makes once, and for what the JIT does at first;
  - the server collects its garbage (App's /collect, as thoroughly as .NET can) and its resident memory is taken;
  - the streams open, a thousand at a time, and all have their first event (who sends ten thousand requests at once asks how a server meets a flood, and that is another question: HttpAsm has one worker take 4,096 that wait, and refuses the rest);
  - behind one more event of each the garbage is collected again: what the memory has grown by, divided by the streams, is what one holds. The kernel's socket buffers are not in it: they are not the process's;
  - for --look seconds the client counts what comes, and the CPU time of the server's process meanwhile, by the scheduler's own clock, is divided by that. The wake of a timer, the app's turn, the send: all that an event costs, and with it the little that a server does by itself every second.
Each stream has to have had its events to the end: one that costs nothing because nothing comes would look best of all.

Whatever else runs on the machine makes an event dearer, never cheaper, and the memory no other. So look at the least of several starts, which are all printed, and at a quiet machine.
Needs Linux, .NET's runtime, and room for the connections: this process and the server take as many descriptors as the hard limit allows (ulimit -Hn). Ends with exit status 1 when a stream is refused, ends or misses an event.
"""
import argparse
import os
import resource
import selectors
import socket
import sys
import tempfile
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "server"))
from memory import settled  # noqa: E402 (the paths come first)
from starts import ended, inner, started  # noqa: E402

SHARED = 100                    # streams on one connection over HTTP/2: what Kestrel allows by itself, and this server too
AT_ONCE = 1000                  # streams that wait for their first event, at the most
WIDE = (1 << 30).to_bytes(4, "big")                         # a window that no stream of events fills


class Listener:
    """A client's connection with the streams on it, which counts the events that come."""

    def __init__(self, port, http2, streams, seconds):
        """Connects and opens the streams.

        Args:
            port: the server's, on 127.0.0.1.
            http2: whether it speaks HTTP/2, and may have more than one stream.
            streams: how many it opens.
            seconds: how long there is between two events of each.
        """
        self.http2, self.events, self.last = http2, 0, b""
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=20)
        path = f"/ticks/{seconds}".encode()
        if not http2:
            self.sock.sendall(b"GET " + path + b" HTTP/1.1\r\nHost: localhost\r\n\r\n")
        else:
            block = b"\x82\x86\x41\x09localhost" + b"\x44" + bytes([len(path)]) + path
            asked = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + b"\0\0\0\4\0\0\0\0\0" + b"\0\0\4\x08\0\0\0\0\0" + WIDE
            for stream in range(1, 2 * streams, 2):
                asked += len(block).to_bytes(3, "big") + b"\1\5" + stream.to_bytes(4, "big") + block + b"\0\0\4\x08\0" + stream.to_bytes(4, "big") + WIDE
            self.sock.sendall(asked)
        self.sock.setblocking(False)

    def read(self):
        """Takes what has come.

        Returns:
            How many events began in it.

        Raises:
            SystemExit: when the connection is over, or the server refused it.
        """
        piece = self.sock.recv(1 << 16)
        if not piece:
            raise SystemExit(f"streams.py: a stream ended behind {self.events} events; the last of it: {self.last[-80:]}")
        if not self.http2 and self.events == 0 and not self.last and not piece.startswith(b"HTTP/1.1 200"):
            raise SystemExit(f"streams.py: the server answered {piece[:80]}")
        # (A word that two pieces share is found with the second.)
        both = self.last[-5:] + piece
        found = both.count(b"data: ")
        self.last = piece[-80:]
        self.events += found
        return found


def spent(pid):
    """The CPU time of a process so far, exact to the scheduler's clock where /proc/PID/stat counts hundredths of a second, and with that of the threads that have ended: .NET's pool ends one that has had nothing to do for 20 seconds.

    Args:
        pid: the process.

    Returns:
        The nanoseconds.
    """
    return time.clock_gettime_ns((~pid << 3) | 2)           # (clock_getcpuclockid(3), which Python has for its own threads alone)


def measure(way, http2, options, said):
    """One start of one server.

    Args:
        way: FOLDER:MODEL.
        http2: whether the streams go over HTTP/2.
        options: main's.
        said: an open file for what the server says.

    Returns:
        Octets of resident memory for each stream, nanoseconds of CPU time for each event, and how many events there were.

    Raises:
        SystemExit: when the server does not answer, or a stream is refused, ends, or misses an event.
    """
    process, one, two, _ = started(way, options.cpus, said)
    base, pid = two if http2 else one, inner(process.pid)
    port, watch, listeners = int(base.rsplit(":", 1)[1]), selectors.DefaultSelector(), []

    def collected():
        """The server's resident memory behind a collection of its garbage."""
        # (HTTP/1.1 on the first address, whatever the streams speak.)
        urllib.request.urlopen(f"{one}/collect", timeout=60).read()
        return settled(pid)

    def come(streams):
        """Opens streams, and waits until each has had an event."""
        each, opened, had, end = SHARED if http2 else 1, 0, 0, time.monotonic() + 60
        while had < streams:
            while opened < streams and opened - had + each <= AT_ONCE:
                listeners.append(Listener(port, http2, min(each, streams - opened), options.every))
                watch.register(listeners[-1].sock, selectors.EVENT_READ, listeners[-1])
                opened += min(each, streams - opened)
            # (One that has had a second event meanwhile counts twice: it takes longer than --every for that, and then somewhat more wait at once.)
            had += heard(0.01)
            if time.monotonic() > end:
                raise SystemExit(f"streams.py: {had} of {streams} streams have had an event behind a minute")

    def heard(seconds):
        """Reads what comes within a time, 0: what is there. Returns the events."""
        end, found = time.monotonic() + seconds, 0
        while True:
            for key, _ in watch.select(max(0.0, end - time.monotonic())):
                found += key.data.read()
            if time.monotonic() >= end:
                return found

    try:
        come(200)
        for listener in listeners:
            watch.unregister(listener.sock)
            listener.sock.close()
        listeners.clear()
        heard_out = time.monotonic() + options.every + 1    # (by then each of their apps has written once more, and a server that looks knows that nobody listens)
        while time.monotonic() < heard_out:
            time.sleep(0.2)
        before = collected()
        come(options.streams)
        heard(options.every)
        holds = (collected() - before) / options.streams
        heard(1)
        cpu, had = spent(pid), [listener.events for listener in listeners]
        events = heard(options.look)
        cpu = spent(pid) - cpu
        each = SHARED if http2 else 1
        for listener, events_before in zip(listeners, had):
            if listener.events - events_before < (options.look // options.every - 1) * (each if len(listeners) > 1 else options.streams):
                raise SystemExit(f"streams.py: a connection had {listener.events - events_before} events in {options.look} seconds")
        return holds, cpu / events, events
    finally:
        for listener in listeners:
            listener.sock.close()
        ended(process)


def main():
    """Measures each server over each version, start after start, and prints a table.

    Raises:
        SystemExit: when an option is wrong (2), or as measure says (1); no server is left running then.
    """
    options = argparse.ArgumentParser(description="What open streams of events cost a server", usage=__doc__.split("\n")[2][7:])
    options.add_argument("--streams", type=int, default=10_000)
    options.add_argument("--every", type=int, default=1, help="seconds between two events of a stream: the fewer events there are, the more of what each seems to cost is what the server does by itself")
    options.add_argument("--look", type=int, default=20, help="seconds in which the events are counted")
    options.add_argument("--starts", type=int, default=3)
    options.add_argument("--over", default="h1,h2")
    options.add_argument("--cpus", default="3", help="the server's processors, as taskset has them; this client keeps to the others")
    options.add_argument("ways", nargs="+", metavar="NAME=FOLDER:MODEL")
    options = options.parse_args()
    most = resource.getrlimit(resource.RLIMIT_NOFILE)[1]
    resource.setrlimit(resource.RLIMIT_NOFILE, (most, most))
    served = {cpu for each in options.cpus.split(",") for cpu in range(int(each.split("-")[0]), int(each.split("-")[-1]) + 1)}
    os.sched_setaffinity(0, os.sched_getaffinity(0) - served or served)
    ways = [each.split("=", 1) for each in options.ways]
    rows = {(name, over): [] for over in options.over.split(",") for name, _ in ways}
    with tempfile.TemporaryDirectory() as work, open(os.path.join(work, "said"), "a+") as said:
        for number in range(options.starts):
            for over in options.over.split(","):
                for name, way in ways if number % 2 == 0 else ways[::-1]:
                    rows[name, over].append(measure(way, over == "h2", options, said))
                    holds, cost, events = rows[name, over][-1]
                    print(f"({number + 1} of {options.starts}: {over}, {name}: {holds / 1024:.1f} KiB, {cost / 1000:.1f} us, {events:,} events)", file=sys.stderr, flush=True)
    print("| over | server | KiB a stream holds | CPU us an event, the least | each start's KiB | each start's us |")
    print("|---|---|---:|---:|---|---|")
    for (name, over), starts in rows.items():
        memory, cpu = ([row[at] / scale for row in starts] for at, scale in ((0, 1024), (1, 1000)))
        print(f"| {over} | {name} | {sorted(memory)[len(memory) // 2]:.1f} | {min(cpu):.1f} | {' '.join(f'{each:.1f}' for each in memory)} | {' '.join(f'{each:.1f}' for each in cpu)} |")
    print(f"\n{options.streams:,} streams, an event of each every {options.every} s, counted for {options.look} s; the server on processors {options.cpus}.")


if __name__ == "__main__":
    main()
