#!/usr/bin/env python3
"""memory.py - the memory that one connection costs HttpAsm's server, one library beside others (server.sh builds them and calls this).

Usage: memory.py [--connections N] [--states idle,after,slow] [--h3client PROGRAM] NAME=PROGRAM...      a PROGRAM is httpasm-serve (tests/interop/serve.c), built against its library

Three questions, each over HTTP/1.1 and HTTP/2, in the clear and over TLS 1.3:
  idle    a connection that had one answer of 128 octets and now waits, as a keep-alive client's does: what a server full of them holds;
  after   a connection that read one whole answer of 1 MiB and now waits: what a large answer leaves behind;
  slow    a client that asked for 16 MiB and reads nothing yet: what a server full of slow readers holds, beside what the kernel takes off its hands (4 MiB at the most).
A fresh server for each, one worker. The figure is the growth of its resident memory, divided by the connections, five and a half seconds after the last of them came, and in brackets the same of the most that it
ever had: what they cost while they came. The kernel's socket buffers are in neither: they are not the process's.
Every connection that waited is asked once more afterwards and has to answer whole: one that costs nothing because it is gone would look best of all.
With --h3client (h3client.c, built) `idle` has HTTP/3 as well, of 1,000 connections at the most: a worker takes 1,024 of them unless it is told otherwise.

It measures no time, so a busy machine does not change its answer. N is 5,000 for `idle`, a tenth of it for `after`, a hundred and twenty-fifth for `slow`.
Needs Linux and openssl. Exit status: 0; 1 when a connection was refused, closed or answered wrongly, with what came.
"""
import argparse
import concurrent.futures
import os
import resource
import socket
import ssl
import subprocess
import tempfile
import time

SHARE = {"idle": 1, "after": 10, "slow": 125}              # (of --connections: the others may hold their whole answer each, and six servers run at once: this keeps them within some 4 GiB together)
SIZE = {"idle": 128, "after": 1 << 20, "slow": 16 << 20}
KINDS = (("HTTP/1.1", False, False), ("HTTP/2", True, False), ("HTTP/1.1 over TLS", False, True), ("HTTP/2 over TLS", True, True))
DATA, HEADERS, END_STREAM = 0, 1, 1                         # (RFC 9113, sections 6.1 and 6.2)


def resident(pid):
    """A process's resident memory, counted page by page (VmRSS of /proc/PID/status may lag behind by some pages a thread).

    Args:
        pid: the process, this user's own.

    Returns:
        Octets.
    """
    with open(f"/proc/{pid}/smaps_rollup") as f:
        return next(int(line.split()[1]) * 1024 for line in f if line.startswith("Rss:"))


def peak(pid):
    """The most resident memory that a process ever had: what it gave back before anybody looked is in it.

    Args:
        pid: the process.

    Returns:
        Octets.
    """
    with open(f"/proc/{pid}/status") as f:
        return next(int(line.split()[1]) * 1024 for line in f if line.startswith("VmHWM"))


def settled(pid):
    """A process's resident memory once it grows no more. A client that reads nothing cannot tell when its answer was made: a look before that would count some of the first connections' answers to the later ones.

    Args:
        pid: the process.

    Returns:
        Octets: what two looks a quarter of a second apart agree on, within a page for each of sixteen buffers; after half a minute the last look, whatever it saw.
    """
    last = resident(pid)
    for _ in range(120):
        time.sleep(0.25)
        now = resident(pid)
        if abs(now - last) <= 1 << 16:
            break
        last = now
    return now


def free_port():
    """A port for a server of ours. Another process may take it before the server does: then the server ends, and Client says that nobody listens.

    Returns:
        One that nobody listens on now, below those that clients' own come from (32768).
    """
    while True:
        port = 20000 + int.from_bytes(os.urandom(2), "big") % 12000
        with socket.socket() as probe:
            try:
                probe.bind(("127.0.0.1", port))
                return port
            except OSError:
                pass


class Client:
    """One connection to the server, that asks for one thing after the other and reads what comes as its protocol frames it.

    What came behind an answer is kept for the next (an acknowledged SETTINGS frame, for one), so no answer is ever read from its middle.
    """

    def __init__(self, port, http2, context, few):
        """Connects, through the handshake. The first of a server's clients may come before it listens, so it is tried for four seconds.

        Args:
            port: the server's, on 127.0.0.1.
            http2: which protocol it speaks.
            context: the ssl.SSLContext to go over TLS with; None: in the clear.
            few: whether the kernel may keep only 4 KiB for it, so that what a slow reader is owed stays at the server's side.

        Raises:
            SystemExit: when nobody listens after four seconds.
        """
        self.http2, self.stream, self.held = http2, 1, b""
        for _ in range(200):
            try:
                plain = socket.create_connection(("127.0.0.1", port), timeout=20)
                break
            except ConnectionRefusedError:
                time.sleep(0.02)
        else:
            raise SystemExit(f"nobody listens on port {port} after four seconds")
        if few:
            plain.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        self.sock = context.wrap_socket(plain, server_hostname="localhost") if context else plain

    def ask(self, path, credit):
        """Sends one GET, over HTTP/2 the preface and SETTINGS before the first.

        Args:
            path: what it asks for, 126 octets at the most (its length is one octet of HPACK's).
            credit: over HTTP/2: whether the windows are opened wide at once, so that a large answer needs no more of this client; without it they stay at their first 65,535 octets.
        """
        if not self.http2:
            self.sock.sendall(f"GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n".encode())
            return
        first = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + b"\0\0\0\4\0\0\0\0\0" if self.stream == 1 else b""
        block = b"\x82\x86\x41\x09localhost" + b"\x44" + bytes([len(path)]) + path.encode()
        stream = self.stream.to_bytes(4, "big")
        more = b"\0\0\4\x08\0\0\0\0\0" + (1 << 30).to_bytes(4, "big") + b"\0\0\4\x08\0" + stream + (1 << 30).to_bytes(4, "big") if credit else b""
        self.sock.sendall(first + len(block).to_bytes(3, "big") + b"\1\5" + stream + block + more)
        self.stream += 2

    def more(self):
        """Adds what the connection has to what is held, once there is anything.

        Raises:
            SystemExit: when the server closed it: a connection that waited has to live.
        """
        piece = self.sock.recv(1 << 18)
        if not piece:
            raise SystemExit(f"a connection was closed before its answer was whole; the last of it: {self.held[-60:]}")
        self.held += piece

    def answer(self, size):
        """Reads one whole answer.

        Args:
            size: how many octets its content has to have.

        Raises:
            SystemExit: when the connection was closed, the status is not 200 (over HTTP/1.1), or the content has another size (over HTTP/2).
        """
        if not self.http2:
            while b"\r\n\r\n" not in self.held:
                self.more()
            head, _, self.held = self.held.partition(b"\r\n\r\n")
            if not head.startswith(b"HTTP/1.1 200 "):
                raise SystemExit(f"the server answered {head[:60]}")
            while len(self.held) < size:
                size -= len(self.held)                      # (nothing is kept of what was counted: a whole answer of 1 MiB would be copied at every piece)
                self.held = b""
                self.more()
            self.held = self.held[size:]
            return
        seen, last = 0, False
        while not last:
            while len(self.held) < 9 or len(self.held) < 9 + int.from_bytes(self.held[:3], "big"):
                self.more()
            length, kind, flags = int.from_bytes(self.held[:3], "big"), self.held[3], self.held[4]
            self.held = self.held[9 + length:]
            seen += length if kind == DATA else 0
            last = kind in (DATA, HEADERS) and flags & END_STREAM
        if seen != size:
            raise SystemExit(f"an answer of {size} octets came with {seen}")


def measure(program, folder, http2, secure, state, count):
    """What a connection in one state costs a fresh server. Twenty connections come before the first look, for they pay for what a server makes once.

    Args:
        program: httpasm-serve, built against the library that is measured.
        folder: where cert.pem and key.pem are.
        http2: which protocol its clients speak.
        secure: over TLS 1.3, or in the clear.
        state: idle, after or slow (the module's text).
        count: how many connections; this process holds them all, so its limit of open files has to allow them.

    Returns:
        Octets of resident memory for each connection, at the end and at the most.

    Raises:
        SystemExit: when the server does not listen, or a connection does not live to the end.
    """
    port = free_port()
    arguments = [program, "--port", str(port), "--workers", "1"]
    if secure:
        arguments += ["--cert", f"{folder}/cert.pem", "--key", f"{folder}/key.pem"]
    context = None
    if secure:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
        context.set_alpn_protocols(["h2" if http2 else "http/1.1"])
    server = subprocess.Popen(arguments, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    kept = []
    try:
        def come(many):
            """More connections, each with the state's one request, and its answer read whole; a slow client reads none of it.

            Args:
                many: how many.
            """
            for _ in range(many):
                kept.append(Client(port, http2, context, state == "slow"))
                kept[-1].ask(f"/bytes/{SIZE[state]}", state != "slow")
                if state != "slow":
                    kept[-1].answer(SIZE[state])

        come(20)
        before = settled(server.pid)
        come(count)
        # Long enough for what a server gives back only after a while.
        time.sleep(5.5)
        cost, most = ((octets(server.pid) - before) / count for octets in (settled, peak))
        if state != "slow":
            for client in kept:
                client.ask("/bytes/300", False)
                client.answer(300)
        return cost, most
    finally:
        for client in kept:
            client.sock.close()
        server.terminate()
        server.wait()


def measure_h3(program, client, folder, count):
    """What an idle connection over HTTP/3 costs a fresh server. h3client holds them, for Python speaks no QUIC; it stands still for each look, and asks every one of them once more at the end.

    Args:
        program: httpasm-serve, built against the library that is measured.
        client: h3client, built against any.
        folder: where cert.pem and key.pem are.
        count: how many connections, behind the first twenty.

    Returns:
        Octets of resident memory for each connection, at the end and at the most.

    Raises:
        SystemExit: with what h3client said, when a connection did not start, live and answer to the end.
    """
    port = free_port()
    server = subprocess.Popen([program, "--port", str(port), "--workers", "1", "--cert", f"{folder}/cert.pem", "--key", f"{folder}/key.pem", "--h3", "on"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    visitors = subprocess.Popen([client, "hold", str(port), "20", str(count)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    try:
        def told(word):
            """Waits for h3client's next line.

            Args:
                word: what it has to be.

            Raises:
                SystemExit: when it is another one: why it ended.
            """
            line = visitors.stdout.readline().strip()
            if line != word:
                raise SystemExit(f"h3client said '{line}', and not that its connections are {word}")

        told("held")
        before = settled(server.pid)
        print(file=visitors.stdin, flush=True)
        told("held")
        time.sleep(5.5)                                     # (as measure does)
        cost, most = ((octets(server.pid) - before) / count for octets in (settled, peak))
        print(file=visitors.stdin, flush=True)
        told("answered")
        return cost, most
    finally:
        visitors.kill()
        visitors.wait()
        server.terminate()
        server.wait()


def main():
    """Measures every kind, state and library, six at a time, and prints one Markdown table a state.

    Raises:
        SystemExit: when the arguments are wrong (2), or a connection did not live or answer as it should (1).
    """
    options = argparse.ArgumentParser(description="The memory of a connection", usage=__doc__.split("\n")[2][7:])
    options.add_argument("--connections", type=int, default=5000)
    options.add_argument("--states", default="idle,after,slow")
    options.add_argument("--h3client", help="h3client, built: then idle connections over HTTP/3 are measured too")
    options.add_argument("servers", nargs="+", metavar="NAME=PROGRAM")
    options = options.parse_args()
    servers = [each.split("=", 1) for each in options.servers]
    _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
    with tempfile.TemporaryDirectory() as folder, concurrent.futures.ProcessPoolExecutor(6) as pool:
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "2",
                        "-subj", "/CN=localhost", "-keyout", f"{folder}/key.pem", "-out", f"{folder}/cert.pem"], check=True, stderr=subprocess.DEVNULL)
        costs = {}
        for state in options.states.split(","):
            count = max(options.connections // SHARE[state], 1)
            costs[state] = count, {(kind, name): pool.submit(measure, program, folder, http2, secure, state, count) for kind, http2, secure in KINDS for name, program in servers}
            if state == "idle" and options.h3client:
                kind = f"HTTP/3, of {min(count, 1000):,}"
                costs[state][1].update({(kind, name): pool.submit(measure_h3, program, options.h3client, folder, min(count, 1000)) for name, program in servers})
        for state, (count, figures) in costs.items():
            print(f"\n| KiB a connection, {state}, of {count:,} | " + " | ".join(name for name, _ in servers) + " |")
            print("|---|" + "---:|" * len(servers))
            for kind in dict.fromkeys(kind for kind, _ in figures):
                print(f"| {kind} | " + " | ".join("{:.1f} ({:.1f})".format(*(octets / 1024 for octets in figures[kind, name].result())) for name, _ in servers) + " |", flush=True)


if __name__ == "__main__":
    main()
