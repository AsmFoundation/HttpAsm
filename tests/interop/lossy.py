"""lossy.py - (M5's client, C4g) a UDP relay that loses datagrams: what stands between two programs of an interop case whose network
should not be loopback's, which loses nothing it is not made to. tests/interop/run.sh's peer "dotnet_h3" puts it between
.NET's HTTP/3 and ours.

It listens on ADDRESS (127.0.0.1), on a port the kernel chooses, prints "ready PORT", and hands each client's datagrams on to
port TO there from a socket of that client's own, and what comes back there to the client. Every EVERY-th datagram that way,
counted over all clients, is lost: from the clients with "up", to them with "down", either way with "both". The first
FREE datagrams each way are not lost, so that a case is about the connection and not its handshake.

One thread, one datagram a call: it carries some 50,000 datagrams a second, and what its sockets' buffers do not hold is lost
like the rest.

Usage: python3 lossy.py TO EVERY up|down|both [ADDRESS]
It runs until it is killed.
"""
import selectors
import socket
import sys

FREE = 40
ROOM = 1 << 22

to, every, way = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
address = sys.argv[4] if len(sys.argv) > 4 else "127.0.0.1"
if way not in ("up", "down", "both") or every < 2:
    sys.exit("usage: lossy.py TO EVERY up|down|both [ADDRESS]")


def new_socket():
    """A non-blocking UDP socket with buffers as large as the kernel allows, up to ROOM.

    Returns:
        socket.socket: it, bound to nothing yet.
    """
    s = socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_DGRAM)
    for option in (socket.SO_RCVBUF, socket.SO_SNDBUF):
        s.setsockopt(socket.SOL_SOCKET, option, ROOM)
    s.setblocking(False)
    return s


front = new_socket()
front.bind((address, 0))
print("ready", front.getsockname()[1], flush=True)
wait = selectors.DefaultSelector()
wait.register(front, selectors.EVENT_READ, None)
backs = {}                                  # a client's address -> the socket its datagrams go on from
counts = {"up": 0, "down": 0}


def lost(side):
    """Counts a datagram of a side, and says whether it is lost.

    Args:
        side: "up", from a client; "down", to one.

    Returns:
        bool: it goes no further.
    """
    counts[side] += 1
    return way in (side, "both") and counts[side] > FREE and counts[side] % every == 0


while True:
    for key, _ in wait.select():
        while True:                         # (all there is: a wake a datagram would halve what it carries)
            try:
                datagram, sender = key.fileobj.recvfrom(65_535)
            except BlockingIOError:
                break
            except ConnectionRefusedError:
                continue                    # (an ICMP error for an earlier datagram: the server is gone, or not there yet)
            if key.data is None:
                back = backs.get(sender)
                if back is None:
                    back = backs[sender] = new_socket()
                    back.connect((address, to))
                    wait.register(back, selectors.EVENT_READ, sender)
                if not lost("up"):
                    try:
                        back.send(datagram)
                    except (BlockingIOError, ConnectionRefusedError):
                        pass                # (lost, as in any full queue)
            elif not lost("down"):
                try:
                    front.sendto(datagram, key.data)
                except BlockingIOError:
                    pass
