"""h3push.py - (M4 step 8b) server push over HTTP/3, taken by an HTTP/3 client written apart from ours: aioquic's
(tests/interop/run.sh's pin: 1.7.2, the last release whose client takes pushes - its H3Connection sends MAX_PUSH_ID 8 as
a client; 1.8.0 removed push from its client) against httpasm-serve --h3 on (tests/interop/serve.c's GET /push: a
stylesheet promised before the page, answered at once).

Two GET /push requests on one connection, one after the other. Each page should say "pushed /pushed.css"; each promise -
a PUSH_PROMISE on the page's stream, push ID 0 and then 1 - should name GET https://<the page's authority>/pushed.css;
each push stream should carry 200, content-type text/css and "body{}". The script judges nothing itself: it prints what
came, one line each, for run.sh to match -
    page N: STATUS BODY
    promise ID on page N: METHOD SCHEME AUTHORITY PATH
    push ID: STATUS CONTENT-TYPE BODY
- and exits 0 once both pages and the pushes their promises named ended, 1 when the connection ended first, 2 when
20 seconds passed.

Usage: python h3push.py HOST PORT CA-FILE   (the server's certificate names localhost; CA-FILE is run.sh's test CA)
"""
import asyncio
import sys

from aioquic.asyncio.client import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived, PushPromiseReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import ConnectionTerminated


class Client(QuicConnectionProtocol):
    """One HTTP/3 connection's client side: its requests' answers, the promises they bring and the pushed answers,
    gathered from aioquic's HTTP/3 events as they come (single-threaded: aioquic's event loop calls in)."""

    def __init__(self, *args, **kwargs):
        """Makes the HTTP/3 layer over the QUIC connection (as a client, aioquic's H3Connection opens its control stream
        with SETTINGS and MAX_PUSH_ID 8 at once).

        Args:
            *args: QuicConnectionProtocol's.
            **kwargs: QuicConnectionProtocol's.
        """
        super().__init__(*args, **kwargs)
        self.h3 = H3Connection(self._quic)
        # stream ID (a request's) or ("push", push ID) -> its headers, body so far, and whether it ended
        self.answers = {}
        # (push ID, the request stream it came on, its promised request's headers), in the order they came
        self.promises = []
        self.changed = asyncio.Event()
        self.ended = False

    def quic_event_received(self, event):
        """Takes one QUIC event: the connection's end, or what aioquic's HTTP/3 layer makes of it.

        Args:
            event: the QUIC event.
        """
        if isinstance(event, ConnectionTerminated):
            self.ended = True
            self.changed.set()
            return
        for e in self.h3.handle_event(event):
            if isinstance(e, PushPromiseReceived):
                self.promises.append((e.push_id, e.stream_id, e.headers))
            elif isinstance(e, (HeadersReceived, DataReceived)):
                key = ("push", e.push_id) if e.push_id is not None else e.stream_id
                answer = self.answers.setdefault(key, {"headers": [], "body": b"", "ended": False})
                if isinstance(e, HeadersReceived):
                    answer["headers"] = e.headers
                else:
                    answer["body"] += e.data
                answer["ended"] = answer["ended"] or e.stream_ended
            self.changed.set()

    async def until(self, key):
        """Waits until an answer ended, or the connection did.

        Args:
            key: the request's stream ID, or ("push", push ID).

        Returns:
            The answer (its headers, body and end), or None when the connection ended without it.
        """
        while not self.ended and not self.answers.get(key, {}).get("ended"):
            self.changed.clear()
            await self.changed.wait()
        return self.answers.get(key)

    async def get(self, authority, path):
        """Sends a GET whole (HEADERS and the FIN) on a new request stream.

        Args:
            authority: the :authority, as bytes.
            path: the :path, as bytes.

        Returns:
            The request's stream ID.
        """
        stream = self._quic.get_next_available_stream_id()
        self.h3.send_headers(stream, [(b":method", b"GET"), (b":scheme", b"https"), (b":authority", authority),
                                      (b":path", path)], end_stream=True)
        self.transmit()
        return stream


def field(headers, name):
    """One field's value of a header list, as text.

    Args:
        headers: the (name, value) pairs, as bytes.
        name: the field's name, as bytes.

    Returns:
        Its value, or "-" when the list has none.
    """
    return next((v.decode() for n, v in headers if n == name), "-")


async def run(host, port, ca):
    """Two GET /push on one connection, one after the other, printing each page, promise and pushed answer.

    Args:
        host: the server's address.
        port: its UDP port.
        ca: the CA file its certificate chains to.

    Returns:
        0 when both pages and every promised push ended; 1 when the connection ended first.
    """
    configuration = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name="localhost")
    configuration.load_verify_locations(ca)
    authority = f"localhost:{port}".encode()
    async with connect(host, port, configuration=configuration, create_protocol=Client) as client:
        for n in (1, 2):
            stream = await client.get(authority, b"/push")
            page = await client.until(stream)
            if page is None:
                return 1
            print(f"page {n}: {field(page['headers'], b':status')} {page['body'].decode().strip()}")
            for push_id, on, headers in client.promises:
                if on != stream:
                    continue
                print(f"promise {push_id} on page {n}: {field(headers, b':method')} {field(headers, b':scheme')} "
                      f"{field(headers, b':authority')} {field(headers, b':path')}")
                pushed = await client.until(("push", push_id))
                if pushed is None:
                    return 1
                print(f"push {push_id}: {field(pushed['headers'], b':status')} "
                      f"{field(pushed['headers'], b'content-type')} {pushed['body'].decode()}")
        return 0


def main():
    """Runs the exchange within 20 seconds and exits with its result (2 past them).

    Raises:
        SystemExit: always, with the exit status.
    """
    host, port, ca = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    try:
        status = asyncio.run(asyncio.wait_for(run(host, port, ca), 20))
    except asyncio.TimeoutError:
        print("timed out")
        status = 2
    sys.stdout.flush()
    sys.exit(status)


if __name__ == "__main__":
    main()
