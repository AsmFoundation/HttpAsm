"""h3serve.py - (M4 step 9d) an HTTP/3 server written apart from ours, for HttpAsm's HTTP/3 client to talk to: aioquic's
(tests/interop/run.sh's pin, 1.7.2) QUIC and HTTP/3 with QPACK, in a few handlers. run.sh's peer "aioquic_server"
drives httpasm-h3get (tests/interop/h3get.c: httpasm_client_connect_quic, _send, _send_many, _session) against it, and
its peer "up_h3" httpasm-upget (tests/interop/upget.c: the asynchronous upstream client).

The answers, by the request's :path (every answer carries content-length):
    /size/N     N octets of the pattern - octet i is (i x 31 + 7) mod 256, h3get.c's and h3ossl.c's, so the client
                checks every octet whatever the size;
    /echo       the request's body, as it came (a POST of the pattern comes back as the pattern);
    /early      "early=1" when this connection's TLS accepted the client's early data (0-RTT), else "early=0" - read when
                the request is answered, so a request that came in 0-RTT finds it set already (aioquic's server decides
                at the ClientHello);
    /handshake  how the request's connection began and how the request came, as aioquic saw it: "resumed=0|1 early=0|1
                in=0rtt|1rtt v=1|2" - whether TLS resumed a session, whether it accepted early data, whether this
                request was read before the handshake completed (only 0-RTT packets are readable then: RFC 9001 5.7),
                and QUIC's version in force. An independent word on what a client claims to have done;
    /status/N   status N with no body;
    /trailers   "with trailers" and then a trailer section (x-checksum: 1);
    anything    "hello " and the path.
A HEAD gets the GET's head with no body. Session tickets are kept (each used once) so a client's second connection
resumes, with early data allowed (aioquic's tickets carry max_early_data 0xffffffff).

The server prints "ready PORT" on standard output once it listens, then serves until it is killed.

Usage: python h3serve.py HOST PORT CERT-FILE KEY-FILE [1|2]
    the last: the one QUIC version it takes (both by default); a client that begins in the other gets a Version
    Negotiation packet.
"""
import asyncio
import sys

from aioquic.asyncio import serve
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import HandshakeCompleted, ProtocolNegotiated
from aioquic.quic.packet import QuicProtocolVersion


def pattern(n):
    """The pattern's first n octets.

    Args:
        n: the octets wanted.

    Returns:
        bytes: octet i is (i x 31 + 7) mod 256.
    """
    period = bytes((i * 31 + 7) & 0xFF for i in range(256))
    whole, rest = divmod(n, 256)
    return period * whole + period[:rest]


class TicketStore:
    """The server's session tickets by label - each popped when a client offers it, so a ticket resumes once (what
    aioquic's own example server does: its anti-replay)."""

    def __init__(self):
        """An empty store."""
        self.tickets = {}

    def add(self, ticket):
        """Keeps a ticket the server issued.

        Args:
            ticket: aioquic's SessionTicket.
        """
        self.tickets[ticket.ticket] = ticket

    def pop(self, label):
        """The ticket a client offered, forgotten.

        Args:
            label: the ticket's identity as the client sent it.

        Returns:
            The SessionTicket, or None when the server never issued it (or it was used).
        """
        return self.tickets.pop(label, None)


class Server(QuicConnectionProtocol):
    """One QUIC connection's HTTP/3 side: requests gathered from aioquic's HTTP/3 events and answered at their end
    (single-threaded: aioquic's event loop calls in)."""

    def __init__(self, *args, **kwargs):
        """No HTTP/3 layer until the protocol is negotiated (aioquic's own server example does the same).

        Args:
            *args: QuicConnectionProtocol's.
            **kwargs: QuicConnectionProtocol's.
        """
        super().__init__(*args, **kwargs)
        self.h3 = None
        self.complete = False       # the client's Finished came: 1-RTT packets are readable from here on
        # stream ID -> [headers as a dict, body so far, whether the handshake was complete when it began]
        self.requests = {}

    def quic_event_received(self, event):
        """Takes one QUIC event: makes the HTTP/3 layer once "h3" is chosen, then hands it every event.

        Args:
            event: the QUIC event.
        """
        if isinstance(event, ProtocolNegotiated) and event.alpn_protocol in H3_ALPN:
            self.h3 = H3Connection(self._quic)
        if isinstance(event, HandshakeCompleted):
            self.complete = True
        if self.h3 is None:
            return
        for e in self.h3.handle_event(event):
            if isinstance(e, HeadersReceived):
                if e.stream_id not in self.requests:
                    self.requests[e.stream_id] = [dict(e.headers), bytearray(), self.complete]
                if e.stream_ended:
                    self.answer(e.stream_id)
            elif isinstance(e, DataReceived) and e.stream_id in self.requests:
                self.requests[e.stream_id][1] += e.data
                if e.stream_ended:
                    self.answer(e.stream_id)

    def answer(self, stream_id):
        """Answers a request whose stream ended (see the module's list), and sends what is due.

        Args:
            stream_id: the request's stream.
        """
        headers, body, complete = self.requests.pop(stream_id)
        path = headers.get(b":path", b"/").decode("ascii", "replace")
        head = headers.get(b":method") == b"HEAD"
        status, data, trailers = 200, None, None
        if path.startswith("/size/"):
            data = pattern(int(path[6:]))
        elif path == "/echo":
            data = bytes(body)
        elif path == "/early":
            data = b"early=1" if self._quic.tls.early_data_accepted else b"early=0"
        elif path == "/handshake":
            tls = self._quic.tls
            data = "resumed={:d} early={:d} in={} v={}".format(
                tls.session_resumed, tls.early_data_accepted, "1rtt" if complete else "0rtt",
                2 if self._quic._version == QuicProtocolVersion.VERSION_2 else 1).encode()
        elif path.startswith("/status/"):
            status, data = int(path[8:]), b""
        elif path == "/trailers":
            data, trailers = b"with trailers", [(b"x-checksum", b"1")]
        else:
            data = b"hello " + path.encode()
        fields = [(b":status", str(status).encode()), (b"content-length", str(len(data)).encode())]
        bodyless = head or len(data) == 0
        self.h3.send_headers(stream_id, fields, end_stream=bodyless and trailers is None)
        if not bodyless:
            self.h3.send_data(stream_id, data, end_stream=trailers is None)
        if trailers is not None:
            self.h3.send_headers(stream_id, trailers, end_stream=True)
        self.transmit()


async def main(host, port, cert, key, version=None):
    """Serves until killed: "ready PORT" once listening.

    Args:
        host: the address to listen on.
        port: the UDP port.
        cert: the certificate chain's PEM file (the leaf names localhost).
        key: its key's PEM file.
        version: "1" or "2", the one QUIC version to take; None for both.
    """
    configuration = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN, max_datagram_frame_size=65536)
    if version is not None:
        configuration.supported_versions = [
            QuicProtocolVersion.VERSION_2 if version == "2" else QuicProtocolVersion.VERSION_1]
    configuration.load_cert_chain(cert, key)
    store = TicketStore()
    await serve(host, port, configuration=configuration, create_protocol=Server,
                session_ticket_fetcher=store.pop, session_ticket_handler=store.add)
    print(f"ready {port}", flush=True)
    await asyncio.Future()


if __name__ == "__main__":
    if len(sys.argv) not in (5, 6) or (len(sys.argv) == 6 and sys.argv[5] not in ("1", "2")):
        print("usage: python h3serve.py HOST PORT CERT-FILE KEY-FILE [1|2]", file=sys.stderr)
        sys.exit(2)
    asyncio.run(main(sys.argv[1], int(sys.argv[2]), *sys.argv[3:]))
