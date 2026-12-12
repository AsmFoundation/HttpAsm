"""A small HTTP/1.1 keep-alive upstream for smoke-testing HttpAsm's asynchronous upstream client (phase G).

Why its answers name the client's port: a forwarded request that arrives on a kept-alive connection shows the same
port as the request before it, so reuse is visible from the outside.

Paths:
  /chunked     a chunked body in three chunks, with a trailer (X-Sum: 3)
  /big/<n>     an n-octet body ("x" repeated), Content-Length
  /close       a body delimited by the close (HTTP/1.0-style: no length, Connection: close)
  /status/<s>  that status, empty body
  anything     "path=<path> port=<client port> method=<method> length=<request body length>"

Usage: python3 upstream_server.py <port>     Runs until killed.
"""
import socketserver
import sys
from http.server import BaseHTTPRequestHandler


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        """Silences the per-request log line (the smoke test reads only answers)."""

    def _body(self):
        """Reads the request body by its Content-Length (the client always frames it so). Returns: bytes."""
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def _answer(self, status, body, extra=()):
        """Sends a Content-Length answer with any extra (name, value) fields."""
        self.send_response(status)
        for name, value in extra:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def handle_any(self):
        """Routes every method alike."""
        body = self._body()
        if self.path == "/chunked":
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Trailer", "X-Sum")
            self.end_headers()
            for part in (b"one-", b"two-", b"three"):
                self.wfile.write(b"%x\r\n%s\r\n" % (len(part), part))
            self.wfile.write(b"0\r\nX-Sum: 3\r\n\r\n")
            return
        if self.path.startswith("/big/"):
            self._answer(200, b"x" * int(self.path[5:]))
            return
        if self.path == "/close":
            self.send_response(200)
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b"until the close")
            self.close_connection = True
            return
        if self.path.startswith("/status/"):
            self._answer(int(self.path[8:]), b"")
            return
        text = "path=%s port=%d method=%s length=%d xfh=%s" % (
            self.path, self.client_address[1], self.command, len(body), self.headers.get("X-Forwarded-Host"))
        self._answer(200, text.encode(), [("X-Upstream", "python")])

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_PATCH = handle_any


class Server(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
