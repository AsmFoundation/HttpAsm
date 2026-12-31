# Alt-Svc

A client learns that a server speaks HTTP/3 from an Alt-Svc advertisement (RFC 7838, RFC 9114 3.1.1) on an
HTTPS answer, then opens QUIC for the origin's next requests.

## What the server sends

A server that serves HTTP/3 (a QUIC configuration offering `h3`) and speaks TLS on TCP advertises it on the
**first final answer of each HTTPS connection**, HTTP/1.1's and HTTP/2's:

```http
Alt-Svc: h3=":8443"; ma=86400
```

- **The port is the server's own**: its UDP side shares the TCP port, written out explicitly as RFC 9114
  3.1 asks.
- **`ma=86400`**: the client caches it for a day, RFC 7838's default, written out.
- **No advertisement** on cleartext answers (an `http` origin's: RFC 9114 3.1.2) or on HTTP/3's own.
- **An answer that carries its own Alt-Svc** goes with that one alone, in the advertisement's place: one
  list holding both would be invalid (RFC 7838 3).
- **`HTTPASM_SERVER_NO_ALT_SVC`** turns it off - for a server advertised otherwise (another port, behind a
  balancer), or one that wants no client to move.
- **`HTTPASM_TLS_NO_ALT_SVC`** (not released yet) turns it off for the clients of one TLS configuration: a name
  that the server's SNI callback leads to, and that is not served in HTTP/3. A client that believes the
  advertisement tries it, is refused, and has lost the time.

## Why once per connection

Measured on 2026-12-08: the advertisement on every answer cost each HTTPS answer 4-8% more server CPU -
HTTP/2's share of it HPACK's dynamic-table search. Once per connection it cost nothing an A/A control tells
apart. A client caches the advertisement for the origin, so the connection's later answers need not repeat
it.

**Footgun:** a connection that coalesces several origins advertises on its first answer only, so the other
origins learn of HTTP/3 on connections of their own.

## A field, not a frame

Over HTTP/2 the advertisement goes as a header field, not as RFC 7838 4's ALTSVC frame, which RFC 7838 3
says a server SHOULD use. Every client of RFC 7838 reads the field, and curl reads nothing else: its HTTP/2
code takes no ALTSVC frame. The interop tests check that curl's alt-svc cache holds the advertisement after
either version's answer.
