# Server push

Push (RFC 9113 8.4, RFC 9114 4.6) lets a server answer a request the client did not send. Browsers removed it
- Chrome in version 106 for HTTP/2, and none ever took HTTP/3's - but the documents still define it, and
HttpAsm implements each protocol to the fullest: push serves the clients that still ask for it.

## One call for both versions

`httpasm_exchange_push(exchange, promised)` promises the client the answer to `promised` - a GET or HEAD
request, safe and cacheable and without content - and returns the promised exchange, which is answered like
any other or refused, which cancels the push.

- **The promised request is held to every rule a client's request is** under the exchange's version: no
  connection-specific field, `:path`'s octets, `:authority`'s form. Its authority and scheme default to the
  exchange's own request's.
- **In the handler,** the promise is made at once: HTTP/2 writes its PUSH_PROMISE then; HTTP/3 gathers the
  handler's promises and sends them before the exchange's HEADERS, as RFC 9114 4.6 asks. A promised exchange
  left unanswered and not deferred when the handler returns is cancelled.
- **From another thread,** after a defer, the promise is posted, and the worker makes it before any answer
  posted after it.
- **A promised exchange is owed an answer,** as a deferred one is: its connection waits for it, a stop too.

## When a push is refused

`httpasm_exchange_push` returns NULL - nothing promised - on HTTP/1.1 and hq-interop, which have no push; on a
promised exchange (only a client's request pushes); for an exchange already answered or whose stream is gone;
for a promised request the rules refuse; and whenever the client refuses:

| HTTP/2 | HTTP/3 |
|---|---|
| SETTINGS_ENABLE_PUSH 0 | no MAX_PUSH_ID yet, or past it |
| its SETTINGS_MAX_CONCURRENT_STREAMS reached (unanswered promises counted) | the unidirectional streams it allows taken |
| a promised request past its field section limit | the same |

Each connection holds at most 32 promised streams at once, beside the client's own (a client within its own
stream limit is never refused for a push's slot). A GOAWAY either way and a stopping server refuse too.

## Cancelling

- **HTTP/2:** `httpasm_exchange_refuse` on a promised exchange resets it with CANCEL.
- **HTTP/3:** a promise ends with CANCEL_PUSH on the control stream and its push stream reset with
  H3_REQUEST_CANCELLED - when refused, when the client cancels it (CANCEL_PUSH, STOP_SENDING on the push
  stream), when the client's GOAWAY names a push ID at or below it, and when the request stream it was made
  on ends before its answer was acknowledged whole, since its PUSH_PROMISE may never have arrived.

**Footgun:** push before answering the exchange. A client that reads the answer first may already have
asked for the resource (RFC 9113 8.4.1's SHOULD), and a push of what the client holds wastes the bandwidth it
was to save.

## Proven by

The registry's push rows of both RFCs, the push fuzz campaign of 2026-12-09, and aioquic's HTTP/3 client
taking HttpAsm's pushes (see [Interop](../../proof/interop.md)).
