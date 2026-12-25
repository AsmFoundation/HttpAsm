# Fetching with the client

HttpAsm's client is one connection, driven by the calling thread: simple, blocking, bounded.

| Connect with | Speaks |
|---|---|
| `httpasm_client_connect(&address, timeout_ms, &error)` | HTTP/1.1 in the clear |
| `httpasm_client_connect_tls(&address, timeout_ms, &config, &options, &error)` | HTTP/1.1 over TLS 1.3, or 1.2 to a server that has no more |
| `httpasm_client_connect_quic(&address, timeout_ms, &config, server_name, session, length, &error)` | HTTP/3 over QUIC |

All three connect to an `httpasm_address`, the library's one address type - IPv4 or IPv6, and the port:

```c
httpasm_address address;
memset(&address, 0, sizeof address);
address.family = AF_INET6;                      /* or AF_INET: the four octets first, the rest unread */
address.port = 8443;                            /* host byte order */
inet_pton(AF_INET6, "2001:db8::7", address.address);
/* address.scope_id: the interface of a link-local address (fe80::/10), 0 otherwise */
```

Then the same calls for all three: `httpasm_client_send` (one request, its answer read whole), `httpasm_client_limit`,
`httpasm_client_session`, `httpasm_client_close`. Over HTTP/3, `httpasm_client_send_many` sends many requests at
once. [A client](../examples/client.md) and [an HTTP/3 client](../examples/http3.md) are whole programs.

## A request

```c
httpasm_request request;
memset(&request, 0, sizeof request);
request.method = (const uint8_t *)"GET";
request.method_length = 3;
request.target = (const uint8_t *)"/index.html";
request.target_length = 11;
request.authority = (const uint8_t *)"example.com";   /* Host; over HTTP/3, NULL uses the server name */
request.authority_length = 11;

httpasm_client_response response;
int result = httpasm_client_send(client, &request, body, body_length, &response);
```

The client adds the framing (Content-Length when there is a body). `response` holds the status, the fields, the body
decoded and the trailers apart - every pointer valid until the client's next call.

## Results

| Result | Means |
|---|---|
| 0 | the answer, whole |
| `-(HTTPASM_ERROR_RULE + rule)` | the request broke a rule (nothing sent), or the answer did (the connection closed) |
| `-ETIMEDOUT`, `-EMSGSIZE` | a bound ran out (below) |
| `-ENOTCONN` | there is no connection any more: the server closed it while it was idle, or an answer or a request before had ended it. Nothing was sent, so a new one may have the request, whatever its method |
| `-EPROTO` | octets came while idle that no request asked for: nothing was sent |
| `-ECONNRESET`, `-EPIPE` | the server ended the connection under the request, which it may have acted on: only a request that may be repeated goes again |
| `-ECANCELED` | another thread gave the call up (below) |
| TLS codes | `-(HTTPASM_ERROR_TLS_ALERT + alert)`, plus `HTTPASM_ERROR_TLS_PEER` when the server sent the alert |
| `-EAGAIN` (HTTP/3) | the server did not process the request (H3_REQUEST_REJECTED, or past a GOAWAY): safe to retry |
| `-(HTTPASM_ERROR_RULE + HTTPASM_ERROR_PEER_FIELD_LIMIT)` (HTTP/3) | the request's fields come to more than the server takes: nothing was sent |
| `-(HTTPASM_ERROR_STREAM_RESET + code)` (HTTP/3) | the server broke the request off by an error code of [RFC 9114, section 8.1](https://www.rfc-editor.org/rfc/rfc9114#section-8.1) |
| `-(HTTPASM_ERROR_CONNECTION_ENDED + code)` (HTTP/3) | it closed the connection by that code |
| `-(HTTPASM_ERROR_PROTOCOL + code)` (HTTP/3) | it broke a rule of HTTP/3's or QPACK's, and the connection was closed by that code; `-EPROTO` where the rule was QUIC's |

## What an answer asks for next

The client sends a request and reads its answer. What follows from it is the program's to decide, and each of these is a set of
functions that send nothing themselves:

| The answer | What helps |
|---|---|
| A redirect (3xx) | `httpasm_redirect_next`: where to, by which method, with which fields ([Redirects](../architecture/http/redirects.md)) |
| Cookies | `httpasm_cookies_*`: a store that any number of threads may ask ([Cookies](../architecture/http/cookies.md)) |
| A challenge (401, 407) | `httpasm_auth_choose`, `httpasm_basic_write`, `httpasm_digest_*` ([Authentication](../architecture/http/authentication.md)) |
| A compressed body | `httpasm_decoder_*`: gzip, deflate, br and zstd, undone as they come ([Content codings](../architecture/codecs/content-codings.md)) |

Many requests at once, HTTP/2, and the way through a proxy are the asynchronous client's:
[The upstream client](../architecture/engine/upstream.md).

## Bound it

`timeout_ms` bounds the connect and each wait, not their sum. **Without `httpasm_client_limit`, the server sets the
cost:** a server sending one octet per wait holds a send as long as it likes, and an answer grows as long as octets
come. A client talking to a server it does not trust sets both bounds:

```c
httpasm_client_limit(client, 16 << 20, 10000);   /* 16 MiB of answer, 10 s per request, at most */
```

## Who the server is

With a trust store in the TLS configuration (`config.trust`) and a server name, the client validates the server's
chain and holds it to the name before the connect returns. **Without a store, the engine proves only that the
server holds its certificate's key, not who it is:** check `httpasm_tls13_peer_certificates` on
`httpasm_client_tls(client)` - pin the leaf, or validate the chain - before sending anything the wrong server must
not see. See [Validating certificates](certificates.md).

## Sessions and 0-RTT

`httpasm_client_session` saves the session a server's ticket gave; giving it to the next connect resumes. Over HTTP/3
a session that allows early data sends the next call's safe requests (GET, HEAD, OPTIONS, TRACE) in 0-RTT, before
anything of the server's arrives. **Footgun:** with 0-RTT, the handshake's failures fail that call, not the connect.
The HTTPS client does not send 0-RTT.

## Threads

One thread at a time per client. Many requests at once over HTTP/1.1 means many clients.

## Give a call up

A call waits as long as its bounds allow. `httpasm_client_cancel`, from any other thread, ends it now: it answers
`-ECANCELED`, and so does every later call on that client. Make the client before it connects, so that there is
one to cancel while it does:

```c
httpasm_client *client = httpasm_client_create();
/* ... another thread now knows the client, and may call httpasm_client_cancel(client) ... */
int result = httpasm_client_open(client, &address, 3000, NULL, NULL);   /* or &config, &options: over TLS */
if (result == 0)
    result = httpasm_client_send(client, &request, NULL, 0, &response);
/* ... the other thread must not cancel any more ... */
httpasm_client_close(client);
```

- **Footgun: never cancel a client that is being closed.** `httpasm_client_close` frees it. Take the other thread's
  right to cancel away first, then close.
- **A request that had left may be carried out.** The server learns only that the connection closed.
- **An HTTP/3 client cannot be cancelled** (`-EOPNOTSUPP`): bound its calls with `httpasm_client_limit`.
