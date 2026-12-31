# HTTPS

A server speaks TLS on every connection when its options carry a TLS configuration. [An HTTPS server](../examples/https.md)
is a whole program.

## The configuration

```c
static httpasm_private_key key;                         /* prepared once, kept, wiped at the end */
httpasm_private_key_load(&key, key_pem, key_length);    /* PEM or DER; PKCS #8, PKCS #1 or SEC1 */

static httpasm_tls13_server_config config;
config.key = &key;
config.random = httpasm_tls_random;                     /* the kernel's getrandom */
config.time = httpasm_tls_time;                         /* the wall clock: tickets, validation */
config.alpn = (const uint8_t *)"\x02h2\x08http/1.1";    /* the protocols, in our order */
config.alpn_length = 12;

/* The chain's DER, the leaf first (httpasm_pem_certificates decodes a PEM file); init builds the
 * Certificate message into a buffer of ours: measure (-3 gives the size), then make. */
int made = httpasm_tls13_server_config_init(&config, chain, lengths, count, NULL, 0);
```

`init` checks the configuration whole - the leaf's key must be the configuration's key - and writes back what each
connection needs. **The configuration is read-only while the server runs,** read by every worker at once; to change
anything, initialize a new one.

## Protocols

ALPN chooses: `h2` speaks HTTP/2, `http/1.1` or none speaks HTTP/1.1; HTTP/2 over TLS needs ALPN. Leave `http/1.1`
out of the list, and nobody is served over HTTP/1.1. The server speaks TLS 1.3, and TLS 1.2 to a client that offers no more -
`HTTPASM_TLS_TLS13_ONLY` keeps it to 1.3.

## The features, and how to turn each on

| Feature | Set |
|---|---|
| Groups and suites in the server's order | `groups`, `suites` (0: the library's order: X25519MLKEM768 first) |
| Many names, one server | `sni`: a callback that picks another configuration by the server name, or refuses the name. The versions of TLS go with it, too (not released yet: 0.1.0-prerelease1 goes by the first configuration's) |
| Tickets (resumption) | `ticket_keys` (two keys at a time, rotated with `httpasm_tls13_ticket_keys_add`) or a store of your own |
| 0-RTT | `max_early_data`, and a replay filter (`replay`, one per process): requests in it carry `HTTPASM_REQUEST_EARLY_DATA` - answer 425 unless acting twice is harmless |
| Client certificates | `HTTPASM_TLS_CLIENT_AUTH_REQUEST`, `_REQUIRE`, or `_POST` (asked only after the handshake) |
| Validating them | `trust` (a trust store), with `crls`, `ct_logs`: see [Validating certificates](certificates.md) |
| Judging them yourself | `tls_judge`, in the server's options ([below](#judging-clients-certificates); not in 0.1.0-prerelease1) |
| OCSP stapling | `ocsp`: one response per certificate, refreshed with a new configuration before they expire |
| Certificate compression | `compression`: zlib, Brotli and Zstandard, precompressed at init |
| ECH | `ech_keys` and `ech_retry` |
| A delegated credential | `dc`, `dc_key` |
| The key log | `keylog` - never in production; a NoKeyLog build refuses it |

See [TLS](../architecture/tls/index.md) for how each works, and the [Reference](../reference/tls-engine.md) for
every field.

## Judging clients' certificates

A configuration that asks for certificates and has no trust store proves that a client holds its certificate's key, and nothing more. What the certificate is worth you say yourself: the server asks `tls_judge` once for each connection whose client shows one, before
anything of its requests is acted on (not in 0.1.0-prerelease1). What takes time belongs on a thread of your own:

```c
/* options.tls_judge: on the worker, whose other connections wait for it to return. */
static int judge(void *context, httpasm_tls_question *question, const httpasm_tls13_connection *tls,
                 const httpasm_tls13_server_config *config)
{
    (void)config;
    return hand_over(context, question, tls) ? HTTPASM_TLS_LATER : HTTPASM_TLS_ALERT_INTERNAL_ERROR;
}
```

On that thread:

```c
const uint8_t *list;
size_t length;
httpasm_tls13_peer_certificates(tls, &list, &length);           /* what the client sent, its own first */
struct client *client = client_by_certificates(list, length);   /* NULL: nobody we know */
httpasm_tls_answer(question, client != NULL ? 0 : HTTPASM_TLS_ALERT_UNKNOWN_CA, HTTPASM_TLS_FORGET, client);
```

| You say | The client |
|---|---|
| 0 | goes on |
| an alert, 1 to 255 | is refused, and reads it |
| `HTTPASM_TLS_LATER` | waits until `httpasm_tls_answer` says one of the two, from any thread; the worker serves the others meanwhile |

- **What you know of the client** goes along as the answer's `state`. Each of its requests finds it, and you get it back in any case, also where the client was refused or did not wait
  ([Keeping something with a connection](server.md#keeping-something-with-a-connection)).
- **`HTTPASM_TLS_FORGET`** says that you have read what you need. Over TLS 1.3 the connection then gives the memory of its handshake back, 68 KiB with the usual limits and some 260 over QUIC, which it holds for the certificates otherwise as long as it is open.
- **A client that you judged gets no ticket,** and is judged with each connection: whoever comes back with a ticket shows no certificate. `HTTPASM_TLS_TICKETS` in the answer gives it some. It is let in with those until they end, whatever became of its certificate meanwhile,
  and over HTTP/3 as over TCP where the two configurations share their ticket keys.
- **The handshake's time runs on** while you judge: past `idle_timeout_ms` the client is gone, and so it is when the server stops.
- **Who shows no certificate** is no question: `HTTPASM_TLS_CLIENT_AUTH_REQUIRE` refuses such a client by itself, and with `_REQUEST` its requests come.
- **Over HTTP/3 as well,** where the TLS configuration of the QUIC side asks for certificates. Requests that come before your word wait for it, and who is refused gets the alert as the connection's end. What bounds your time there is `params.max_idle_timeout`. A client of
  hq-interop cannot wait: it is served where you say so at once, and its connection closes where you say `HTTPASM_TLS_LATER`.

**Footgun:** every question has to be answered before `httpasm_server_destroy`, that of a client which is long gone as well. An answer behind it writes to freed memory.

## Reading the connection

In a handler, `httpasm_exchange_tls(exchange)` gives the connection's TLS state (NULL on cleartext), for
`httpasm_tls13_peer_certificates` (the client's chain), `httpasm_tls13_alpn`, `httpasm_tls13_version`,
`httpasm_tls13_resumed` and the rest.

## Footguns

- **The callbacks run on every worker at once:** a random source, a clock, an SNI or ticket callback of your own
  must be thread-safe.
- **A stapled OCSP response expires;** a stale one makes clients end the handshake. Refresh before nextUpdate.
- **Rotate ticket keys no more often than the ticket lifetime,** and give every key fresh random octets.
- **Without a trust store, client authentication proves only that the client holds its leaf's key.** Judge the
  chain ([above](#judging-clients-certificates)), or give the configuration a store.
