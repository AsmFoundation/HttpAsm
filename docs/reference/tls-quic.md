# TLS: QUIC's mode

TLS 1.3's QUIC mode (M4 step 3; RFC 9001 4, 8): the engine's handshake for a QUIC transport. QUIC carries the handshake messages in CRYPTO frames, one byte stream per encryption level, and protects packets itself: no records, no record protection. A QUIC connection (httpasm\_tls13\_quic\_\*\_init, on a configuration with HTTPASM\_TLS\_QUIC) takes the peer's handshake bytes level by level (httpasm\_tls13\_quic\_receive), hands ours over level by level (\_output, \_output\_done) and the secrets each level opens (\_secret), carries the transport parameters both ways (the inits' params, \_params), and leaves out what QUIC removes: no change\_cipher\_spec, an empty legacy\_session\_id, no EndOfEarlyData, no KeyUpdate, no post-handshake authentication, no alerts (a failure's event names the QUIC error to close with). Everything else - suites, groups, certificates, resumption, 0-RTT, ECH, validation - is the engine's as on TCP. The record calls (httpasm\_tls13\_receive, \_send, \_send\_to, \_close, \_key\_update, \_request\_certificate) refuse a QUIC connection, and the QUIC calls a record one.

**In this section:** [`httpasm_tls13_quic_server_init`](#httpasm_tls13_quic_server_init) · [`httpasm_tls13_quic_client_init`](#httpasm_tls13_quic_client_init) · [`httpasm_tls13_quic_receive`](#httpasm_tls13_quic_receive) · [`httpasm_tls13_quic_output`](#httpasm_tls13_quic_output) · [`httpasm_tls13_quic_output_done`](#httpasm_tls13_quic_output_done) · [`httpasm_tls13_quic_secret`](#httpasm_tls13_quic_secret) · [`httpasm_tls13_quic_discard`](#httpasm_tls13_quic_discard) · [`httpasm_tls13_quic_params`](#httpasm_tls13_quic_params) · [`httpasm_tls13_quic_version`](#httpasm_tls13_quic_version)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
#define HTTPASM_QUIC_INITIAL          0     /* encryption levels (RFC 9001 4.1.3): Initial (the
                                             * hellos; its keys are QUIC's own, from the first DCID) */
#define HTTPASM_QUIC_EARLY            1     /* 0-RTT: a secret alone, no CRYPTO data */
#define HTTPASM_QUIC_HANDSHAKE        2
#define HTTPASM_QUIC_APPLICATION      3     /* 1-RTT (tickets after the handshake) */
#define HTTPASM_QUIC_PROTOCOL_VIOLATION 0x0a  /* a failed QUIC connection's event.alert: this */
#define HTTPASM_QUIC_TRANSPORT_PARAMETER_ERROR 0x08  /* or this (the peer's parameters past our
                                             * room), or CRYPTO_ERROR + the TLS alert: */
#define HTTPASM_QUIC_CRYPTO_ERROR     0x100 /* 0x0100-0x01ff (RFC 9001 4.8) */
#define HTTPASM_TLS_QUIC_PARAMS_MAX   2048  /* transport parameters, octets at most: ours (the
                                             * inits refuse more) and the peer's (more:
                                             * TRANSPORT_PARAMETER_ERROR) */
```

<a id="httpasm_tls13_quic_server_init"></a>

### `httpasm_tls13_quic_server_init`

```c
/* Starts a QUIC server connection as httpasm_tls13_server_init starts a record one, on a
 * configuration with HTTPASM_TLS_QUIC. params[0..params_length): our transport parameters (RFC
 * 9000 18, encoded by the caller), sent in EncryptedExtensions - kept by pointer: they must stay
 * until the handshake's flight is built (the ClientHello's receive, or after a HelloRetryRequest
 * the second hello's). context[0..context_length): the early-data context - what this server's
 * 0-RTT relies on (its transport parameters' limits, RFC 9000 7.4.1; its application's settings)
 * in any encoding kept stable - whose hash every ticket it issues carries: 0-RTT is accepted only
 * with a ticket of the same context (RFC 9001 4.6.2). Returns 0, or -1 (nothing written): another
 * configuration, more than HTTPASM_TLS_QUIC_PARAMS_MAX octets of parameters, a length without its
 * pointer, or what httpasm_tls13_server_init refuses. */
int httpasm_tls13_quic_server_init(httpasm_tls13_connection *c,
                                   const httpasm_tls13_server_config *config, uint8_t *memory,
                                   size_t length, const uint8_t *params, size_t params_length,
                                   const uint8_t *context, size_t context_length);
```

<a id="httpasm_tls13_quic_client_init"></a>

### `httpasm_tls13_quic_client_init`

```c
/* Starts a QUIC client connection as httpasm_tls13_client_init starts a record one (the same
 * options and answers), on a configuration with HTTPASM_TLS_QUIC, its ClientHello queued at the
 * Initial level (httpasm_tls13_quic_output): TLS 1.3 alone, no legacy_session_id (so none drawn:
 * the client random, then the shares'), no record_size_limit, our transport parameters
 * params[0..params_length) - kept by pointer until the ServerHello (a second hello repeats them).
 * With 0-RTT offered, its secret is there at once (httpasm_tls13_quic_secret: EARLY, write, the
 * session's suite) and no change_cipher_spec goes. Returns as httpasm_tls13_client_init does;
 * -1 also for another configuration, more than HTTPASM_TLS_QUIC_PARAMS_MAX octets, or a length
 * without its pointer. */
int httpasm_tls13_quic_client_init(httpasm_tls13_connection *c,
                                   const httpasm_tls13_client_config *config, uint8_t *memory,
                                   size_t length, const httpasm_tls13_client_options *options,
                                   const uint8_t *params, size_t params_length);
```

<a id="httpasm_tls13_quic_receive"></a>

### `httpasm_tls13_quic_receive`

```c
/* The peer's CRYPTO data at `level`, the next data[0..length) of that level's stream in order
 * (QUIC reassembles its frames and holds data of a level TLS does not read yet). The level must
 * be the one TLS reads now - Initial until the hello that answers ours, Handshake until the
 * peer's Finished, 1-RTT after - or the connection fails PROTOCOL_VIOLATION (RFC 9001 4.1.3); so
 * it does when octets follow, in the same call, the message that moved the level on. data is the
 * caller's and may be written (messages are read in place). Returns length with *event as
 * httpasm_tls13_receive's (NONE, CONNECTED with its flags, TICKET), or -1: failed, event.kind
 * FAILED and event.alert the QUIC transport error to close with (CRYPTO_ERROR + the alert,
 * PROTOCOL_VIOLATION, TRANSPORT_PARAMETER_ERROR) - no alert is ever queued (4.8), and what was
 * queued before the failure is dropped (QUIC closes the connection: CONNECTION_CLOSE alone goes),
 * every secret forgotten. length 0 takes nothing. After each call take what is queued (_output)
 * and the secrets that came (_secret). Footgun: httpasm_tls13_output is the record connection's -
 * on a QUIC one it answers the chunks' raw octets, headers and all: take them through _output. */
int64_t httpasm_tls13_quic_receive(httpasm_tls13_connection *c, int level, uint8_t *data,
                                   size_t length, httpasm_tls13_event *event);
```

<a id="httpasm_tls13_quic_output"></a>

### `httpasm_tls13_quic_output`

```c
/* Our next handshake octets: the first queued chunk's, *level its level and *out its octets, and
 * their count; 0 when nothing is queued or on a record connection (*level -1, *out NULL). They
 * stay until _output_done; chunks come in the order made, the level never going down within a
 * flight. Copy them into that level's CRYPTO stream: QUIC keeps them until acknowledged.
 * level and out must not be NULL. */
size_t httpasm_tls13_quic_output(const httpasm_tls13_connection *c, int *level, const uint8_t **out);
```

<a id="httpasm_tls13_quic_output_done"></a>

### `httpasm_tls13_quic_output_done`

```c
/* Takes n octets off the first queued chunk (n past its count: the chunk whole, no more). */
void httpasm_tls13_quic_output_done(httpasm_tls13_connection *c, size_t n);
```

<a id="httpasm_tls13_quic_secret"></a>

### `httpasm_tls13_quic_secret`

```c
/* A level's secret (RFC 9001 4.1.4), `write` 0 for the peer's direction, 1 for ours: when the
 * handshake made it, secret[0..48) gets it (its octets: 32 under SHA-256 suites, 48 under
 * SHA-384) and *suite (may be NULL) the cipher suite - what httpasm_quic_key_init takes. Returns
 * the octets, 0 when not there (not yet made, discarded, or the connection failed), -1 for a
 * level outside EARLY..APPLICATION, a direction other than 0 and 1, or a record connection. The
 * Initial level's secrets are QUIC's (httpasm_quic_initial_secrets). Footgun: QUIC's key updates
 * derive from the 1-RTT secrets (httpasm_quic_key_update): take them before discarding them, and
 * keep them as secret as keys. */
int httpasm_tls13_quic_secret(const httpasm_tls13_connection *c, int level, int write,
                              uint8_t secret[48], uint32_t *suite);
```

<a id="httpasm_tls13_quic_discard"></a>

### `httpasm_tls13_quic_discard`

```c
/* Forgets a level's secrets, both directions (RFC 9001 4.9: when QUIC discards that level's
 * keys); the handshake goes on with its own copies. Nothing for another level or connection. */
void httpasm_tls13_quic_discard(httpasm_tls13_connection *c, int level);
```

<a id="httpasm_tls13_quic_params"></a>

### `httpasm_tls13_quic_params`

```c
/* The peer's transport parameters as its ClientHello or EncryptedExtensions carried them
 * (copied): *params and *length (either may be NULL), valid until the wipe. Returns 0, or -1
 * before they came or on a record connection. Validating them (RFC 9000 7.3, 18.2) is QUIC's; a
 * client takes a server's as authenticated once the handshake completes (RFC 9001 4.1.3). */
int httpasm_tls13_quic_params(const httpasm_tls13_connection *c, const uint8_t **params,
                              size_t *length);
```

<a id="httpasm_tls13_quic_version"></a>

### `httpasm_tls13_quic_version`

```c
/* The QUIC version the connection runs (RFC 9369 5): a server's tickets carry it, and a QUIC
 * ticket resumes only under the version that issued it - a server MUST NOT accept one from
 * another version (RFC 9369 5). Set it before the ClientHello is taken, after a compatible
 * negotiation's switch; unset it is 0, and tickets issued under 0 resume under 0 alone. A
 * client's is kept and used for nothing (a client checks a session's version itself). Returns 0,
 * or -1 for a record connection. */
int httpasm_tls13_quic_version(httpasm_tls13_connection *c, uint32_t version);
```
