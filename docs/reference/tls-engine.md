# The TLS engine

The TLS 1.3 engine (RFC 9846): a server's and a client's handshake and records, sans-I/O. Bytes in (httpasm\_tls13\_receive, one record a call, opened in place), bytes out (the connection's output span, drained by the caller: httpasm\_tls13\_output and \_output\_done). Memory, randomness and time are the caller's: a configuration shared by connections, each connection's state and spans in memory the caller gives, randomness through a callback. A client connection starts with httpasm\_tls13\_client\_init, a server's with httpasm\_tls13\_server\_init; every other call takes either.

**In this section:** [`httpasm_tls_ech_key`](#httpasm_tls_ech_key) · [`httpasm_tls_ech_config_params`](#httpasm_tls_ech_config_params) · [`httpasm_tls_ech_config_make`](#httpasm_tls_ech_config_make) · [`httpasm_tls_random_fn`](#httpasm_tls_random_fn) · [`httpasm_tls_random`](#httpasm_tls_random) · [`httpasm_tls_time_fn`](#httpasm_tls_time_fn) · [`httpasm_tls_time`](#httpasm_tls_time) · [`httpasm_tls13_ticket_keys`](#httpasm_tls13_ticket_keys) · [`httpasm_tls13_ticket_keys_add`](#httpasm_tls13_ticket_keys_add) · [`httpasm_tls13_ticket_state`](#httpasm_tls13_ticket_state) · [`httpasm_tls_ticket_store_fn`](#httpasm_tls_ticket_store_fn) · [`httpasm_tls_ticket_take_fn`](#httpasm_tls_ticket_take_fn) · [`httpasm_tls13_replay`](#httpasm_tls13_replay) · [`httpasm_tls13_replay_init`](#httpasm_tls13_replay_init) · [`httpasm_tls13_replay_check`](#httpasm_tls13_replay_check) · [`httpasm_tls13_binder`](#httpasm_tls13_binder) · [`httpasm_tls_sni_fn`](#httpasm_tls_sni_fn) · [`httpasm_tls_keylog_fn`](#httpasm_tls_keylog_fn) · [`httpasm_tls_delegation`](#httpasm_tls_delegation) · [`httpasm_tls_delegated_credential_make`](#httpasm_tls_delegated_credential_make) · [`httpasm_tls13_server_config`](#httpasm_tls13_server_config) · [`httpasm_tls13_client_config`](#httpasm_tls13_client_config) · [`httpasm_tls13_client_options`](#httpasm_tls13_client_options) · [`httpasm_tls13_event`](#httpasm_tls13_event) · [`httpasm_tls13_connection`](#httpasm_tls13_connection) · [`httpasm_tls13_server_config_init`](#httpasm_tls13_server_config_init) · [`httpasm_tls13_server_init`](#httpasm_tls13_server_init) · [`httpasm_tls13_client_config_init`](#httpasm_tls13_client_config_init) · [`httpasm_tls13_client_init`](#httpasm_tls13_client_init) · [`httpasm_tls13_receive`](#httpasm_tls13_receive) · [`httpasm_tls13_output`](#httpasm_tls13_output) · [`httpasm_tls13_output_done`](#httpasm_tls13_output_done) · [`httpasm_tls13_send`](#httpasm_tls13_send) · [`httpasm_tls13_send_to`](#httpasm_tls13_send_to) · [`httpasm_tls13_close`](#httpasm_tls13_close) · [`httpasm_tls13_abort`](#httpasm_tls13_abort) · [`httpasm_tls13_hold_tickets`](#httpasm_tls13_hold_tickets) · [`httpasm_tls13_give_tickets`](#httpasm_tls13_give_tickets) · [`httpasm_tls13_key_update`](#httpasm_tls13_key_update) · [`httpasm_tls13_request_certificate`](#httpasm_tls13_request_certificate) · [`httpasm_tls13_negotiated`](#httpasm_tls13_negotiated) · [`httpasm_tls13_version`](#httpasm_tls13_version) · [`httpasm_tls13_peer_certificates`](#httpasm_tls13_peer_certificates) · [`httpasm_tls_server_end_point`](#httpasm_tls_server_end_point)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
#define HTTPASM_TLS_GROUP_SECP256R1          0x0017  /* NamedGroup (RFC 9846 4.3.7) */
#define HTTPASM_TLS_GROUP_SECP384R1          0x0018
#define HTTPASM_TLS_GROUP_SECP521R1          0x0019
#define HTTPASM_TLS_GROUP_X25519             0x001D
#define HTTPASM_TLS_GROUP_X448               0x001E
#define HTTPASM_TLS_GROUP_FFDHE2048          0x0100  /* RFC 7919 */
#define HTTPASM_TLS_GROUP_FFDHE3072          0x0101
#define HTTPASM_TLS_GROUP_FFDHE4096          0x0102
#define HTTPASM_TLS_GROUP_FFDHE6144          0x0103
#define HTTPASM_TLS_GROUP_FFDHE8192          0x0104
#define HTTPASM_TLS_GROUP_SECP256R1MLKEM768  0x11EB  /* RFC 10024 */
#define HTTPASM_TLS_GROUP_X25519MLKEM768     0x11EC
#define HTTPASM_TLS_GROUP_SECP384R1MLKEM1024 0x11ED
#define HTTPASM_TLS_GROUPS_MAX               16      /* a configuration's list at most */
```

```c
#define HTTPASM_TLS_SCHEME_ECDSA_SECP256R1_SHA256 0x0403  /* SignatureScheme (RFC 9846 4.3.3) */
#define HTTPASM_TLS_SCHEME_ECDSA_SECP384R1_SHA384 0x0503
#define HTTPASM_TLS_SCHEME_ECDSA_SECP521R1_SHA512 0x0603
#define HTTPASM_TLS_SCHEME_RSA_PSS_RSAE_SHA256    0x0804
#define HTTPASM_TLS_SCHEME_RSA_PSS_RSAE_SHA384    0x0805
#define HTTPASM_TLS_SCHEME_RSA_PSS_RSAE_SHA512    0x0806
#define HTTPASM_TLS_SCHEME_ED25519                0x0807
#define HTTPASM_TLS_SCHEME_ED448                  0x0808
#define HTTPASM_TLS_SCHEME_RSA_PSS_PSS_SHA256     0x0809
#define HTTPASM_TLS_SCHEME_RSA_PSS_PSS_SHA384     0x080A
#define HTTPASM_TLS_SCHEME_RSA_PSS_PSS_SHA512     0x080B
#define HTTPASM_TLS_SCHEME_RSA_PKCS1_SHA256_LEGACY 0x0420  /* RFC 9963: a client's CertificateVerify
                                                           * only, from a server that offers them
                                                           * (HTTPASM_TLS_LEGACY_PKCS1) */
#define HTTPASM_TLS_SCHEME_RSA_PKCS1_SHA384_LEGACY 0x0520
#define HTTPASM_TLS_SCHEME_RSA_PKCS1_SHA512_LEGACY 0x0620
```

```c
/* The bits of httpasm_tls13_server_config.schemes: the schemes the server's key can make. */
#define HTTPASM_TLS_SCHEME_BIT_RSA_PSS_RSAE_SHA256    0
#define HTTPASM_TLS_SCHEME_BIT_RSA_PSS_RSAE_SHA384    1
#define HTTPASM_TLS_SCHEME_BIT_RSA_PSS_RSAE_SHA512    2
#define HTTPASM_TLS_SCHEME_BIT_RSA_PSS_PSS_SHA256     3
#define HTTPASM_TLS_SCHEME_BIT_RSA_PSS_PSS_SHA384     4
#define HTTPASM_TLS_SCHEME_BIT_RSA_PSS_PSS_SHA512     5
#define HTTPASM_TLS_SCHEME_BIT_ECDSA_SECP256R1_SHA256 6
#define HTTPASM_TLS_SCHEME_BIT_ECDSA_SECP384R1_SHA384 7
#define HTTPASM_TLS_SCHEME_BIT_ECDSA_SECP521R1_SHA512 8
#define HTTPASM_TLS_SCHEME_BIT_ED25519                9
#define HTTPASM_TLS_SCHEME_BIT_ED448                  10
```

```c
/* Client authentication (RFC 9846 4.4.2, 4.5): the server's flight carries a CertificateRequest
 * (signature_algorithms: ecdsa_secp256r1_sha256, ed25519, ecdsa_secp384r1_sha384, ed448,
 * ecdsa_secp521r1_sha512, rsa_pss_rsae_*, rsa_pss_pss_*), and the client's CertificateVerify is
 * verified against its leaf's key; httpasm_tls13_peer_certificates hands the chain over. With a
 * trust store in the configuration (6f) the engine also validates the chain (issuers, dates,
 * constraints, the clientAuth purpose: "The engines' validation") - and its revocation, by the
 * configuration's CRLs (M3 step 7a) and the response the client staples when the requests ask for
 * one (HTTPASM_TLS_STATUS_REQUEST, 7c); without one, proving the client holds the leaf's key is
 * all the engine does, and whether the chain is to be trusted is the caller's to judge, its
 * revocation included. Any of the three flags
 * (_REQUEST, _REQUIRE, _POST) makes config->memory larger by max_message (the chain's span),
 * which httpasm_tls13_request_certificate needs too. */
#define HTTPASM_TLS_CLIENT_AUTH_REQUEST 1   /* config flags: ask for a client certificate (an
                                             * empty answer is taken: no client authentication) */
#define HTTPASM_TLS_CLIENT_AUTH_REQUIRE 2   /* and end the handshake without one
                                             * (certificate_required); implies REQUEST */
#define HTTPASM_TLS_CLIENT_AUTH_POST    512 /* config flags: the chain's span kept and nothing
                                             * asked in the handshake - a certificate is asked
                                             * for only after it, by
                                             * httpasm_tls13_request_certificate, of a client that
                                             * offered post_handshake_auth (RFC 9846 4.7.2 alone:
                                             * what a server that authenticates some resources
                                             * only wants; M2 step 6d). With _REQUEST or _REQUIRE
                                             * the handshake asks as they say */
#define HTTPASM_TLS_SERVER_GROUP_ORDER  4   /* the server's first group the client supports, even
                                             * at the cost of a HelloRetryRequest (default: its
                                             * first group the client sent a share for) */
#define HTTPASM_TLS_LEGACY_PKCS1        32  /* (RFC 9963) every CertificateRequest also lists
                                             * rsa_pkcs1_sha256/384/512_legacy, after the 11, and a
                                             * client's CertificateVerify may use them (verified as
                                             * RSASSA-PKCS1-v1_5, the DigestInfo's NULL and DER
                                             * whole): for clients whose RSA keys sign nothing else
                                             * (smart cards, TPMs). Off by default, as 9963 3
                                             * advises; a client never offers or takes them */
#define HTTPASM_TLS_DELEGATED_CREDENTIALS 64 /* (RFC 9345 4.1.2) every CertificateRequest carries
                                             * delegated_credential, and a client's delegated
                                             * credential is taken - validated against the clock,
                                             * which this flag requires (time) - its key then
                                             * verifying the client's CertificateVerify */
#define HTTPASM_TLS_CLIENT_POST_AUTH    8   /* client config flags: offer post_handshake_auth
                                             * (RFC 9846 4.3.6); a server's later
                                             * CertificateRequest is then answered with the
                                             * configured certificate, or declined without one -
                                             * (M5's client, C3d) but on a connection whose ALPN
                                             * chose "h2", refused with unexpected_message as
                                             * when not offered (RFC 9113 9.2.3: a connection
                                             * error), the connection failed */
#define HTTPASM_TLS_CLIENT_TICKET_REQUEST 16 /* client config flags: send ticket_request (RFC
                                             * 9149) with tickets_new and tickets_resumed: the
                                             * tickets we want after a full and a resumed
                                             * handshake (0, 0: none) */
#define HTTPASM_TLS_CLIENT_DELEGATED_CREDENTIALS 128 /* client config flags: (RFC 9345 4.1.1) the
                                             * ClientHello offers delegated_credential, and a
                                             * server's delegated credential is taken - validated
                                             * against the clock, which this flag requires (time)
                                             * - its key then verifying the server's
                                             * CertificateVerify; httpasm_tls13_peer_delegated
                                             * reports it */
#define HTTPASM_TLS_CLIENT_ECH          256 /* client config flags: (RFC 9849; 4f5) connections may
                                             * offer Encrypted Client Hello (their options'
                                             * ech_configs) or GREASE it: memory counts the ECH
                                             * span (1,936 octets and three max_message areas:
                                             * the inner hello, its encoding, the first outer
                                             * extension) and output_min the outer ClientHello
                                             * (twice the inner and 1,024 octets at most, in
                                             * records of 2^14: an outer hello may take two);
                                             * init refuses a max_message under the largest
                                             * inner hello and 1,024 */
#define HTTPASM_TLS_CLIENT_EXACT_CLOCK 1024 /* client config flags: the clock reads exact
                                             * milliseconds (a simulated clock, held between
                                             * readings: a test's, BoGo's shim's), so a resumed
                                             * ticket's age is offered as the readings' difference
                                             * D itself. Without it the client offers D - 1 (0 at
                                             * least): readings floored from a finer clock -
                                             * httpasm_tls_time's - put D up to 1 ms over the true
                                             * age, and a server whose own view is the smaller
                                             * refuses the early data (GnuTLS does). Footgun: set
                                             * on a floored clock, 0-RTT to such servers fails at
                                             * random (15% of loopback resumptions measured) */
#define HTTPASM_TLS_STATUS_REQUEST     2048 /* both configurations' flags (M3 step 7c): ask the
                                             * peer for its certificates' OCSP status - RFC 6066 8
                                             * as RFC 9846 4.5.1.1 carries it. A client's
                                             * ClientHello offers status_request; a server's
                                             * CertificateRequests carry it empty. The responses
                                             * the peer staples in its CertificateEntries are
                                             * judged in the validation (the trust store
                                             * required: init's -1 without), with the
                                             * configuration's CRLs or none, under its revocation
                                             * flags: see "The engines' validation". Footgun: the
                                             * default flags judge every certificate - a server
                                             * staples its leaf's response alone, so without CRLs
                                             * for the CAs set HTTPASM_REVOCATION_END_ENTITY, or
                                             * every handshake ends certificate_unknown */
#define HTTPASM_TLS_CT_SOFT            4096 /* both configurations' flags (M3 step 8b): a peer's
                                             * chain whose SCTs do not comply with ct_policy is
                                             * recorded (httpasm_tls13_peer_ct), not refused - the
                                             * handshake goes on: a deployment measuring CT before
                                             * it enforces it. Needs ct_logs (init's -1) */
#define HTTPASM_TLS_TLS13_ONLY         8192 /* both configurations' flags (M3 step 9): TLS 1.3
                                             * alone. Without it a server also speaks TLS 1.2 to a
                                             * hello that offers 1.2 and not 1.3, and a client's
                                             * hello offers 1.2 beside 1.3 (see "TLS 1.2" below);
                                             * with it such a hello gets protocol_version (RFC
                                             * 9846 4.2.1), a client's hello is TLS 1.3's alone
                                             * and refuses a TLS 1.2 answer (protocol_version), a
                                             * TLS 1.2 session is not offered (-2), and
                                             * output_min holds no TLS 1.2 flight */
#define HTTPASM_TLS_TLS12_ONLY        16384 /* a server configuration's flag (M3 step 9): TLS 1.2
                                             * alone - a hello offering 1.2 is answered in 1.2 even
                                             * beside 1.3, its ServerHello's random all drawn (no
                                             * DOWNGRD sentinel: RFC 9846 4.2.3's is a TLS 1.3
                                             * server's, and this one speaks none), a hello
                                             * offering 1.3 alone gets protocol_version. Footgun:
                                             * clients lose TLS 1.3's protections (the encrypted
                                             * handshake, its downgrade check) with such a server -
                                             * for peers that must have TLS 1.2. Init refuses it
                                             * beside TLS13_ONLY or ECH keys (ECH is TLS 1.3's),
                                             * and on a client's configuration (-1) */
#define HTTPASM_TLS_QUIC              32768 /* (M4 step 3, RFC 9001) either configuration's flag:
                                             * its connections are QUIC's - started by
                                             * httpasm_tls13_quic_server_init or _client_init (the
                                             * record inits refuse such a configuration, and the
                                             * QUIC ones any other: -1), their handshake bytes by
                                             * level through httpasm_tls13_quic_receive and
                                             * _output ("TLS 1.3's QUIC mode" below). TLS 1.3 alone
                                             * (RFC 9001 4.2); protocols required (8.1); init
                                             * refuses it beside TLS12_ONLY, CLIENT_AUTH_POST or
                                             * CLIENT_POST_AUTH (4.4: no post-handshake
                                             * authentication on QUIC), or without .alpn (-1);
                                             * .memory counts the QUIC span (2,400 octets) and
                                             * .output_min our transport parameters' room */
#define HTTPASM_TLS_NO_ALT_SVC        65536 /* (2026-12-31) a server configuration's flag, over TCP:
                                             * an httpasm_server that has HTTP/3 does not tell the
                                             * clients whom this configuration serves (Alt-Svc) - for
                                             * a name, chosen by .sni, that is not served in HTTP/3:
                                             * a client that believes the offer tries it, is refused,
                                             * and has lost the time. HTTPASM_SERVER_NO_ALT_SVC says
                                             * it for the whole server. Init refuses it beside
                                             * HTTPASM_TLS_QUIC (-1) */
```

```c
/* TLS 1.2 (M3 step 9; RFC 5246 with RFC 7627, 8422, 5746, 5077, 6066, 6962, 7301, 8449): the
 * httpasm_tls13_* calls serve both versions - one engine, the names kept. A server negotiates
 * TLS 1.3 whenever a hello offers it, TLS 1.2 when it offers that and not 1.3 (supported_versions
 * naming 0x0303, or none and a legacy_version of 0x0303 or more), protocol_version below (RFC
 * 8996); httpasm_tls13_version says which. Its TLS 1.2 is ECDHE (the configuration's X25519, X448
 * and NIST curves, in its order) with the AEADs of its TLS 1.3 suites (AES-128-GCM-SHA256,
 * AES-256-GCM-SHA384, ChaCha20-Poly1305 as ECDHE_ECDSA's for an EC or EdDSA key, ECDHE_RSA's for
 * an RSA one), the extended master secret required (RFC 7627 5.3, 9325 3.5: handshake_failure
 * without), renegotiation refused (a warning no_renegotiation; renegotiation_info answered),
 * signature_algorithms required (RFC 9155: no SHA-1), its ServerHello's random ending DOWNGRD\x01
 * (RFC 9846 4.1.3). The configuration's staple goes in a CertificateStatus, its SCTs in the
 * ServerHello; client authentication asks with TLS 1.2's CertificateRequest (ECDSA, RSASSA-PSS
 * and PKCS#1 v1.5 under SHA-256 and SHA-384: no EdDSA client keys, whose signature covers the
 * handshake's messages themselves), the client's chain kept and validated as TLS 1.3's (an empty
 * Certificate under _REQUIRE is handshake_failure: TLS 1.2 has no certificate_required).
 * Resumption is by RFC 5077 tickets alone - sealed under ticket_keys or kept by the store, their
 * states HTTPASM_TLS_TICKET_TLS12 - never by session id (a ServerHello of ours carries none).
 * Refused on a TLS 1.2 connection (-1): httpasm_tls13_key_update (no rekeying without
 * renegotiation: an AES-GCM key closes the connection at its 2^24.5th record),
 * httpasm_tls13_exporter (RFC 5705 is not implemented), httpasm_tls13_request_certificate. Not in
 * TLS 1.2: certificate compression, delegated credentials, ECH, 0-RTT. The key log writes
 * CLIENT_RANDOM lines (the master secret) for it.
 * A client (M3 step 9c) offers TLS 1.2 beside 1.3 unless its configuration has
 * HTTPASM_TLS_TLS13_ONLY or it offers ECH (an ECH handshake is TLS 1.3's: RFC 9849 7.1): its hello
 * adds each configured TLS 1.3 suite's two TLS 1.2 twins (ECDHE_RSA's, then ECDHE_ECDSA's - with
 * the library's order TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 first, RFC 9325 4.2.1),
 * supported_versions' 0x0303, rsa_pkcs1_sha256/384/512 after the 11 schemes, ec_point_formats
 * (uncompressed), extended_master_secret, an empty renegotiation_info and session_ticket. A TLS 1.2
 * ServerHello is held to RFC 9846 4.2.3's downgrade sentinels (illegal_parameter: TLS 1.3 was
 * taken out of our hello on its way), refused after a HelloRetryRequest (4.1.4) and when the
 * hello offered 0-RTT (E.3: protocol_version), must answer extended_master_secret and
 * renegotiation_info (handshake_failure) and may name only extensions we sent
 * (unsupported_extension); a server's record_size_limit past 2^14 is read as 2^14 (RFC 8449 4).
 * The server's chain is judged as TLS 1.3's - validated with a trust store, its staple from a
 * CertificateStatus, its SCTs from the ServerHello too - its ServerKeyExchange verified under
 * TLS 1.2's meaning of the scheme (ECDSA's hash by the code whatever the curve; PKCS#1 v1.5) by a
 * leaf key of the suite's kind (unsupported_certificate). Asked for a certificate, the client
 * sends its chain and a CertificateVerify under the request's first scheme its key makes with
 * SHA-256 or SHA-384, or an empty Certificate (no key, an EdDSA key, no such scheme or type: the
 * server decides). The session a NewSessionTicket makes is CONNECTED's HTTPASM_TLS_EVENT_SESSION
 * (httpasm_tls13_session_save's index 0; HTTPASM_TLS_TICKET_TLS12 in its flags), resumed by
 * giving it to client_init: an abbreviated handshake when the server echoes our session id
 * (RFC 5077 3.4), a full one otherwise. A HelloRequest is ignored during the handshake and
 * answered no_renegotiation (a warning) after it; application data goes only once both Finished
 * messages verified (no False Start: httpasm_tls13_send answers -1 before). */
```

```c
/* Delegated credentials (RFC 9345; 4f3): a short-lived key a certificate's owner delegates TLS
 * authentication to - a front end serving with a key that expires within days, the certificate's
 * key staying with its owner. httpasm_tls_delegated_credential_make signs one; a configuration's
 * dc, dc_length and dc_key send it (to a peer that asked); the flags above take a peer's. */
#define HTTPASM_TLS_DC_MAX              65531   /* a credential's octets at most (its extension
                                                 * within a CertificateEntry's extensions) */
#define HTTPASM_TLS_STAPLE_MAX          65527   /* (7c) a stapled OCSPResponse's octets at most: its
                                                 * status_request (8 octets of header, type and
                                                 * length) within a CertificateEntry's extensions -
                                                 * beside a credential on the leaf, the two within
                                                 * them together (init's -2 otherwise) */
#define HTTPASM_TLS_DC_VALIDITY_MAX     604800  /* seconds: a credential may expire at most 7 days
                                                 * ahead (9345 4.1.3's maximum validity period) */
#define HTTPASM_TLS_DELEGATION_SERVER   0       /* a server's credential ("TLS, server delegated
                                                 * credentials") */
#define HTTPASM_TLS_DELEGATION_CLIENT   1       /* a client's ("TLS, client delegated credentials") */
```

```c
#define HTTPASM_TLS_RESUME_EARLY_DATA   1   /* httpasm_tls13_client_options.flags: with a session
                                             * that allows it, offer 0-RTT (early data) */
#define HTTPASM_TLS_GREASE_ECH          2   /* httpasm_tls13_client_options.flags (4f5): without
                                             * ECH configurations, a GREASE encrypted_client_hello
                                             * (RFC 9849 6.2: random config_id, enc and payload, so
                                             * connections without ECH look like those with it) */
```

```c
/* Encrypted Client Hello (RFC 9849; 4f5): a client encrypts its real ClientHello (the inner one:
 * the server name it wants, its protocols, its session) to a key the server published in an
 * ECHConfig (in DNS: RFC 9848), inside an outer ClientHello naming the server's public_name; a
 * server holding the key opens it and answers the inner hello (ECH accepted: confirmed in the
 * ServerHello's random), and one that cannot answers the outer and sends its current ECHConfigs
 * back (retry configs) for the client's next connection. A server here plays both of RFC 9849's
 * roles at once (shared mode); every HPKE suite of httpasm_hpke_* serves (RFC 9849 9's mandatory
 * one: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM). */
#define HTTPASM_TLS_ECH_VERSION        0xFE0Du /* ECHConfig.version, and the extension's type */
#define HTTPASM_TLS_ALERT_ECH_REQUIRED 121     /* a client's alert when the server rejected its
                                                * ECH (6.1.6): its connection then fails */
#define HTTPASM_TLS_ECH_KEYS_MAX       16      /* a server configuration's ECH keys at most */
#define HTTPASM_TLS_ECH_RETRY_MAX      4096    /* a server's retry ECHConfigList, octets at most */
#define HTTPASM_TLS_ECH_NONE           0       /* httpasm_tls13_ech: not offered, or GREASE */
#define HTTPASM_TLS_ECH_ACCEPTED       1       /* the inner ClientHello was answered */
#define HTTPASM_TLS_ECH_REJECTED       2       /* the outer was: retry configs, or ECH disabled */
```

<a id="httpasm_tls_ech_key"></a>

### `httpasm_tls_ech_key`

```c
/* One ECH key of a server's configuration (32 octets): an ECHConfig (one, whole) and its private
 * key, both the caller's memory, read on every hello whose encrypted_client_hello names its
 * config_id. */
typedef struct httpasm_tls_ech_key {
    const uint8_t *config;              /* the ECHConfig (version 0xfe0d), as published */
    size_t config_length;               /* its octets (with "tls ech" and a zero octet, the
                                           configuration's max_message at most) */
    const uint8_t *key;                 /* its private key, Nsk octets: a secret */
    size_t key_length;
} httpasm_tls_ech_key;
```

<a id="httpasm_tls_ech_config_params"></a>

### `httpasm_tls_ech_config_params`

```c
/* What httpasm_tls_ech_config_make builds an ECHConfig from (80 octets). */
typedef struct httpasm_tls_ech_config_params {
    uint8_t config_id;                  /* distinct among one server's keys (RFC 9849 4.1) */
    uint8_t maximum_name_length;        /* the longest name the server answers for: clients pad
                                           their inner hello to it (6.1.3) */
    uint16_t kem;                       /* HTTPASM_HPKE_KEM_* */
    uint32_t suite_count;               /* 1 to 16,383 */
    const uint16_t *suites;             /* suite_count pairs: kdf_id, aead_id (no export-only) */
    const uint8_t *key;                 /* the private key (Nsk octets): the public key derived */
    size_t key_length;
    const uint8_t *public_name;         /* an LDH host name whose last label is no IPv4 literal
                                           (6.1.7); the outer hello's server_name */
    size_t public_name_length;
    const uint8_t *extensions;          /* ECHConfigExtension entries as they go out, or NULL */
    size_t extensions_length;
    uint64_t reserved[2];               /* zero */
} httpasm_tls_ech_config_params;
```

<a id="httpasm_tls_ech_config_make"></a>

### `httpasm_tls_ech_config_make`

```c
/* An ECHConfig (version 0xfe0d) for a server to publish and to hold with its private key, into
 * out[0..capacity): the public key derived from params->key (so the pair always matches), the
 * suites, maximum_name_length, the public_name, the extensions as given. Returns its octets; -1
 * for parameters it refuses (a reserved field set, an unknown KEM, a key not Nsk octets or out of
 * range, a suite count past 16,383 or 0, a suite with an unknown KDF or AEAD or export-only, a
 * public_name refused, extensions that do not read or repeat a type, contents past 65,535
 * octets, a length without its pointer); -2 when capacity is under its octets (nothing written
 * either way). An ECHConfigList - what a server's retry configs and a client's options take - is
 * a uint16 length then ECHConfigs, most preferred first: the caller writes it. */
int64_t httpasm_tls_ech_config_make(uint8_t *out, size_t capacity,
                                    const httpasm_tls_ech_config_params *params);
```

```c
#define HTTPASM_TLS_SERVER_NAME_MAX 253     /* a client's server_name, octets at most (a DNS name
                                             * without its trailing dot) */
#define HTTPASM_TLS_HOST_NAME_MAX   255     /* a ClientHello's host_name a server takes, octets at
                                             * most (longer, or holding a NUL octet:
                                             * illegal_parameter) */
```

```c
#define HTTPASM_TLS_EVENT_NONE      0   /* the record was taken; nothing to report (output may wait) */
#define HTTPASM_TLS_EVENT_CONNECTED 1   /* the handshake completed: event->flags say how
                                         * (HTTPASM_TLS_EVENT_RESUMED, _EARLY_*) */
#define HTTPASM_TLS_EVENT_DATA      2   /* application data: event->data, ->length, in the input */
#define HTTPASM_TLS_EVENT_CLOSED    3   /* the peer's close_notify: it sends nothing more */
#define HTTPASM_TLS_EVENT_FAILED    4   /* the connection failed: event->alert */
#define HTTPASM_TLS_EVENT_AUTHENTICATED 5   /* a server's: a TLS 1.2 client's certificate is there and
                                         * its signature holds, the handshake not over yet: the moment
                                         * to refuse it (httpasm_tls13_abort), before the record behind
                                         * it is given to the engine. (A TLS 1.3 client's comes with
                                         * CONNECTED.) Or the client answered our post-handshake
                                         * CertificateRequest (httpasm_tls13_request_certificate):
                                         * its chain is httpasm_tls13_peer_certificates' (0
                                         * entries: it declined) */
#define HTTPASM_TLS_EVENT_TICKET    6   /* a client's: NewSessionTicket(s) came: event->length of
                                         * them, each httpasm_tls13_session_save's until the next
                                         * receive (save them now or lose them) */
#define HTTPASM_TLS_EVENT_EARLY_DATA 7  /* a server's: 0-RTT application data (event->data,
                                         * ->length, in the input), before the handshake
                                         * completed: REPLAYABLE (RFC 9846 8: an attacker may
                                         * deliver it again on another connection) - act on it
                                         * only when doing so twice is harmless (RFC 8470) */
#define HTTPASM_TLS_EVENT_PEER      1   /* event->flags: the alert was the peer's */
#define HTTPASM_TLS_EVENT_RESUMED   2   /* CONNECTED's flags: a PSK from a ticket was taken. A
                                         * client that offered a session and connects without it
                                         * should drop that session's other tickets too (RFC 9149
                                         * 3: the server no longer takes them) */
#define HTTPASM_TLS_EVENT_EARLY_ACCEPTED 4  /* CONNECTED's flags: 0-RTT was offered and accepted */
#define HTTPASM_TLS_EVENT_EARLY_REJECTED 8  /* CONNECTED's flags: 0-RTT was offered and rejected:
                                         * a client's early data never reached the server (send
                                         * it again if it should; the engine does not, 4.3.10) */
#define HTTPASM_TLS_EVENT_VERIFIED  16  /* (6f) CONNECTED's and AUTHENTICATED's flags: the engine
                                         * validated the peer's chain under the configuration's
                                         * trust store - in this handshake, or in the one behind
                                         * the session or ticket resumed (httpasm_tls13_peer_verified).
                                         * Absent: no store, or a client that declined to send a
                                         * certificate (a server's REQUEST) */
#define HTTPASM_TLS_EVENT_SESSION   32  /* (M3 step 9) CONNECTED's flags: a TLS 1.2 client's
                                         * handshake left a session - the server's
                                         * NewSessionTicket, which TLS 1.2 sends inside the
                                         * handshake (TLS 1.3's come after it, as TICKET events);
                                         * .length is 1, as a TICKET event's counts its tickets:
                                         * httpasm_tls13_session_save(c, 0, ...) writes it until
                                         * the next receive call */
#define HTTPASM_TLS_EVENT_RENEGOTIATION 64  /* (M3 step 9) NONE's flags: the record asked a
                                         * connected TLS 1.2 connection to renegotiate (a
                                         * server's ClientHello, a client's HelloRequest) and the
                                         * engine refused - its warning no_renegotiation queued,
                                         * the connection going on (RFC 5746 4.4). A protocol to
                                         * which renegotiation is an error ends the connection on
                                         * it: HTTP/2 (RFC 9113 9.2.1: a connection error of type
                                         * PROTOCOL_ERROR; the server does). A flood ends the
                                         * connection unexpected_message all the same (the
                                         * records that bring nothing are bounded) */
```

```c
#define HTTPASM_TLS_MESSAGE_DEFAULT 16384   /* the largest handshake message gathered by default */
```

```c
/* Certificate compression (4g, RFC 8879): a configuration's compression field, one bit per
 * CertificateCompressionAlgorithm (1 << its code point). A configuration with any of them
 * precompresses its Certificate message(s) in each at init (kept where smaller), sends the
 * smallest one in an algorithm the peer's compress_certificate lists in place of its
 * Certificate, and offers them all for the peer's (its ClientHello, its CertificateRequests).
 * A post-handshake answer to a request with a context of its own goes uncompressed (the
 * messages are made for the handshake's empty context; RFC 8879 4 lets a sender choose).
 * Taking a peer's compressed Certificate decodes it inside httpasm_tls13_receive: about 60 KiB
 * more stack with brotli. */
#define HTTPASM_TLS_COMPRESS_ZLIB    (1u << 1)  /* zlib (1): RFC 1950 */
#define HTTPASM_TLS_COMPRESS_BROTLI  (1u << 2)  /* brotli (2): RFC 7932 */
#define HTTPASM_TLS_COMPRESS_ZSTD    (1u << 3)  /* zstd (3): RFC 8878 */
#define HTTPASM_TLS_COMPRESS_ALL     (HTTPASM_TLS_COMPRESS_ZLIB | HTTPASM_TLS_COMPRESS_BROTLI | HTTPASM_TLS_COMPRESS_ZSTD)
#define HTTPASM_TLS_COMPRESSED_MESSAGES 24      /* compressed_lengths' entries: 8 variants x 3 (the
                                                   Certificate message, the credential's, each
                                                   stapled - 7c - and each of the four with our
                                                   SCTs: 8c) */
#define HTTPASM_TLS_COMPRESSED_HEAD  12         /* a CompressedCertificate's octets before its data */
```

<a id="httpasm_tls_random_fn"></a>

### `httpasm_tls_random_fn`

```c
/* The random source the engine draws from: fills out[0..length) and returns 0, or nonzero when
 * it cannot (the handshake then ends with internal_error). httpasm_tls_random is getrandom's. */
typedef int (*httpasm_tls_random_fn)(void *context, uint8_t *out, size_t length);
```

<a id="httpasm_tls_random"></a>

### `httpasm_tls_random`

```c
/* getrandom through httpasm_random, as an httpasm_tls_random_fn (context unused). */
int httpasm_tls_random(void *context, uint8_t *out, size_t length);
```

<a id="httpasm_tls_time_fn"></a>

### `httpasm_tls_time_fn`

```c
/* The clock the engine reads when a ticket is made or judged (4e): wall-clock milliseconds since
 * the Unix epoch, or 0 when it cannot be read (no ticket is then made, taken or offered).
 * Tickets outlive processes and cross machines, so a wall clock, not a monotonic one. */
typedef uint64_t (*httpasm_tls_time_fn)(void *context);
```

<a id="httpasm_tls_time"></a>

### `httpasm_tls_time`

```c
/* CLOCK_REALTIME in milliseconds, as an httpasm_tls_time_fn (context unused). */
uint64_t httpasm_tls_time(void *context);
```

<a id="httpasm_tls13_ticket_keys"></a>

### `httpasm_tls13_ticket_keys`

```c
/* A server's ticket keys (112 octets): the caller's memory, which configurations point at and
 * every connection reads under a sequence lock (a key added while workers read never stops
 * them). Start it zeroed (no key: no tickets), then httpasm_tls13_ticket_keys_add. A ticket is
 * sealed under its own ChaCha20-Poly1305 key, derived from the key's secret and a salt drawn
 * for it (no nonce repeats, however many tickets one secret seals). */
typedef struct httpasm_tls13_ticket_keys {
    uint64_t sequence;                  /* odd while a key is being added */
    uint32_t count;                     /* keys held: 0, 1 or 2 */
    uint32_t reserved;
    uint8_t names[2][16];               /* [0] the current key's name, [1] the one before */
    uint8_t secrets[2][32];             /* their secrets */
} httpasm_tls13_ticket_keys;
```

<a id="httpasm_tls13_ticket_keys_add"></a>

### `httpasm_tls13_ticket_keys_add`

```c
/* Makes name and secret the current ticket key: new tickets are sealed under it, the key that
 * was current still opens its own (they resume until their lifetime ends), an older one is
 * dropped (its tickets get a full handshake). Returns 0, or -1 when name is the current key's.
 * One writer at a time (the caller's lock); readers on other threads are never stopped. Rotate
 * no more often than the configuration's ticket_lifetime, or tickets die before their time;
 * processes that share keys resume each other's tickets.
 * Footgun: name and secret must be fresh random octets for every key: a secret reused under two
 * names lets either name's tickets open under the other. */
int httpasm_tls13_ticket_keys_add(httpasm_tls13_ticket_keys *keys, const uint8_t name[16],
                                  const uint8_t secret[32]);
```

```c
#define HTTPASM_TLS_TICKET_VERSION     2    /* httpasm_tls13_ticket_state.version (2: with the
                                               server name and the protocol) */
#define HTTPASM_TLS_TICKET_LENGTH      240  /* a ticket the engine seals: name, salt, state, tag */
#define HTTPASM_TLS_TICKET_EARLY_DATA  1    /* ticket state flags: 0-RTT allowed with it */
#define HTTPASM_TLS_TICKET_CLIENT_AUTH 2    /* the client authenticated: client_leaf its hash */
#define HTTPASM_TLS_TICKET_VERIFIED    4    /* (6f) the engine validated the client's chain under
                                             * the issuing configuration's trust store (with
                                             * CLIENT_AUTH): a configuration with a store resumes
                                             * a ticket with a certificate behind it only so */
#define HTTPASM_TLS_TICKET_CT          8    /* (8b) the engine judged that chain's SCTs compliant
                                             * under the issuing configuration's ct_logs (with
                                             * VERIFIED; carried through resumptions): a
                                             * configuration with ct_logs resumes a ticket with a
                                             * certificate behind it only so */
#define HTTPASM_TLS_TICKET_TLS12       16   /* (M3 step 9) a TLS 1.2 session's state (RFC 5077's
                                             * ticket, sealed under the same keys or kept by the
                                             * same store): psk its master secret (48 octets),
                                             * suite its TLS 1.2 suite, age_add and max_early_data
                                             * 0. Resumed by TLS 1.2 alone - a TLS 1.3 server
                                             * passes it over as a PSK, and a TLS 1.2 one passes
                                             * over a state without it (RFC 9846 E.1). A store
                                             * sees both kinds: keep them apart by this flag */
#define HTTPASM_TLS_TICKET_QUIC        32   /* (M4 step 3) issued over QUIC: quic_context holds its
                                             * server's early-data context's hash and the QUIC
                                             * version. It resumes on QUIC under that version
                                             * alone (RFC 9369 5), its 0-RTT under the same
                                             * context too; a TCP server takes no 0-RTT with it
                                             * (resumption alone crosses transports: the PSK is
                                             * neither's) */
#define HTTPASM_TLS_IDENTITY_MAX       1024 /* a ticket_store's identity, octets at most */
#define HTTPASM_TLS_TICKETS_MAX        8    /* tickets after one handshake, at most */
#define HTTPASM_TLS_SESSION_HEADER     218  /* a client's session: these octets, then its ticket
                                             * (6f: with the reference identity's hash) */
```

<a id="httpasm_tls13_ticket_state"></a>

### `httpasm_tls13_ticket_state`

```c
/* What a ticket stands for (192 octets): the engine seals it into its own tickets, or hands it
 * to the configuration's ticket_store and gets it back from ticket_take. Its psk is a secret;
 * the fields before it are what the engine judges a ticket by. A store keeps every field as it
 * was given: the hashes bind the ticket to its server name and protocol. */
typedef struct httpasm_tls13_ticket_state {
    uint8_t version;                    /* HTTPASM_TLS_TICKET_VERSION: another is passed over */
    uint8_t flags;                      /* HTTPASM_TLS_TICKET_* */
    uint16_t suite;                     /* the suite of the connection that issued it */
    uint32_t age_add;                   /* its ticket_age_add */
    uint64_t created;                   /* when it was issued: the server's clock (ms) */
    uint32_t lifetime;                  /* its ticket_lifetime (s) */
    uint32_t max_early_data;            /* its 0-RTT allowance (0: none) */
    uint8_t client_leaf[32];            /* CLIENT_AUTH: SHA-256 of the client's leaf certificate */
    uint64_t authenticated;             /* when the full handshake behind it authenticated (the
                                           server's clock, ms), carried through resumptions:
                                           nothing resumes seven days past it, and tickets made
                                           from a resumption live no longer than what is left
                                           (RFC 9846 4.7.1: the keying material's total lifetime) */
    uint8_t server_name[32];            /* SHA-256 of the server_name it was issued under, ASCII
                                           letters lowered (zeros: none): taken back under that
                                           name alone (RFC 6066 3) */
    uint8_t alpn[32];                   /* SHA-256 of the protocol negotiated (zeros: none): its
                                           0-RTT is taken under that protocol alone (RFC 9846
                                           4.3.10) */
    uint8_t quic_context[16];           /* (M4 step 3) HTTPASM_TLS_TICKET_QUIC: the first 12
                                           octets of SHA-256 over the issuing server's early-data
                                           context (httpasm_tls13_quic_server_init), then the QUIC
                                           version it ran (httpasm_tls13_quic_version), big-endian;
                                           zero otherwise. It resumes on QUIC under that version
                                           alone, its 0-RTT under the same context too */
    uint8_t psk[48];                    /* the PSK: the suite's hash's length used */
} httpasm_tls13_ticket_state;
```

<a id="httpasm_tls_ticket_store_fn"></a>
<a id="httpasm_tls_ticket_take_fn"></a>

### `httpasm_tls_ticket_store_fn`, `httpasm_tls_ticket_take_fn`

```c
/* The caller's own ticket store, instead of the engine's sealed tickets (both NULL: sealed
 * tickets, from the configuration's ticket_keys). store: keep the state (its psk is a secret)
 * and write the identity that finds it again into identity[0..capacity); return the identity's
 * octets (1 to capacity), or 0 to send no ticket. take: the state an identity stands for, into
 * *state; return 0, or -1 for none. A store whose take deletes what it returns makes tickets
 * single-use (RFC 9846 8.1: the strongest defense against 0-RTT replays, which the engine then
 * relies on instead of a replay filter - still holding a 0-RTT hello to the filter's freshness
 * check, its expected arrival within 10 s of the clock's now: 8.3, against 0-RTT held back and
 * delivered later); one shared by machines resumes across them. Both are called on the
 * connection's own thread, any thread, possibly at once. */
typedef int64_t (*httpasm_tls_ticket_store_fn)(void *context, const httpasm_tls13_ticket_state *state,
                                               uint8_t *identity, size_t capacity);
typedef int (*httpasm_tls_ticket_take_fn)(void *context, const uint8_t *identity, size_t length,
                                          httpasm_tls13_ticket_state *state);
```

```c
#define HTTPASM_TLS_REPLAY_MIN           128        /* a replay filter's octets at least */
#define HTTPASM_TLS_REPLAY_TOLERANCE_MAX 86400000   /* its tolerance (ms) at most: a day */
```

<a id="httpasm_tls13_replay"></a>

### `httpasm_tls13_replay`

```c
/* The 0-RTT replay filter (RFC 9846 8.2, 8.3): the caller's memory, one per server process and
 * shared by its threads: a 64-octet header, then 8-octet slots (a power of two of them). A
 * 0-RTT hello it accepts holds a slot for two to four tolerances: size it for that many at the
 * peak rate (a full line of slots refuses 0-RTT, never the handshake). */
typedef struct httpasm_tls13_replay {
    uint64_t start;                     /* init's time (ms) */
    uint64_t tolerance;                 /* the freshness check's bound (ms) */
    uint64_t generation;                /* twice the tolerance */
    uint64_t mask;                      /* the slots' count less one */
    uint64_t reserved[4];
    /* the slots follow */
} httpasm_tls13_replay;
```

<a id="httpasm_tls13_replay_init"></a>

### `httpasm_tls13_replay_init`

```c
/* A filter in filter[0..size) (size - 64 octets of slots, rounded down to a power of two of 8
 * octets each, all free), passing hellos whose expected arrival lies within tolerance ms of the
 * time a check is given (about 10,000 suits clients on the Internet, RFC 9846 8.3), started at
 * now (the clock the checks will be given: the configuration's time source). Returns 0, or -1
 * for a size under HTTPASM_TLS_REPLAY_MIN or a tolerance of 0 or over the maximum. Init it
 * before any connection checks it. */
int httpasm_tls13_replay_init(httpasm_tls13_replay *filter, size_t size, uint64_t tolerance, uint64_t now);
```

<a id="httpasm_tls13_replay_check"></a>

### `httpasm_tls13_replay_check`

```c
/* May this hello's 0-RTT be accepted? key[0..length): 14 octets at least, from the hello's
 * validated parts only (the engine passes the PSK binder it verified; never an unvalidated
 * binder, which an attacker could vary); expected: the hello's expected arrival (the ticket's
 * creation time plus the client's age of it); now: the clock's time. Returns 0 when it may (fresh,
 * not seen before, and recorded now), or 1 when it may not (seen, stale, from the future, the
 * filter's first generation after init, a clock behind init's, a full line, a key too short):
 * the caller then refuses 0-RTT and nothing else. Thread-safe; a key checked twice at once is
 * refused on both sides. */
int httpasm_tls13_replay_check(httpasm_tls13_replay *filter, const uint8_t *key, size_t length,
                               uint64_t expected, uint64_t now);
```

<a id="httpasm_tls13_binder"></a>

### `httpasm_tls13_binder`

```c
/* A PSK binder (RFC 9846 4.3.11.2): HMAC under the finished key of Derive-Secret(Extract(0, psk),
 * "ext binder" when external is nonzero, else "res binder", ""), over transcript_hash (the
 * caller's hash of the hello cut before its binders, after message_hash and the retry when there
 * was one), Hash.length octets into binder. Returns 0, or -1 for an unknown hash or a PSK of no
 * octets. The engine makes and checks its binders itself: this is for tests and other stacks. */
int httpasm_tls13_binder(int hash, const uint8_t *psk, size_t psk_length, int external,
                         const uint8_t *transcript_hash, uint8_t *binder);
```

<a id="httpasm_tls_sni_fn"></a>

### `httpasm_tls_sni_fn`

```c
/* The SNI callback (4f, RFC 6066 3): which configuration serves the ClientHello's server_name -
 * name[0..length), not NUL-terminated (NULL and 0 when the hello named none; a name never holds a
 * NUL octet and is at most HTTPASM_TLS_HOST_NAME_MAX octets: the engine refuses others). Return 0
 * to go on with *config: as it is (the configuration the connection started with), or set to
 * another one - initialized by httpasm_tls13_server_config_init, and fitting the connection's
 * memory (its max_message no larger, its output_min no larger than the started configuration's
 * spans left; with client authentication the started configuration's memory must have the
 * peer-chain span, which a configuration with an SNI callback always has) - which then serves
 * the whole handshake: its key and certificate, lists, protocols, tickets, and the versions of TLS
 * that its flags name (HTTPASM_TLS_TLS12_ONLY, _TLS13_ONLY). Or return an alert to
 * end the handshake with: HTTPASM_TLS_ALERT_UNRECOGNIZED_NAME for a name this server does not
 * serve (RFC 6066 3's first way; going on with a default configuration is its second), or
 * HTTPASM_TLS_ALERT_MISSING_EXTENSION when no name came and one is required (RFC 9846 9.2). Any
 * other value (negative, over 255) ends it with internal_error, as does a configuration that does
 * not fit. Called once per connection, on its thread, during httpasm_tls13_receive; it must not
 * call back into the connection. The name a session resumes under is checked by the engine
 * (tickets are bound to their server_name), not by the callback. */
struct httpasm_tls13_server_config;     /* (below: the callback's configuration) */
typedef int (*httpasm_tls_sni_fn)(void *context, const uint8_t *name, size_t length,
                                  const struct httpasm_tls13_server_config **config);
```

<a id="httpasm_tls_keylog_fn"></a>

### `httpasm_tls_keylog_fn`

```c
/* The key log (4f, RFC 9850's SSLKEYLOGFILE labels): each secret of the key schedule as it is made
 * - label (a NUL-terminated string: CLIENT_EARLY_TRAFFIC_SECRET, CLIENT_HANDSHAKE_TRAFFIC_SECRET,
 * SERVER_HANDSHAKE_TRAFFIC_SECRET, CLIENT_TRAFFIC_SECRET_0, SERVER_TRAFFIC_SECRET_0,
 * EXPORTER_SECRET), the connection's client random, the secret (length octets: the suite's hash's)
 * - for a diagnostic tool to read a capture with (write each as "label hex(random) hex(secret)").
 * Called on the connection's thread during the engine's calls; it must not call back into the
 * connection. A server logs the early secret only when it takes the 0-RTT (9850 2.1).
 * Footgun: RFC 9850 1.1 - this "MUST NOT be used in a production system": whoever reads the log
 * reads, and can forge, every logged connection's traffic. A library built with
 * HttpAsmNoKeyLog=true (or its NoKeyLog configuration) has no key log at all: its configuration
 * inits refuse one (-1), the guarantee conditional compilation gives a deployment. */
typedef void (*httpasm_tls_keylog_fn)(void *context, const char *label, const uint8_t client_random[32],
                                      const uint8_t *secret, size_t length);
```

<a id="httpasm_tls_delegation"></a>

### `httpasm_tls_delegation`

```c
/* What httpasm_tls_delegated_credential_make signs (96 octets). */
typedef struct httpasm_tls_delegation {
    const uint8_t *certificate;         /* the delegating end-entity certificate (DER): it must
                                           carry DelegationUsage (1.3.6.1.4.1.44363.44, NULL, not
                                           critical) and keyUsage with digitalSignature (9345
                                           4.2: a peer refuses a credential from any other) */
    size_t certificate_length;
    const httpasm_private_key *certificate_key;   /* its private key */
    const uint8_t *public_key;          /* the credential's SubjectPublicKeyInfo (DER): an EC, an
                                           Edwards or an RSASSA-PSS key - not rsaEncryption (4) */
    size_t public_key_length;           /* 1 to 2^24 - 1 */
    uint32_t algorithm;                 /* the delegation's SignatureScheme: one the certificate's
                                           key makes, among the 11 the engine verifies */
    uint32_t dc_cert_verify_algorithm;  /* the credential's: one its key makes; no
                                           rsa_pss_rsae_* */
    uint32_t valid_time;                /* seconds AFTER THE CERTIFICATE'S notBefore (not after
                                           now) when it expires: before the certificate's
                                           notAfter */
    uint32_t role;                      /* HTTPASM_TLS_DELEGATION_SERVER or _CLIENT */
    httpasm_tls_random_fn random;       /* the random source (RSASSA-PSS's salt, ECDSA's hedge) */
    void *random_context;               /* its first argument */
    uint64_t now;                       /* seconds since 1970: the credential may neither have
                                           expired nor expire past now + 7 days (0: not checked) */
    uint64_t reserved[2];               /* zero */
} httpasm_tls_delegation;
```

<a id="httpasm_tls_delegated_credential_make"></a>

### `httpasm_tls_delegated_credential_make`

```c
/* Makes a DelegatedCredential (RFC 9345 4) for delegation->public_key, signed by the certificate's
 * key (the context of delegation->role), into out[0..capacity): the octets to give a
 * configuration's dc, with the credential's private key as its dc_key. Everything is checked
 * before it is signed (the certificate reads and is certificate_key's, its DelegationUsage and
 * digitalSignature, the schemes, the key, the times), and the result is checked as a peer checks
 * it. Returns its octets; -1 for a delegation that fails a check (nothing written); -2 when
 * capacity cannot hold it with the largest signature the certificate's key makes (nothing
 * written); -3 when the random source or the signer fails. Footgun: valid_time counts from the
 * certificate's notBefore - a certificate issued months ago needs months plus the days. */
int64_t httpasm_tls_delegated_credential_make(uint8_t *out, size_t capacity,
                                              const httpasm_tls_delegation *delegation);
```

<a id="httpasm_tls13_server_config"></a>

### `httpasm_tls13_server_config`

```c
/* A server's settings (552 octets), shared by its connections and read-only while they run. The
 * caller sets the "in" fields, then httpasm_tls13_server_config_init sets the rest. Resumption
 * (4e): with ticket_keys (or a ticket store) and a clock, tickets go out after every handshake
 * of a client that offered psk_dhe_ke, and the PSKs they carry are taken back (psk_dhe_ke only:
 * a key exchange beside every PSK); 0-RTT also needs max_early_data and a replay filter (or a
 * single-use store). Names and protocols (4f): an SNI callback picks the configuration by the
 * server_name, and alpn lists the protocols in our order of preference - the first the client
 * also offers is chosen (none in common: no_application_protocol; no list: none chosen).
 * Validation (6f): with client authentication and a trust store, every client chain is
 * validated by the engine (see "The engines' validation" below). */
typedef struct httpasm_tls13_server_config {
    const httpasm_private_key *key;     /* in: the server's key; must outlive the configuration */
    httpasm_tls_random_fn random;       /* in: the random source */
    void *random_context;               /* in: its first argument */
    uint16_t groups[HTTPASM_TLS_GROUPS_MAX];    /* in: NamedGroups in the server's order */
    uint32_t group_count;               /* in: 0 = the library's order */
    uint16_t suites[4];                 /* in: cipher suites in the server's order */
    uint32_t suite_count;               /* in: 0 = the library's order */
    uint32_t flags;                     /* in: HTTPASM_TLS_CLIENT_AUTH_*, _SERVER_GROUP_ORDER */
    uint32_t max_message;               /* in: the largest handshake message gathered; 0 = the default */
    const uint8_t *certificate;         /* out: the Certificate message, in the caller's buffer */
    size_t certificate_length;          /* out */
    uint64_t schemes;                   /* out: HTTPASM_TLS_SCHEME_BIT_* the key makes */
    size_t output_min;                  /* out: the output span a connection needs at least */
    size_t memory;                      /* out: a connection's memory (max_message + output_min,
                                           + max_message with client authentication or an SNI
                                           callback) */
    httpasm_tls_sni_fn sni;             /* in: the SNI callback (4f), or NULL: every name is
                                           served by this configuration */
    void *sni_context;                  /* in: its first argument */
    const uint8_t *dc;                  /* in: a delegated credential (4f3, RFC 9345:
                                           httpasm_tls_delegated_credential_make's octets, for the
                                           chain's leaf, role SERVER), kept by pointer; NULL: none.
                                           Sent, in place of the leaf's key, to a client that
                                           offers delegated_credential with its schemes - and, by
                                           the clock when there is one, not expired: otherwise
                                           the leaf's key as without one */
    size_t dc_length;                   /* in: its octets (1 to HTTPASM_TLS_DC_MAX; 0 with NULL) */
    httpasm_tls_time_fn time;           /* in: the clock (4e: required with tickets, and with
                                           HTTPASM_TLS_DELEGATED_CREDENTIALS) */
    void *time_context;                 /* in: its argument */
    httpasm_tls13_ticket_keys *ticket_keys; /* in: the keys that seal our tickets, or NULL */
    httpasm_tls_ticket_store_fn ticket_store;   /* in: the caller's store instead (with take) */
    httpasm_tls_ticket_take_fn ticket_take;     /* in: its lookup */
    void *ticket_context;               /* in: both callbacks' first argument */
    httpasm_tls13_replay *replay;       /* in: the 0-RTT replay filter (required for 0-RTT
                                           unless the store is single-use) */
    uint32_t ticket_lifetime;           /* in: seconds; 0 = 7,200 (at most 604,800) */
    uint32_t max_early_data;            /* in: the 0-RTT octets a ticket allows (0: no 0-RTT) */
    uint8_t tickets;                    /* in: tickets after a full handshake; 0 = 2 (at most 8) */
    uint8_t tickets_resumed;            /* in: after a resumed one; 0 = 1 */
    uint8_t reserved1[6];
    httpasm_tls_keylog_fn keylog;       /* in: the key log (4f), or NULL. NEVER in production */
    void *keylog_context;               /* in: its first argument */
    const uint8_t *alpn;                /* in: the protocols (RFC 7301), a ProtocolNameList's
                                           contents - each name a length octet then 1 to 255
                                           octets, e.g. "\x02h2\x08http/1.1" - in our order of
                                           preference; kept by pointer (it must outlive the
                                           configuration); NULL: none */
    uint32_t alpn_length;               /* in: its octets (0 with NULL; else 2 to 65,535) */
    uint32_t compression;               /* in (4g): HTTPASM_TLS_COMPRESS_* - the Certificate
                                           message(s) precompressed in each at init, sent
                                           compressed to a client listing one, and a client's
                                           taken compressed (every CertificateRequest offers
                                           them); 0: none */
    const httpasm_private_key *dc_key;   /* in: the credential's private key, with dc
                                           (init checks it is the credential's key's half and
                                           makes its scheme); NULL without one */
    uint64_t dc_expiry;                 /* out: when the credential expires, seconds since 1970
                                           (the leaf's notBefore + valid_time); 0 without one */
    uint64_t dc_schemes;                /* out: its dc_cert_verify_algorithm (bits 0-15) and
                                           algorithm (16-31); 0 without one */
    const httpasm_tls_ech_key *ech_keys; /* in (4f5): the ECH keys (a shared-mode ECH server), the
                                           caller's memory, or NULL for none */
    uint64_t ech_key_count;             /* in: 0 to HTTPASM_TLS_ECH_KEYS_MAX; with keys the memory
                                           counts the ECH span (two max_message areas and an HPKE
                                           context) */
    const uint8_t *ech_retry;           /* in: the ECHConfigList sent as retry_configs to a client
                                           whose ECH is not accepted - required with keys (RFC 9849
                                           7.1's MUST: the current configs), NULL without */
    uint64_t ech_retry_length;          /* in: its octets (6 to HTTPASM_TLS_ECH_RETRY_MAX) */
    const uint8_t *compressed;          /* out (4g): the first CompressedCertificate message in
                                           the buffer, after the Certificate message(s); the
                                           others follow it in compressed_lengths' order; NULL:
                                           none made */
    uint32_t compressed_lengths[HTTPASM_TLS_COMPRESSED_MESSAGES];   /* out: each message's
                                           octets, [variant * 3 + algorithm - 1] (a variant's bits:
                                           1 the credential's, 4f3; 2 stapled, 7c; 4 with our SCTs,
                                           8c - 0 the plain Certificate message's); 0: not made
                                           (not enabled, no credential, response or SCT list, or
                                           not smaller than the message it compresses) */
    uint64_t stapled;                   /* out (7c): the octets the stapled variants add to
                                           their twins (each response's status_request: 8 +
                                           its octets), 0: none made - the stapled messages
                                           follow the others in the buffer */
    /* (6f) the engine's validation of the client's chain: "The engines' validation" below */
    const httpasm_trust_store *trust;   /* in: the anchors a client's chain must reach, or NULL:
                                           judging it is the caller's (httpasm_tls13_peer_certificates).
                                           Needs client authentication in flags (REQUEST, REQUIRE
                                           or POST) and a clock: init's -1 otherwise. Read-only
                                           while connections run; it must outlive them */
    uint32_t chain_max;                 /* in: the most certificates a client's certificate_list
                                           may hold to be validated (1 to HTTPASM_CHAIN_MAX; 0:
                                           HTTPASM_TLS_CHAIN_DEFAULT): a longer list ends the
                                           handshake, certificate_unknown. A connection's memory
                                           grows with it: init's memory counts the validation's
                                           room, 464 + 32 chain_max + httpasm_chain_work(chain_max)
                                           octets rounded up to 64 (101,888 at the default) */
    uint32_t verify_flags;              /* in: the validation's HTTPASM_PATH_EXPLICIT_POLICY,
                                           _INHIBIT_MAPPING, _INHIBIT_ANY_POLICY,
                                           _ANCHOR_AS_GIVEN and (6g) _STRICT
                                           (httpasm_path_options' flags; _DEPTH asks a field no
                                           configuration has: init's -1) */
    const uint8_t *policies;            /* in: the user-initial-policy-set (httpasm_path_options'
                                           policies: OBJECT IDENTIFIERs' DER), kept by pointer;
                                           NULL: any policy */
    size_t policies_length;             /* in: its octets (0 with NULL) */
    const httpasm_crl_store *crls;      /* in (7a): the CRLs a client's chain's certificates are
                                           judged by (RFC 5280 6.3: httpasm_path_options'
                                           revocation), or NULL: revocation is not judged. Needs
                                           the trust store (init's -1 otherwise). Read-only while
                                           connections run (adding to it then is a race): it must
                                           outlive them - a newer store is a new configuration */
    uint32_t revocation;                /* in (7a): HTTPASM_REVOCATION_END_ENTITY (the end entity
                                           alone) and _SOFT (an undetermined status passes); 0:
                                           every certificate, hard. Nonzero with neither crls
                                           nor HTTPASM_TLS_STATUS_REQUEST: init's -1 */
    uint32_t reserved6;                 /* zero (init refuses other values) */
    /* (7c) OCSP stapling: our chain's status, sent to a client whose ClientHello asks for it
       (status_request naming ocsp) in each certificate's CertificateEntry (RFC 9846 4.5.1.1) */
    const uint8_t *const *ocsp;         /* in: one OCSPResponse (DER) per certificate of the
                                           chain init is given, the leaf's first (NULL for one
                                           with none), or NULL: no stapling. Each must read as a
                                           successful response (httpasm_ocsp_response_read;
                                           init's -2 otherwise); init copies them into the
                                           stapled messages, so nothing is kept by pointer.
                                           Footgun: a response expires (its nextUpdate) - a
                                           server refreshes its staples by initializing a new
                                           configuration with fresher ones, as for a new
                                           certificate; a stale one makes a client end the
                                           handshake (bad_certificate_status_response) */
    const size_t *ocsp_lengths;         /* in: their octets (1 to HTTPASM_TLS_STAPLE_MAX; 0 for a
                                           NULL entry); NULL with ocsp NULL (init's -1 for one
                                           without the other) */
    /* (7d3) the validation's own search: "The engines' validation" below */
    httpasm_chain_verify_fn verify;     /* in: called in httpasm_chain_verify's place, or NULL:
                                           httpasm_chain_verify. Needs the trust store (init's -1
                                           otherwise) */
    void *verify_context;               /* in: its first argument (NULL without verify) */
    size_t verify_room;                 /* in: the octets its work room needs for chain_max
                                           certificates, or 0: httpasm_chain_work's (the online
                                           verification's: httpasm_online_work(chain_max)); the
                                           connection's memory counts the larger. At most
                                           HTTPASM_TLS_VERIFY_ROOM_MAX (init's -1); 0 without verify */
    /* (8b) Certificate Transparency: a client's chain's SCTs judged once its path is valid ("The
       engines' validation" below) */
    const httpasm_ct_log *ct_logs;      /* in: the logs a client's chain's SCTs are judged against
                                           (each initialized by httpasm_ct_log_init), or NULL: CT
                                           is not judged. Needs the trust store (init's -1
                                           otherwise); our CertificateRequests then carry
                                           signed_certificate_timestamp, empty (RFC 9846 4.3.2
                                           allows it there). Read-only while connections run;
                                           they must outlive them (a log's oid, by pointer, too) */
    size_t ct_log_count;                /* in: their count (0 with NULL; a count without logs:
                                           init's -1) */
    const httpasm_ct_policy *ct_policy; /* in: the policy httpasm_ct_check applies, or NULL: its
                                           defaults (Chrome's and Apple's numbers); its reserved
                                           field zero (init's -1). Kept by pointer */
    /* (8c) our own SCTs, sent in our leaf's CertificateEntry to a client whose ClientHello offers
       signed_certificate_timestamp (RFC 6962 3.3.1: only to those) */
    const uint8_t *scts;                /* in: a SignedCertificateTimestampList (RFC 6962 3.3's
                                           TLS encoding: a 2-octet length, then each
                                           SerializedSCT with its own), or NULL: none sent. Its
                                           shape must hold - the list's length its octets', every
                                           item one octet at least (init's -2) -; the SCTs
                                           themselves are the logs' word, a client's to judge.
                                           init copies the list into the messages (the SCT twins:
                                           ha_tls_config_variant's 4 to 7), nothing kept by
                                           pointer. Footgun: an SCT does not expire, but a log
                                           does - a client counts a retired log's SCTs only when
                                           stamped before its retirement: a server refreshes its
                                           list with a new configuration */
    size_t scts_length;                 /* in: its octets (3 to 65,537; 0 with NULL) */
} httpasm_tls13_server_config;
```

<a id="httpasm_tls13_client_config"></a>

### `httpasm_tls13_client_config`

```c
/* A client's settings (552 octets), shared by its connections and read-only while they run;
 * the server configuration's layout for every field both have. The caller sets the "in" fields,
 * then httpasm_tls13_client_config_init sets the rest. What a client offers: TLS 1.3 alone (TLS
 * 1.2 is M3's), the suites and groups in this order, key shares for the first share_count
 * groups, the 11 signature schemes the engine verifies, post_handshake_auth with
 * HTTPASM_TLS_CLIENT_POST_AUTH, middlebox compatibility (a legacy_session_id and one
 * change_cipher_spec), record_size_limit (2^14 + 1: whole records), the protocols listed in alpn
 * (4f), and the server_name a connection's options give (httpasm_tls13_client_options).
 * Validation (6f): with a trust store, every server's chain is validated by the engine and its
 * end entity held to the connection's reference identity ("The engines' validation" below). */
typedef struct httpasm_tls13_client_config {
    const httpasm_private_key *key;     /* in: our key for client authentication, or NULL (a
                                           CertificateRequest is then declined); must outlive
                                           the configuration */
    httpasm_tls_random_fn random;       /* in: the random source */
    void *random_context;               /* in: its first argument */
    uint16_t groups[HTTPASM_TLS_GROUPS_MAX];    /* in: NamedGroups in our order */
    uint32_t group_count;               /* in: 0 = the library's order */
    uint16_t suites[4];                 /* in: cipher suites in our order */
    uint32_t suite_count;               /* in: 0 = the library's order */
    uint32_t flags;                     /* in: HTTPASM_TLS_CLIENT_POST_AUTH */
    uint32_t max_message;               /* in: the largest handshake message gathered; 0 = the
                                           default. It must hold the shares' private parts too
                                           (kept in the peer-chain span until the ServerHello:
                                           3,216 octets for SecP384r1MLKEM1024) */
    const uint8_t *certificate;         /* out: our Certificate message (with a key), else NULL */
    size_t certificate_length;          /* out */
    uint64_t schemes;                   /* out: HTTPASM_TLS_SCHEME_BIT_* our key makes (0: none) */
    size_t output_min;                  /* out: the output span a connection needs at least */
    size_t memory;                      /* out: a connection's memory (2 max_message + output_min) */
    uint32_t share_count;               /* in: key shares in the first ClientHello, for the
                                           first groups (1 to 4; 0: two, or one with one group) */
    uint32_t reserved0;
    uint64_t reserved;
    const uint8_t *dc;                  /* in: our delegated credential for client authentication
                                           (4f3: role CLIENT, for our chain's leaf), kept by
                                           pointer; NULL: none. Sent, in place of our key, when a
                                           CertificateRequest asks for one with its schemes */
    size_t dc_length;                   /* in: its octets (1 to HTTPASM_TLS_DC_MAX; 0 with NULL) */
    httpasm_tls_time_fn time;           /* in: the clock (4e: sessions are saved and resumed by
                                           it; without one, neither; required with
                                           HTTPASM_TLS_CLIENT_DELEGATED_CREDENTIALS) */
    void *time_context;                 /* in: its argument */
    uint8_t tickets_new;                /* in: ticket_request's new_session_count (with
                                           HTTPASM_TLS_CLIENT_TICKET_REQUEST) */
    uint8_t tickets_resumed;            /* in: its resumption_count */
    uint8_t reserved1[6];
    uint64_t reserved2[6];
    httpasm_tls_keylog_fn keylog;       /* in: the key log (4f), or NULL. NEVER in production */
    void *keylog_context;               /* in: its first argument */
    const uint8_t *alpn;                /* in: the protocols offered (RFC 7301), a
                                           ProtocolNameList's contents in our order; kept by
                                           pointer; NULL: none. The server's choice must be one
                                           of them (illegal_parameter otherwise) */
    uint32_t alpn_length;               /* in: its octets (0 with NULL; else 2 to 65,535, and a
                                           ClientHello that still fits one record: init's -1) */
    uint32_t compression;               /* in (4g): HTTPASM_TLS_COMPRESS_* - offered in our
                                           ClientHello (the server's Certificate taken compressed),
                                           and, with a key and chain, our Certificate
                                           precompressed for a request listing one; 0: none */
    const httpasm_private_key *dc_key;   /* in: our credential's private key, with dc */
    uint64_t dc_expiry;                 /* out: its expiry (seconds since 1970); 0 without one */
    uint64_t dc_schemes;                /* out: its dc_cert_verify_algorithm and algorithm (as
                                           the server configuration's) */
    uint64_t reserved5[4];              /* zero (init refuses other values) */
    const uint8_t *compressed;          /* out (4g): our CompressedCertificate messages, as the
                                           server configuration's; NULL: none */
    uint32_t compressed_lengths[HTTPASM_TLS_COMPRESSED_MESSAGES];   /* out: their octets */
    uint64_t stapled;                   /* out (7c): as the server configuration's */
    /* (6f) the engine's validation of the server's chain, where the server configuration's is */
    const httpasm_trust_store *trust;   /* in: the anchors a server's chain must reach, or NULL:
                                           judging it is the caller's. Needs a clock (init's -1
                                           otherwise); every connection then needs a reference
                                           identity (options' server_name or identity: init's
                                           -3 without). Read-only while connections run; it
                                           must outlive them */
    uint32_t chain_max;                 /* in: the most certificates a server's certificate_list
                                           may hold to be validated (1 to HTTPASM_CHAIN_MAX; 0:
                                           HTTPASM_TLS_CHAIN_DEFAULT): a longer list ends the
                                           handshake, certificate_unknown. A connection's memory
                                           grows with it: init's memory counts the validation's
                                           room, 464 + 32 chain_max + httpasm_chain_work(chain_max)
                                           octets rounded up to 64 (101,888 at the default) */
    uint32_t verify_flags;              /* in: as the server configuration's */
    const uint8_t *policies;            /* in: as the server configuration's */
    size_t policies_length;             /* in: its octets (0 with NULL) */
    const httpasm_crl_store *crls;      /* in (7a): the CRLs a server's chain's certificates are
                                           judged by, as the server configuration's */
    uint32_t revocation;                /* in (7a): as the server configuration's */
    uint32_t reserved6;                 /* zero (init refuses other values) */
    const uint8_t *const *ocsp;         /* in (7c): our chain's OCSP responses, stapled when a
                                           server's CertificateRequest carries status_request
                                           (RFC 9846 4.5.1.1-3), as the server configuration's;
                                           NULL without a key and chain (init's -1 otherwise) */
    const size_t *ocsp_lengths;         /* in: their octets, as the server configuration's */
    httpasm_chain_verify_fn verify;     /* in (7d3): as the server configuration's */
    void *verify_context;               /* in: its first argument */
    size_t verify_room;                 /* in: as the server configuration's */
    const httpasm_ct_log *ct_logs;      /* in (8b): the logs a server's chain's SCTs are judged
                                           against - the certificate's own, the TLS extension's (our
                                           ClientHello offers signed_certificate_timestamp) and its
                                           staple's - or NULL: CT is not judged; as the server
                                           configuration's */
    size_t ct_log_count;                /* in: their count */
    const httpasm_ct_policy *ct_policy; /* in: as the server configuration's */
    const uint8_t *scts;                /* in (8c): our SCTs, sent when a server's
                                           CertificateRequest carries signed_certificate_timestamp,
                                           as the server configuration's; NULL without a key and
                                           chain (init's -1 otherwise) */
    size_t scts_length;                 /* in: their octets */
} httpasm_tls13_client_config;
```

<a id="httpasm_tls13_client_options"></a>

### `httpasm_tls13_client_options`

```c
/* What one client connection offers beyond its configuration (80 octets; 4f, 6f),
 * httpasm_tls13_client_init's last argument (NULL: none of it). init reads it and keeps what it
 * needs: the options need not outlive the call, the session must (a second hello names its
 * ticket again). */
typedef struct httpasm_tls13_client_options {
    const uint8_t *session;             /* a session httpasm_tls13_session_save wrote, or NULL */
    size_t session_length;              /* its octets (0 with NULL) */
    const char *server_name;            /* the server's DNS name (RFC 6066 3: ASCII, no trailing
                                           dot, not an IP address; an IDN as its A-labels), not
                                           NUL-terminated, or NULL for no server_name. Send one
                                           whenever the server is reached by name (RFC 9846
                                           4.5.1.2: servers may require it) */
    size_t server_name_length;          /* its octets (1 to HTTPASM_TLS_SERVER_NAME_MAX; 0 with NULL) */
    uint32_t flags;                     /* HTTPASM_TLS_RESUME_EARLY_DATA, HTTPASM_TLS_GREASE_ECH */
    uint32_t reserved0;                 /* zero */
    const uint8_t *ech_configs;         /* (4f5) an ECHConfigList (from DNS, RFC 9848, or a server's
                                           retry configs, once the caller verified that server for
                                           the config's public_name): the first usable config is
                                           offered - a configuration with HTTPASM_TLS_CLIENT_ECH -
                                           or, with none usable, GREASE under the flag; NULL: none */
    size_t ech_configs_length;          /* its octets */
    const uint8_t *identity;            /* (6f) the reference identity the server's chain must
                                           name, with a configuration's trust store: a URI's host
                                           as httpasm_identity_host takes it - a DNS name (an
                                           absolute name's dot allowed), an IPv4 address, an
                                           IPv6 address bare or in "[...]" - not NUL-terminated;
                                           NULL: the server_name is the reference. Needed with a
                                           store when the server is reached by address (no
                                           server_name: RFC 6066 3 has none for an address), or
                                           known by another name than the one sent */
    size_t identity_length;             /* its octets (0 with NULL; 1 to 255) */
    uint64_t reserved;                  /* zero (init refuses other values) */
} httpasm_tls13_client_options;
```

<a id="httpasm_tls13_event"></a>

### `httpasm_tls13_event`

```c
/* What httpasm_tls13_receive reports (32 octets). */
typedef struct httpasm_tls13_event {
    uint32_t kind;                      /* HTTPASM_TLS_EVENT_* */
    uint32_t alert;                     /* FAILED: the alert's description */
    const uint8_t *data;                /* DATA: the plaintext, inside the input (valid while it is) */
    size_t length;
    uint32_t flags;                     /* FAILED: HTTPASM_TLS_EVENT_PEER when the peer sent the
                                           alert; CONNECTED: _RESUMED, _EARLY_*, _VERIFIED, (M3
                                           step 9) _SESSION; AUTHENTICATED: _VERIFIED; NONE: (M3
                                           step 9) _RENEGOTIATION */
    uint32_t reserved;
} httpasm_tls13_event;
```

<a id="httpasm_tls13_connection"></a>

### `httpasm_tls13_connection`

```c
/* One connection's state (3992 octets: M3 step 9 added TLS 1.2's server random and a server's
 * ECDHE private parts, M4 step 3 its QUIC span's place), opaque; its secrets are secret:
 * httpasm_tls13_wipe it. Best 16-aligned (its record keys are then 16-aligned inside it). */
typedef struct httpasm_tls13_connection {
    uint64_t opaque[499];
} httpasm_tls13_connection;
```

<a id="httpasm_tls13_server_config_init"></a>

### `httpasm_tls13_server_config_init`

```c
/* Checks a server's configuration and fills its "out" fields: the Certificate message built from
 * chain[0..count) (DER certificates, the leaf first; lengths[i] each) into buffer[0..capacity);
 * the leaf's public key matched to config->key; the schemes the key makes; the library's groups
 * (X25519MLKEM768, x25519, secp256r1, x448, secp384r1, secp521r1, SecP256r1MLKEM768,
 * SecP384r1MLKEM1024, ffdhe2048-8192) and suites (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305)
 * where none are given; the sizes a connection needs. Returns 0; -1 for no key or no random
 * source, a list over its bound or naming a group or suite the engine lacks, a flag the engine
 * does not know, no chain, protocols that are not a ProtocolNameList's contents, a reserved field
 * not zero, a compression bit RFC 8879 does not define (4g), a keylog in a library built
 * without the key log, or (6f) validation's fields apart: a trust store without client
 * authentication's flags or without a clock, chain_max past HTTPASM_CHAIN_MAX, a verify_flags
 * bit not one of httpasm_path_options' four, policies that are not OBJECT IDENTIFIERs (or a
 * length without them), or any of those fields set without a store, (7c) ocsp without
 * ocsp_lengths or the reverse, or HTTPASM_TLS_STATUS_REQUEST without a store, (8b) ct_logs
 * without ct_log_count or the reverse, a ct_policy whose reserved field is set, a ct_policy or
 * HTTPASM_TLS_CT_SOFT without ct_logs, or ct_logs or _CT_SOFT without a store; -2 for a
 * certificate that does not parse or a leaf whose key is not
 * config->key's, or (7c) a staple init will not send: not a successful OCSPResponse, of no
 * octets or past HTTPASM_TLS_STAPLE_MAX, a length without its response, the leaf's beside a
 * delegated credential past its entry's 65,535 octets of extensions, or a stapled message past
 * 2^24 - 1 octets, or (8c) an SCT list init will not send: a length without its list, under 3
 * or past 65,537 octets, a list length other than the octets after it, a SerializedSCT empty or
 * past the list, the leaf's extensions past 65,535 octets with it (beside the credential's and
 * the leaf's staple, where there are those: 65,531 octets of list at most alone), or an SCT twin
 * past 2^24 - 1 octets; -3 when buffer is too small (config->certificate_length then holds the
 * octets needed: with compression, the CompressedCertificate messages' room by their encoders'
 * bounds - more than they end up taking, so call once with a NULL buffer and 0 capacity to learn
 * it; with staples (7c), the stapled twins - the plain message, and the credential's, again with
 * each response's status_request - with an SCT list (8c), the SCT twins of each message made -
 * again with the list in the leaf's entry - and their compressed messages too).
 * With compression (4g) init runs the encoders: about 88 KiB of stack. */
int httpasm_tls13_server_config_init(httpasm_tls13_server_config *config,
                                     const uint8_t *const *chain, const size_t *lengths,
                                     size_t count, uint8_t *buffer, size_t capacity);
```

<a id="httpasm_tls13_server_init"></a>

### `httpasm_tls13_server_init`

```c
/* Starts a server connection in memory[0..length), at least config->memory octets (the
 * reassembly span, the peer chain's with client authentication or an SNI callback, the
 * validation's room with a trust store (6f), then the output span: a server whose SNI callback
 * switches configurations sizes it for the largest of them - a configuration switched to
 * validates only in a room the started one made, its chain_max no larger, or the handshake ends
 * with internal_error), which the connection uses until it is wiped. The configuration must
 * outlive the connection and stay as init left it while any connection uses it (every
 * connection reads it live). Returns 0, or -1 when length is too small, or when the
 * configuration was edited since init past the bounds that keep a connection inside its memory
 * (the spans' sum over length, 0 or more than 16 groups, 0 or more than 4 suites, a chain_max
 * past HTTPASM_CHAIN_MAX).
 * Footgun: an output_min lowered by hand is not caught; such a connection fails its handshake
 * with internal_error when its flight does not fit, without writing past its spans. */
int httpasm_tls13_server_init(httpasm_tls13_connection *c, const httpasm_tls13_server_config *config,
                              uint8_t *memory, size_t length);
```

<a id="httpasm_tls13_client_config_init"></a>

### `httpasm_tls13_client_config_init`

```c
/* Checks a client's configuration and fills its "out" fields: with a key, the Certificate
 * message built from chain[0..count) (DER certificates, the leaf first) into buffer[0..capacity)
 * and the leaf's public key matched to config->key; the library's groups and suites where none
 * are given; share_count's default; the sizes a connection needs. Without a key, count must be
 * 0 (a chain proves nothing without its key). Returns 0; -1 for no random source, a key without
 * a chain or a chain without a key, a list over its bound or naming a group or suite the engine
 * lacks, a share_count over the groups' count or 4, a flag the engine does not know, a
 * max_message under 512 or too small for the shares' private parts, a key that makes no TLS
 * 1.3 signature, protocols that are not a ProtocolNameList's contents, so many that the largest
 * ClientHello would not fit one record (2^14 octets), a reserved field not zero, a compression
 * bit RFC 8879 does not define (4g), a keylog in a library built without the key log, or (6f)
 * validation's fields apart: a trust store without a clock, chain_max past HTTPASM_CHAIN_MAX, a
 * verify_flags bit not one of httpasm_path_options' four, policies that are not OBJECT
 * IDENTIFIERs (or a length without them), or any of those fields set without a store, (7c)
 * staples without a key and chain, ocsp without ocsp_lengths or the reverse, or
 * HTTPASM_TLS_STATUS_REQUEST without a store, (8b) CT's fields apart as the server
 * configuration's, or (8c) scts or scts_length without a key and chain; -2 for a certificate
 * that does not parse or a leaf whose key is not config->key's, or (7c) a staple or (8c) an SCT
 * list init will not send (as the server configuration's); -3 when buffer is too small
 * (config->certificate_length then holds the octets needed, with compression and a key the
 * compressed messages' room too, with staples the stapled twins', with an SCT list the SCT
 * twins'). With compression and a key (4g) init runs the encoders: about 88 KiB of stack. */
int httpasm_tls13_client_config_init(httpasm_tls13_client_config *config,
                                     const uint8_t *const *chain, const size_t *lengths,
                                     size_t count, uint8_t *buffer, size_t capacity);
```

<a id="httpasm_tls13_client_init"></a>

### `httpasm_tls13_client_init`

```c
/* Starts a client connection in memory[0..length), at least config->memory octets (the
 * reassembly span, the peer-chain span, then the output span), and queues its ClientHello in the
 * output (httpasm_tls13_output: send it, then feed the server's records to
 * httpasm_tls13_receive). The randomness is drawn in a fixed order: the client random (32
 * octets), the legacy_session_id (32), then each share's private parts in the hello's order
 * (X25519MLKEM768: ML-KEM's seed d || z, 64 octets, then X25519's scalar; the SecP hybrids: the
 * ECDH scalar, again while out of range, then the seed); after a HelloRetryRequest, its group's
 * share's; (4f5) offering ECH, then the outer hello's random (32) and the HPKE ikm (Nsk octets of
 * the config's KEM), and with a session the outer hello's GREASE pre_shared_key (its identity with
 * its age, its binder); sending GREASE, its config_id and AEAD selector (2: the AEAD varies, RFC
 * 9849 6.2.1), an X25519 scalar (32) and its payload;
 * then a CertificateVerify's salt or hedging when the server asks for our certificate.
 * options (4f; NULL: none): a server_name for the hello (kept by the connection:
 * httpasm_tls13_server_name), and a session httpasm_tls13_session_save wrote, whose PSK the
 * hello offers (with key shares still: psk_dhe_ke) - only under the server_name the session was
 * got under (RFC 9846 4.7.1-5) - with HTTPASM_TLS_RESUME_EARLY_DATA, and a session that allows
 * it, 0-RTT: offered only under the session's protocol (none, or one the configuration offers
 * again), change_cipher_spec right after the hello, and httpasm_tls13_send sealing early data
 * (up to the session's allowance, in records within its server's record_size_limit) until the
 * server's Finished - CONNECTED's flags then say whether the server took it (EARLY_ACCEPTED) or
 * not (EARLY_REJECTED: it never arrived; sending it again is the caller's choice, and only under
 * the same protocol: httpasm_tls13_alpn, RFC 9846 4.3.10). The session and the configuration must
 * outlive the handshake and stay as given. (4f5) ech_configs, on a configuration with
 * HTTPASM_TLS_CLIENT_ECH: the list's first config the client can use (version 0xfe0d, a KEM and
 * suite of httpasm_hpke_*'s, a public_name of RFC 9849 6.1.7's syntax, no mandatory extension)
 * is offered - the hello built is ClientHelloInner (the server_name, protocols and session the
 * real server is asked for) and what goes out is ClientHelloOuter (the config's public_name, no
 * protocols, the inner hello sealed to the config's key: 6.1); none usable, GREASE (6.1). The list
 * is read during the call alone. HTTPASM_TLS_GREASE_ECH without a list: GREASE (6.2: an
 * encrypted_client_hello no server opens, so connections without ECH look like those with it).
 * httpasm_tls13_ech reports how ECH went; a rejected connection completes the outer handshake
 * (RFC 9849 6.1.7: an empty Certificate when the server asks, then the client's Finished) and
 * fails with ech_required right after it, its retry configs held for the caller.
 * Returns 0; -1 when length is too small or the configuration was edited since init past the
 * bounds that keep a connection inside its memory (nothing written); -3 for options init cannot
 * take: a flag or a reserved field it does not know, a length without its pointer, a server_name
 * that is not a DNS host name, ech_configs or HTTPASM_TLS_GREASE_ECH on a configuration without
 * HTTPASM_TLS_CLIENT_ECH, ech_configs that are not an ECHConfigList (a length not the rest, a
 * config past it, a 0xfe0d config whose contents do not read - anywhere in the list, after a
 * usable config too: the list is read whole), (6f) an identity that is neither a DNS name nor an
 * IP address (httpasm_identity_host's -1), or a configuration with a trust store and neither a
 * server_name nor an identity (a chain naming any server authenticates none) (nothing
 * written); -2 for a session that cannot be offered (not
 * one session_save wrote, past its lifetime or seven days by the configuration's clock, seven
 * days past the full handshake that authenticated the server - a chain of resumptions does not
 * stretch it - no clock to judge it by, no configured suite of its hash, got under another
 * server_name, or - 6f, with a trust store - one whose handshake the engine did not validate, or
 * validated for another reference identity, or - 8b, with ct_logs - whose server's SCTs it did not
 * judge compliant, or - M3 step 9 - a TLS 1.2 session (HTTPASM_TLS_TICKET_TLS12) on a
 * configuration of HTTPASM_TLS_TLS13_ONLY, beside ech_configs (RFC 9849 6.1: no TLS 1.2 session
 * is offered with ECH), or whose TLS 1.2 suite's AEAD no configured suite has: nothing written;
 * start without it). (M3 step 9) A TLS 1.2 session goes in session_ticket (RFC 5077 3.4) - no
 * TLS 1.3 PSK, no 0-RTT whatever the flags - and resumes only with a TLS 1.2 server; -1 when the
 * random source failed, or (4f5)
 * when the chosen config's public key is one HPKE's Encap refuses (an X25519 or X448 key making
 * the all-zero shared secret, a NIST curve point off its curve: RFC 9180 7.1.4 - the config reads,
 * its key's value is found out only by sealing; no hello goes that could not hide its name), or
 * when a configuration whose output_min was edited down leaves no room for the hello (the
 * connection is failed, internal_error, nothing queued: wipe it).
 * The engine proves the server holds its certificate's key; with a trust store (6f) it also
 * validates the chain and holds its end entity to the reference identity, ending the handshake
 * with the reason's alert ("The engines' validation"). Footgun: WITHOUT a trust store, whether
 * the certificate is to be trusted (its issuer, its names, its dates) is the CALLER's decision -
 * look at httpasm_tls13_peer_certificates (or, resumed, httpasm_tls13_resumed's hash of the
 * certificate the session's first handshake proved) before sending or taking any application
 * data: the handshake completes with any server that holds its own certificate's key. Footgun:
 * 0-RTT data is replayable (RFC 9846 8) - send early only what the server may act on twice; and
 * it goes before the server is authenticated at all (the session's validation is all there is). */
int httpasm_tls13_client_init(httpasm_tls13_connection *c, const httpasm_tls13_client_config *config,
                              uint8_t *memory, size_t length,
                              const httpasm_tls13_client_options *options);
```

<a id="httpasm_tls13_receive"></a>

### `httpasm_tls13_receive`

```c
/* Takes the record at the start of in[0..length), opened in place (in is the caller's and is
 * written: decrypted records become their plaintext). Returns the record's octets, consumed,
 * with *event saying what it brought; 0 when no whole record is there yet (nothing consumed);
 * or -1 when the connection failed (event->kind FAILED, event->alert the alert, event->flags
 * HTTPASM_TLS_EVENT_PEER when the peer sent it; ours is queued in the output - unless our
 * close_notify went before: nothing follows it, RFC 9846 6.1). After a failure every call
 * answers the same. Whatever the call answers, output may wait: check
 * httpasm_tls13_output. The engine's randomness is drawn in a fixed order (for replaying a
 * trace): a HelloRetryRequest answering an outer hello whose ECH was rejected (no key opened it,
 * GREASE among those) first draws its encrypted_client_hello's 8 octets (RFC 9849 7.1); then,
 * at the ServerHello, the server random (32 octets); then the key share's private parts in the order its
 * share carries them (X25519MLKEM768: ML-KEM's m, then X25519's scalar; an ECDH scalar drawn
 * again while out of range; P-521's 66 octets with the first masked to its one bit); then the
 * CertificateVerify's (an RSA-PSS salt of the hash's length, or ECDSA hedging of the curve's
 * scalar size; none for EdDSA; none at all when a PSK was taken); then, after the client's
 * Finished, each ticket's ticket_age_add (4 octets) and, sealed by the engine, its salt (16).
 * The stack it needs: about 64 KiB (RSA's signing and FFDHE's frames; 4g's Brotli decoder,
 * taking a compressed Certificate, about as much), touched a page at a time. */
int64_t httpasm_tls13_receive(httpasm_tls13_connection *c, uint8_t *in, size_t length,
                              httpasm_tls13_event *event);
```

<a id="httpasm_tls13_output"></a>

### `httpasm_tls13_output`

```c
/* The octets queued to send: *out and the count (0: none). They stay until _output_done. */
size_t httpasm_tls13_output(const httpasm_tls13_connection *c, const uint8_t **out);
```

<a id="httpasm_tls13_output_done"></a>

### `httpasm_tls13_output_done`

```c
/* Takes n octets (at most what httpasm_tls13_output gave) off the front of the output. */
void httpasm_tls13_output_done(httpasm_tls13_connection *c, size_t n);
```

<a id="httpasm_tls13_send"></a>

### `httpasm_tls13_send`

```c
/* Seals application data into the output, records of up to 2^14 octets each (fewer under the
 * peer's record_size_limit): returns how many octets of data it took (as many as fit: fewer,
 * even 0, when the output is full: drain it and call again); or -1 before our Finished is out,
 * after our close_notify, or after a failure. A KeyUpdate the peer asked for is queued by the
 * receive that read the request - one for all the requests read while we send no data (RFC
 * 9846 4.7.3's single update), the data we send then letting the next request have its own;
 * when the output had no room for it then, it goes first here. Under AES-GCM one of ours goes
 * before the key's 2^24.5 records run out (RFC 9846 5.5). A
 * client offering 0-RTT (4e) may send before the handshake completes: early data, up to its
 * session's allowance (0 once it is spent), until the server's EncryptedExtensions rejects it
 * or its Finished closes it (-1 then until our Finished). (M3 step 9) A TLS 1.2 connection sends
 * once connected - both Finished messages verified (RFC 5246 7.3: -1 before, a resumed server's
 * after its own Finished included; no False Start) - and cannot rekey: under AES-GCM the write
 * key's last record but one ends its data, a call that then takes nothing answering -1 (close
 * the connection: the close_notify still fits). */
int64_t httpasm_tls13_send(httpasm_tls13_connection *c, const uint8_t *data, size_t length);
```

<a id="httpasm_tls13_send_to"></a>

### `httpasm_tls13_send_to`

```c
/* httpasm_tls13_send's work with the records sealed straight into the caller's
 * out[0..capacity) - its socket's send buffer, say - instead of the connection's output: no copy
 * out of the output afterwards, and records as large as the buffer holds (each up to a record's
 * content, as many as fit), where the output's span, sized for the handshake's flight, cuts them
 * small (M2 step 6g: the HTTPS server seals its responses so). Only behind an empty output:
 * while it holds octets (a KeyUpdate, an alert, tickets, a post-handshake answer) nothing is
 * sealed and 0 is returned - send those first, then call again, and the order on the wire holds;
 * likewise when the call itself queues a KeyUpdate owed to the peer (RFC 9846 4.7.3) or due
 * before AES-GCM's record limit (5.5). Returns the plaintext octets taken (0 also when not one
 * octet of content fits), *written the records' octets written into out (0 when nothing was);
 * or -1 as httpasm_tls13_send: before our Finished is out (0-RTT aside), after our close_notify,
 * after a failure. written must not be NULL. */
int64_t httpasm_tls13_send_to(httpasm_tls13_connection *c, const uint8_t *data, size_t length, uint8_t *out,
                              size_t capacity, size_t *written);
```

<a id="httpasm_tls13_close"></a>

### `httpasm_tls13_close`

```c
/* Queues close_notify: nothing more will be sent (the peer may go on sending, and what it sends
 * is still read: RFC 9846 6.1 closes one direction) - no KeyUpdate answer, no post-handshake
 * answer, and no error alert either when the peer's records then fail the connection (the
 * failure is reported by httpasm_tls13_receive alone). Returns 0, or -1 when the connection
 * cannot (failed, already closed, or the output is full). */
int httpasm_tls13_close(httpasm_tls13_connection *c);
```

<a id="httpasm_tls13_abort"></a>

### `httpasm_tls13_abort`

```c
/* Ends the connection with an error alert of the caller's (HTTPASM_TLS_ALERT_*, 1 to 255), as the
 * engine ends one by itself: for what the engine leaves to its caller, a client's certificate above
 * all. The alert is queued (send the output, then close), the keys are gone, and every later call
 * answers HTTPASM_TLS_EVENT_FAILED with it. After httpasm_tls13_close nothing is queued, for nothing
 * may follow a close_notify; nor on a QUIC connection, whose caller closes it with 0x0100 + the alert.
 * Returns 0, or -1 where nothing happened: the connection had failed already, or the number is no
 * error alert (0 is close_notify's). */
int httpasm_tls13_abort(httpasm_tls13_connection *c, uint32_t alert);
```

<a id="httpasm_tls13_hold_tickets"></a>

### `httpasm_tls13_hold_tickets`

```c
/* For a server that judges its clients' certificates itself: called right behind httpasm_tls13_server_init,
 * it keeps the session tickets back from a client that shows a certificate, until httpasm_tls13_give_tickets.
 * Without it they are in the same output as the handshake's end, before anybody could judge: a client that
 * is refused then has them, and whoever comes back with a ticket shows no certificate and is let in
 * (httpasm_tls13_resumed tells of it). A client that shows none, and one that comes with a ticket, get theirs
 * as ever. The server of this library does it by itself where it has a tls_judge. */
void httpasm_tls13_hold_tickets(httpasm_tls13_connection *c);
```

<a id="httpasm_tls13_give_tickets"></a>

### `httpasm_tls13_give_tickets`

```c
/* The client may have its tickets (httpasm_tls13_hold_tickets). Over TLS 1.3 call it once you have judged the
 * certificate, behind CONNECTED: they are queued now, send the output. Over TLS 1.2 their one place is inside
 * the handshake: call it at HTTPASM_TLS_EVENT_AUTHENTICATED, or the client gets an empty one and never any
 * other. Returns 0, also where nothing was held; -1 for a connection that failed. */
int httpasm_tls13_give_tickets(httpasm_tls13_connection *c);
```

<a id="httpasm_tls13_key_update"></a>

### `httpasm_tls13_key_update`

```c
/* Queues a KeyUpdate (request: 1 asks the peer to update its keys too) and moves to the next
 * write key (RFC 9846 4.7.3). One request is outstanding at most: while the peer has not answered
 * our last update_requested with a KeyUpdate of its own, a request goes as update_not_requested
 * (our keys still move). A connection sends 2^48 - 1 KeyUpdates at most (4.7.3's epoch limit; the
 * peer's update_requested is ignored past it). Returns 0, or -1 before the handshake completed,
 * after a failure or close_notify, when the output is full, once the epoch is spent, or (M3 step
 * 9) on a TLS 1.2 connection (no KeyUpdate in TLS 1.2: rekeying is a renegotiation, which the
 * engine never does). */
int httpasm_tls13_key_update(httpasm_tls13_connection *c, int request);
```

<a id="httpasm_tls13_request_certificate"></a>

### `httpasm_tls13_request_certificate`

```c
/* Post-handshake authentication (RFC 9846 4.7.2), a server's: queues a CertificateRequest (16
 * random octets of context, the handshake's signature schemes). The client's answer comes through
 * httpasm_tls13_receive - its Certificate, its CertificateVerify, its Finished, each judged as
 * in the handshake - and ends with HTTPASM_TLS_EVENT_AUTHENTICATED, its chain then
 * httpasm_tls13_peer_certificates' (0 entries: the client declined; whether to go on is the
 * caller's). Application data and KeyUpdates may come before the answer begins, not between its
 * messages (unexpected_message). Returns 0; or -1 with nothing sent: the handshake not
 * completed, a failure or our close_notify, a client that did not offer post_handshake_auth, a
 * connection started without client authentication configured (HTTPASM_TLS_CLIENT_AUTH_REQUEST,
 * _REQUIRE, or _POST to ask only after the handshake: its chain would have no span),
 * a request already outstanding, the random source failing, the output full, a client
 * connection (a client answers requests; it does not make them), (M3 step 9) a TLS 1.2
 * connection (its only such request is a renegotiation, which the engine never makes), or (M5's
 * client, C3d) a connection whose ALPN chose "h2" (RFC 9113 9.2.3: HTTP/2 servers MUST NOT -
 * whether the client offered post_handshake_auth or not, as with a QUIC connection). */
int httpasm_tls13_request_certificate(httpasm_tls13_connection *c);
```

<a id="httpasm_tls13_negotiated"></a>

### `httpasm_tls13_negotiated`

```c
/* What the handshake chose: the suite, the group and the signature scheme (0 for those not
 * chosen yet; the scheme is the server's CertificateVerify's, on both sides - a server chooses
 * it with the suite, from the first ClientHello, so a HelloRetryRequest's connection reports it
 * too). Returns the connection's state's progress: 0 before a ServerHello (a server's until it
 * sent its ServerHello or a HelloRetryRequest; a client's until the server's ServerHello came,
 * even after a HelloRetryRequest, whose suite and group it reports), 1 while the handshake goes
 * on, 2 once connected, -1 after a failure. (M3 step 9) Under TLS 1.2 the suite is TLS 1.2's
 * (0xC02B, 0xCCA8, ...), the group the ServerKeyExchange's, the scheme its signature's
 * SignatureAndHashAlgorithm (ECDSA's 0x0403 on any curve: TLS 1.2 binds none); a resumed TLS 1.2
 * connection exchanged and signed nothing - group and scheme 0. */
int httpasm_tls13_negotiated(const httpasm_tls13_connection *c, uint32_t *suite, uint32_t *group,
                             uint32_t *scheme);
```

<a id="httpasm_tls13_version"></a>

### `httpasm_tls13_version`

```c
/* (M3 step 9) The protocol version the handshake negotiated: 0x0304 (TLS 1.3) or 0x0303 (TLS
 * 1.2), once settled - a server's at the ClientHello it answered, a client's at the server's
 * ServerHello (a HelloRetryRequest settles TLS 1.3); 0 before, and after a failure that came
 * first. The httpasm_tls13_* calls serve both versions; what TLS 1.2 lacks they refuse (see "TLS
 * 1.2" above). A leaf: no side effects. */
int httpasm_tls13_version(const httpasm_tls13_connection *c);
```

<a id="httpasm_tls13_peer_certificates"></a>

### `httpasm_tls13_peer_certificates`

```c
/* The peer's certificate_list as it sent it (each CertificateEntry: cert_data, extensions; the
 * leaf first; walk it with httpasm_tls13_certificate_entry): a server's client's, a client's
 * server's. *list and *length (either may be NULL), valid until the connection is wiped. Returns
 * its entries' count (0: a client sent an empty Certificate, which
 * HTTPASM_TLS_CLIENT_AUTH_REQUEST takes; a server's is never empty), or -1 before the peer's
 * Certificate came (on a server, no client authentication configured; or the handshake not that
 * far). Once the handshake completed with entries, the peer proved it holds the leaf's key;
 * with a trust store in the configuration the engine also validated the chain (6f: below,
 * httpasm_tls13_peer_verified); without one, trusting the chain - for a client, that it names
 * the server it meant to reach - is the caller's decision (see HTTPASM_TLS_CLIENT_AUTH_REQUEST
 * and httpasm_tls13_client_init). */
int httpasm_tls13_peer_certificates(const httpasm_tls13_connection *c, const uint8_t **list,
                                    size_t *length);
```

<a id="httpasm_tls_server_end_point"></a>

### `httpasm_tls_server_end_point`

```c
/* (M5's client, C5) "tls-server-end-point" (RFC 5929 4): what binds an authentication to the TLS connection it goes over,
 * so that a token somebody passes on over a connection of their own is of no use to them. certificate[0..length) is the
 * DER of the certificate the server showed: the first entry of httpasm_tls13_peer_certificates. Writes its hash, by the
 * hash of its own signature's algorithm, SHA-256 where that is MD5 or SHA-1, and returns the octets: 32, 48 or 64. 0: no
 * certificate, or one that RFC 5929 gives no hash to - signed without one (Ed25519, Ed448) or with two -, or whose hash
 * is not known here (SHA-224, the SHA-512 truncations, SHA-3's, SHA-1 inside RSASSA-PSS). The prefix
 * "tls-server-end-point:" is the caller's to put before it. */
int httpasm_tls_server_end_point(const uint8_t *certificate, size_t length, uint8_t out[64]);
```
