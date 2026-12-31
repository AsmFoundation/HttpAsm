# TLS 1.2

TLS 1.2's own documents are obsoleted, yet a current one requires it: RFC 9325 3.1.1, "Implementations MUST
support TLS 1.2". So HttpAsm speaks TLS 1.2 from RFC 5246, 7627 and 8422, within what the current documents
allow: RFC 9325 (as RFC 9852 updates it), RFC 10015 (no finite-field Diffie-Hellman or RSA key exchange), RFC
9155 (no MD5 or SHA-1 signatures) and RFC 9851 (TLS 1.2 is feature-frozen).

## What is spoken

- **Key exchange:** ECDHE alone, over the configuration's X25519, X448 and NIST curves.
- **Suites:** six - TLS 1.3's three AEADs (AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305), as ECDHE_ECDSA's for
  an EC or EdDSA key and ECDHE_RSA's for an RSA one.
- **The extended master secret is required** (RFC 7627; RFC 9325 3.5): handshake_failure without it.
- **signature_algorithms is required** (RFC 9155: no SHA-1).
- **Client authentication** with TLS 1.2's CertificateRequest: ECDSA, RSA-PSS and PKCS #1 v1.5 under SHA-256 and
  SHA-384. No EdDSA client keys, whose signature covers the handshake's messages themselves. Where the server's program judges the certificate, it is asked inside the handshake, once the client's signature
  holds and before its Finished is taken: a client that is refused never has a connection.
- **Resumption by RFC 5077 tickets alone,** never by session id.
- **OCSP stapling** in a CertificateStatus, **SCTs** in the ServerHello, the key log's CLIENT_RANDOM lines.

## What is refused

- **Renegotiation:** a peer's request gets a no_renegotiation warning, and the connection goes on (RFC 5746 4.4);
  HTTP/2, to which renegotiation is an error, ends the connection (RFC 9113 9.2.1).
- **Rekeying:** without renegotiation there is none, so an AES-GCM key's 2^24.5th record ends the connection.
- **False Start:** application data goes only once both Finished messages verified.
- **TLS 1.3's extras:** certificate compression, delegated credentials, ECH, 0-RTT, exporters, key updates,
  post-handshake authentication.
- **TLS 1.0 and 1.1** (RFC 8996): protocol_version.

## Downgrades

A server that answers in TLS 1.2 while it speaks TLS 1.3 ends its ServerHello random with `DOWNGRD\x01` (RFC
9846 4.1.3). A client that offered TLS 1.3 and gets a TLS 1.2 answer carrying it ends with illegal_parameter:
TLS 1.3 was taken out of its hello on the way. A TLS 1.2 answer after a HelloRetryRequest, or to a hello that
offered 0-RTT, is refused.

## A client

A client offers TLS 1.2 beside 1.3 unless its configuration is TLS 1.3 alone or it offers ECH: its hello adds
each TLS 1.3 suite's two TLS 1.2 twins, PKCS #1 v1.5 signature schemes after the 11 TLS 1.3 ones, uncompressed
point formats, the extended master secret, an empty renegotiation_info and session_ticket. A TLS 1.2 server's
answer must agree with all of it.

## Proven by

The registry's rows of the TLS 1.2 documents (milestone 3's gate), BoGo's TLS 1.2 cases, tlsfuzzer's TLS 1.2
scripts, and interop both ways: OpenSSL, GnuTLS, BoringSSL and rustls each held to TLS 1.2 by its own options
(357 cases at milestone 3's end, every one passing), and Windows' Schannel (see
[Interop](../../proof/interop.md)).
