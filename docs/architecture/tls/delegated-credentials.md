# Delegated credentials

A delegated credential (RFC 9345) is a short-lived key that a certificate's owner delegates TLS authentication
to: a front end serves with a key that expires within days, while the certificate's own key stays with its
owner, who need not hand it to every machine that terminates TLS.

## Making one

`httpasm_tls_delegated_credential_make` signs a credential with the certificate's key:

- **the certificate** must carry the DelegationUsage extension and keyUsage with digitalSignature - a peer refuses
  a credential from any other;
- **the credential's key** is an EC, Edwards or RSASSA-PSS key, never rsaEncryption;
- **its validity** is counted in seconds after the certificate's notBefore, must end before the certificate's
  notAfter, and may not reach more than seven days past now (RFC 9345 4.1.3).

## Using one

- **A server** with a credential and its key in its configuration sends it - in place of the leaf's key - to a
  client that offers delegated_credential with its schemes and, by the clock, while it has not expired;
  otherwise the leaf's key serves as without one.
- **A client** with `HTTPASM_TLS_CLIENT_DELEGATED_CREDENTIALS` offers them, validates a server's credential
  against the clock, and verifies the CertificateVerify with its key; `httpasm_tls13_peer_delegated` reports it.
- **The same both ways for client certificates** (`HTTPASM_TLS_DELEGATED_CREDENTIALS` on a server).

A credential is TLS 1.3's: TLS 1.2 handshakes ignore it.

## Proven by

RFC 9345's registry rows and the delegated-credential fuzzer.
