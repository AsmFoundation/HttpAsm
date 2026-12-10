# Revocation

A certificate may be revoked before it expires. HttpAsm judges a path's certificates by the evidence a caller
holds - CRLs and OCSP responses - by RFC 5280 6.3 and RFC 6960, during path validation.

## CRLs

`httpasm_crl_read` reads a certificate revocation list whole and checks it (RFC 5280 5); a cursor walks its
entries, and its extensions are read.

A **CRL store** holds the CRLs a caller has, each read, checked and indexed once, when added:

- **refused when RFC 5280 says it cannot be used;**
- **its entries sorted by serial,** so finding a certificate is a binary search: a CRL of a million entries
  answers in twenty comparisons, where a walk would read them all;
- **indexed by its issuer's canonical form,** as a trust store indexes its anchors.

**A CRL's signature is verified in each validation,** by the key of the issuer the certificate's own path proves
(RFC 5280 6.3.3), not when it is added: a CRL can be added before, and whatever, the anchors it will chain to.

A newer CRL of a scope is added beside the older one, in any order: validation searches every CRL of a
certificate's issuer for its listing, then takes the current ones newest first. Delta CRLs are taken with their
base; a hold revokes while the newest CRL lists it.

## OCSP

`httpasm_ocsp_response_read` reads a response whole (RFC 6960, with RFC 9654's nonce and RFC 9919's profile); a
cursor walks its single responses; a request is written with the DER writer. A response is evidence for the
certificate its CertID names when it is:

- **signed by the certificate's issuer, or a responder its issuer authorized** (RFC 6960 4.2.2.2);
- **current** (RFC 9919 5): nextUpdate present, thisUpdate ≤ the time ≤ nextUpdate.

Responses come stapled by a TLS peer (see [The TLS engines](validation.md#in-the-tls-engines)), supplied by the
caller, or fetched (see [Fetching](online.md)). They are judged before the CRLs, and a CRL's listing still revokes
after a "good".

## The rules a caller chooses

| Flag | Means |
|---|---|
| (none) | every certificate of the path judged, hard: an undetermined status fails the path |
| `HTTPASM_REVOCATION_END_ENTITY` | the end entity alone |
| `HTTPASM_REVOCATION_SOFT` | an undetermined status passes |

**Footgun:** a TLS server staples its leaf's response alone. With the default flags and no CRLs for the CAs,
every handshake would end certificate_unknown: judge the end entity alone, or hold the CAs' CRLs.

**Footgun:** a stapled response expires at its nextUpdate. A server refreshes its staples by initializing a new
configuration with fresher ones, as for a new certificate; a stale staple makes a client end the handshake
(bad_certificate_status_response).

## Proven by

The registry's rows of RFC 5280 5 and 6.3, RFC 6960, 9654 and 9919, the CRL, OCSP and revocation fuzzers, and
x509-limbo's revocation cases.
