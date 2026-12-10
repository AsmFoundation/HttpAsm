# Certificate Transparency

Certificate Transparency (RFC 6962) makes CAs publish every certificate they issue in public, append-only logs,
so a misissued certificate is seen. A log answers a submission with a Signed Certificate Timestamp (SCT), its
promise to include the certificate; a client checks that a server's certificate comes with enough SCTs from logs
it trusts.

## Where SCTs come from

- **The certificate's own extension:** SCTs for its precertificate, which the logs saw before it was issued;
- **the TLS extension** signed_certificate_timestamp;
- **the stapled OCSP response's single response:** SCTs for the certificate itself.

## How one is judged

Each SCT's log is found among the logs the client trusts (`httpasm_ct_log`, each with its key, operator, state
and the notAfter interval it accepts), its timestamp held to the time - one stamped after the time judged at is
refused (RFC 6962 5.2) - and its signature verified by the log's key over the entry it stands for, **rebuilt as
parts and never copied**:

- an x509_entry over the certificate's DER;
- a precert_entry over the SHA-256 of the issuer's key and the certificate's TBSCertificate re-encoded without its
  SCT list - the extension left out and the lengths around it written again, as the precertificate was.

RFC 9162's version 2 (experimental, unused by browsers) is read too, wherever a list holds it, and judged against a
log the caller names by its OID.

**No log list is built in:** Chrome's and Apple's lists give each log's key, operator, state and interval, and the
caller loads them.

## The policy

`httpasm_ct_check` judges a certificate's SCTs under a policy (`httpasm_ct_policy`), whose zeros are Chrome's and
Apple's numbers:

| | Default |
|---|---|
| The certificate's own valid SCTs, from distinct logs, for a lifetime of 180 days or less | 2 |
| ... for a longer lifetime | 3 |
| Delivered SCTs (TLS, OCSP), from distinct logs | 2 |
| Distinct operators among them | 2 |
| At least one from a log qualified, usable or read-only now | yes |

The verdicts: compliant, no SCTs, too few, too few operators, none from a current log.

## In the TLS engines

A configuration with CT logs judges the peer's SCTs once its path is valid, and a chain that does not comply ends
the handshake - or, with `HTTPASM_TLS_CT_SOFT`, is recorded (`httpasm_tls13_peer_ct`) and the handshake goes on:
for a deployment measuring CT before it enforces it. A server can deliver its own SCTs in the TLS extension.

## Proven by

The registry's rows of RFC 6962 and RFC 9162, the CT fuzzer, and the public chains' real SCTs - issued by today's
CAs, signed by Google's, Cloudflare's and DigiCert's logs - verified against Chrome's log list as fetched for the
tests, which proves the precertificate's rebuild on what the Web PKI really issues.
