# Certificates in HttpAsm

Whether a peer is who it claims to be is answered by its certificate chain. HttpAsm reads and judges chains
itself, from RFC 5280 and the ITU-T's X.680, X.690 and X.509, with the documents around them: RFC 9618's
policy graph, RFC 4158's path building, RFC 9525's service identity, RFC 6960's OCSP, RFC 6962's Certificate
Transparency, RFC 7292's PKCS #12.

## The layers

| Layer | Page | What it does |
|---|---|---|
| Encodings | [Encodings and keys](encodings.md) | ASN.1's BER and DER read in place, DER written back to front, PEM in constant time, private keys from every format |
| Certificates | [X.509](x509.md) | a certificate's structure, its names (RFC 4518's LDAP StringPrep), every extension the profile defines |
| Signatures | [Signatures](signatures.md) | a certificate, a CRL or an OCSP response verified under its AlgorithmIdentifier; SHA-1 refused |
| Anchors | [Trust stores](trust-stores.md) | the certificates a caller trusts, indexed by name, from files or the system |
| Paths | [Path building and validation](validation.md) | a valid path from what a peer sent to an anchor, by RFC 5280 6.1 and RFC 4158 |
| Names | [Server identity](identity.md) | whether the end entity names the service the client meant |
| Status | [Revocation](revocation.md) | CRLs and OCSP responses, held, stapled or fetched |
| Fetching | [Fetching and online verification](online.md) | what a chain lacks, fetched over http under an address policy, cached |
| Logs | [Certificate Transparency](transparency.md) | SCTs verified against the logs a client trusts, under a policy |
| Files | [PKCS #12](pkcs12.md) | a .pfx's key and certificates, opened with a password |

## Where the validation runs

- **In the TLS engines,** when a configuration holds a trust store: a client judges the server's chain as its
  Certificate arrives - its name first, then the path, its revocation, its SCTs - and a server judges a
  client's chain. A chain that fails ends the handshake with the alert for its reason.
- **On its own,** through `httpasm_chain_verify` (from what it is given) and `httpasm_chain_verify_online`
  (fetching what is missing).

All of it is public data: none of it is constant time, except where a secret is handled - private keys and
PKCS #12's passwords.

## Proven by

The registry's rows of milestone 3's 36 documents (RFC 5280 with its updates, the identity, revocation, CT and
PKCS documents), x509-limbo's 9,807 cases (29 deviations on record, each with its reason), a differential
against OpenSSL's verdicts (228 differences, each triaged), twenty public chains against a distribution's 112
roots, Wycheproof's signature files, the certificate fuzzers, and interop (see
[Conformance](../../proof/conformance.md)).
