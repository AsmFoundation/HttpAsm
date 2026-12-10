# Path building and validation

## Validation

`httpasm_path_validate` judges a prospective path - an anchor and the certificates below it, down to the end
entity - at a time, for a purpose and a set of policies (RFC 5280 6.1):

- **each certificate** read, its issuer name compared with the subject above it (RFC 5280 7.1), its signature
  verified by the key above it, its validity held to the time;
- **every certificate that issues another** a v3 CA (basicConstraints' cA), with keyCertSign when it has
  keyUsage, within every pathLenConstraint above it;
- **every name below a CA** - its subject, its subjectAltName's names, an emailAddress in a subject without
  subjectAltName - within that CA's name constraints, in every form the library can compare: dNSName,
  rfc822Name, a URI's host, iPAddress (address and mask), directoryName. A name of another form that a CA
  constrains (x400Address, ediPartyName, registeredID, otherName) refuses the path, as RFC 5280 4.2.1.10 asks of
  a validator that cannot compare it;
- **certificate policies by RFC 9618's policy graph,** with policy mappings, requireExplicitPolicy,
  inhibitPolicyMapping and inhibitAnyPolicy, its size linear in the input - the graph RFC 9618 put in place of
  RFC 5280's tree, whose size could grow exponentially;
- **a critical extension the library does not process** refuses its certificate;
- **the purpose** asked of the end entity's extKeyUsage, and of every CA's that has one.

Beyond RFC 5280 6.1, as validators practice it: the anchor's own constraints (see
[Trust stores](trust-stores.md)); a CA's extKeyUsage restricting the paths below it; a certificate twice in a
path refusing it.

## Building

A peer's certificates arrive as TLS's certificate_list has them: the end entity first, the rest in any order,
with extraneous ones, repeats, the root itself, cross-signed variants (RFC 9846 4.4.2). `httpasm_chain_verify`
searches for a valid path - RFC 4158's forward direction, depth-first:

1. The path starts as the end entity and grows at its top by the top's issuer.
2. At each top, the store's anchors of the top's issuer name are tried first - each a validation of the path
   under it - then the received certificates whose subject is that name, each searched above in full before the
   next.
3. The first valid path is the answer: the shortest along each branch, anchors first.

The candidates for one top are sorted as RFC 4158 3.5 suggests: matching key identifiers first (they only sort,
never rule out), the time within validity before outside it, a candidate that can issue before one that cannot.
A candidate that cannot make a valid path is tried last, not ruled out, so when nothing is valid, its
validation's error is the answer.

**Loops and work are bounded:** a subject name, subjectAltName and public key may appear once in a path (RFC
4158 2.4.2), the path's length and the search's work are capped, and a search past its bound answers
`HTTPASM_PATH_ERROR_WORK`.

## In the TLS engines

A configuration with a trust store makes the engine validate the peer's chain as its Certificate arrives,
before its CertificateVerify:

1. **A client first holds the end entity to the name it meant to reach** (see [Server identity](identity.md)),
   before any path is searched, so a chain for another name costs one certificate's read.
2. **The path** is built and validated for the peer's role (serverAuth or clientAuth), at the configuration's
   clock's time, under its flags and policies.
3. **Revocation** is judged by the configuration's CRLs and the peer's stapled OCSP responses (see
   [Revocation](revocation.md)).
4. **CT** is judged by the configuration's logs and policy (see [Certificate Transparency](transparency.md)).

A chain that fails ends the handshake with the alert for its reason (RFC 9846 6.2): unknown_ca (no path to an
anchor), certificate_expired, unsupported_certificate, bad_certificate (a broken rule, a refused algorithm, or a
name that is not the reference identity), certificate_revoked, certificate_unknown (status undetermined, a list
too long, a search past its bounds). A server checks no identity: which client it is, is the application's to
decide from the validated chain.

## Proven by

The registry's rows of RFC 5280 6, RFC 9618 and RFC 4158; x509-limbo's 9,807 cases, each verdict equal to
limbo's or listed among the 29 deviations with its reason (a listed case whose verdict comes to agree fails the
suite too); the 228-difference differential against OpenSSL's verdicts, each triaged; the path and chain fuzzers.
