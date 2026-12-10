# Path building

Path building (M3 step 6d): a valid path from the certificates a peer sent to an anchor of a trust store. They arrive as TLS's certificate\_list has them - the end entity first, the rest in any order, with extraneous ones, repeats, the root itself, cross-signed variants (RFC 9846 4.4.2: "implementations SHOULD be prepared to handle potentially extraneous certificates and arbitrary orderings"). The search is RFC 4158's forward direction, depth-first: the path \[certificates\[0\]\] grows at its top by the top's issuer. At each top, the store's anchors of the top's issuer name are tried first - each a validation of the path under it (httpasm\_path\_validate, with the options given) - then the received certificates whose subject is that name are taken into the path in turn, each searched above in full before the next. The first path valid is the answer: the shortest along each branch, anchors coming first. The order of the candidates for one top, anchors among anchors and received among received (RFC 4158 3.5's sorting; ties keep the store's or certificate\_list's order): - 3.5.12: the top's authorityKeyIdentifier keyIdentifier equal to the candidate's subjectKeyIdentifier first, then candidates where either is absent, then those where they differ (key identifiers only sort: they never rule out - 3.5.12's NOTE); - 3.5.4: the time within the candidate's validity before outside it; - 3.5.1, 3.5.3: a candidate that can issue - a v3 certificate with basicConstraints' cA, keyCertSign when it has keyUsage, no critical extension the library does not process, the purpose asked in its extKeyUsage; an anchor: the anchor's own checks (none under HTTPASM\_PATH\_ANCHOR\_AS\_GIVEN) - before one that cannot. A candidate that cannot make a valid path is tried last, not ruled out, so when nothing is valid its validation's error is the answer (3.5.4's NOTE asks for a meaningful error). Loops (RFC 4158 2.4.2, 5.2): a subject name (RFC 5280 7.1), subjectAltName and public key appear once in a path, the anchor's included - a candidate that repeats a certificate of the path, or its name, names and key, is passed over at that top. A received certificate whose DER repeats an earlier one's is passed over everywhere (its searches would be the earlier one's); one after the first that does not read (httpasm\_certificate\_read, \_extensions) or is RFC 9925 unsigned is extraneous - never taken into a path (the end entity's is the answer: MALFORMED, UNSIGNED). The end entity trusted as itself: an anchor whose DER is certificates\[0\]'s (a self-issued certificate the store holds) ends the path of that certificate alone, validated with HTTPASM\_PATH\_ANCHOR\_AS\_GIVEN: checked as an end entity (its validity, critical extensions, purpose, policies; under HTTPASM\_PATH\_STRICT the profile, its serialNumber and key identifiers included), never as a CA, and its signature not verified - it is the anchor's own, which begins the path (httpasm\_path\_validate's rule: a root self-signed under SHA-1 is still trusted as itself) - a trusted self-signed certificate is a chain of one, as OpenSSL and Go take it. Names: each received certificate's subject and issuer are canonicalized once (httpasm\_name\_canonical) and hashed as the store hashes its anchors' subjects, so finding a top's received issuers costs a comparison of 64 bits a certificate; two names of one hash by collision only cost a validation, which refuses the path at the name (ISSUER). A name whose canonical form passes 8 KiB chains to nothing (no anchor's is that long). Bounds (cross-signed certificates can make a peer's paths exponential in number): the paths validated hold HTTPASM\_CHAIN\_SIGNATURES certificates in all - a validation verifies a signature a certificate at most, the search's dominant cost - and HTTPASM\_CHAIN\_STEPS received certificates are taken into paths at most (each a pass over the received certificates). Past either the search stops: HTTPASM\_PATH\_ERROR\_WORK. A list holds HTTPASM\_CHAIN\_MAX certificates and a path HTTPASM\_PATH\_MAX (what 6c validates): a candidate that would make a path longer is passed over, and when nothing else is found the answer is HTTPASM\_PATH\_ERROR\_LENGTH. The work is the caller's room (httpasm\_chain\_work); nothing is allocated. Certificates are public: nothing is constant time.

**In this section:** [`httpasm_chain_result`](#httpasm_chain_result) · [`httpasm_chain_work`](#httpasm_chain_work) · [`httpasm_chain_verify`](#httpasm_chain_verify) · [`httpasm_chain_verify_fn`](#httpasm_chain_verify_fn)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
/* The certificates a list may hold (a certificate_list of more is HTTPASM_PATH_ERROR_LENGTH):
 * 64 - x509-limbo's BetterTLS path building sends 36, OpenSSL's default bound on a Certificate
 * message (100 KiB) holds about as many as this. A path takes at most HTTPASM_PATH_MAX of them. */
#define HTTPASM_CHAIN_MAX 64
```

```c
/* One search's bounds: the certificates the paths validated hold in all (a path of n certificates
 * costs n: up to n signatures verified), and the received certificates taken into paths. */
#define HTTPASM_CHAIN_SIGNATURES 128
#define HTTPASM_CHAIN_STEPS 1024
```

```c
/* httpasm_path_result.error, beside 6c's: no path from the end entity reaches an anchor of the
 * store. Its index: the received certificate whose issuer was found nowhere - no anchor, no
 * received certificate that is not a loop - at the deepest place the search reached (the first
 * such there). */
#define HTTPASM_PATH_ERROR_UNTRUSTED    20
```

```c
/* httpasm_path_result.error under HTTPASM_PATH_STRICT (M3 6g): a certificate of the path, or the
 * anchor's, breaks a rule of RFC 5280's profile - the MUSTs of its section 4 that a validator can
 * see on a certificate: a serialNumber that is zero, negative or past 20 octets (4.1.2.2: the
 * path's certificates - an anchor is revoked by its removal, never by serial, and Starfield Root
 * G2's is 0); a CA
 * (cA TRUE) with an empty subject, or an empty subject without a critical subjectAltName
 * (4.1.2.6, 4.2.1.6 - an empty issuer, 4.1.2.4, is httpasm_certificate_read's own refusal,
 * MALFORMED with or without the flag); no authorityKeyIdentifier's keyIdentifier in a
 * certificate of the path that is not self-issued (4.2.1.1 - an anchor is trusted as given, 6.1.1
 * (d), so its own is not judged: a cross-signed anchor needs none); no subjectKeyIdentifier in a
 * CA, the anchor too (4.2.1.2); a
 * certificate that issues (and the anchor) without keyUsage (4.2.1.3) or without a critical
 * basicConstraints (4.2.1.9); keyCertSign without cA, a pathLenConstraint without cA or beside a
 * keyUsage without keyCertSign (4.2.1.9); nameConstraints outside a CA, not critical, or with a
 * dNSName base that is no domain name - a leading or trailing "." (4.2.1.10); policyConstraints
 * or inhibitAnyPolicy not critical (4.2.1.11, 4.2.1.14); authorityKeyIdentifier,
 * subjectKeyIdentifier, subjectDirectoryAttributes, freshestCRL, authorityInfoAccess or
 * subjectInfoAccess critical (4.2.1.1, 4.2.1.2, 4.2.1.8, 4.2.1.15, 4.2.2.1, 4.2.2.2). "Self-issued"
 * is 6.1's: issuer and subject the same name (a root, or a key rollover's certificate). Its
 * index names the certificate. A TLS engine answers it bad_certificate. */
#define HTTPASM_PATH_ERROR_PROFILE      21
```

```c
/* httpasm_path_result.error with options->revocation (M3 step 7a): a certificate of the path is
 * revoked - an authentic CRL of its scope lists it (its issuer's key made the CRL's signature,
 * the issuer's certificate certifies that key for cRLSign: RFC 10007) with a reason other than
 * certificateHold or removeFromCRL, current or not (revocation is permanent: a stale CRL's listing
 * stands, so an attacker withholding newer CRLs cannot take it back, and an older CRL added after
 * a newer one cannot hide it), or the newest current one that covers it lists it on hold
 * (certificateHold), the newest current delta CRL of its scope first (removeFromCRL there releases
 * a hold). x509-limbo's revocation-date-in-future and -before-not-before: listed is
 * revoked, whatever the revocationDate. result->reason holds the entry's CRLReason, ->index the
 * certificate. A TLS engine answers certificate_revoked. */
#define HTTPASM_PATH_ERROR_REVOKED      22
```

```c
/* httpasm_path_result.error with options->revocation, without HTTPASM_REVOCATION_SOFT: a
 * certificate's status is undetermined - no current, authentic CRL of the store covers it for
 * every reason (RFC 5280 6.3.3's UNDETERMINED: none of its issuer's, its distribution points'
 * scopes not all covered, stale, of a signature its issuer's key did not make, ...).
 * result->reason says why (HTTPASM_REVOCATION_WHY_*), ->index which certificate. A TLS engine
 * answers certificate_unknown (RFC 9846 6.2: an unspecified issue that makes it unacceptable). */
#define HTTPASM_PATH_ERROR_REVOCATION_UNKNOWN 23
```

<a id="httpasm_chain_result"></a>

### `httpasm_chain_result`

```c
/* A search's answer (64 octets, struct id 64). */
typedef struct httpasm_chain_result {
    httpasm_path_result path;           /* the verdict. On 0: the path found's (its policy set, in the
                                           work room). On -1: why the first path that reached an
                                           anchor is not valid (the most plausible: the candidates
                                           sorted), else LENGTH when a path was cut past
                                           HTTPASM_PATH_MAX, else UNTRUSTED; WORK past a bound;
                                           LENGTH, MALFORMED or UNSIGNED for the list or the end
                                           entity. Its index names a received certificate (0 the end
                                           entity), count for the anchor, -1 the path or the list */
    const httpasm_trust_anchor *anchor; /* on 0: the path's anchor (the store's); (7d) on -1 with a
                                           path that reached an anchor, the anchor of the path the
                                           verdict concerns; NULL otherwise */
    const uint32_t *order;              /* on 0: the path as indices into certificates, from the end
                                           entity (0) up - in the work room; (7d) on -1, the
                                           verdict's path when one reached an anchor (so the next
                                           index up from the one path.index names is its issuer,
                                           or the anchor past the last); NULL otherwise */
    uint32_t length;                    /* the path's certificates (the anchor not counted): on 0,
                                           and on -1 with order */
    uint32_t validations;               /* paths httpasm_path_validate was asked about */
    uint64_t reserved;
} httpasm_chain_result;
```

<a id="httpasm_chain_work"></a>

### `httpasm_chain_work`

```c
/* The work room a search over count received certificates needs: 74,240 octets and 1,664 a
 * certificate up to HTTPASM_PATH_MAX, 512 a certificate past it (111,104 + 512 count; 143,872 at
 * 64) - a slot a certificate for its parts and its names' hashes; for the longest path the list
 * can make, a depth's candidates a certificate and httpasm_path_work's room. SIZE_MAX past
 * HTTPASM_CHAIN_MAX. */
size_t httpasm_chain_work(size_t count);
```

<a id="httpasm_chain_verify"></a>

### `httpasm_chain_verify`

```c
/* Builds and validates a path from certificates[0] (the end entity) through any of the others to
 * an anchor of store, as above, each path validated under options (6c's: the time, flags, purpose
 * and user-initial-policy-set). Returns 0 when a path is valid (result's path verdict 0, anchor,
 * order and length the path); -1 when none is (result->path says why); -2 when work_size is
 * smaller than httpasm_chain_work(count), or store, certificates, lengths, options or work is
 * NULL, options->policies holds anything but OBJECT IDENTIFIERs, or (7b) options->revocation's
 * OCSP block is one httpasm_path_validate refuses (nothing read; the verdict
 * HTTPASM_PATH_ERROR_WORK, its index -1, as httpasm_path_validate's -2; result NULL: -2 and
 * nothing written). A count of 0 or past
 * HTTPASM_CHAIN_MAX is HTTPASM_PATH_ERROR_LENGTH (-1), judged before the arguments. The result's
 * pointers point into work, store, the certificates and options->policies: they hold while those
 * do. The store is only read - searches over one store may run on any threads at once, each with
 * its own room. Needs about 10 KiB of stack (httpasm_path_validate's, httpasm_name_equal's; (7a)
 * revocation's checks under the validation's frames add less than a kilobyte) - about 12.5 KiB
 * when (7b) OCSP responses are judged: a delegated responder's certificate named byName and
 * checked by the CRLs in a nested check, the deepest (tests/native/stack: 12,664 octets since
 * 7d's second CRL store - the walk across both, rv_next, a frame deeper). */
int httpasm_chain_verify(httpasm_chain_result *result, const httpasm_trust_store *store,
                         const uint8_t *const *certificates, const size_t *lengths, size_t count,
                         const httpasm_path_options *options, void *work, size_t work_size);
```

<a id="httpasm_chain_verify_fn"></a>

### `httpasm_chain_verify_fn`

```c
/* (7d3) A search in httpasm_chain_verify's place: its contract exactly - the same arguments, the
 * same answers (0, -1 with result->path saying why, -2 refused), the result's pointers into work -
 * with a context first. A TLS configuration's verify (both roles) is one: the engine calls it
 * where it would call httpasm_chain_verify, giving it the configuration's verify_room of work room
 * (or httpasm_chain_work's when larger). httpasm_online_verify (outer library) is the library's
 * own, over an online object. What the engine relies on: the answer and *result alone - after a 0
 * it reads the end entity's extensions itself, never the room, so a search need not be
 * httpasm_chain_verify underneath; result->path.ocsp indexes options->revocation->ocsp as given
 * (the peer's staples, the end entity's first), a response the search adds of its own going after
 * them - Footgun: an end entity's staple outranked by such a response is no longer the one whose
 * word its status took, and the handshake ends bad_certificate_status_response (RFC 6066 8, 7c);
 * any answer but 0 and -1, or a -1 whose path.error is NONE or none the alert table knows, ends
 * the handshake internal_error; result's order and anchor must hold while the connection lives
 * (httpasm_tls13_peer_verified hands them out). */
typedef int (*httpasm_chain_verify_fn)(void *context, httpasm_chain_result *result,
                                       const httpasm_trust_store *store,
                                       const uint8_t *const *certificates, const size_t *lengths,
                                       size_t count, const httpasm_path_options *options,
                                       void *work, size_t work_size);
```
