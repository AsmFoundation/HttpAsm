# Path validation

Path validation (RFC 5280 6.1, with RFC 9618's policy graph), M3 step 6c: whether a prospective certification path - a trust anchor (a store's: httpasm\_trust\_store\_next) and the certificates below it, down to the end entity - is valid at a time, for a purpose and a set of policies. Each certificate is read, its issuer name compared with the subject above it (RFC 5280 7.1), its signature verified by the key above it (httpasm\_certificate\_verify: SHA-1 and the other algorithms the library refuses fail the path), its validity held to the time; every certificate that issues another must be a v3 CA (basicConstraints' cA), with keyCertSign when it has keyUsage, within every pathLenConstraint above it; every name below a CA (its subject, its subjectAltName's names, and an emailAddress in a subject without subjectAltName) within that CA's name constraints, in every form the library can compare - dNSName, rfc822Name, uniformResourceIdentifier (its host), iPAddress (address and mask), directoryName (RDNs from the root, RFC 5280 7.1's comparison) - and a name of another form a CA constrains (x400Address, ediPartyName, registeredID, otherName) refusing the path, as 4.2.1.10 asks of a validator that cannot compare it; certificate policies by RFC 9618's graph, with policy mappings, requireExplicitPolicy, inhibitPolicyMapping and inhibitAnyPolicy, its size linear in the input; a critical extension the library does not process refusing its certificate (4.2); and the purpose asked of the end entity's extKeyUsage, and of every CA's that has one. Beyond RFC 5280 6.1, as validators practice it: the anchor's own certificate is held to its validity, basicConstraints (a CA; its pathLenConstraint counts), keyUsage (keyCertSign), name constraints and extKeyUsage (RFC 5937's trust anchor constraints, as OpenSSL, Go, BoringSSL and Windows apply them; HTTPASM\_PATH\_ANCHOR\_AS\_GIVEN reads RFC 5280 to the letter instead); a CA's extKeyUsage restricts the paths below it (RFC 5280 leaves that to the application); a certificate twice in a path refuses it (6.1's MUST NOT). Which name the end entity must carry (RFC 9525's service identity) is step 6e's. Revocation (M3 step 7a), when options-\>revocation is given: 6.1.3 (a)(3) - each certificate not revoked - by RFC 5280 6.3's CRL processing over the CRLs of a store (httpasm\_crl\_store), for every certificate of the path or the end entity alone (HTTPASM\_REVOCATION\_END\_ENTITY), a CA's while its issuer's key is the working key (the CRL's signer is its issuer: the same anchor by construction, 6.3.3 (f)), the end entity's after its other checks. For each of the certificate's CRL distribution points, then for the CRLs of its issuer that name none (6.3.3's last step: the issuer as the point's name): the CRLs of the point's CRL issuer (the certificate's issuer, or the cRLIssuer of an indirect CRL - which the library authenticates only when it is the anchor or a CA of the path above the certificate) whose scope covers it - the issuing distribution point's name meeting the point's (RFC 5280 7's comparisons: directoryNames by 7.1, dNSNames and hosts without regard to case, URIs as 7.4 prepares them (httpasm\_uri\_equal, M3 step 10a), nameRelativeToCRLIssuer completed under its CRL issuer), onlyContainsUserCerts and onlyContainsCACerts against basicConstraints' cA, the reasons of onlySomeReasons and the point - each adding reasons not yet covered (6.3.3 (e)), its issuer certified for cRLSign (RFC 10007: a v3 issuer certificate must have keyUsage with it; not judged for an anchor under HTTPASM\_PATH\_ANCHOR\_AS\_GIVEN, which is its name and key alone), and its signature made by the issuer's key. Every such CRL is searched first, current or not: a listing for good in any authentic one revokes (HTTPASM\_PATH\_ERROR\_REVOKED says when), so the answer never depends on the order the store's CRLs were added in. Then the current ones (thisUpdate \<= time \<= nextUpdate), newest thisUpdate first (OpenSSL's choice), each with the newest current delta CRL of its scope applied first (5.2.4's conditions: the same issuer, issuing distribution point and authority key identifier, base \<= the complete CRL's number \< the delta's), add their reasons - a hold revokes while the newest of them lists it; covering every reason (keyCompromise through aACompromise) determines UNREVOKED. OCSP (M3 step 7b), before the CRLs, when options-\>revocation holds responses (RFC 6960 with RFC 9919's client rules): every response read, a successful one without a critical extension the library does not understand walked for single responses of the certificate's CertID - its hash SHA-1, SHA-256, SHA-384 or SHA-512, issuerNameHash that hash of the certificate's issuer field (its DER as the certificate holds it: 6960 4.1.1) - or of the issuer certificate's subject, where a CA writes its name otherwise there (OpenSSL's and Go's CertIDs hash the subject; either names the CA the path chains to) -, issuerKeyHash of the issuer key's subjectPublicKey bits, the certificate's serial. One counts when its response is authentic (6960 4.2.2.2): signed by the issuer's own key - the responderID naming it, byKey (SHA-1 of its key's bits) or byName - or by a delegated responder among the response's certs, issued by the issuer's very key (a delegation under another key of the issuer's name does not count), with extKeyUsage id-kp-OCSPSigning itself, keyUsage (when present) digitalSignature or nonRepudiation, no critical extension the library does not process, current, and not revoked - id-pkix-ocsp-nocheck, or the store's CRLs judging it as any certificate of its issuer, undetermined passing only under HTTPASM\_REVOCATION\_SOFT. Revoked for a reason other than certificateHold (or none): REVOKED, current or not. Good, on hold and unknown count current alone (RFC 9919 5: nextUpdate present - none is rejected -, thisUpdate \<= time \<= nextUpdate), and the newest thisUpdate of them has the word, of a tie a hold before good before unknown: a hold is REVOKED (certificateHold); good determines UNREVOKED - though every CRL of the certificate's scope is still searched for a listing, which revokes as above (a permanent revocation an authentic CRL states outweighs a responder's good, which may be older); unknown leaves the status to the CRLs. The answer never depends on the responses' order. A nonce in a response is not looked at (RFC 9919 5: the caller that sent one checks it). Undetermined is HTTPASM\_PATH\_ERROR\_REVOCATION\_UNKNOWN, unless HTTPASM\_REVOCATION\_SOFT. Not judged: the anchor's own certificate at the top of a path (an anchor is trusted as given, and revoked by its removal), and a certificate with noRevAvail or ocsp-nocheck (RFC 9608 4: 6.1.3 (a)(3) is skipped for it). The work is the caller's room (httpasm\_path\_work(count) octets): nothing is allocated, and the bounds hold whatever the certificates say - HTTPASM\_PATH\_MAX certificates, 2^20 (name, constraint) pairs over the path - (6g) a certificate's names (its subject, the subject's attributes, its subjectAltName's entries) times a CA's subtrees, charged before any of them is compared, as OpenSSL's NAME\_CONSTRAINTS\_check charges them, so a pathological pair is refused after a count rather than a million comparisons -, HTTPASM\_PATH\_POLICY\_NODES policy nodes (RFC 9618 6.3's "Limit Policy Tree Size" on a graph that is already linear): past one, the path is refused (HTTPASM\_PATH\_ERROR\_WORK). Certificates and keys are public: none of it is constant time.

**In this section:** [`httpasm_path_options`](#httpasm_path_options) · [`httpasm_path_policy`](#httpasm_path_policy) · [`httpasm_path_result`](#httpasm_path_result) · [`httpasm_path_work`](#httpasm_path_work) · [`httpasm_path_validate`](#httpasm_path_validate)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
/* The certificates a path may hold, the anchor not counted (it is 6.1's input (d), not a
 * certificate of the path): more is HTTPASM_PATH_ERROR_LENGTH. Real paths hold 2 to 4. */
#define HTTPASM_PATH_MAX 32
```

```c
/* The policy graph's nodes a path may grow (every depth together; a node per policy a
 * certificate asserts or maps, and per policy an anyPolicy carries down): more is
 * HTTPASM_PATH_ERROR_WORK. */
#define HTTPASM_PATH_POLICY_NODES 1024
```

```c
/* httpasm_path_options.flags: RFC 5280 6.1.1's inputs (e)-(g), and the anchor's treatment. */
#define HTTPASM_PATH_EXPLICIT_POLICY    (1u << 0)   /* (f) initial-explicit-policy: the path must
                                                       be valid for a policy of the set */
#define HTTPASM_PATH_INHIBIT_MAPPING    (1u << 1)   /* (e) initial-policy-mapping-inhibit */
#define HTTPASM_PATH_INHIBIT_ANY_POLICY (1u << 2)   /* (g) initial-any-policy-inhibit */
#define HTTPASM_PATH_ANCHOR_AS_GIVEN    (1u << 3)   /* the anchor is its name and key alone: its
                                                       certificate's validity, basicConstraints,
                                                       keyUsage, name constraints and extKeyUsage
                                                       are not applied (RFC 5280 6.1 as written) */
#define HTTPASM_PATH_STRICT             (1u << 4)   /* (M3 6g) RFC 5280's profile held to every
                                                       certificate of the path and to the anchor's
                                                       (unless ANCHOR_AS_GIVEN): the section 4
                                                       MUSTs a conforming CA follows that a
                                                       validator can see - HTTPASM_PATH_ERROR_PROFILE
                                                       lists them. Off by default, as OpenSSL's
                                                       X509_V_FLAG_X509_STRICT: real chains break
                                                       some (a public root without a
                                                       subjectKeyIdentifier; private CAs' leaves
                                                       without authorityKeyIdentifier) */
#define HTTPASM_PATH_DEPTH              (1u << 5)   /* (6g) options.depth bounds the intermediates */
```

<a id="httpasm_path_options"></a>

### `httpasm_path_options`

```c
/* What a validation is asked (48 octets). */
typedef struct httpasm_path_options {
    int64_t time;                       /* (b): when, in seconds since 1970-01-01T00:00:00Z; every
                                           certificate's validity (and the anchor's) must hold it */
    uint32_t flags;                     /* HTTPASM_PATH_* */
    uint32_t purpose;                   /* an HTTPASM_EKU_* bit (one) the end entity must be good
                                           for, or 0: its extKeyUsage, when present, must hold the
                                           purpose or anyExtendedKeyUsage - and so must every CA's
                                           (and the anchor's) that has one */
    const uint8_t *policies;            /* (c) user-initial-policy-set: OBJECT IDENTIFIERs' whole
                                           DER (06 len contents), one after another; NULL with
                                           policies_length 0 is any-policy. Kept by pointer: the
                                           result's set may point into it */
    size_t policies_length;
    uint32_t depth;                     /* (6g) with HTTPASM_PATH_DEPTH: the most logical
                                           intermediates a path may hold - a self-issued
                                           certificate (a key rollover) is none (0: the end entity
                                           straight under the anchor). A deeper path is
                                           HTTPASM_PATH_ERROR_LENGTH (index -1); path building
                                           goes on to the paths within it (OpenSSL's verify depth,
                                           x509-limbo's max_chain_depth); ignored without the flag */
    uint32_t reserved0;                 /* 0 */
    const httpasm_revocation *revocation;   /* (7a) what each certificate's revocation status is
                                           judged by (CRLs, which certificates, soft or hard), or
                                           NULL: not judged - RFC 5280 6.1.3 (a)(3) left to the
                                           caller. Read during the validation only */
} httpasm_path_options;
```

<a id="httpasm_path_policy"></a>

### `httpasm_path_policy`

```c
/* One policy of a validated path's set (16 octets): an OBJECT IDENTIFIER's contents, in one of
 * the path's certificates or in options->policies. */
typedef struct httpasm_path_policy {
    const uint8_t *id;
    size_t id_length;
} httpasm_path_policy;
```

```c
/* httpasm_path_result.error: why a path is not valid (6f answers each with its TLS alert). */
#define HTTPASM_PATH_ERROR_NONE          0  /* valid */
#define HTTPASM_PATH_ERROR_MALFORMED     1  /* a certificate does not read, or an extension breaks
                                               the profile (httpasm_certificate_extensions' -1) */
#define HTTPASM_PATH_ERROR_UNSIGNED      2  /* an RFC 9925 unsigned certificate (9925 4: never in a
                                               path) */
#define HTTPASM_PATH_ERROR_ALGORITHM     3  /* signed under an algorithm the library does not
                                               verify (SHA-1 in any role among them - but the
                                               anchor's own self-signature, which is never
                                               verified: httpasm_path_validate) */
#define HTTPASM_PATH_ERROR_SIGNATURE     4  /* the issuer's key did not make the signature */
#define HTTPASM_PATH_ERROR_KEY           5  /* a key of the path the library does not take: a CA's
                                               or (6g) the end entity's of no kind it reads, or
                                               (6g) an RSA key under 2048 bits - the anchor's, a
                                               CA's or the end entity's (NIST SP 800-131A: 1024-bit
                                               RSA has been disallowed for signatures since 2014) */
#define HTTPASM_PATH_ERROR_NOT_YET_VALID 6  /* time before notBefore */
#define HTTPASM_PATH_ERROR_EXPIRED       7  /* time after notAfter */
#define HTTPASM_PATH_ERROR_ISSUER        8  /* the issuer is not the subject above it (7.1) */
#define HTTPASM_PATH_ERROR_NOT_CA        9  /* a certificate that issues another is no CA: no cA
                                               in basicConstraints, or a v1/v2 certificate (6.1.4
                                               (k): no out-of-band means here) */
#define HTTPASM_PATH_ERROR_PATH_LENGTH  10  /* more intermediates than a pathLenConstraint allows */
#define HTTPASM_PATH_ERROR_KEY_USAGE    11  /* a CA's keyUsage without keyCertSign */
#define HTTPASM_PATH_ERROR_NAME         12  /* a name outside a CA's permitted subtrees, or inside
                                               its excluded ones - or (6g) a dNSName or rfc822Name
                                               that is no name of its form (RFC 1034/1123's
                                               preferred syntax with 6e's wildcard; RFC 5321's
                                               Mailbox) under constraints of that form: no subtree
                                               can say where it lies, and the same name read
                                               another way could stand inside an excluded one */
#define HTTPASM_PATH_ERROR_NAME_FORM    13  /* a name of a form a CA constrains that the library
                                               cannot compare (4.2.1.10: process or reject) */
#define HTTPASM_PATH_ERROR_POLICY       14  /* no valid policy where one is required: explicit_policy
                                               reached 0 with an empty policy set */
#define HTTPASM_PATH_ERROR_CRITICAL     15  /* a critical extension the library does not process */
#define HTTPASM_PATH_ERROR_PURPOSE      16  /* an extKeyUsage without the purpose asked */
#define HTTPASM_PATH_ERROR_LENGTH       17  /* no certificate, or more than HTTPASM_PATH_MAX */
#define HTTPASM_PATH_ERROR_WORK         18  /* past a bound: 2^20 (name, constraint) pairs over
                                               the path (6g: names times subtrees, charged before
                                               any comparison), the policy nodes, a name past 8
                                               KiB in canonical form */
#define HTTPASM_PATH_ERROR_DUPLICATE    19  /* one certificate twice in the path (6.1) */
```

```c
/* httpasm_path_result.flags */
#define HTTPASM_PATH_ANY_POLICY (1u << 0)   /* the policy set is every policy (anyPolicy stayed in
                                               it: RFC 9618 5.5) */
```

<a id="httpasm_path_result"></a>

### `httpasm_path_result`

```c
/* A validation's answer (32 octets). */
typedef struct httpasm_path_result {
    int32_t error;                      /* HTTPASM_PATH_ERROR_*: 0 when the path is valid */
    int32_t index;                      /* the certificate it concerns: 0 the end entity ... count -
                                           1 the one the anchor issued, count the anchor; -1 the path
                                           as a whole (its length, a policy set, the work room) */
    const httpasm_path_policy *policies;/* on 0: the user-constrained policy set (RFC 9618 5.5:
                                           policies of the anchor's domain; qualifiers left out,
                                           9618 4.2), in the work room; NULL when it is empty */
    uint32_t policy_count;
    uint32_t flags;                     /* HTTPASM_PATH_ANY_POLICY */
    uint32_t reason;                    /* (7a) HTTPASM_PATH_ERROR_REVOKED: the entry's CRLReason
                                           (0 unspecified, 1 keyCompromise ... 6 certificateHold
                                           ... 10 aACompromise); _REVOCATION_UNKNOWN: an
                                           HTTPASM_REVOCATION_WHY_*; 0 otherwise */
    int32_t ocsp;                       /* (7c) the index in options->revocation->ocsp of the
                                           response whose word the END ENTITY's status took - an
                                           authentic revocation, or the newest current authentic
                                           hold or good (of an older and a newer, the newer's) -;
                                           -1 when its status was judged and none did: no
                                           response named it authentically and currently, the
                                           newest said unknown (the CRLs then decide), or an
                                           authentic CRL's listing overruled a good; -2 when it
                                           was not judged: revocation not asked, the end entity
                                           exempt (RFC 9608 4) or the anchor's own certificate,
                                           or the path failed before it. What a TLS client holds
                                           a stapled response to: it must be the one that
                                           answered (RFC 6066 8) - unless nothing was asked of
                                           it (-2). In a httpasm_chain_result: the valid path's;
                                           -2 without one */
} httpasm_path_result;
```

<a id="httpasm_path_work"></a>

### `httpasm_path_work`

```c
/* The work room a path of count certificates needs: 73,024 octets and 512 a certificate (74,560
 * for 3: the policy graph's pool and the policy set's entries are most of it); SIZE_MAX past
 * HTTPASM_PATH_MAX. The same room serves one validation at a time. */
size_t httpasm_path_work(size_t count);
```

<a id="httpasm_path_validate"></a>

### `httpasm_path_validate`

```c
/* Validates the path whose end entity is certificates[0] and whose certificate the anchor issued
 * is certificates[count - 1] (TLS's order: each issued by the next; lengths[i] each one's DER),
 * under options (time, flags, purpose, policies), with the work room work[0..work_size) (any
 * alignment; httpasm_path_work(count) octets). Returns 0 when the path is valid (result's error
 * 0, its policy set filled); -1 when it is not (result->error says why, result->index where; a
 * count of 0 or past HTTPASM_PATH_MAX is HTTPASM_PATH_ERROR_LENGTH, judged before the arguments: an
 * empty path's arrays may be NULL); -2 when work_size is smaller
 * than httpasm_path_work(count), work, anchor, certificates, lengths or options is NULL,
 * options->policies holds anything but OBJECT IDENTIFIERs, or (7b) options->revocation holds
 * more than HTTPASM_REVOCATION_OCSP_MAX OCSP responses or a count without its ocsp or
 * ocsp_lengths array (nothing read; result->error HTTPASM_PATH_ERROR_WORK; result NULL: -2 and
 * nothing written). The
 * certificates, options->policies and the work room must stay as they are while the result's
 * policy set is used. The anchor's own certificate at the top of the path (certificates[count -
 * 1] octet for octet the anchor's DER: a self-issued certificate trusted as itself, or a root a
 * caller put above its path) is not verified: its signature begins the path rather than
 * continuing it (RFC 5280 6.1.1 (d); RFC 9846 4.5.1.2: trust anchors are not validated as part of
 * the chain and may be signed with any algorithm - roots self-signed under SHA-1 are in every
 * system bundle); its validity, extensions and the rest stay its own. */
int httpasm_path_validate(httpasm_path_result *result, const httpasm_trust_anchor *anchor,
                          const uint8_t *const *certificates, const size_t *lengths, size_t count,
                          const httpasm_path_options *options, void *work, size_t work_size);
```
