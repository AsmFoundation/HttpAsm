# Certificate extensions

Certificate extensions (RFC 5280 4.2; M3 step 4b): every extension the profile defines read and checked for its syntax, and the readers of the structures inside them, which path validation (step 6) and revocation (step 7) walk. The library reads and checks; what a certificate may be used for (key usage, constraints, policies) is validation's question. Everything is read in place (pointers into the certificate's DER) and nothing past an input is read; certificates are public, so none of it is constant time.

**In this section:** [`httpasm_x509_extensions`](#httpasm_x509_extensions) · [`httpasm_certificate_extensions`](#httpasm_certificate_extensions) · [`httpasm_general_name`](#httpasm_general_name) · [`httpasm_general_name_read`](#httpasm_general_name_read) · [`httpasm_general_subtree_read`](#httpasm_general_subtree_read) · [`httpasm_policy_information`](#httpasm_policy_information) · [`httpasm_policy_read`](#httpasm_policy_read) · [`httpasm_policy_mapping`](#httpasm_policy_mapping) · [`httpasm_policy_mapping_read`](#httpasm_policy_mapping_read) · [`httpasm_distribution_point`](#httpasm_distribution_point) · [`httpasm_distribution_point_read`](#httpasm_distribution_point_read) · [`httpasm_access_description`](#httpasm_access_description) · [`httpasm_access_description_read`](#httpasm_access_description_read)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
/* The extensions the library knows, as bits of httpasm_x509_extensions.present and .critical. */
#define HTTPASM_EXT_AUTHORITY_KEY_ID            (1u << 0)   /* 2.5.29.35 (4.2.1.1) */
#define HTTPASM_EXT_SUBJECT_KEY_ID              (1u << 1)   /* 2.5.29.14 (4.2.1.2) */
#define HTTPASM_EXT_KEY_USAGE                   (1u << 2)   /* 2.5.29.15 (4.2.1.3) */
#define HTTPASM_EXT_CERTIFICATE_POLICIES        (1u << 3)   /* 2.5.29.32 (4.2.1.4) */
#define HTTPASM_EXT_POLICY_MAPPINGS             (1u << 4)   /* 2.5.29.33 (4.2.1.5) */
#define HTTPASM_EXT_SUBJECT_ALT_NAME            (1u << 5)   /* 2.5.29.17 (4.2.1.6) */
#define HTTPASM_EXT_ISSUER_ALT_NAME             (1u << 6)   /* 2.5.29.18 (4.2.1.7) */
#define HTTPASM_EXT_SUBJECT_DIRECTORY_ATTRIBUTES (1u << 7)  /* 2.5.29.9 (4.2.1.8) */
#define HTTPASM_EXT_BASIC_CONSTRAINTS           (1u << 8)   /* 2.5.29.19 (4.2.1.9) */
#define HTTPASM_EXT_NAME_CONSTRAINTS            (1u << 9)   /* 2.5.29.30 (4.2.1.10) */
#define HTTPASM_EXT_POLICY_CONSTRAINTS          (1u << 10)  /* 2.5.29.36 (4.2.1.11) */
#define HTTPASM_EXT_EXT_KEY_USAGE               (1u << 11)  /* 2.5.29.37 (4.2.1.12) */
#define HTTPASM_EXT_CRL_DISTRIBUTION_POINTS     (1u << 12)  /* 2.5.29.31 (4.2.1.13) */
#define HTTPASM_EXT_INHIBIT_ANY_POLICY          (1u << 13)  /* 2.5.29.54 (4.2.1.14) */
#define HTTPASM_EXT_FRESHEST_CRL                (1u << 14)  /* 2.5.29.46 (4.2.1.15) */
#define HTTPASM_EXT_AUTHORITY_INFO_ACCESS       (1u << 15)  /* 1.3.6.1.5.5.7.1.1 (4.2.2.1) */
#define HTTPASM_EXT_SUBJECT_INFO_ACCESS         (1u << 16)  /* 1.3.6.1.5.5.7.1.11 (4.2.2.2) */
#define HTTPASM_EXT_SCT_LIST                    (1u << 17)  /* 1.3.6.1.4.1.11129.2.4.2 (RFC 6962 3.3) */
#define HTTPASM_EXT_NO_REV_AVAIL                (1u << 18)  /* 2.5.29.56 (RFC 9608) */
#define HTTPASM_EXT_DELEGATION_USAGE            (1u << 19)  /* 1.3.6.1.4.1.44363.44 (RFC 9345) */
#define HTTPASM_EXT_OCSP_NO_CHECK               (1u << 20)  /* 1.3.6.1.5.5.7.48.1.5 (RFC 6960 4.2.2.2.1) */
```

```c
/* The bounds httpasm_certificate_extensions keeps on untrusted input: a certificate carrying more
 * extensions the library does not know, or a certificatePolicies of more policies, is refused.
 * Twins (an extension or a policy twice) are found by holding each identifier seen, so the work
 * stays linear in the certificate's size - without a bound, a 16 MiB certificate of tiny
 * extensions would take hours of pairwise search. Far past any CA's practice. */
#define HTTPASM_EXT_UNKNOWN_MAX 64
#define HTTPASM_POLICIES_MAX 64
```

```c
/* extKeyUsage's purposes the library knows (httpasm_x509_extensions.ext_key_usage). */
#define HTTPASM_EKU_ANY                         (1u << 0)   /* anyExtendedKeyUsage, 2.5.29.37.0 */
#define HTTPASM_EKU_SERVER_AUTH                 (1u << 1)   /* id-kp-serverAuth (TLS servers) */
#define HTTPASM_EKU_CLIENT_AUTH                 (1u << 2)   /* id-kp-clientAuth */
#define HTTPASM_EKU_CODE_SIGNING                (1u << 3)   /* id-kp-codeSigning */
#define HTTPASM_EKU_EMAIL_PROTECTION            (1u << 4)   /* id-kp-emailProtection */
#define HTTPASM_EKU_TIME_STAMPING               (1u << 5)   /* id-kp-timeStamping */
#define HTTPASM_EKU_OCSP_SIGNING                (1u << 6)   /* id-kp-OCSPSigning (RFC 6960 4.2.2.2) */
#define HTTPASM_EKU_OTHER                       (1u << 31)  /* some purpose the library does not know */
```

<a id="httpasm_x509_extensions"></a>

### `httpasm_x509_extensions`

```c
/* What httpasm_certificate_extensions read (320 octets). Pointers are into the certificate's DER
 * and valid while it is; a structure the certificate does not carry is NULL with length 0. */
typedef struct httpasm_x509_extensions {
    uint32_t present;                   /* HTTPASM_EXT_*: the extensions the certificate carries */
    uint32_t critical;                  /* of them, those marked critical */
    uint32_t unknown;                   /* extensions of other identifiers, counted */
    uint32_t unknown_critical;          /* of them, those marked critical: RFC 5280 4.2 has a
                                           certificate-using system REJECT the certificate for one
                                           (validation does; a caller reading alone decides) */
    uint32_t ca;                        /* basicConstraints' cA: 1, or 0 (also without the extension) */
    int32_t path_length;                /* its pathLenConstraint (2^31 - 1 for any larger), -1 absent */
    uint32_t key_usage;                 /* keyUsage's bits: bit n of the BIT STRING as 1 << n
                                           (digitalSignature 1 << 0 ... decipherOnly 1 << 8); 0 absent */
    uint32_t ext_key_usage;             /* extKeyUsage's purposes: HTTPASM_EKU_*; 0 absent */
    int32_t require_explicit_policy;    /* policyConstraints' SkipCerts, -1 absent */
    int32_t inhibit_policy_mapping;     /* -1 absent */
    int32_t inhibit_any_policy;         /* inhibitAnyPolicy's SkipCerts, -1 absent */
    uint32_t reserved;
    const uint8_t *subject_key_id;      /* subjectKeyIdentifier's octets */
    size_t subject_key_id_length;
    const uint8_t *authority_key_id;    /* authorityKeyIdentifier's keyIdentifier octets */
    size_t authority_key_id_length;
    const uint8_t *authority_cert_issuer;   /* its authorityCertIssuer: GeneralNames' contents */
    size_t authority_cert_issuer_length;
    const uint8_t *authority_cert_serial;   /* its authorityCertSerialNumber's contents */
    size_t authority_cert_serial_length;
    const uint8_t *subject_alt_names;   /* GeneralNames' contents: httpasm_general_name_read each */
    size_t subject_alt_names_length;
    const uint8_t *issuer_alt_names;
    size_t issuer_alt_names_length;
    const uint8_t *permitted_subtrees;  /* nameConstraints: GeneralSubtrees' contents
                                           (httpasm_general_subtree_read each) */
    size_t permitted_subtrees_length;
    const uint8_t *excluded_subtrees;
    size_t excluded_subtrees_length;
    const uint8_t *policies;            /* certificatePolicies' contents (httpasm_policy_read each) */
    size_t policies_length;
    const uint8_t *policy_mappings;     /* policyMappings' contents (httpasm_policy_mapping_read each) */
    size_t policy_mappings_length;
    const uint8_t *ext_key_usages;      /* extKeyUsage's contents: KeyPurposeId OIDs, every one */
    size_t ext_key_usages_length;
    const uint8_t *crl_distribution_points;  /* contents (httpasm_distribution_point_read each) */
    size_t crl_distribution_points_length;
    const uint8_t *freshest_crl;        /* the delta CRLs' distribution points, the same */
    size_t freshest_crl_length;
    const uint8_t *authority_info_access;    /* contents (httpasm_access_description_read each) */
    size_t authority_info_access_length;
    const uint8_t *subject_info_access;
    size_t subject_info_access_length;
    const uint8_t *sct_list;            /* the SignedCertificateTimestampList's TLS encoding, whole
                                           (its 2-octet length first: RFC 6962 3.3) */
    size_t sct_list_length;
    const uint8_t *subject_directory_attributes;  /* its Attributes' contents */
    size_t subject_directory_attributes_length;
} httpasm_x509_extensions;
```

<a id="httpasm_certificate_extensions"></a>

### `httpasm_certificate_extensions`

```c
/* Reads every extension of c (httpasm_certificate_read's) into x, which it writes whole first.
 * Returns 0, or -1 when an extension breaks the profile's rules for its content: a value that
 * is not its syntax; an empty SEQUENCE OF sized 1..MAX; one extension twice (4.2); keyUsage
 * without a named bit (4.2.1.3); a negative pathLenConstraint or SkipCerts; name constraints with
 * neither subtree, or with minimum or maximum (4.2.1.10: the profile leaves them out, and a
 * validator that does not process them must reject); policy constraints empty (4.2.1.11); one
 * policy twice or anyPolicy with a qualifier 4.2.1.4 does not name; a critical certificatePolicies
 * with a qualifier the library cannot interpret (4.2.1.4); a mapping from or to anyPolicy
 * (4.2.1.5); a distribution point of reasons alone, or named relative to a cRLIssuer that holds
 * no distinguished name or more than one (4.2.1.13); RFC 9608's noRevAvail beside cA, CRL
 * distribution points, the freshest CRL or an OCSP responder (9608 3: the relying party MUST
 * consider the certificate invalid); and past HTTPASM_EXT_UNKNOWN_MAX or HTTPASM_POLICIES_MAX.
 * Which extensions a CA must mark critical, or include, is recorded, not enforced. Footgun:
 * unknown_critical is only counted - a caller that trusts a certificate without step 6's
 * validation must reject one with unknown_critical != 0 itself (RFC 5280 4.2). A named bit list
 * (keyUsage, ReasonFlags) whose encoding keeps trailing zero bits, which X.690 11.2.2 has DER
 * remove, is taken: CAs long wrote them, and trust stores carry such roots. c is taken as
 * untrusted too: a hand-made struct's extensions field must name one well-formed Extensions
 * SEQUENCE exactly. */
int httpasm_certificate_extensions(httpasm_x509_extensions *x, const httpasm_certificate *c);
```

```c
/* GeneralName's alternatives (RFC 5280 4.2.1.6): its context tag numbers. */
#define HTTPASM_GN_OTHER            0u  /* otherName: value its [0]'s contents (one element), other_type its id */
#define HTTPASM_GN_RFC822           1u  /* rfc822Name: an IA5String mailbox (value: its characters) */
#define HTTPASM_GN_DNS              2u  /* dNSName: an IA5String */
#define HTTPASM_GN_X400             3u  /* x400Address: value its contents (an ORAddress's shape) */
#define HTTPASM_GN_DIRECTORY        4u  /* directoryName: value a Name's DER (httpasm_name_equal) */
#define HTTPASM_GN_EDI_PARTY        5u  /* ediPartyName: value its contents */
#define HTTPASM_GN_URI              6u  /* uniformResourceIdentifier: an IA5String */
#define HTTPASM_GN_IP               7u  /* iPAddress: 4 or 16 octets (8 or 32 in a subtree: + mask) */
#define HTTPASM_GN_REGISTERED_ID    8u  /* registeredID: an OBJECT IDENTIFIER's contents */
```

```c
#define HTTPASM_GENERAL_NAME_SUBTREE 1u /* httpasm_general_name_read: a name constraint's base */
```

<a id="httpasm_general_name"></a>

### `httpasm_general_name`

```c
/* One GeneralName (40 octets): pointers into the DER read. */
typedef struct httpasm_general_name {
    uint32_t kind;                      /* HTTPASM_GN_* */
    uint32_t reserved;
    const uint8_t *value;               /* see each alternative above */
    size_t value_length;
    const uint8_t *other_type;          /* otherName's type-id contents (RFC 9598's SmtpUTF8Mailbox:
                                           1.3.6.1.5.5.7.8.9, a UTF8String); NULL otherwise */
    size_t other_type_length;
} httpasm_general_name;
```

<a id="httpasm_general_name_read"></a>

### `httpasm_general_name_read`

```c
/* Reads the GeneralName at in[0..length) (one element; what follows is the caller's): rfc822Name,
 * dNSName and uniformResourceIdentifier IA5Strings, not empty and a dNSName not " " (4.2.1.6);
 * iPAddress of 4 or 16 octets; directoryName a Name as httpasm_certificate_read checks one;
 * registeredID an OBJECT IDENTIFIER; otherName { type-id, [0] EXPLICIT one value }, RFC 9598's
 * SmtpUTF8Mailbox's a UTF8String of a character at least; ediPartyName { [0] DirectoryString
 * OPTIONAL, [1] DirectoryString }, neither empty; x400Address an ORAddress's shape (a SEQUENCE,
 * an optional SEQUENCE, an optional SET). With HTTPASM_GENERAL_NAME_SUBTREE in flags it reads a
 * name constraint's base: iPAddress of 8 or 32 octets (an address and its mask: 4.2.1.10), and
 * the IA5 forms may be empty - 4.2.1.10's "zero or more labels" added to nothing, a base that
 * admits every name of its form, as OpenSSL and Go read it. Any other flag bit is refused.
 * Whether a name's text follows its own syntax (a DNS name's preferred syntax, a mailbox, an
 * absolute URI) is the matching's question: such a name matches nothing there. Returns the
 * element's length (the next name's offset), or -1 (name then all zeros but its kind's attempt). */
int64_t httpasm_general_name_read(httpasm_general_name *name, const uint8_t *in, size_t length,
                                  uint32_t flags);
```

<a id="httpasm_general_subtree_read"></a>

### `httpasm_general_subtree_read`

```c
/* A GeneralSubtree (4.2.1.10): its base, read as httpasm_general_name_read does with
 * HTTPASM_GENERAL_NAME_SUBTREE; minimum and maximum (absent from the profile) are refused.
 * Returns the element's length, or -1. */
int64_t httpasm_general_subtree_read(httpasm_general_name *base, const uint8_t *in, size_t length);
```

<a id="httpasm_policy_information"></a>

### `httpasm_policy_information`

```c
/* A PolicyInformation (4.2.1.4, 40 octets). */
typedef struct httpasm_policy_information {
    const uint8_t *id;                  /* policyIdentifier's contents */
    size_t id_length;
    const uint8_t *qualifiers;          /* policyQualifiers' contents, or NULL */
    size_t qualifiers_length;
    uint32_t unknown_qualifiers;        /* qualifiers other than id-qt-cps and id-qt-unotice */
    uint32_t any_policy;                /* 1 when the identifier is anyPolicy (2.5.29.32.0) */
} httpasm_policy_information;
```

<a id="httpasm_policy_read"></a>

### `httpasm_policy_read`

```c
/* Reads the PolicyInformation at in[0..length): its identifier, and its qualifiers checked -
 * id-qt-cps's an IA5String, id-qt-unotice's a UserNotice (noticeRef { organization, noticeNumbers
 * INTEGERs } OPTIONAL, explicitText OPTIONAL, each DisplayText: IA5String, VisibleString,
 * BMPString or UTF8String of a character at least; more than 200 taken, as 4.2.1.4 asks), others
 * counted. anyPolicy with an unknown qualifier is refused (4.2.1.4). Returns the element's
 * length, or -1. */
int64_t httpasm_policy_read(httpasm_policy_information *policy, const uint8_t *in, size_t length);
```

<a id="httpasm_policy_mapping"></a>

### `httpasm_policy_mapping`

```c
/* A PolicyMapping (4.2.1.5, 32 octets): the two identifiers' contents. */
typedef struct httpasm_policy_mapping {
    const uint8_t *issuer_domain;
    size_t issuer_domain_length;
    const uint8_t *subject_domain;
    size_t subject_domain_length;
} httpasm_policy_mapping;
```

<a id="httpasm_policy_mapping_read"></a>

### `httpasm_policy_mapping_read`

```c
/* Reads the PolicyMapping at in[0..length); a mapping from or to anyPolicy is refused (4.2.1.5;
 * RFC 5280 6.1.4 (a) fails such a path). Returns the element's length, or -1. */
int64_t httpasm_policy_mapping_read(httpasm_policy_mapping *mapping, const uint8_t *in, size_t length);
```

```c
#define HTTPASM_DP_NONE         0u      /* no distributionPoint: the cRLIssuer names the CRL */
#define HTTPASM_DP_FULL_NAME    1u      /* fullName: GeneralNames */
#define HTTPASM_DP_RELATIVE     2u      /* nameRelativeToCRLIssuer: an RDN, under the CRL issuer's name */
```

<a id="httpasm_distribution_point"></a>

### `httpasm_distribution_point`

```c
/* A DistributionPoint (4.2.1.13, 48 octets). */
typedef struct httpasm_distribution_point {
    uint32_t name_kind;                 /* HTTPASM_DP_* */
    uint32_t reasons;                   /* ReasonFlags: bit n as 1 << n (keyCompromise 1 << 1 ...
                                           aACompromise 1 << 8); 0x1FF when absent: every reason */
    uint32_t reasons_present;           /* 1 when the field is there */
    uint32_t crl_issuer_names;          /* cRLIssuer's directoryNames */
    const uint8_t *name;                /* fullName's GeneralNames contents, or the RDN's contents */
    size_t name_length;
    const uint8_t *crl_issuer;          /* cRLIssuer's GeneralNames contents, or NULL */
    size_t crl_issuer_length;
} httpasm_distribution_point;
```

<a id="httpasm_distribution_point_read"></a>

### `httpasm_distribution_point_read`

```c
/* Reads the DistributionPoint at in[0..length): distributionPoint (fullName or
 * nameRelativeToCRLIssuer), reasons, cRLIssuer, in order - either distributionPoint or cRLIssuer
 * present; nameRelativeToCRLIssuer without a cRLIssuer (the fragment then extends the certificate
 * issuer's name) or with one of exactly one directoryName (4.2.1.13). Returns the element's
 * length, or -1. */
int64_t httpasm_distribution_point_read(httpasm_distribution_point *point, const uint8_t *in,
                                        size_t length);
```

<a id="httpasm_access_description"></a>

### `httpasm_access_description`

```c
/* An AccessDescription (4.2.2.1, 56 octets). */
typedef struct httpasm_access_description {
    const uint8_t *method;              /* accessMethod's contents (id-ad-ocsp, id-ad-caIssuers, ...) */
    size_t method_length;
    httpasm_general_name location;      /* accessLocation */
} httpasm_access_description;
```

<a id="httpasm_access_description_read"></a>

### `httpasm_access_description_read`

```c
/* Reads the AccessDescription at in[0..length). Returns the element's length, or -1. */
int64_t httpasm_access_description_read(httpasm_access_description *description, const uint8_t *in,
                                        size_t length);
```
