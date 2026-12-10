# Names

Names (RFC 5280 4.1.2.4, 4.1.2.6 and 7.1; M3 step 4a): X.500 distinguished names compared as certification paths chain by them - a certificate's issuer to its CA's subject, a CRL's issuer to its certificates' - and their canonical form, for indexing a trust store. RFC 5280 7.1 has DirectoryString values compared by RFC 4518's LDAP StringPrep (caseIgnoreMatch over Unicode 3.2: case folded, NFKC, unassigned and other prohibited code points refused, insignificant spaces ignored) and domainComponent by 7.2's case-insensitive exact match (7.3). Names are public: none of this is constant time.

**In this section:** [`httpasm_x500_prepare`](#httpasm_x500_prepare) · [`httpasm_name_equal`](#httpasm_name_equal) · [`httpasm_name_canonical`](#httpasm_name_canonical) · [`httpasm_uri_equal`](#httpasm_uri_equal)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
/* The octets a value's preparation may take in httpasm_name_equal and httpasm_name_canonical: a
 * value whose prepared form is longer (or that does not prepare) compares octet for octet, its
 * encoding as it is - in both functions alike, so they always agree. */
#define HTTPASM_NAME_VALUE_MAX 4096
```

<a id="httpasm_x500_prepare"></a>

### `httpasm_x500_prepare`

```c
/* RFC 4518 2's six steps for one attribute value (caseIgnoreMatch; the value "stored", as RFC
 * 5280 7.1 has it): value[0..length) is the contents of a string of universal type `type` -
 * HTTPASM_ASN1_UTF8_STRING, _PRINTABLE_STRING, _IA5_STRING (ASCII), _BMP_STRING (UCS-2),
 * _UNIVERSAL_STRING (UCS-4) or _T61_STRING (ISO 8859-1: RFC 4518 2.1 leaves TeletexString's
 * mapping a local matter, and OpenSSL reads it so) - transcoded, mapped (2.2, with RFC 3454 B.2's
 * case folding), normalized (NFKC), checked (2.4: RFC 3454 A.1, C.3, C.4, C.5, C.8 and U+FFFD
 * refused), then 2.6.1's insignificant spaces: one SPACE first and one last, each inner run of
 * spaces two SPACEs, exactly two SPACEs for a value with nothing else (a "space" being U+0020
 * followed by no combining mark). The result, as UTF-8 in out[0..capacity), is what matching
 * compares: two values match exactly when their results are the same octets. Returns its
 * length; -1 when the type is none of these, the octets are no value of it (malformed UTF-8, a
 * unit cut short, a PrintableString character outside X.680's set, a code point past U+10FFFF)
 * or a prohibited code point remains after normalization (RFC 4518's Undefined: the value
 * matches nothing); -2 when out is too small, or when a base character is followed by more than
 * 255 combining marks (normalization's working segment). After -1 or -2, out holds a prefix of
 * no meaning. The output can be longer than the input (U+FDFA becomes 18 code points; a value of
 * n octets takes at most 18 n + 2 here). Footgun: the steps are not idempotent - a result whose
 * first SPACE is followed by a combining mark (the value U+0301 "u" gives " " U+0301 "u ")
 * prepares again to one SPACE more; its body (the result less its first and last SPACE)
 * prepares to the result itself, which is how httpasm_name_canonical stores values. */
int64_t httpasm_x500_prepare(uint8_t *out, size_t capacity, uint32_t type, const uint8_t *value,
                             size_t length);
```

<a id="httpasm_name_equal"></a>

### `httpasm_name_equal`

```c
/* RFC 5280 7.1's comparison of two Names (each an RDNSequence's DER, a[0..a_length) and
 * b[0..b_length), as httpasm_certificate_read checks them: non-empty SETs in DER's order of
 * { OBJECT IDENTIFIER, value }). They match when they hold the same count of RDNs, in order, each
 * pair the same count of attributes matched as sets - an attribute matching when its type is the
 * same OID and its value the same octets, or both values of the six types above prepare (within
 * HTTPASM_NAME_VALUE_MAX) to the same string - the two in different string types too: a
 * PrintableString "Example" matches a UTF8String "EXAMPLE " - or, for domainComponent
 * (0.9.2342.19200300.100.1.25) with both IA5Strings, the two are equal ignoring ASCII case. Other
 * values (a domainComponent in another encoding, values of other types, an RDN of more than 64
 * attributes) match only their own octets. Returns 1 when they
 * match, 0 when they do not, -1 when either is not a Name. Identical octets match at once (the
 * common case). Needs about 11 KiB of stack (touched a page at a time). */
int httpasm_name_equal(const uint8_t *a, size_t a_length, const uint8_t *b, size_t b_length);
```

<a id="httpasm_name_canonical"></a>

### `httpasm_name_canonical`

```c
/* A Name's canonical form, a DER Name in out[0..capacity): each value of the six types replaced by
 * a UTF8String of its preparation (when it prepares within HTTPASM_NAME_VALUE_MAX) less that
 * preparation's first and last SPACE, each domainComponent IA5String in lower case, every other
 * value as it is, each RDN's attributes in DER's SET OF order. Two names match by
 * httpasm_name_equal exactly when their canonical forms are the same octets, so a trust store can
 * index subjects by them (or by their hash); and the form matches the original name, since each
 * stored value prepares again to its original's preparation (the preparation itself is not
 * idempotent: a value starting with a combining mark gains a SPACE each time). Returns the
 * octets written; -1 when name[0..length) is not a Name; -2 when out is too small (nothing of
 * use in it then) or the name has more than 64 RDNs or an RDN more than 64 attributes. Needs about
 * 7 KiB of stack (touched a page at a time). */
int64_t httpasm_name_canonical(uint8_t *out, size_t capacity, const uint8_t *name, size_t length);
```

<a id="httpasm_uri_equal"></a>

### `httpasm_uri_equal`

```c
/* (M3 step 10a) Two URIs compared as RFC 5280 7.4 has a certificate's URIs compared - what
 * revocation meets a CRL's issuing distribution point by. 7.4 prepares URIs with RFC 3987's
 * syntax-based and scheme-based normalizations, and each part is compared so prepared (nothing
 * copied): the scheme without regard to ASCII case; the authority in both or in neither - its
 * userinfo exactly, its host without regard to ASCII case, its port for http, https, ftp and
 * ldap a number whose default (80, 443, 21, 389) an empty or absent port means, for other
 * schemes its octets; the path - an empty one "/" for those four schemes with an authority - from
 * "/" with its dot segments removed (RFC 3986 5.2.4), else whole; the query and the fragment in
 * both or in neither, exactly. Everything compared percent-normalized: "%XX" of an unreserved
 * character is that character ("%7E" is "~", "%2E%2E" a ".." segment), any other "%XX" its
 * octet whatever its hex digits' case ("%2f" is "%2F", never a '/'). A URI without an RFC 3986
 * scheme (no ':', or characters before it a scheme cannot hold) is compared octet for octet. IDNs
 * are compared as they are: a certificate's URI is an IA5String (ASCII), its IDN labels A-labels
 * already. Returns 1 when the two are the same URI, 0 when not. A pointer may be NULL with a
 * length of 0 (an empty URI, equal to an empty one alone). Nothing past either URI is read; URIs
 * are public, so none of it is constant time. */
int httpasm_uri_equal(const uint8_t *a, size_t a_length, const uint8_t *b, size_t b_length);
```
