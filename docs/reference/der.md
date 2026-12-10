# The DER writer

DER's writer (ITU-T X.690; M3 step 3): what OCSP requests and certificates are made of. An encoding is built back to front in the caller's buffer - an element's contents first, then its length and identifier in front of them - so every length is known when it is written and nothing moves: a structure's last element is written first. For SEQUENCE { a, b }: size\_t mark = httpasm\_der\_mark(&w);   httpasm\_der\_...(&w, b);   httpasm\_der\_...(&w, a); httpasm\_der\_wrap(&w, HTTPASM\_ASN1\_SEQUENCE, mark); Every write returns 0 or -1, and a failure is sticky: once a write does not fit or would break DER's rules, it and every later one are refused and httpasm\_der\_result answers -1, so a whole structure may be written and checked once. DER's rules are held, not trusted: every element a wrap closes is read back by httpasm\_asn1\_read under DER (the fewest octets of an identifier, a length, an INTEGER; BOOLEAN's 0xFF; a BIT STRING's unused bits zero; a string's characters; the times' forms), and the typed writers produce those forms themselves. Nothing is allocated or written outside the buffer. Not constant time: for public structures.

**In this section:** [`httpasm_der`](#httpasm_der) · [`httpasm_der_init`](#httpasm_der_init) · [`httpasm_der_mark`](#httpasm_der_mark) · [`httpasm_der_result`](#httpasm_der_result) · [`httpasm_der_wrap`](#httpasm_der_wrap) · [`httpasm_der_raw`](#httpasm_der_raw) · [`httpasm_der_boolean`](#httpasm_der_boolean) · [`httpasm_der_null`](#httpasm_der_null) · [`httpasm_der_integer`](#httpasm_der_integer) · [`httpasm_der_int64`](#httpasm_der_int64) · [`httpasm_der_octet_string`](#httpasm_der_octet_string) · [`httpasm_der_bit_string`](#httpasm_der_bit_string) · [`httpasm_der_oid`](#httpasm_der_oid) · [`httpasm_der_string`](#httpasm_der_string) · [`httpasm_der_time`](#httpasm_der_time) · [`httpasm_der_generalized_time`](#httpasm_der_generalized_time) · [`httpasm_der_sort`](#httpasm_der_sort) · [`httpasm_pem_text_length`](#httpasm_pem_text_length) · [`httpasm_pem_write`](#httpasm_pem_write)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

<a id="httpasm_der"></a>

### `httpasm_der`

```c
/* The writer's state (32 octets): the caller's buffer, its capacity, where the encoding starts
 * (it ends at the capacity), and the sticky failure. */
typedef struct httpasm_der {
    uint8_t *buffer;
    size_t capacity;
    size_t start;                   /* the encoding is buffer[start .. capacity) */
    uint32_t failed;                /* 1 once a write did not fit or was refused */
    uint32_t reserved;
} httpasm_der;
```

<a id="httpasm_der_init"></a>

### `httpasm_der_init`

```c
/* An empty encoding at the end of buffer[0 .. capacity). */
void httpasm_der_init(httpasm_der *w, uint8_t *buffer, size_t capacity);
```

<a id="httpasm_der_mark"></a>

### `httpasm_der_mark`

```c
/* Where the encoding starts now: what a later httpasm_der_wrap or httpasm_der_sort takes as the
 * end of the elements written after it. */
size_t httpasm_der_mark(const httpasm_der *w);
```

<a id="httpasm_der_result"></a>

### `httpasm_der_result`

```c
/* The encoding: *encoding (when not NULL) = its first octet, and its length returned; or -1 once
 * any write failed. */
int64_t httpasm_der_result(const httpasm_der *w, const uint8_t **encoding);
```

<a id="httpasm_der_wrap"></a>

### `httpasm_der_wrap`

```c
/* The octets written since mark become one element's contents: its identifier (tag, in
 * httpasm_asn1's form: HTTPASM_ASN1_SEQUENCE, HTTPASM_ASN1_CONTEXT | HTTPASM_ASN1_CONSTRUCTED |
 * 0 for [0] EXPLICIT, HTTPASM_ASN1_CONTEXT | 1 for [1] IMPLICIT of a primitive type, ...) and
 * length are written in front, the fewest octets, and the element is read back under DER - a
 * universal type's rules must hold. Refused: a mark not from this encoding, a tag number past
 * 2^28 - 1, a universal type the reader does not take (0, REAL, ...), contents breaking the
 * type's rules, no room. */
int httpasm_der_wrap(httpasm_der *w, uint32_t tag, size_t mark);
```

<a id="httpasm_der_raw"></a>

### `httpasm_der_raw`

```c
/* octets[0 .. length) in front of the encoding as they are: an element encoded elsewhere (a
 * certificate's TBSCertificate, a signature's DER), or contents a wrap then closes. octets must
 * not lie in w's buffer. */
int httpasm_der_raw(httpasm_der *w, const uint8_t *octets, size_t length);
```

<a id="httpasm_der_boolean"></a>
<a id="httpasm_der_null"></a>
<a id="httpasm_der_integer"></a>
<a id="httpasm_der_int64"></a>
<a id="httpasm_der_octet_string"></a>
<a id="httpasm_der_bit_string"></a>
<a id="httpasm_der_oid"></a>
<a id="httpasm_der_string"></a>
<a id="httpasm_der_time"></a>
<a id="httpasm_der_generalized_time"></a>

### `httpasm_der_boolean`, `httpasm_der_null`, `httpasm_der_integer`, `httpasm_der_int64`, `httpasm_der_octet_string`, `httpasm_der_bit_string`, `httpasm_der_oid`, `httpasm_der_string`, `httpasm_der_time`, `httpasm_der_generalized_time`

```c
/* The typed elements (universal types), each complete. */
int httpasm_der_boolean(httpasm_der *w, int value);     /* 0xFF for nonzero, 0x00 for 0 */
int httpasm_der_null(httpasm_der *w);
/* A non-negative INTEGER from its big-endian magnitude (a serial number): leading zeros
 * dropped, one put back when the top bit is set; length 0 is 0. Looks at the octets: public
 * numbers only. */
int httpasm_der_integer(httpasm_der *w, const uint8_t *magnitude, size_t length);
int httpasm_der_int64(httpasm_der *w, int64_t value);   /* any signed value, two's complement */
int httpasm_der_octet_string(httpasm_der *w, const uint8_t *octets, size_t length);
/* A BIT STRING of bits[0 .. length), the last octet's low `unused` bits (0-7; 0 when length is
 * 0) not in it - and zero, as DER has them (refused otherwise). */
int httpasm_der_bit_string(httpasm_der *w, const uint8_t *bits, size_t length, uint32_t unused);
/* An OBJECT IDENTIFIER from its arcs ({2, 5, 4, 3} for id-at-commonName): two at least, the
 * first 0-2, the second under 40 unless the first is 2. */
int httpasm_der_oid(httpasm_der *w, const uint32_t *arcs, size_t count);
/* A restricted character string of the universal type (HTTPASM_ASN1_UTF8_STRING,
 * _PRINTABLE_STRING, _IA5_STRING, ... _BMP_STRING) holding text as that type encodes it (UTF-8;
 * UCS-2 or UCS-4 big-endian for BMPString and UniversalString): its characters are checked. */
int httpasm_der_string(httpasm_der *w, uint32_t type, const uint8_t *text, size_t length);
/* A time, seconds since 1970-01-01T00:00:00Z (POSIX: no leap seconds), years 0000-9999:
 * httpasm_der_time as RFC 5280 4.1.2.5 writes a certificate's validity (UTCTime YYMMDDHHMMSSZ
 * for 1950-2049, GeneralizedTime YYYYMMDDHHMMSSZ otherwise); httpasm_der_generalized_time
 * always GeneralizedTime (OCSP's times). */
int httpasm_der_time(httpasm_der *w, int64_t seconds);
int httpasm_der_generalized_time(httpasm_der *w, int64_t seconds);
```

<a id="httpasm_der_sort"></a>

### `httpasm_der_sort`

```c
/* Puts the whole elements written since mark in DER's SET OF order (X.690 11.6: ascending as
 * octet strings, the shorter padded with zero octets), in place - then wrap them as a SET (or
 * under an implicit tag). They must be DER elements tiling those octets exactly. Quadratic in
 * their count (a bubble sort by in-place rotation): for the handful a SET OF holds. */
int httpasm_der_sort(httpasm_der *w, size_t mark);
```

<a id="httpasm_pem_text_length"></a>
<a id="httpasm_pem_write"></a>

### `httpasm_pem_text_length`, `httpasm_pem_write`

```c
/* PEM's writer (RFC 7468's strict form, M3 step 3): der[0 .. der_length) as one block -
 * "-----BEGIN <label>-----", the base64 in lines of exactly 64 characters but the last,
 * "-----END <label>-----", each line ended by a line feed - into text[0 .. capacity). The label
 * is held to RFC 7468 3's ABNF (printable characters but "-", single "-" or spaces between
 * them), and the certificate labels RFC 7468 5.1 forbids generators ("X509 CERTIFICATE",
 * "X.509 CERTIFICATE": write "CERTIFICATE") are refused. Returns the octets written; -1 for a label refused; -2 when capacity is short of
 * httpasm_pem_text_length's count (nothing written). Constant time in the DER's octets (a private
 * key's): base64 by masks and register shuffles, never a table in memory. */
size_t httpasm_pem_text_length(size_t label_length, size_t der_length);
int64_t httpasm_pem_write(uint8_t *text, size_t capacity, const uint8_t *label, size_t label_length,
                          const uint8_t *der, size_t der_length);
```
