# ASN.1

ASN.1's encodings (ITU-T X.690): a reader of the Basic Encoding Rules and of their strict profile, the Distinguished Encoding Rules, for certificates (DER: RFC 5280) and private keys (BER: RFC 5958 has receivers accept it). It reads one element at a time, in place: nothing is copied or allocated, an element's contents point into the caller's octets, and no octet past the input is read. Every input is taken as untrusted.

**In this section:** [`httpasm_asn1`](#httpasm_asn1) · [`httpasm_asn1_read`](#httpasm_asn1_read) · [`httpasm_asn1_check`](#httpasm_asn1_check) · [`httpasm_asn1_check_set_of`](#httpasm_asn1_check_set_of) · [`httpasm_asn1_octets`](#httpasm_asn1_octets) · [`httpasm_asn1_bits`](#httpasm_asn1_bits)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

```c
#define HTTPASM_ASN1_DER 0          /* rules: X.690's clauses 8, 10 and 11 (one encoding a value) */
#define HTTPASM_ASN1_BER 1          /* rules: clause 8 alone (every sender's option) */
```

```c
/* A tag as httpasm_asn1 holds it: the class in bits 31-30, the constructed form in bit 29 (the
 * identifier octet's bits 8-6, shifted up by 24), the number in bits 28-0. */
#define HTTPASM_ASN1_UNIVERSAL   0x00000000u
#define HTTPASM_ASN1_APPLICATION 0x40000000u
#define HTTPASM_ASN1_CONTEXT     0x80000000u
#define HTTPASM_ASN1_PRIVATE     0xC0000000u
#define HTTPASM_ASN1_CONSTRUCTED 0x20000000u
#define HTTPASM_ASN1_CLASS       0xC0000000u
#define HTTPASM_ASN1_NUMBER      0x1FFFFFFFu
```

```c
/* The universal types the reader checks (X.680's numbers; SEQUENCE and SET with their form). */
#define HTTPASM_ASN1_BOOLEAN          1u
#define HTTPASM_ASN1_INTEGER          2u
#define HTTPASM_ASN1_BIT_STRING       3u
#define HTTPASM_ASN1_OCTET_STRING     4u
#define HTTPASM_ASN1_NULL             5u
#define HTTPASM_ASN1_OID              6u
#define HTTPASM_ASN1_ENUMERATED       10u
#define HTTPASM_ASN1_UTF8_STRING      12u
#define HTTPASM_ASN1_SEQUENCE         (16u | HTTPASM_ASN1_CONSTRUCTED)
#define HTTPASM_ASN1_SET              (17u | HTTPASM_ASN1_CONSTRUCTED)
#define HTTPASM_ASN1_NUMERIC_STRING   18u
#define HTTPASM_ASN1_PRINTABLE_STRING 19u
#define HTTPASM_ASN1_T61_STRING       20u
#define HTTPASM_ASN1_VIDEOTEX_STRING  21u
#define HTTPASM_ASN1_IA5_STRING       22u
#define HTTPASM_ASN1_UTC_TIME         23u
#define HTTPASM_ASN1_GENERALIZED_TIME 24u
#define HTTPASM_ASN1_GRAPHIC_STRING   25u
#define HTTPASM_ASN1_VISIBLE_STRING   26u
#define HTTPASM_ASN1_GENERAL_STRING   27u
#define HTTPASM_ASN1_UNIVERSAL_STRING 28u
#define HTTPASM_ASN1_BMP_STRING       30u
```

```c
/* httpasm_asn1.flags */
#define HTTPASM_ASN1_INDEFINITE 1u  /* BER's indefinite length: end-of-contents octets end it */
```

<a id="httpasm_asn1"></a>

### `httpasm_asn1`

```c
/* One element (32 octets). Valid while the octets it was read from are. */
typedef struct httpasm_asn1 {
    const uint8_t *content;         /* the contents octets */
    size_t content_length;          /* their count (an indefinite length's: before its end-of-contents) */
    size_t length;                  /* the whole encoding: identifier, length, contents, end-of-contents */
    uint32_t tag;                   /* HTTPASM_ASN1_<class> | [HTTPASM_ASN1_CONSTRUCTED] | number */
    uint32_t flags;                 /* HTTPASM_ASN1_INDEFINITE */
} httpasm_asn1;
```

<a id="httpasm_asn1_read"></a>

### `httpasm_asn1_read`

```c
/* Reads the first element of in[0..length) under rules (HTTPASM_ASN1_DER or _BER); the octets
 * after it are the caller's (element->length says where it ends). Checked: the identifier
 * (8.1.2: the high-tag form only for numbers above 30 and without leading zero bits; numbers up
 * to 2^28 - 1), the length (8.1.3; never 0xFF; BER's indefinite form only for a constructed
 * encoding, its end-of-contents found by reading the nested elements; DER: definite, in the
 * fewest octets), the contents within the input; and for a universal tag, its type's rules:
 * BOOLEAN, INTEGER and ENUMERATED (the fewest octets), BIT STRING (DER: unused bits zero), OCTET
 * STRING, NULL, OBJECT IDENTIFIER, SEQUENCE and SET (constructed), the strings' characters
 * (PrintableString's table, NumericString, IA5String, VisibleString, UTF-8 in the fewest octets
 * without surrogates, BMPString and UniversalString without surrogates; T61String, Videotex-,
 * Graphic- and GeneralString's ISO 2022 octets as they are), UTCTime's and GeneralizedTime's
 * forms (DER's: Z and the seconds always, a fraction without trailing zeros; BER's: X.680's,
 * with optional seconds, differentials and local time; every field in its range, leap years
 * included), and BER's constructed strings segment by segment (DER refuses them; a constructed
 * time is gathered first, 64 characters at most). Other universal types (REAL, EXTERNAL, the TIME types, ...) are refused. The
 * reader follows nesting itself only for indefinite lengths and segments, 32 levels at most;
 * a constructed element's other contents are the caller's to read, element by element. Returns
 * 0, or -1 (element's fields then unspecified). Constant time in an INTEGER's value (only its
 * identifier and length octets steer it), for the private keys it reads. */
int httpasm_asn1_read(httpasm_asn1 *element, const uint8_t *in, size_t length, int rules);
```

<a id="httpasm_asn1_check"></a>

### `httpasm_asn1_check`

```c
/* Applies universal type `type`'s rules (HTTPASM_ASN1_INTEGER, ...) to an element read under
 * another tag: an IMPLICIT one, such as RFC 5958's publicKey [1] (a BIT STRING). The element
 * keeps its own form (X.690 8.14.4) and its segments' universal tags. Returns 0, or -1 (also for
 * a type the reader does not check, a class bit in `type`, unknown rules, or an element whose
 * flags httpasm_asn1_read never returns: any bit but HTTPASM_ASN1_INDEFINITE). */
int httpasm_asn1_check(const httpasm_asn1 *element, uint32_t type, int rules);
```

<a id="httpasm_asn1_check_set_of"></a>

### `httpasm_asn1_check_set_of`

```c
/* Reads a SET OF's components (under SET's tag or an IMPLICIT one) under rules, and under DER
 * checks their order (X.690 11.6: ascending encodings, compared as octet strings with the
 * shorter padded with zero octets; equal ones may repeat). A SET's (not SET OF) tag order
 * (10.3) is not checked: no structure the library reads has one. Returns 0, or -1. */
int httpasm_asn1_check_set_of(const httpasm_asn1 *set, int rules);
```

<a id="httpasm_asn1_octets"></a>

### `httpasm_asn1_octets`

```c
/* The value of an OCTET STRING or a restricted character string (read under its own tag, or one
 * under an implicit tag), primitive or BER-constructed: its octets in order, the segments'
 * joined, copied into out[0..capacity). The element is checked as an OCTET STRING first, so a
 * constructed element of another kind is refused rather than flattened. Returns the count, or
 * -1 when it does not fit (out then holds a prefix), the check fails (an element's flags as
 * httpasm_asn1_check takes them), or the rules are unknown. Copies without looking at the
 * octets (constant time: a private key's may be secret). */
int64_t httpasm_asn1_octets(const httpasm_asn1 *element, uint8_t *out, size_t capacity, int rules);
```

<a id="httpasm_asn1_bits"></a>

### `httpasm_asn1_bits`

```c
/* A BIT STRING's bits, primitive or BER-constructed: the octets after each segment's initial
 * octet, in order, into out[0..capacity), and in *unused the unused bits of the final octet (0 to
 * 7). The element is checked as a BIT STRING first. Returns the octets, or -1 as for
 * httpasm_asn1_octets (*unused then unchanged). */
int64_t httpasm_asn1_bits(const httpasm_asn1 *element, uint8_t *out, size_t capacity,
                          uint32_t *unused, int rules);
```
