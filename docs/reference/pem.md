# PEM

PEM (RFC 7468): the textual encoding of certificates and keys, "-----BEGIN \<label\>-----", base64, "-----END \<label\>-----". The base64 is decoded in constant time (only the layout, where whitespace stands and where the text ends, steers the decoder), for private keys' sake.

**In this section:** [`httpasm_pem`](#httpasm_pem) · [`httpasm_pem_read`](#httpasm_pem_read) · [`httpasm_pem_certificates`](#httpasm_pem_certificates)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

<a id="httpasm_pem"></a>

### `httpasm_pem`

```c
/* One block, as httpasm_pem_read found it (32 octets). */
typedef struct httpasm_pem {
    const uint8_t *label;           /* the label ("CERTIFICATE", "PRIVATE KEY", ...), in the text */
    size_t label_length;
    size_t der_length;              /* the octets decoded into der (on -2: the room they need) */
    size_t end;                     /* the text's offset past the END boundary: where to look next */
} httpasm_pem;
```

<a id="httpasm_pem_read"></a>

### `httpasm_pem_read`

```c
/* Finds the first block of text[0..length) whose BEGIN line starts the text or a line (text
 * before it, such as explanatory lines, is skipped) and decodes its base64 into
 * der[0..capacity). The rules: exactly five hyphen-minuses on each side; a label of printable
 * characters with single hyphen-minuses or spaces inside it; RFC 7468's lax base64 text
 * (whitespace anywhere, up to two pads, any other character refused); the END line's label the
 * BEGIN line's; pads absent or right, a final quantum's pad bits zero. Returns 0 (block filled);
 * 1 when no BEGIN line is found (a file's blocks are all read: call again from block->end until
 * then); -1 for a malformed block; -2 when the octets need more than capacity (block->der_length
 * says how much, the label and end are set as on 0, der is untouched: a capacity of 0 measures a
 * block without decoding it). der is written only once the whole block was checked; a private
 * key's octets in it are the caller's to wipe. */
int httpasm_pem_read(httpasm_pem *block, const uint8_t *text, size_t length, uint8_t *der,
                     size_t capacity);
```

<a id="httpasm_pem_certificates"></a>

### `httpasm_pem_certificates`

```c
/* (HTTPS, M2 step 5) Every "CERTIFICATE" block of a PEM text decoded into der, one after
 * another - a chain as fullchain.pem holds it, the leaf first - for
 * httpasm_tls13_server_config_init (or the client's): certificates[i] (into der) and lengths[i]
 * name each certificate's DER in the text's order. Other blocks (a private key in the same
 * file, parameters, "TRUSTED CERTIFICATE") are skipped and never decoded: each block is
 * measured first, so a key's octets never land in der. *capacity: in, der's octets; out, the
 * octets the certificates take. *count: in, the entries certificates and lengths hold; out, the
 * certificates found. Returns 0 (a text without any: *count 0); -1 when any block is malformed
 * (a damaged file is refused whole); -2 when der or the arrays are too small - *capacity and
 * *count then say what is needed (measure with der NULL, *capacity 0 and *count 0, then call
 * again with that much), and nothing written is to be used. The DER is only decoded, not read
 * as certificates: httpasm_certificate_read, and the configuration's init, judge them. */
int httpasm_pem_certificates(const uint8_t *text, size_t length, uint8_t *der, size_t *capacity,
                             const uint8_t **certificates, size_t *lengths, size_t *count);
```
