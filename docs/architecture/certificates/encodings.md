# Encodings and keys

## Reading ASN.1

`httpasm_asn1_read` reads the Basic Encoding Rules (ITU-T X.690) and their strict profile, the Distinguished
Encoding Rules - DER for certificates (RFC 5280), BER for private keys (RFC 5958 has receivers accept it):

- **one element at a time, in place:** nothing is copied or allocated; an element's contents point into the
  caller's octets, and no octet past the input is read;
- **every input is untrusted:** under DER, the fewest octets of an identifier, a length and an INTEGER;
  BOOLEAN's 0xFF; a BIT STRING's unused bits zero; each restricted string's characters (PrintableString's table,
  UTF-8 in the fewest octets without surrogates, BMPString and UniversalString without surrogates); the times'
  forms; a SET OF's order;
- **BER's constructed strings** are read segment by segment where BER is allowed.

## Writing DER

The writer builds an encoding **back to front** in the caller's buffer - an element's contents first, then its
length and identifier in front of them - so every length is known when it is written and nothing moves:

```c
size_t mark = httpasm_der_mark(&w);
httpasm_der_integer(&w, ...);              /* the SEQUENCE's last element first */
httpasm_der_octet_string(&w, ...);         /* then the one before it */
httpasm_der_wrap(&w, HTTPASM_ASN1_SEQUENCE, mark);
```

A failure is sticky: once a write does not fit or would break DER's rules, every later one is refused, and
`httpasm_der_result` answers -1, so a whole structure is written and checked once. **DER's rules are held, not
trusted:** every element a wrap closes is read back under DER. OCSP requests are made of it.

## PEM

`httpasm_pem_read` finds a block - `-----BEGIN <label>-----`, base64, `-----END <label>-----` (RFC 7468) - and
decodes it. **The base64 is decoded in constant time,** for private keys' sake: only the layout - where
whitespace stands and where the text ends - steers the decoder. `httpasm_pem_write` writes one;
`httpasm_pem_certificates` lists a fullchain file's certificates.

## Private keys

`httpasm_private_key_load` reads the key a server signs with, from PEM or DER:

| Format | Label |
|---|---|
| PKCS #8 (RFC 5958's OneAsymmetricKey) | `PRIVATE KEY` |
| PKCS #1 | `RSA PRIVATE KEY` |
| SEC1 (RFC 5915) | `EC PRIVATE KEY` |
| Encrypted PKCS #8 (RFC 5958 3) | `ENCRYPTED PRIVATE KEY` (`httpasm_private_key_load_encrypted`, with a password) |

The kinds: RSA keys of two primes (rsaEncryption, or id-RSASSA-PSS with or without parameters), P-256, P-384
and P-521 keys on a named curve (a scalar whose writer dropped its leading zeros taken; a public key given must
be the scalar's), Ed25519 and Ed448.

- **Read in constant time** in the key's secret numbers, scalar or seed, and every buffer that held them is
  wiped.
- **A key is checked:** an RSA key's numbers must make one, a scalar must lie in 1 to n - 1.
- **The prepared key is the secret** (6,888 octets, ready to sign): zero it when done.

**Footgun:** loading a key needs about 90 KiB of stack.
