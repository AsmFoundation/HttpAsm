# PKCS #12

A `.pfx` or `.p12` file (RFC 7292) bundles a private key and its certificates under a password: what Windows,
.NET, Java and macOS export. HttpAsm opens one, and an `ENCRYPTED PRIVATE KEY` (RFC 5958 3), and hands the key and
certificates over as PEM's are - ready for a TLS configuration.

## What opens

| Part | Taken |
|---|---|
| Integrity | RFC 7292's HMAC (appendix B's key under SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/224 or SHA-512/256), or RFC 9879's PBMAC1 (PBKDF2's key, an HMAC of the seven) - checked before anything is decrypted |
| Privacy | PBES2 (PBKDF2 under any of RFC 8018's PRFs, with AES-128/192/256-CBC, 3DES, DES or RC2), RFC 7292 C's PBEs (3DES of three keys or two, RC2 of 128 or 40 bits), PBES1 under SHA-1 (DES, RC2) |

Those are the algorithms the common writers - OpenSSL, .NET, Windows, Java, macOS - have used in every era.
**Refused:** RC4, PBES1 over MD2 or MD5, and public-key integrity and privacy (signedData, envelopedData).

The legacy ciphers - 3DES, DES, RC2 - exist in HttpAsm for these files alone (see [Crypto](../crypto/index.md)).

## Passwords

Passwords are UTF-8 text, 512 octets at most. PBES2, PBES1 and PBMAC1 take its octets as given (RFC 9879 6); RFC
7292's own key derivation takes its BMPString (UTF-16BE with a terminator). An empty password is the terminator
alone or no octets at all, since writers differ (OpenSSL's NULL password): both are tried.

## Hostile files

A file names its own iteration counts, and a hostile one could ask for billions - a denial of service. Every
derivation adds its iterations times its output blocks, and a file past `work_max` (4,000,000 by default) is refused
**before** the excess is spent.

## Secrets

The password, derived keys and decrypted contents are handled in constant time and wiped from every buffer of the
library's before it returns. A wrong password has an answer of its own (`-2`): the MAC differs - or, in a file
without one, a decryption's padding or a plaintext that is no key fails.

**Footgun:** opening a file needs about 125 KiB of stack.

## Proven by

The registry's rows of RFC 7292, 5958, 8018 and 9879; real files written by OpenSSL 3.0 and 3.5 (their defaults,
legacy and PBMAC1 modes among them), Java 8 and 21, and Windows, kept with the scripts that made them; and the
PKCS #12 fuzzer.
