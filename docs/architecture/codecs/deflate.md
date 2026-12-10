# DEFLATE and zlib

## Decoding

`httpasm_zlib_decompress` decodes a ZLIB stream (RFC 1950) whole:

- **the header:** method 8 (DEFLATE), a window of 32 KiB or less, its check, no preset dictionary;
- **the DEFLATE blocks** (RFC 1951) as zlib 1.3's inflate takes them: stored, fixed and dynamic codes, incomplete
  codes only where zlib takes them, no distance before the output's start;
- **the Adler-32** of the output after the final block, and no octet after that.

The copies of a match write up to 15 octets past its end where room allows, so the octets of the output past the
returned length may be overwritten - never past the capacity.

## Encoding

`httpasm_zlib_compress` writes one DEFLATE block - dynamic codes, the fixed codes or stored octets, whichever is
smallest - of an LZ77 parse over an 8 KiB window (hash chains, one step of lazy matching), with the Adler-32 after
it. A certificate chain is a few kilobytes: a small window costs it nothing.

## Adler-32

`httpasm_adler32` continues a checksum over more octets, in zlib's argument order, with SSE2, SSSE3 or AVX2 by the CPU
tier, the same answer from each.

## Proven by

`ZlibTests`: every stream the system's zlib 1.3 writes at its levels, and .NET's `ZLibStream` (zlib-ng),
decompressed octet for octet with the Adler-32 checked, and streams written by the tests' own encoder at the format's
edges; the `zlib` fuzzer against zlib 1.3.1 at every CPU tier; certificate compression's handshakes against OpenSSL
3.5.9 built with zlib.
