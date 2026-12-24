# Generated and proven tables

Nothing a standard defines as a table is typed in by hand. A typed table is a place for a silent error:
one wrong octet in a Huffman code or a curve constant can pass every test that happens not to touch it.
So each table is generated from the pinned document that defines it, and each generator proves what it
writes, by a route independent of the assembly that uses it, before writing anything.

CI runs every generator with `--check` on every push: the committed table must be exactly what the
pinned documents produce, and every proof must hold again.

| Tool | What it writes | How it is proven |
|---|---|---|
| `specs/generate.cs` | HPACK's static table (RFC 7541 Appendix A), QPACK's (RFC 9204 Appendix A), the Huffman code (RFC 7541 Appendix B: the encoder's table and a 4-bit decoder automaton), the known fields' ids, names and perfect hash, and the field ids for C | Read from the pinned RFC files, after their SHA-256 is checked: the tables come from the documents' own bytes |
| `specs/circuits.cs` | The AES S-box and its inverse as SSE2 circuits on bitsliced state, for the constant-time AES that looks nothing up in a table | Each circuit evaluated on every input against the S-box's definition before the code is written |
| `specs/des.cs` | DES's bitsliced round, the input and output transpositions and the key schedule, for 3DES in older PKCS #12 files | FIPS 46-3's tables held to .NET's DES, the eight S-box circuits on all 64 inputs, and the generated program run as whole DES and 3DES operations |
| `specs/p256.cs`, `p384.cs`, `p521.cs` | Each NIST curve's Montgomery constants, ECDSA's scalar constants, the inversion's records, and a fixed-base table of the generator's multiples (P-256: 37 windows of 64 points, 151,552 octets) | Every value checked against its definition in big-integer arithmetic apart from the assembly; the table built one way and each point checked by another |
| `specs/ed25519.cs`, `ed448.cs` | The Edwards curves' constants (d, the square root of -1, the group order's Montgomery constants) and fixed-base tables | As the NIST curves'. Ed25519's also proves the field's hand-written inversion record; Ed448's checks that the 4-isogeny's image of its base point is X448's u = 5 |
| `specs/ffdhe.cs` | RFC 7919's five finite-field groups (2048 to 8192 bits) with their Montgomery constants and the shortest private exponents Appendix A advises | Each prime rebuilt from Appendix A's formula with Euler's number summed to enough bits, equal to the RFC's hex, a safe prime, with 2 of order (p - 1) / 2 |
| `specs/md5.cs` | MD5's 64 steps: each one's function, word, rotation and constant (RFC 1321 3.4) | The words and rotations read from the RFC's list, the constants computed as the sines the RFC defines them by; both equal to the code of its Appendix A.3; and an MD5 run from the table alone gives A.5's digests and .NET's for 2,000 random messages |
| `specs/brotli.cs` | Brotli's static dictionary (122,784 octets), its word-length tables, the three context lookup tables and the 121 transforms | Each read from the pinned RFC 7932 and proven by the CRC-32 the RFC gives for it |
| `specs/ldapprep.cs` | RFC 4518's string preparation (mapping, NFKC, prohibited characters, the insignificant spaces), as two tries over Unicode 3.2 | Built from Unicode 3.2's data and RFC 3454's tables: the inputs proven consistent with one another, every code point read back from the tries, NFKC held to .NET's on 200,000 strings |

## Tables NASM computes

Some tables follow from a grammar rather than a document's table: the character classes of HTTP's
tokens and field values, for one. NASM computes those at assembly time from the grammar's rules
(`semantics/tables.asm`), so the assembled table and the rule it comes from are one text.

## The registry itself

The requirement registry is generated the same way: `specs/specs.cs extract --check` rebuilds it from
the pinned documents on every push. See [The requirement registry](registry.md).
