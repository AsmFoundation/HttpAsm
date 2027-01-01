# CPU tiers

A hot routine has a baseline version that runs on any x86-64 processor, and faster versions for the
instructions newer processors add. Every version computes the same results, octet for octet, so the
choice changes speed and never behavior.

## The levels and the groups

The levels are the x86-64 psABI's microarchitecture levels, so "v3" means what compilers mean by it:

| Level | Adds | Needs from the operating system |
|---|---|---|
| v1 | The baseline: any x86-64 (SSE2). Every routine has a v1 version | - |
| v2 | SSE3, SSSE3, SSE4.1, SSE4.2, POPCNT, CMPXCHG16B, LAHF/SAHF | - |
| v3 | AVX, AVX2, BMI1, BMI2, F16C, FMA, LZCNT, MOVBE | the YMM state saved (XGETBV) |
| v4 | AVX-512 F, BW, CD, DQ and VL | the ZMM and opmask state saved |

Instruction groups that processors of one level may or may not have are detected on their own, and each is
usable only with the level its encoding needs:

| Group | Usable from |
|---|---|
| AES-NI, PCLMULQDQ (`clmul`), the SHA extensions (`sha`), GFNI | any level (legacy SSE encodings) |
| BMI2, ADX | v3 (MULX is VEX-encoded) |
| VAES, VPCLMULQDQ (`vclmul`), SHA512 | v3 for their YMM forms, v4 for ZMM |
| AVX512-IFMA, VBMI, VBMI2 | v4 |

GFNI, SHA512, IFMA, VBMI and VBMI2 are detected and reported, and no routine uses them yet: a version is
kept only when a single-thread measurement shows it beats the tier below it.

## How a version is chosen

- **When the library loads,** it reads CPUID and XGETBV (what the processor has, and which register
  states the operating system saves), narrows that by the cap `HTTPASM_CPU` sets, and stores the result
  in one mask.
- **Each multi-version routine's entry** reads the mask and jumps to the fastest version it allows,
  falling through to the baseline. Nothing dispatches per octet: one load and one branch per call.
- **Before anything sets the mask, it is 0,** which selects the baseline everywhere: a program that links
  the core without `libhttpasm.so`'s loader is always correct, only slower.
- **A version that writes YMM or ZMM registers ends with `vzeroupper`,** so its caller's SSE code (glibc,
  the .NET runtime) pays no AVX-SSE transition.

### Capping the choice

`HTTPASM_CPU`, read once when the library loads (as OpenSSL reads `OPENSSL_ia32cap`):

| Value | Means |
|---|---|
| unset, empty or `native` | everything the processor and the operating system offer |
| `v1` to `v4` | at most that level, with the groups its encodings allow (`v1` is the pure baseline) |
| then `,-group` items | each drops one group: `aesni`, `clmul`, `sha`, `gfni`, `bmi2`, `adx`, `vaes`, `vclmul`, `sha512`, `ifma`, `vbmi`, `vbmi2` |

`v3,-vaes` is v3 without VAES; `-sha` alone is everything but the SHA extensions. **Anything else - an
unknown word, an item without its `-`, an empty item - selects v1**: a typo must never leave the faster
code running while someone believes it is off.

From a program:

```c
uint64_t found = httpasm_cpu_found();     /* what the processor and the OS offer */
uint64_t used  = httpasm_cpu_features();  /* what the library uses: found, narrowed by the cap */
httpasm_cpu_limit(HTTPASM_CPU_CAP_V1);    /* the baseline from now on, in this process */
httpasm_cpu_limit(HTTPASM_CPU_ALL);       /* everything again */
```

`httpasm_cpu_limit` is safe while other threads run HttpAsm code: every tier computes the same results, so
a routine that read the old mask and one that read the new one agree.

## Which routines have tiers

Read from the code: every routine whose entry chooses a version, with the versions beside its baseline.

| Area | Routines | Versions beside v1 |
|---|---|---|
| HTTP/1.1 heads | `httpasm_h1_parse_request` (its field scan too), `httpasm_h1_parse_response` | v2 |
| HTTP/2 and HTTP/3 requests | the shared request rules and the request view (`include/semantics/request.inc`) | v2 |
| Field values | `httpasm_field_value_scan`, the C ABI's check for programs (the parsers assemble the same rule inline) | v4 (AVX-512BW, 64 octets a step), v3 (AVX2, 32); the baseline is SSE2, 16 octets a step, and values under 32 octets take it at every tier, where the wider versions only add work |
| Tokens and known fields | the token scan, the known-field lookup | v2 |
| HPACK | string literals | v3, v2 |
| PEM | `httpasm_pem_read`, `httpasm_pem_write` (Base64) | v2 |
| Authentication | `httpasm_basic_write` (Base64) | v2 |
| zlib | Adler-32 | v3, v2 |
| gzip | `httpasm_crc32`, and the check that is made while octets are copied to the caller | PCLMULQDQ |
| Content codings | the loops that read symbols, for gzip and deflate, br and zstd (`httpasm_decoder_decode`) | v3 (BMI2) |
| Content codings | copies of 512 octets and more: stored data, and what goes to the caller | v3 (AVX2) |
| AES | `httpasm_aes_init`, the block functions, AES-CBC both ways | AES-NI |
| AES-GCM | `httpasm_aes_gcm_seal` and `_open` | VAES with VPCLMULQDQ in YMM (v3); AES-NI with PCLMULQDQ |
| AES-GCM | the key setup; QUIC's length-oblivious tag check and its counter mode | PCLMULQDQ or VPCLMULQDQ; AES-NI or VAES |
| ChaCha20-Poly1305 | `httpasm_chacha20`, the seal and open, QUIC's header-protection masks, the length-oblivious tag check | v3, v2 |
| Poly1305 | `httpasm_poly1305` | v3 |
| SHA-1, SHA-256 | the block functions | the SHA extensions |
| SHA-512 | the block function | v3 |
| SHA-3, SHAKE | update, final, squeeze, one-shot | v3 with BMI2 |
| X25519, Ed25519, P-256, P-384, P-521, RSA | every public entry | MULX with ADCX/ADOX (v3 with ADX) |
| X448, Ed448 | every public entry | v3 |
| ML-KEM | key generation, encapsulation and decapsulation of ML-KEM-512, -768 and -1024 | v3 (AVX2: sixteen 16-bit coefficients a register) |
| TLS 1.3 records | `httpasm_tls13_open` | v3 |
| QUIC | header-protection masks (AES), the length-oblivious move | AES-NI; v3, v2 |
| RC2 (PKCS #12's legacy files) | CBC decryption | v2 |

AVX-512 is used by one routine, the field-value scan. Routines without tiers - the QUIC and HTTP/2 frame
codecs, certificate compression's decoders, the ASN.1 reader among them - run their one version at every level.

## How every tier is proven

- **The .NET suite runs once per tier** the machine has (`HTTPASM_CPU=v1`, `v2`, `v3`, and `v4` with
  AVX-512), each on epoll and again on io_uring.
- **`tests/native/tiers`** runs every multi-version routine at every tier in one process, switching with
  `httpasm_cpu_limit`, against the other tiers and an oracle written from the document, with inputs that
  end at an inaccessible page. It runs natively and under Intel SDE, which emulates AVX-512 on a processor
  without it - the .NET runtime cannot run under SDE, so this program is how the AVX-512 versions are
  proven on any machine.
- **`tests/native/cpu`** checks the detection itself under 13 of SDE's processor models, from an
  SSE3-only Pentium 4 to AVX-512 with SHA512, and under synthetic processors no vendor sells (v3 without
  AVX2; AVX-512F without BW, DQ and VL), as a hypervisor can present them.
- **"Any x86-64" is run, too:** every routine, and a whole server with its clients over HTTP/1.1, HTTP/2,
  HTTP/3 and TLS, on SDE's Pentium 4, which has v1 and nothing above it. SDE ends a program at the first
  instruction that its processor lacks, and names it. A cap cannot show that one: `HTTPASM_CPU=v1` narrows
  what the library chooses, not what the processor can do.

See [The native checks](../proof/native.md).

The development machine is an Intel Core i9-13900K: v3, with AES-NI, PCLMULQDQ, VAES, VPCLMULQDQ, the
SHA extensions and GFNI, and no AVX-512. Unless a page says otherwise, figures in this knowledge base were
measured there.
