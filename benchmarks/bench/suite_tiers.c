/*
 * suite_tiers.c - the tiers suite: every multi-version routine of libhttpasm.so at every CPU
 * tier (v1 to v4), on inputs sized around the vector widths (docs/DESIGN.md section 3, "CPU
 * tiers": a tier's version is kept only where it measures faster than the baseline, beyond the
 * A/A control's gap). A routine joins this suite when it gets a version above v1; a whole
 * routine whose versions sit inside it (httpasm_h1_parse_request, httpasm_h1_parse_response,
 * httpasm_hpack_decode) joins with the rivals suite's inputs, so each tier is judged against the
 * one below on realistic octets.
 *
 * Inputs are built once, deterministically, so two runs (or two machines) measure the same
 * octets.
 */
#include <stdio.h>
#include <string.h>

#include "bench.h"

/* field_value: 8 KiB of valid field-value octets (visible ASCII and space, no CR, LF or NUL), so
 * every call scans its whole length: the parsers' common case. */
static uint8_t field_value[8192];

/* field_value_scan: httpasm_field_value_scan on the case's octets, `calls` times. */
static void field_value_scan(const bench_build *b, const bench_case *c, long calls)
{
    size_t total = 0;
    for (long i = 0; i < calls; i++)
        total += b->api.httpasm_field_value_scan(c->data, c->length);
    bench_sink = total;
}

/* The lengths: each side of the 16-, 32- and 64-octet vector widths (where a version's head and
 * tail handling show), a typical value (100), and long ones where the loop dominates. */
static const size_t field_lengths[] = { 8, 15, 16, 31, 32, 63, 64, 100, 256, 1024, 4096 };
static char field_labels[sizeof field_lengths / sizeof field_lengths[0]][24];

/* add_h1_request: one tiers case for httpasm_h1_parse_request on a whole head (bench.h's heads,
 * the rivals suite's inputs): the request parser's versions (from v2 the one-pass flow, from v3
 * its 32-octet steps) each against the tier below on the same octets.
 *   input  the head's label; head  the head, NUL-terminated. */
static void add_h1_request(const char *input, const char *head)
{
    bench_case c;
    memset(&c, 0, sizeof c);
    c.suite = "tiers";
    c.name = "h1_parse_request";
    c.input = input;
    c.data = (const uint8_t *)head;
    c.length = strlen(head);
    c.octets = c.length;
    c.ours = bench_h1_request;
    c.tiers = BENCH_TIERS_ALL;
    bench_add(&c);
}

/* add_h1_response: the tiers case of httpasm_h1_parse_response on the response head (bench.h's
 * bench_response, the rivals suite's input): the response parser's versions (from v2 its one-pass
 * flow and the field lines' 16-octet steps) each against the tier below on the same octets. */
static void add_h1_response(void)
{
    bench_case c;
    memset(&c, 0, sizeof c);
    c.suite = "tiers";
    c.name = "h1_parse_response";
    c.input = "typical response head";
    c.data = bench_response(&c.length);
    c.octets = c.length;
    c.ours = bench_h1_response;
    c.tiers = BENCH_TIERS_ALL;
    bench_add(&c);
}

/* add_sha256: the tiers cases of httpasm_sha256 on 64 octets (two compressions: the block and
 * the padding's), 1 KiB and 16 KiB of bench_sha_input: the scalar compression (v1) against the
 * SHA extensions' (v2 and up, where the CPU has them). */
static void add_sha256(void)
{
    static const size_t lengths[] = { 64, 1024, 16384 };
    static const char *const labels[] = { "64 octets", "1 KiB", "16 KiB" };
    for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; i++) {
        bench_case c;
        memset(&c, 0, sizeof c);
        c.suite = "tiers";
        c.name = "sha256";
        c.input = labels[i];
        c.data = bench_sha_input();
        c.length = lengths[i];
        c.octets = lengths[i];
        c.ours = bench_sha256;
        c.tiers = BENCH_TIERS_ALL;
        bench_add(&c);
    }
}

/* add_sha1: the tiers cases of httpasm_sha1 (M3 step 2) on 64 octets, 1 KiB and 16 KiB of
 * bench_sha_input: the scalar compression (v1) against the SHA extensions' (v2 and up, where the
 * CPU has them), as SHA-256's - the SHA version kept only when it is the faster (cpu.inc's
 * rule). */
static void add_sha1(void)
{
    static const size_t lengths[] = { 64, 1024, 16384 };
    static const char *const labels[] = { "64 octets", "1 KiB", "16 KiB" };
    for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; i++) {
        bench_case c;
        memset(&c, 0, sizeof c);
        c.suite = "tiers";
        c.name = "sha1";
        c.input = labels[i];
        c.data = bench_sha_input();
        c.length = lengths[i];
        c.octets = lengths[i];
        c.ours = bench_sha1;
        c.tiers = BENCH_TIERS_ALL;
        bench_add(&c);
    }
}

/* add_sha512: the tiers cases of httpasm_sha512 on 64 octets (one compression: the message and
 * its padding fit one 128-octet block), 1 KiB and 16 KiB of bench_sha_input: the scalar
 * compression (v1) against the vector-scheduled one, where the CPU has the instructions. */
static void add_sha512(void)
{
    static const size_t lengths[] = { 64, 1024, 16384 };
    static const char *const labels[] = { "64 octets", "1 KiB", "16 KiB" };
    for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; i++) {
        bench_case c;
        memset(&c, 0, sizeof c);
        c.suite = "tiers";
        c.name = "sha512";
        c.input = labels[i];
        c.data = bench_sha_input();
        c.length = lengths[i];
        c.octets = lengths[i];
        c.ours = bench_sha512;
        c.tiers = BENCH_TIERS_ALL;
        bench_add(&c);
    }
}

/* add_sha3: the tiers cases of httpasm_sha3_256 on 64 octets (one permutation), 1 KiB and 16 KiB
 * of bench_sha_input: the Keccak permutation's v1 (rol, not + and) against v3 (rorx, andn). */
static void add_sha3(void)
{
    static const size_t lengths[] = { 64, 1024, 16384 };
    static const char *const labels[] = { "64 octets", "1 KiB", "16 KiB" };
    for (size_t i = 0; i < sizeof lengths / sizeof lengths[0]; i++) {
        bench_case c;
        memset(&c, 0, sizeof c);
        c.suite = "tiers";
        c.name = "sha3_256";
        c.input = labels[i];
        c.data = bench_sha_input();
        c.length = lengths[i];
        c.octets = lengths[i];
        c.ours = bench_sha3_256;
        c.tiers = BENCH_TIERS_ALL;
        bench_add(&c);
    }
}

/* add_hkdf_expand: the tiers case of httpasm_hkdf_sha256_expand as TLS 1.3's key schedule calls
 * it: 32 octets (one HMAC block) from a 32-octet PRK, with a 20-octet info (an HkdfLabel's size
 * for "tls13 key" and an empty context). Its time is two key compressions and two message ones,
 * all SHA-256's, at each tier. */
static void add_hkdf_expand(void)
{
    bench_case c;
    memset(&c, 0, sizeof c);
    c.suite = "tiers";
    c.name = "hkdf_sha256_expand";
    c.input = "32 octets, 20-octet info";
    c.data = bench_sha_input();
    c.length = 20;
    c.octets = 32;
    c.ours = bench_hkdf_expand;
    c.tiers = BENCH_TIERS_ALL;
    bench_add(&c);
}

/* add_aes_block: the tiers cases of httpasm_aes_encrypt_block, one block under an AES-128 and an
 * AES-256 key: the constant-time bitsliced v1 (eight blocks' work for one) against AES-NI. */
static void add_aes_block(void)
{
    for (size_t key = 16; key <= 32; key += 16) {
        bench_case c;
        memset(&c, 0, sizeof c);
        c.suite = "tiers";
        c.name = "aes_encrypt_block";
        c.input = key == 16 ? "AES-128 block" : "AES-256 block";
        c.data = bench_sha_input();
        c.length = key;
        c.octets = 16;
        c.ours = bench_aes_block;
        c.tiers = BENCH_TIERS_ALL;
        bench_add(&c);
    }
}

/* add_gcm_seal: the tiers cases of httpasm_aes_gcm_seal (AES-128) on 1 KiB and 16 KiB: v1 (the
 * bitsliced cipher and the integer-multiplication GHASH) against AES-NI with PCLMULQDQ. */
static void add_gcm_seal(void)
{
    static const size_t lengths[] = { 1024, 16384 };
    static const char *const labels[] = { "1 KiB", "16 KiB" };
    for (size_t i = 0; i < 2; i++) {
        bench_case c;
        memset(&c, 0, sizeof c);
        c.suite = "tiers";
        c.name = "aes_128_gcm_seal";
        c.input = labels[i];
        c.data = bench_sha_input();
        c.length = lengths[i];
        c.octets = lengths[i];
        c.ours = bench_gcm128_seal;
        c.tiers = BENCH_TIERS_ALL;
        bench_add(&c);
    }
}

/* add_chacha_seal: the tiers cases of httpasm_chacha20_poly1305_seal on 64 octets, 1 KiB and 16
 * KiB: v1 (SSE2, four blocks a step, Poly1305 by mul), v2 (pshufb's rotations) and v3 (AVX2,
 * eight blocks a step, Poly1305 by mulx), each stitching Poly1305 into its ChaCha20 steps. The
 * 64-octet record takes the horizontal two-block path at every tier. */
static void add_chacha_seal(void)
{
    static const size_t lengths[] = { 64, 1024, 16384 };
    static const char *const labels[] = { "64 octets", "1 KiB", "16 KiB" };
    for (size_t i = 0; i < 3; i++) {
        bench_case c;
        memset(&c, 0, sizeof c);
        c.suite = "tiers";
        c.name = "chacha20_poly1305_seal";
        c.input = labels[i];
        c.data = bench_sha_input();
        c.length = lengths[i];
        c.octets = lengths[i];
        c.ours = bench_chacha_seal;
        c.tiers = BENCH_TIERS_ALL;
        bench_add(&c);
    }
}

/* add_x25519: the tiers case of httpasm_x25519 (one shared secret a call): v1's mul on 51-bit
 * limbs against v3's mulx and adcx/adox on 64-bit limbs (the v2 tier runs v1's code, v4 v3's). */
static void add_x25519(void)
{
    bench_case c;
    memset(&c, 0, sizeof c);
    c.suite = "tiers";
    c.name = "x25519";
    c.input = "shared secret";
    c.data = bench_sha_input();
    c.length = 64;
    c.octets = 0;
    c.ours = bench_x25519;
    c.tiers = BENCH_TIERS_ALL;
    bench_add(&c);
}

/* add_p256: the tiers cases of P-256: a shared secret (the variable base) and a signature (the
 * fixed base, two inversions), each at every tier: v1's mul and SSE2 scans against v3's mulx,
 * adcx/adox and AVX2 scans (the v2 tier runs v1's code, v4 v3's). */
static void add_p256(void)
{
    static const struct {
        const char *name, *input;
        bench_batch ours;
    } cases[] = {
        { "p256_ecdh", "shared secret", bench_p256_ecdh },
        { "p256_sign", "ECDSA signature", bench_p256_sign },
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        bench_case c;
        memset(&c, 0, sizeof c);
        c.suite = "tiers";
        c.name = cases[i].name;
        c.input = cases[i].input;
        c.data = bench_p256_input();
        c.length = 32 + 65 + 32 + 32;
        c.octets = 0;
        c.ours = cases[i].ours;
        c.tiers = BENCH_TIERS_ALL;
        bench_add(&c);
    }
}

/* add_p384: the tiers cases of P-384, as add_p256's: a shared secret (the variable base) and a
 * signature (the fixed base, two inversions), each at every tier: v1's mul and SSE2 scans against
 * v3's mulx, adcx/adox and AVX2 scans (the v2 tier runs v1's code, v4 v3's). */
static void add_p384(void)
{
    static const struct {
        const char *name, *input;
        bench_batch ours;
    } cases[] = {
        { "p384_ecdh", "shared secret", bench_p384_ecdh },
        { "p384_sign", "ECDSA signature", bench_p384_sign },
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        bench_case c;
        memset(&c, 0, sizeof c);
        c.suite = "tiers";
        c.name = cases[i].name;
        c.input = cases[i].input;
        c.data = bench_p384_input();
        c.length = 48 + 97 + 48 + 48;
        c.octets = 0;
        c.ours = cases[i].ours;
        c.tiers = BENCH_TIERS_ALL;
        bench_add(&c);
    }
}

/* add_p521: the tiers cases of P-521, as add_p384's: a shared secret (the variable base) and a
 * signature (the fixed base, two inversions, HMAC-SHA512's DRBG), each at every tier: v1's mul and
 * SSE2 scans against v3's mulx, adcx/adox and AVX2 scans (the v2 tier runs v1's code, v4 v3's). */
static void add_p521(void)
{
    static const struct {
        const char *name, *input;
        bench_batch ours;
    } cases[] = {
        { "p521_ecdh", "shared secret", bench_p521_ecdh },
        { "p521_sign", "ECDSA signature", bench_p521_sign },
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        bench_case c;
        memset(&c, 0, sizeof c);
        c.suite = "tiers";
        c.name = cases[i].name;
        c.input = cases[i].input;
        c.data = bench_p521_input();
        c.length = 66 + 133 + 64 + 66;
        c.octets = 0;
        c.ours = cases[i].ours;
        c.tiers = BENCH_TIERS_ALL;
        bench_add(&c);
    }
}

/* add_ed25519: the tiers cases of Ed25519: a signature (SHA-512 twice and the fixed base by
 * table scans) and a verification (the decompression's exponentiation and the double scalar
 * multiplication), each at every tier: v1's mul on 51-bit limbs and SSE2 scans against v3's
 * mulx, adcx/adox on 64-bit limbs and AVX2 scans (the v2 tier runs v1's code, v4 v3's). */
static void add_ed25519(void)
{
    static const struct {
        const char *name, *input;
        bench_batch ours;
    } cases[] = {
        { "ed25519_sign", "signature", bench_ed25519_sign },
        { "ed25519_verify", "verification", bench_ed25519_verify },
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        bench_case c;
        memset(&c, 0, sizeof c);
        c.suite = "tiers";
        c.name = cases[i].name;
        c.input = cases[i].input;
        c.data = bench_ed25519_input();
        c.length = 32 + BENCH_ED25519_MESSAGE;
        c.octets = 0;
        c.ours = cases[i].ours;
        c.tiers = BENCH_TIERS_ALL;
        bench_add(&c);
    }
}

/* add_rsa: the tiers cases of RSA at 2048 bits, Wycheproof's keys (e = 65537), each prepared before
 * the loop, at every tier: a PKCS#1 v1.5 verification and a PKCS#1 v1.5 signature (the CRT's
 * two 1024-bit exponentiations: v3's own k = 16 square and product and its AVX2 gather against
 * v1's mul and SSE2). v1's mul against v3's mulx with adcx/adox (the product, the square and the
 * reduction; the v2 tier runs v1's code, v4 v3's). */
static void add_rsa(void)
{
    bench_case c;
    memset(&c, 0, sizeof c);
    c.suite = "tiers";
    c.name = "rsa_verify";
    c.input = "2048-bit, PKCS#1 v1.5 SHA-256";
    c.data = (const uint8_t *)bench_rsa_input(0);
    c.length = sizeof(bench_rsa_vector);
    c.octets = 0;
    c.ours = bench_rsa_verify;
    c.tiers = BENCH_TIERS_ALL;
    bench_add(&c);
    c.name = "rsa_sign";
    c.data = (const uint8_t *)bench_rsa_private_input(0);
    c.length = sizeof(bench_rsa_private_vector);
    c.ours = bench_rsa_sign_pkcs1;
    bench_add(&c);
}

/* add_hkdf384_expand: the tiers case of httpasm_hkdf_sha384_expand as TLS_AES_256_GCM_SHA384's
 * key schedule calls it: 48 octets (one HMAC block) from a 48-octet PRK, with a 20-octet info.
 * Four SHA-384 compressions (two for the key, one each for the inner and outer hash), at each
 * tier: v1's scalar compression against v3's. */
static void add_hkdf384_expand(void)
{
    bench_case c;
    memset(&c, 0, sizeof c);
    c.suite = "tiers";
    c.name = "hkdf_sha384_expand";
    c.input = "48 octets, 20-octet info";
    c.data = bench_sha_input();
    c.length = 20;
    c.octets = 48;
    c.ours = bench_hkdf384_expand;
    c.tiers = BENCH_TIERS_ALL;
    bench_add(&c);
}

/* add_hpack_decode: the tiers case of httpasm_hpack_decode on the rivals suite's block (bench.h):
 * the Huffman decoder's versions (v1's automaton, v2's table decoder) each against the tier below.
 * Left out, with a word on stderr, when the block cannot be made. */
static void add_hpack_decode(void)
{
    const uint8_t *block;
    size_t length;
    if (bench_hpack_block(&block, &length) != 0) {
        fprintf(stderr, "bench: tiers: no HPACK block: the hpack_decode case is left out\n");
        return;
    }
    bench_case c;
    memset(&c, 0, sizeof c);
    c.suite = "tiers";
    c.name = "hpack_decode";
    c.input = "browser request's block";
    c.data = block;
    c.length = length;
    c.octets = length;
    c.ours = bench_hpack_decode;
    c.tiers = BENCH_TIERS_ALL;
    bench_add(&c);
}

/* bench_suite_tiers: registers the suite's cases (bench.h). */
void bench_suite_tiers(void)
{
    add_h1_request("small GET", bench_small_request);
    add_h1_request("browser GET", bench_browser_request);
    add_h1_request("API POST", bench_api_request);
    add_h1_response();
    add_hpack_decode();
    add_sha256();
    add_sha1();
    add_sha512();
    add_sha3();
    add_hkdf_expand();
    add_hkdf384_expand();
    add_aes_block();
    add_gcm_seal();
    add_chacha_seal();
    add_x25519();
    add_p256();
    add_p384();
    add_p521();
    add_ed25519();
    add_rsa();
    for (size_t i = 0; i < sizeof field_value; i++)
        field_value[i] = (uint8_t)(0x20 + (i * 37) % 95);
    for (size_t i = 0; i < sizeof field_lengths / sizeof field_lengths[0]; i++) {
        snprintf(field_labels[i], sizeof field_labels[i], "%zu octets", field_lengths[i]);
        bench_case c;
        memset(&c, 0, sizeof c);
        c.suite = "tiers";
        c.name = "field_value_scan";
        c.input = field_labels[i];
        c.data = field_value;
        c.length = field_lengths[i];
        c.octets = field_lengths[i];
        c.ours = field_value_scan;
        c.tiers = BENCH_TIERS_ALL;
        bench_add(&c);
    }
}
