/*
 * stack.c - proves that HttpAsm's functions whose frames pass a page touch their stack at most
 * 4032 octets apart on the way down (crypto/mlkem.asm's MK_ENTER, httpasm_core.inc's
 * HA_STACK_DOWN in crypto/p384.asm, crypto/p521.asm, crypto/rsa.asm, crypto/des.asm, asn1/keys.asm
 * and tls/extensions.asm), so that a thread whose stack is nearly
 * spent faults on its guard page instead of the frame stepping over the guard into whatever is
 * mapped below it (a stack clash: the class of CVE-2017-1000364). Every function with a frame
 * near or above a page - ML-KEM's (up to about 27 KiB at v3), RSA's (signing: about 45 KiB, and
 * its verification), FFDHE's (signing's frame, at ffdhe2048 and ffdhe8192), P-521's, P-384's and P-256's,
 * Ed25519's, X25519's, X448's (its ladder's frame, then its inverse's below it), Ed448's, the
 * key loader's (33 KiB, an RSA key's preparation under it: from DER and from PEM), TLS 1.3's
 * handshake readers' (the extension walk's and key_share's 8 KiB bitmaps, a Certificate's entry
 * frame above the walk's), its server engine's (a ClientHello through the flight: the
 * engine's frames above ML-KEM-768's encapsulation and Ed25519's signing) and its client
 * engine's (init: ML-KEM-768's and X25519's key generation under the hello's builder; a server's
 * whole flight through the client's own: its message frame above ML-KEM-768's decapsulation,
 * Ed25519's verification and signing), and 4f3's delegated credentials (the maker's 6 KiB frame
 * above Ed25519's signing over parts and its own check; a configuration's init with its 4.8 KiB
 * check frame; the server signing with the credential's key; the client checking a credential
 * under its leaf's frame), and 4f4's HPKE (a P-521 sender's and recipient's setup in
 * auth_psk mode: DeriveKeyPair's candidates and P-521's ECDH and public key under HPKE's 2 KiB
 * frame; an X448 sender's, its ladder below; Seal, Open, Export, DeriveKeyPair), and 4f5's
 * Encrypted Client Hello under P-521's HPKE (the config maker's frame above the key's public
 * key; a client's init sealing its inner hello into the outer one under ha_tls_ech_outer's frame;
 * the server opening it - ha_tls_ech_open's frame above SetupBaseR's ECDH, the inner hello rebuilt
 * and answered with the flight; the client checking the confirmation under its ServerHello's
 * step), and 4g's certificate compression (each codec's encoder and decoder - zstd's 85 KiB
 * encoder frame, Brotli's 60 KiB decoder with its arena; a configuration's init running the
 * three encoders; the client and the server each decoding a Brotli CompressedCertificate under
 * its message frame), and M3 step 2's 3DES decryption (a 40 KiB frame: three keys' round
 * planes), and M3 step 6c's path validation (a self-signed path: httpasm_name_equal's and
 * Ed25519's frames under the validator's), and 6d's path building (that certificate trusted as
 * itself: the search's canonical forms and the validation under its frames), and 7a's revocation
 * (a CRL store's add and search, each with an 8 KiB canonical form; a leaf's path validated, and
 * built, with its root's CRL consulted - revocation.asm's frames under the validator's), and 7b's
 * OCSP (a leaf's path validated, and built, with a delegated responder's response judged: the
 * response read, the responder named byName - httpasm_name_equal under rv_responder's frame -, its
 * signature, and its own status by the root's CRL in a nested check, the deepest frames OCSP
 * stacks), and 7d's online verification (both CRLs fetched and added to the cache's store; both
 * responses taken from the cache before the first search), and 7d3's engines' search (a validating
 * server receiving a client's flight whose chain httpasm_online_verify judges: the online
 * verification's deepest frames under the engine's), and 7d3b's staple (a server's leaf's response
 * fetched, then copied from the cache), and 8a's Certificate Transparency check (a real end entity's
 * embedded SCTs and an RSA log's TLS SCT, verified as parts), and 8b's in the engines (a validating client
 * receiving a server's flight whose leaf entry carries an RSA log's and a P-256 log's SCTs - tls_ct.h: the
 * check's frames under the engine's validation, under its message frame), and M3 step 9's TLS 1.2 (9a's key block and
 * a 16 KiB record; 9c's handshakes in tls_ct.h's TLS 1.2 world - the client's flight above the validation, CT and P-256's
 * signing under tls/client12.asm's message frame, the server's above P-256's signing and the CertificateVerify's
 * verification under tls/server12.asm's), and M4 step 2's QUIC Retry Integrity Tag (a 5 KiB frame, AES-GCM under it)
 * and bursts of header protection masks (AES: v1's expanded keys above the bitsliced cipher, AES-NI's with no frame;
 * ChaCha20: a vertical step's 64-aligned frame, then the horizontal pair), and M4 step 3's TLS QUIC mode (a QUIC
 * server's init and a QUIC hello through its flight; a QUIC client's init and the server's chunks by level through its
 * Finished: httpasm_tls13_quic_receive's frame above the role message frames, ML-KEM-768 and Ed25519 under them), and
 * M4 step 4a's Retry builder (httpasm_quic_retry's frame above the Retry tag's 5 KiB), and M4 step 4a-2's QUIC
 * connection (a server's accept and receive of a client's first flight through its own flight sent; a client's receive
 * of that flight through its Finished sent: the datagram walk, the packet, its frames and the CRYPTO intake above TLS's
 * QUIC mode), and M4 step 4b's streams (a connected server taking a client's stream datagrams last first - octets held
 * past a gap, then told from the pool - and answering on the stream; a connected client opening streams, writing and
 * sending a DATAGRAM: the stream frames' intake, the report pass, the flow frames out), and M4 step 4c's paths (a
 * connected server taking its client's stream datagrams from another port - a NAT rebinding: the move, the new path's
 * validation and the old path's poke, each challenge drawn, then a datagram on each path), and M4 step 4d's key update
 * (a connected server taking a client's stream datagrams under the next key generation - the open under the next read
 * key, the generation after made for both directions, the write side following - and answering under its new key), and
 * M4 step 5a's recovery (a connected client whose first stream packet was lost taking the server's acknowledgments of
 * the later ones - the loss declared inside the receive, its frames queued again by kind down to the stream's recovery
 * window - then sending those octets again), and M4 step 5c's CUBIC and HyStart++ (the same lossy client on CUBIC and
 * its own slow start: HyStart++'s watch on each acknowledgment, the loss cut by CUBIC inside the receive) - at v1 and at
 * the best tier:
 *   - its depth is measured: run on a painted 128 KiB stack, the lowest octet it changed;
 *   - it runs again, in a forked child, on stacks too small for that depth (from 64 octets short
 *     down to 1 KiB, every 1000 octets: the guard page sits at every kind of place in the frame),
 *     with a PROT_NONE guard page below each and a 64 KiB shared sentinel below the guard, filled
 *     with a pattern: the child must die by SIGSEGV with its fault address in the guard page, and
 *     the sentinel must keep every octet of its pattern;
 *   - and on a stack 1 KiB deeper than its depth, above the same guard and sentinel: it must return
 *     what it returns on the main stack (its outputs and its result).
 * The calls run on their stacks through makecontext/swapcontext (one thread: the stack is exactly
 * the one given, nothing carved from it as pthread_attr_setstack would carve the thread's own
 * descriptor). A control, an unprobed 20,000-octet frame in inline assembly, must be seen stepping
 * over the guard (the sentinel changed, no fault): the check can tell a clash from a fault.
 * The children that fault leave with _exit from the handler (their marks of the coverage build are
 * not needed: the same code runs in the parent's measured calls).
 * And what a call leaves on its stack: the PEM reader's v2 (asn1/pem.asm) stages a key's six-bit
 * values in its frame and wipes them before it returns; run on a painted stack at v1 and the best
 * tier, httpasm_pem_read of the RSA key's PEM must leave no eight of the key's values in a row
 * (a control that leaves 32 of them in its frame must be seen).
 * And how large a stack the library gives its own threads (server.asm's worker_thread): with the C library's default set to
 * musl's 128 KiB a server's worker has 1.5 MiB, on which its handler goes a megabyte down; a default above that stays.
 * Usage: stack
 * Exit status: 0 when every check holds; 1 when one fails (printed); 2 on a setup error.
 * Build: tests/native/build.sh.
 */
#define _GNU_SOURCE                      /* pthread_getattr_np, pthread_setattr_default_np */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#include "httpasm.h"
#include "delegation.h"                  /* (4f3: the delegated credential's fixtures) */
#include "revocation.h"                  /* (M3 7a: an Ed25519 root, its leaf and its CRL) */
#include "ocsp.h"                        /* (M3 7b: another root, leaf and CRL, and a delegated responder's response) */
#include "online_pki.h"                  /* (M3 7d: the online verification's PKI and its responder) */
#include "transparency.h"                /* (M3 8a: a real end entity's SCTs, its logs, an RSA test log) */
#include "tls_ct.h"                      /* (M3 8b: a client judging a server's SCTs in a handshake) */

#define PAGE 4096
#define SENTINEL (64 * 1024)                /* below the guard: where a frame that stepped over it lands */
#define DEEP (128 * 1024)                   /* the painted stack that measures a call's depth */
#define PAINT 0xA5
#define SENTINEL_FILL 0x5A
#define FAULTED 77                          /* a child's exit status when its handler caught SIGSEGV */

/* ---- the calls under test ----
 * Each runs one function on inputs prepared once (main) and leaves its outputs in `out` (out_n
 * octets) and its result in `result`: the fitting run must leave the same as the main stack's. */
static uint8_t out[8192];
static size_t out_n;
static long result;

/* One call: its name and the function that makes it. */
typedef struct {
    const char *name;
    void (*run)(void);
} stack_call;

/* The inputs. */
static uint8_t seed[64], msg[32], digest32[32], digest48[48], ed_message[130];
static uint8_t mk_ek[3][1568], mk_dk[3][3168], mk_ct[3][1568];
static uint8_t p256_key[32], p256_peer[65], p256_public[65], p256_signature[64];
static uint8_t p384_key[48], p384_peer[97], p384_public[97], p384_signature[96];
static uint8_t p521_key[66], p521_peer[133], p521_public[133], p521_signature[132], digest64[64];
static uint8_t ed_seed[32], ed_public[32], ed_signature[64], x_scalar[32], x_point[32];
static httpasm_ed25519_private_key ed_key;
static uint8_t rsa_octets[7][256];
static size_t rsa_lengths[7];
static httpasm_rsa_public_key rsa_public;
static httpasm_rsa_private_key rsa_private;
static uint8_t rsa_pkcs1[256], rsa_pss[256], rsa_salt[32];

/* A 2048-bit RSA key (made once with OpenSSL; tests/native/tiers.c signs with the same): n, e, p,
 * q, dp, dq, q^-1. Its primes take the v3 exponentiation's own 16-limb square and product. */
static const char *const rsa_hex[7] = {
    "e421764c563244426247031d997d47d08c5003303181239b41bdac0d338f0c4344084ca53d8038b43ea65b01b7db1c48"
    "b9461a5dcf2f4836bf060d007378322e8aa96a3ac6f61283630276041fe946d796b0a6bf8ab895e8b5ff28d1934bc99c"
    "278e30e895da211ae2b3b15db045df3f9cd71595ae15471a3d47b18fa0828d00d7048487ed756ca97600450e8695aa83"
    "0e59f9acaa65e0f016d4be59b90a473f5dcf00e0ffe8a4b42681aa56f72cda8d16ff5d42c6b46c748fa3830fe372d9bc"
    "6cb2af81ce698298d5d7c38958c43863b29dbcb7c0f1529ad9a49f6b5362437d16a52a5c8c12af81624a1d941db818cf"
    "cf5e8d8bda19556398ae08e502f82763",
    "010001",
    "feb0f65ae82f63e64d084f356bd5223b8250065bbeace771710a93b3e60e438491a72d884d8e4a391f7e1bcc7b6d40ff"
    "96b2c61a8fc9a8532f150b3a21d8e21a6047655fb8749fd6cc42ef76d408cd5612ee569084b26546a01709bf4cb1b065"
    "0278dc823802270db5796931440d8876249675808b6fa6bdebe5935e5cdecf79",
    "e54d8f6ea255db59d5a3f12c36df5be764b15878b7b0493dd7c3e8ec10c5594917490411d3aaf331093202992dd3ac06"
    "3904de6e14eaa020612fe2671cf4b9da7fd5c78417bf1a2a0e3a7f0852ca0de0455320d305b33385e348b9ce7e132ad0"
    "343b96577c6a683865bb8447dd247b7d671d6cc28ad358e73cba3c0ff8a2eabb",
    "aef726e6a0a71dbbf2a388b6ac5388e6d4c8e0f559f232350e7133b2dc9263f3c893ce85dab1ab6fbea0c5bc1df69a36"
    "7b7269018a52009ed4b3623917538550955fb6d6a1430d2364c37efa65037efc6898ef42ecc619290185921ea7335278"
    "b1d011bc2b79df165ddb0056e5e75e1dbb58d973eb5652781a7c6656e6f9f211",
    "28826d4684535aaf2239165053595e6920b6dc04679f333143bf0e9535d9478ecc185029be15436574546b75184d7ee4"
    "928a33a98af470598811e79383e0103d73bc16c55554a390ae76d31e6b51dae5b6199b80ec4ede5956eff03374be7a1f"
    "d23a7cb2f3fdf06f96396c832da45654af34d993fce69d9c2c74524c1806e025",
    "8d0b3783e80edb1e0516632d8944f1f0dff3434c190790ff41d3880eb48dd0eb88266f38c1b52c44925e78f7972da9ae"
    "780c5ffd85987253d62c094dfdd76397435a8d37a0efb8fb89f7d884a0db3705b9c6c22a950bc5dec7ed5ce3fdb394f5"
    "d0df1034b35da43c04b5f9ea809609020a1b48862715914a7dac2b6ee69a368d"
};

/* hex_octets: lowercase hex to octets; returns how many, 0 on a bad digit. */
static size_t hex_octets(const char *hex, uint8_t *octets)
{
    size_t n = strlen(hex) / 2;
    for (size_t i = 0; i < n; i++) {
        unsigned v = 0;
        for (int j = 0; j < 2; j++) {
            char c = hex[2 * i + (size_t)j];
            if (c >= '0' && c <= '9')
                v = v * 16 + (unsigned)(c - '0');
            else if (c >= 'a' && c <= 'f')
                v = v * 16 + (unsigned)(c - 'a' + 10);
            else
                return 0;
        }
        octets[i] = (uint8_t)v;
    }
    return n;
}

/* The ML-KEM sets, as tables the run functions index. */
typedef void (*keypair_fn)(uint8_t *, uint8_t *, const uint8_t *);
typedef int (*encaps_fn)(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *);
typedef int (*decaps_fn)(uint8_t *, const uint8_t *, const uint8_t *);
static const struct {
    size_t ek, dk, ct;
    keypair_fn keypair;
    encaps_fn encaps;
    decaps_fn decaps;
} mk_sets[3] = {
    { 800, 1632, 768, httpasm_mlkem512_keypair, httpasm_mlkem512_encaps, httpasm_mlkem512_decaps },
    { 1184, 2400, 1088, httpasm_mlkem768_keypair, httpasm_mlkem768_encaps, httpasm_mlkem768_decaps },
    { 1568, 3168, 1568, httpasm_mlkem1024_keypair, httpasm_mlkem1024_encaps, httpasm_mlkem1024_decaps },
};

/* mk_keypair, mk_encaps, mk_decaps: set s's function on the prepared inputs. */
static void mk_keypair(int s)
{
    mk_sets[s].keypair(out, out + mk_sets[s].ek, seed);
    out_n = mk_sets[s].ek + mk_sets[s].dk;
    result = 0;
}
static void mk_encaps(int s)
{
    result = mk_sets[s].encaps(out, out + mk_sets[s].ct, mk_ek[s], msg);
    out_n = mk_sets[s].ct + 32;
}
static void mk_decaps(int s)
{
    result = mk_sets[s].decaps(out, mk_dk[s], mk_ct[s]);
    out_n = 32;
}
static void run_mk512_keypair(void) { mk_keypair(0); }
static void run_mk512_encaps(void) { mk_encaps(0); }
static void run_mk512_decaps(void) { mk_decaps(0); }
static void run_mk768_keypair(void) { mk_keypair(1); }
static void run_mk768_encaps(void) { mk_encaps(1); }
static void run_mk768_decaps(void) { mk_decaps(1); }
static void run_mk1024_keypair(void) { mk_keypair(2); }
static void run_mk1024_encaps(void) { mk_encaps(2); }
static void run_mk1024_decaps(void) { mk_decaps(2); }

/* The curves and RSA. */
static void run_p256_public_key(void) { result = httpasm_p256_public_key(out, p256_key); out_n = 65; }
static void run_p256_ecdh(void) { result = httpasm_p256_ecdh(out, p256_key, p256_peer); out_n = 32; }
static void run_p256_sign(void) { result = httpasm_p256_sign(out, p256_key, digest32, 32, NULL); out_n = 64; }
static void run_p256_verify(void) { result = httpasm_p256_verify(p256_public, digest32, 32, p256_signature); out_n = 0; }
static void run_p384_public_key(void) { result = httpasm_p384_public_key(out, p384_key); out_n = 97; }
static void run_p384_ecdh(void) { result = httpasm_p384_ecdh(out, p384_key, p384_peer); out_n = 48; }
static void run_p384_sign(void) { result = httpasm_p384_sign(out, p384_key, digest48, 48, NULL); out_n = 96; }
static void run_p384_verify(void) { result = httpasm_p384_verify(p384_public, digest48, 48, p384_signature); out_n = 0; }
static void run_p521_public_key(void) { result = httpasm_p521_public_key(out, p521_key); out_n = 133; }
static void run_p521_ecdh(void) { result = httpasm_p521_ecdh(out, p521_key, p521_peer); out_n = 66; }
static void run_p521_sign(void) { result = httpasm_p521_sign(out, p521_key, digest64, 64, NULL); out_n = 132; }
static void run_p521_verify(void) { result = httpasm_p521_verify(p521_public, digest64, 64, p521_signature); out_n = 0; }
static void run_ed_public_key(void) { httpasm_ed25519_public_key(out, ed_seed); out_n = 32; result = 0; }
static void run_ed_key_init(void)
{
    httpasm_ed25519_private_key key;
    httpasm_ed25519_private_key_init(&key, ed_seed);
    memcpy(out, &key, sizeof key);
    out_n = sizeof key;
    result = 0;
}
static void run_ed_sign(void) { httpasm_ed25519_sign(out, &ed_key, ed_message, sizeof ed_message); out_n = 64; result = 0; }
static void run_ed_verify(void) { result = httpasm_ed25519_verify(ed_public, ed_message, sizeof ed_message, ed_signature); out_n = 0; }
static void run_x25519_public_key(void) { httpasm_x25519_public_key(out, x_scalar); out_n = 32; result = 0; }
static void run_x25519(void) { result = httpasm_x25519(out, x_scalar, x_point); out_n = 32; }
static uint8_t x448_scalar[56], x448_point[56];
static uint8_t ed448_seed[57], ed448_public[57], ed448_signature[114];
static httpasm_ed448_private_key ed448_key;
static const uint8_t ed448_context[3] = { 'f', 'o', 'o' };
static void run_ed448_public_key(void) { httpasm_ed448_public_key(out, ed448_seed); out_n = 57; result = 0; }
static void run_ed448_key_init(void)
{
    httpasm_ed448_private_key key;
    httpasm_ed448_private_key_init(&key, ed448_seed);
    memcpy(out, &key, sizeof key);
    out_n = sizeof key;
    result = 0;
}
static void run_ed448_sign(void) { result = httpasm_ed448_sign(out, &ed448_key, ed_message, sizeof ed_message, ed448_context, 3); out_n = 114; }
static void run_ed448_verify(void) { result = httpasm_ed448_verify(ed448_public, ed_message, sizeof ed_message, ed448_context, 3, ed448_signature); out_n = 0; }
static void run_x448_public_key(void) { result = httpasm_x448_public_key(out, x448_scalar); out_n = 56; }
static void run_x448(void) { result = httpasm_x448(out, x448_scalar, x448_point); out_n = 56; }
static void run_rsa_public_key_init(void)
{
    httpasm_rsa_public_key key;
    result = httpasm_rsa_public_key_init(&key, rsa_octets[0], rsa_lengths[0], rsa_octets[1], rsa_lengths[1]);
    memcpy(out, &key, sizeof key);
    out_n = sizeof key;
}
static void run_rsa_verify_pkcs1(void)
{
    result = httpasm_rsa_verify_pkcs1(&rsa_public, HTTPASM_HASH_SHA256, digest32, rsa_pkcs1, 256);
    out_n = 0;
}
static void run_rsa_verify_pss(void)
{
    result = httpasm_rsa_verify_pss(&rsa_public, HTTPASM_HASH_SHA256, digest32, sizeof rsa_salt, rsa_pss, 256);
    out_n = 0;
}
static void run_rsa_private_key_init(void)
{
    httpasm_rsa_private_numbers numbers = {
        rsa_octets[0], rsa_lengths[0], rsa_octets[1], rsa_lengths[1], rsa_octets[2], rsa_lengths[2],
        rsa_octets[3], rsa_lengths[3], rsa_octets[4], rsa_lengths[4], rsa_octets[5], rsa_lengths[5],
        rsa_octets[6], rsa_lengths[6],
    };
    static httpasm_rsa_private_key key;
    result = httpasm_rsa_private_key_init(&key, &numbers);
    memcpy(out, &key, sizeof key);
    out_n = sizeof key;
}
static void run_rsa_sign_pkcs1(void)
{
    result = httpasm_rsa_sign_pkcs1(&rsa_private, HTTPASM_HASH_SHA256, digest32, out, 256);
    out_n = 256;
}
static void run_rsa_sign_pss(void)
{
    result = httpasm_rsa_sign_pss(&rsa_private, HTTPASM_HASH_SHA256, digest32, rsa_salt, sizeof rsa_salt, out, 256);
    out_n = 256;
}

/* The key loader (asn1/keys.asm: a 33 KiB frame, and an RSA key's preparation under it): the
 * 2048-bit key as PKCS#8 in DER and in PEM, and a P-256 key (built in setup). */
static uint8_t key_rsa_der[2048], key_p256_der[160];
static char key_rsa_pem[4096];
static size_t key_rsa_der_n, key_p256_der_n, key_rsa_pem_n;
static void run_key_load(const void *file, size_t n)
{
    static httpasm_private_key key;
    result = httpasm_private_key_load(&key, (const uint8_t *)file, n);
    memcpy(out, &key, sizeof key);
    out_n = sizeof key;
}
static void run_key_load_rsa_der(void) { run_key_load(key_rsa_der, key_rsa_der_n); }
static void run_key_load_rsa_pem(void) { run_key_load(key_rsa_pem, key_rsa_pem_n); }
static void run_key_load_p256(void) { run_key_load(key_p256_der, key_p256_der_n); }

/* put_tlv: a DER element (tag, the fewest length octets, contents) at out; returns its length. */
static size_t put_tlv(uint8_t *o, uint8_t tag, const uint8_t *content, size_t n)
{
    size_t h = 0;
    o[h++] = tag;
    if (n < 128)
        o[h++] = (uint8_t)n;
    else if (n < 256)
        o[h++] = 0x81, o[h++] = (uint8_t)n;
    else
        o[h++] = 0x82, o[h++] = (uint8_t)(n >> 8), o[h++] = (uint8_t)n;
    memmove(o + h, content, n);
    return h + n;
}

/* FFDHE (in RSA signing's frame): a 64-octet exponent at the smallest and the largest group. */
static uint8_t ff_x[64], ff_peer2048[256], ff_peer8192[1024];
static void run_ffdhe2048_public_key(void) { result = httpasm_ffdhe_public_key(HTTPASM_FFDHE2048, out, ff_x, sizeof ff_x); out_n = 256; }
static void run_ffdhe2048_shared(void) { result = httpasm_ffdhe_shared(HTTPASM_FFDHE2048, out, ff_x, sizeof ff_x, ff_peer2048); out_n = 256; }
static void run_ffdhe8192_public_key(void) { result = httpasm_ffdhe_public_key(HTTPASM_FFDHE8192, out, ff_x, sizeof ff_x); out_n = 1024; }
static void run_ffdhe8192_shared(void) { result = httpasm_ffdhe_shared(HTTPASM_FFDHE8192, out, ff_x, sizeof ff_x, ff_peer8192); out_n = 1024; }

/* TLS 1.3's handshake readers (tls/extensions.asm: the walk's 8 KiB bitmap of the types seen, and
 * key_share's of the groups seen, each taken a page at a time): a ClientHello offering TLS 1.3
 * with three key shares, read whole (the walk, then the key_share check's bitmap) and its block
 * walked alone; and a Certificate of one entry with an extension (the reader's own frame of an
 * httpasm_tls_extensions above the walk's). Built in prepare_tls; every pointer the readers keep
 * points into these static inputs, so the outputs compare equal across stacks. */
static uint8_t tls_hello[128], tls_cert[32];
static size_t tls_hello_n, tls_block_at, tls_block_n, tls_cert_n;
static httpasm_tls_extensions tls_ext;
static httpasm_tls13_hello tls_h;
static void run_tls_extensions_read(void)
{
    result = httpasm_tls_extensions_read(&tls_ext, HTTPASM_TLS_IN_CH, tls_hello + tls_block_at, tls_block_n);
    memcpy(out, &tls_ext, sizeof tls_ext);
    out_n = sizeof tls_ext;
}
static void run_tls13_hello_read(void)
{
    result = httpasm_tls13_hello_read(&tls_h, HTTPASM_TLS_CLIENT_HELLO, tls_hello, tls_hello_n);
    memcpy(out, &tls_h, sizeof tls_h);
    out_n = sizeof tls_h;
}
static void run_tls13_certificate_read(void)
{
    const uint8_t *context, *list;
    size_t context_n, list_n;
    result = httpasm_tls13_certificate_read(tls_cert, tls_cert_n, &context, &context_n, &list, &list_n);
    memcpy(out, &list, sizeof list);
    memcpy(out + sizeof list, &list_n, sizeof list_n);
    out_n = sizeof list + sizeof list_n;
}

/* put_u16: a big-endian uint16 at o. */
static void put_u16(uint8_t *o, size_t v)
{
    o[0] = (uint8_t)(v >> 8);
    o[1] = (uint8_t)v;
}

/* TLS 1.3's server engine (tls/engine.asm, tls/server.asm, tls/kex.asm, tls/sign.asm): a whole
 * ClientHello received, through the ServerHello and the flight - the engine's own frames (the
 * receive's, the reassembly's, the server's message frame of about 3 KiB, the exchange's and the
 * signer's) stacked above ML-KEM-768's encapsulation (X25519MLKEM768, the deepest group's work
 * under them) and Ed25519's signing. The key and certificate are tests/fuzz/tls_server.c's fuzz
 * pair; the random source a counter reset at each call, so every stack's run writes the same
 * output, which the call returns with receive's answer. */
static const uint8_t tls_key_der[48] = {
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    0x05, 0x55, 0x06, 0x5a, 0xde, 0x7a, 0x65, 0xe3, 0x96, 0x71, 0x53, 0x36, 0x26, 0x7d, 0x7b, 0x22,
    0xc8, 0x82, 0xde, 0x0a, 0xa2, 0xd4, 0x8a, 0xc0, 0x61, 0x68, 0xee, 0x4e, 0x6e, 0x82, 0xa8, 0x41,
};
static const uint8_t tls_cert_der[312] = {
    0x30, 0x82, 0x01, 0x34, 0x30, 0x81, 0xe7, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x4b, 0xd7,
    0x09, 0x49, 0xd0, 0xc0, 0xda, 0x8f, 0x6a, 0xb7, 0x51, 0x2a, 0x28, 0x13, 0x87, 0x8a, 0x3e, 0x94,
    0x3f, 0xe2, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 0x66, 0x75, 0x7a, 0x7a, 0x30, 0x20, 0x17, 0x0d, 0x32, 0x36,
    0x31, 0x31, 0x32, 0x38, 0x30, 0x34, 0x32, 0x35, 0x34, 0x31, 0x5a, 0x18, 0x0f, 0x32, 0x31, 0x32,
    0x36, 0x31, 0x31, 0x30, 0x34, 0x30, 0x34, 0x32, 0x35, 0x34, 0x31, 0x5a, 0x30, 0x0f, 0x31, 0x0d,
    0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 0x66, 0x75, 0x7a, 0x7a, 0x30, 0x2a, 0x30,
    0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x43, 0xdf, 0x9b, 0xa0, 0x7b, 0xcb, 0xf6,
    0xd3, 0x6f, 0x1f, 0x2d, 0x95, 0xe6, 0x84, 0xa4, 0xf1, 0x5e, 0x5a, 0x34, 0xa3, 0x60, 0xf8, 0x54,
    0x64, 0x3a, 0xd4, 0xc9, 0x53, 0x34, 0xcd, 0x2a, 0x19, 0xa3, 0x53, 0x30, 0x51, 0x30, 0x1d, 0x06,
    0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xb9, 0x3c, 0xa5, 0x04, 0x44, 0xe6, 0x1f, 0x04,
    0x43, 0x15, 0xba, 0x69, 0x64, 0xd7, 0xf6, 0xeb, 0xe9, 0xba, 0x58, 0x90, 0x30, 0x1f, 0x06, 0x03,
    0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0xb9, 0x3c, 0xa5, 0x04, 0x44, 0xe6, 0x1f,
    0x04, 0x43, 0x15, 0xba, 0x69, 0x64, 0xd7, 0xf6, 0xeb, 0xe9, 0xba, 0x58, 0x90, 0x30, 0x0f, 0x06,
    0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x05,
    0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x41, 0x00, 0x1f, 0xdd, 0x64, 0x30, 0x0f, 0x64, 0x6b, 0xb9,
    0xee, 0x3a, 0x8b, 0xd2, 0x47, 0x5e, 0xb4, 0x84, 0xb9, 0x80, 0xbf, 0x58, 0xe4, 0x8e, 0xaa, 0x8d,
    0x90, 0x65, 0xea, 0x58, 0xb1, 0x19, 0xce, 0x52, 0x4a, 0x5b, 0x4f, 0x95, 0x26, 0x93, 0x22, 0x4e,
    0x04, 0x59, 0x01, 0x8d, 0x30, 0x03, 0x03, 0xbd, 0x58, 0x2d, 0x9e, 0x5e, 0x72, 0x0a, 0x13, 0xf5,
    0xc7, 0x1e, 0xed, 0xc8, 0x82, 0x0c, 0x5b, 0x0b,
};
static httpasm_private_key tls_key;
static httpasm_tls13_server_config tls_config;
static uint8_t tls_certificate_message[400], tls_memory[64 * 1024], tls_record[1400];
static size_t tls_record_n;
static httpasm_tls13_connection tls_connection;
static uint64_t tls_counter;

/* tls_draw: the engine's random source, a counter's octets (the same for every run).
 *   context  unused; o, n  where the octets go. Returns 0. */
static int tls_draw(void *context, uint8_t *o, size_t n)
{
    (void)context;
    for (size_t i = 0; i < n; i++)
        o[i] = (uint8_t)((++tls_counter * 0x9E3779B97F4A7C15ull) >> 56);
    return 0;
}

/* run_tls13_server_hello: a connection started, the prepared ClientHello received, the output
 * copied out (result: receive's answer, -2 when the start was refused), the connection wiped. */
static void run_tls13_server_hello(void)
{
    httpasm_tls13_event e;
    const uint8_t *queued;
    tls_counter = 0;
    if (httpasm_tls13_server_init(&tls_connection, &tls_config, tls_memory, tls_config.memory) != 0) {
        result = -2;
        out_n = 0;
        return;
    }
    result = httpasm_tls13_receive(&tls_connection, tls_record, tls_record_n, &e);
    out_n = httpasm_tls13_output(&tls_connection, &queued);
    if (out_n > sizeof out)
        out_n = sizeof out;
    memcpy(out, queued, out_n);
    httpasm_tls13_wipe(&tls_connection);
}

/* prepare_tls: builds the ClientHello and the Certificate above and checks that the readers accept
 * them (a refusal would leave the bitmaps' frames untaken: nothing proven). Returns 0, or 1 with
 * the reason printed. */
static int prepare_tls(void)
{
    uint8_t *p = tls_hello;
    *p++ = 3, *p++ = 3;                         /* legacy_version */
    memset(p, 0x42, 32), p += 32;               /* random */
    *p++ = 0;                                   /* legacy_session_id */
    put_u16(p, 2), p[2] = 0x13, p[3] = 0x01, p += 4;    /* cipher_suites: TLS_AES_128_GCM_SHA256 */
    *p++ = 1, *p++ = 0;                         /* legacy_compression_methods: null */
    uint8_t *block_length = p;
    p += 2;
    uint8_t *block = p;
    static const uint8_t versions[] = { 0, 43, 0, 3, 2, 3, 4 };    /* supported_versions: 0x0304 */
    memcpy(p, versions, sizeof versions), p += sizeof versions;
    put_u16(p, 51), p += 2;                     /* key_share */
    uint8_t *data_length = p;
    p += 2;
    uint8_t *shares_length = p;
    p += 2;
    uint8_t *shares = p;
    for (int g = 0; g < 3; g++) {               /* x25519, x448 and secp256r1's codes, 4 octets each */
        static const uint16_t groups[3] = { 29, 30, 23 };
        put_u16(p, groups[g]), put_u16(p + 2, 4), memset(p + 4, 0x30 + g, 4), p += 8;
    }
    put_u16(shares_length, (size_t)(p - shares));
    put_u16(data_length, (size_t)(p - shares) + 2);
    tls_block_at = (size_t)(block - tls_hello);
    tls_block_n = (size_t)(p - block);
    put_u16(block_length, tls_block_n);
    tls_hello_n = (size_t)(p - tls_hello);

    uint8_t *c = tls_cert;
    *c++ = 0;                                   /* certificate_request_context */
    uint8_t *list_length = c;
    c += 3;
    uint8_t *list = c;
    static const uint8_t entry[] = { 0, 0, 3, 0x30, 0x01, 0x00,   /* cert_data, 3 octets */
                                     0, 9, 0, 18, 0, 5,          /* signed_certificate_timestamp: a list */
                                     0, 3, 0, 1, 0xAA };         /* (M3 8b: one SCT at least, of one octet) */
    memcpy(c, entry, sizeof entry), c += sizeof entry;
    list_length[0] = 0, put_u16(list_length + 1, (size_t)(c - list));
    tls_cert_n = (size_t)(c - tls_cert);

    const uint8_t *context, *at;
    size_t context_n, list_n;
    if (httpasm_tls_extensions_read(&tls_ext, HTTPASM_TLS_IN_CH, tls_hello + tls_block_at, tls_block_n) != 0
        || httpasm_tls13_hello_read(&tls_h, HTTPASM_TLS_CLIENT_HELLO, tls_hello, tls_hello_n) != 0
        || !(tls_h.extensions.present >> HTTPASM_TLS_EXT_KEY_SHARE & 1)
        || httpasm_tls13_certificate_read(tls_cert, tls_cert_n, &context, &context_n, &at, &list_n) != 1) {
        fprintf(stderr, "stack: the TLS readers refused their inputs\n");
        return 1;
    }

    /* the server engine's: the key, the configuration, and a ClientHello record sharing only
       X25519MLKEM768 (an encapsulation key of zero coefficients, which FIPS 203's modulus check
       takes, and rho; then an X25519 u of 9, the base point), with the extensions a TLS 1.3
       hello needs (supported_groups, signature_algorithms: ed25519, supported_versions) */
    const uint8_t *chain[1] = { tls_cert_der };
    size_t lengths[1] = { sizeof tls_cert_der };
    tls_config.key = &tls_key;
    tls_config.random = tls_draw;
    if (httpasm_private_key_load(&tls_key, tls_key_der, sizeof tls_key_der) != HTTPASM_KEY_ED25519
        || httpasm_tls13_server_config_init(&tls_config, chain, lengths, 1, tls_certificate_message, sizeof tls_certificate_message) != 0
        || tls_config.memory > sizeof tls_memory) {
        fprintf(stderr, "stack: the TLS server's configuration was refused\n");
        return 1;
    }
    uint8_t *r = tls_record;
    r[0] = 22, r[1] = 3, r[2] = 3;              /* handshake, its length below */
    uint8_t *m = r + 5;
    m[0] = 1;                                   /* ClientHello, its length below */
    uint8_t *b = m + 4;
    *b++ = 3, *b++ = 3;
    memset(b, 0x24, 32), b += 32;
    *b++ = 0;
    put_u16(b, 2), b[2] = 0x13, b[3] = 0x01, b += 4;
    *b++ = 1, *b++ = 0;
    uint8_t *ext_length = b;
    b += 2;
    uint8_t *ext = b;
    static const uint8_t fixed[] = {
        0, 10, 0, 4, 0, 2, 0x11, 0xEC,          /* supported_groups: X25519MLKEM768 */
        0, 13, 0, 4, 0, 2, 0x08, 0x07,          /* signature_algorithms: ed25519 */
        0, 43, 0, 3, 2, 3, 4,                   /* supported_versions: TLS 1.3 */
    };
    memcpy(b, fixed, sizeof fixed), b += sizeof fixed;
    put_u16(b, 51), put_u16(b + 2, 2 + 4 + 1216), put_u16(b + 4, 4 + 1216), b += 6;
    put_u16(b, 0x11EC), put_u16(b + 2, 1216), b += 4;
    memset(b, 0, 1152), b += 1152;              /* t: 768 zero coefficients */
    memset(b, 0x5C, 32), b += 32;               /* rho */
    memset(b, 0, 32), b[0] = 9, b += 32;        /* X25519: u = 9 */
    put_u16(ext_length, (size_t)(b - ext));
    size_t body = (size_t)(b - (m + 4));
    m[1] = (uint8_t)(body >> 16), m[2] = (uint8_t)(body >> 8), m[3] = (uint8_t)body;
    put_u16(r + 3, body + 4);
    tls_record_n = (size_t)(b - r);
    run_tls13_server_hello();
    if (result != (long)tls_record_n || out_n < 1200) {
        fprintf(stderr, "stack: the TLS server refused its hello (%ld, %zu octets out)\n", result, out_n);
        return 1;
    }
    return 0;
}

/* 4f's server path: the hello of prepare_tls with server_name ("stack.example") and ALPN (h2,
 * http/1.1) first in its block, to a configuration whose SNI callback switches to a second one
 * (the same key, protocols http/1.1 then h2, a key log): the engine's callback calls (the SNI
 * callback's and every key log line's frames above the server's message frame), the protocol's
 * choice and the names' hashing, under the same X25519MLKEM768 exchange and Ed25519 signature. */
static httpasm_tls13_server_config tls_names_config, tls_names_target;
static uint8_t tls_names_certificate[400], tls_names_target_certificate[400], tls_names_record[1400];
static size_t tls_names_record_n;
static const uint8_t tls_names_alpn[] = { 2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1' };
static const uint8_t tls_names_target_alpn[] = { 8, 'h', 't', 't', 'p', '/', '1', '.', '1', 2, 'h', '2' };
static int tls_names_switched;
static volatile uint64_t tls_names_logged;

/* tls_names_sni: the SNI callback: the name must be the hello's; the connection switches to the
 * target configuration. Returns 0 (go on). */
static int tls_names_sni(void *context, const uint8_t *name, size_t length, const httpasm_tls13_server_config **config)
{
    (void)context;
    if (length == 13 && memcmp(name, "stack.example", 13) == 0) {
        *config = &tls_names_target;
        tls_names_switched++;
    }
    return 0;
}

/* tls_names_keylog: the key log: each secret's octets summed (so the line is read), counted. */
static void tls_names_keylog(void *context, const char *label, const uint8_t random[32], const uint8_t *secret, size_t length)
{
    (void)context;
    uint64_t sum = (uint8_t)label[0] + random[0];
    for (size_t i = 0; i < length; i++)
        sum += secret[i];
    tls_names_logged += sum | 1;
}

/* run_tls13_server_names: a connection started on the SNI configuration, the hello received, the
 * output copied out (result: receive's answer, -2 when the start was refused), wiped. */
static void run_tls13_server_names(void)
{
    httpasm_tls13_event e;
    const uint8_t *queued;
    tls_counter = 0;
    if (httpasm_tls13_server_init(&tls_connection, &tls_names_config, tls_memory, tls_names_config.memory) != 0) {
        result = -2;
        out_n = 0;
        return;
    }
    result = httpasm_tls13_receive(&tls_connection, tls_names_record, tls_names_record_n, &e);
    out_n = httpasm_tls13_output(&tls_connection, &queued);
    if (out_n > sizeof out)
        out_n = sizeof out;
    memcpy(out, queued, out_n);
    httpasm_tls13_wipe(&tls_connection);
}

/* prepare_tls_names: the two configurations and the hello (prepare_tls's record with server_name
 * and ALPN put first in its block), and a reference run, which must switch, choose http/1.1 (the
 * target's first: the hello offers both) and log. Runs after prepare_tls (its key loaded and its
 * record built). Returns 0, or 1 with the reason printed. */
static int prepare_tls_names(void)
{
    const uint8_t *chain[1] = { tls_cert_der };
    size_t lengths[1] = { sizeof tls_cert_der };
    tls_names_config.key = &tls_key;
    tls_names_config.random = tls_draw;
    tls_names_config.sni = tls_names_sni;
    tls_names_config.alpn = tls_names_alpn;
    tls_names_config.alpn_length = sizeof tls_names_alpn;
    tls_names_target.key = &tls_key;
    tls_names_target.random = tls_draw;
    tls_names_target.alpn = tls_names_target_alpn;
    tls_names_target.alpn_length = sizeof tls_names_target_alpn;
    tls_names_target.keylog = tls_names_keylog;
    if (httpasm_tls13_server_config_init(&tls_names_config, chain, lengths, 1, tls_names_certificate, sizeof tls_names_certificate) != 0
        || httpasm_tls13_server_config_init(&tls_names_target, chain, lengths, 1, tls_names_target_certificate,
                                            sizeof tls_names_target_certificate) != 0
        || tls_names_config.memory > sizeof tls_memory) {
        fprintf(stderr, "stack: the TLS names configurations were refused\n");
        return 1;
    }

    /* the hello: prepare_tls's record, server_name and ALPN put first in its extensions */
    static const uint8_t names[] = {
        0, 0, 0, 18, 0, 16, 0, 0, 13, 's', 't', 'a', 'c', 'k', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e',
        0, 16, 0, 14, 0, 12, 2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1',
    };
    size_t extensions_at = 5 + 4 + 2 + 32 + 1 + 4 + 2;      /* the record's extensions' length */
    if (tls_record_n + sizeof names > sizeof tls_names_record)
        return 1;
    memcpy(tls_names_record, tls_record, extensions_at + 2);
    memcpy(tls_names_record + extensions_at + 2, names, sizeof names);
    memcpy(tls_names_record + extensions_at + 2 + sizeof names, tls_record + extensions_at + 2, tls_record_n - extensions_at - 2);
    tls_names_record_n = tls_record_n + sizeof names;
    size_t block = (size_t)((tls_names_record[extensions_at] << 8) | tls_names_record[extensions_at + 1]) + sizeof names;
    put_u16(tls_names_record + extensions_at, block);
    size_t body = tls_names_record_n - 5 - 4;
    tls_names_record[6] = (uint8_t)(body >> 16), tls_names_record[7] = (uint8_t)(body >> 8), tls_names_record[8] = (uint8_t)body;
    put_u16(tls_names_record + 3, body + 4);

    tls_names_switched = 0;
    tls_names_logged = 0;
    run_tls13_server_names();
    if (result != (long)tls_names_record_n || out_n < 1200 || tls_names_switched != 1 || tls_names_logged == 0) {
        fprintf(stderr, "stack: the TLS names server refused its hello (%ld, %zu octets out, switched %d)\n", result, out_n,
                tls_names_switched);
        return 1;
    }
    return 0;
}

/* TLS 1.3's client engine (tls/client.asm, tls/engine.asm, tls/kex.asm, tls/sign.asm; M2 step
 * 4d): the library's default client (its 13 groups, X25519MLKEM768's and x25519's shares) with
 * the server's Ed25519 key and certificate as its own, for client authentication. Two calls:
 * init, which draws the private parts and builds the ClientHello (ML-KEM-768's and X25519's key
 * generation under the hello's builder); and a handshake's receiving side - init again (the
 * counter reset: the same hello, the same private parts), then a server's whole flight, made
 * once by prepare_tls_client with the 4c server requiring a client certificate (ServerHello,
 * change_cipher_spec, EncryptedExtensions, CertificateRequest, Certificate, CertificateVerify,
 * Finished), received record by record through the client's own flight (Certificate,
 * CertificateVerify, Finished): the client's message frame above ML-KEM-768's decapsulation,
 * X25519, Ed25519's verification and Ed25519's signing. */
static httpasm_tls13_client_config tls_client_config;
static httpasm_tls13_server_config tls_auth_config;     /* the 4c server, requiring a client certificate */
static uint8_t tls_client_certificate[400], tls_auth_certificate[400];
static uint8_t tls_client_memory[64 * 1024], tls_auth_memory[64 * 1024];
static uint8_t tls_flight[4096], tls_flight_copy[4096];
static size_t tls_flight_n;
static httpasm_tls13_connection tls_client;

/* run_tls13_client_hello: a client connection started - its ClientHello built and queued - and
 * the output copied out (result: init's answer), the connection wiped. */
static void run_tls13_client_hello(void)
{
    const uint8_t *queued;
    tls_counter = 0;                            /* the same draws at every run: the same hello */
    result = httpasm_tls13_client_init(&tls_client, &tls_client_config, tls_client_memory, tls_client_config.memory, NULL);
    out_n = httpasm_tls13_output(&tls_client, &queued);
    if (out_n > sizeof out)
        out_n = sizeof out;
    memcpy(out, queued, out_n);
    httpasm_tls13_wipe(&tls_client);
}

/* run_tls13_client_flight: a client connection started and its ClientHello taken off (sent), then
 * the server's flight received record by record, the client's own flight copied out, the
 * connection wiped. result: the octets taken when the handshake completed (the whole flight's);
 * -2 when init was refused, -3 when the flight ran out before the handshake completed, -4 when
 * it ended in a cut record, -(1000 + alert) when the client failed. */
static void run_tls13_client_flight(void)
{
    httpasm_tls13_event e;
    const uint8_t *queued;
    tls_counter = 0;
    out_n = 0;
    if (httpasm_tls13_client_init(&tls_client, &tls_client_config, tls_client_memory, tls_client_config.memory, NULL) != 0) {
        result = -2;
        return;
    }
    httpasm_tls13_output_done(&tls_client, httpasm_tls13_output(&tls_client, &queued));
    /* the engine opens records in place (their plaintext over their ciphertext): a fresh copy,
       or the second run would be fed the first's plaintext */
    memcpy(tls_flight_copy, tls_flight, tls_flight_n);
    size_t at = 0;
    result = -3;
    while (at < tls_flight_n) {
        int64_t r = httpasm_tls13_receive(&tls_client, tls_flight_copy + at, tls_flight_n - at, &e);
        if (r <= 0) {
            result = r < 0 ? -1000 - (long)e.alert : -4;
            break;
        }
        at += (size_t)r;
        if (e.kind == HTTPASM_TLS_EVENT_CONNECTED)
            result = (long)at;
    }
    out_n = httpasm_tls13_output(&tls_client, &queued);
    if (out_n > sizeof out)
        out_n = sizeof out;
    memcpy(out, queued, out_n);
    httpasm_tls13_wipe(&tls_client);
}

/* prepare_tls_client: the client's configuration and the server's flight for its ClientHello, and
 * the proof that the handshake closes: the client completes on that flight, and the server
 * completes on the client's answer (a refusal anywhere would leave the deep frames untaken: the
 * calls would prove the frames of an alert). Runs after prepare_tls (its key loaded). Returns 0,
 * or 1 with the reason printed. */
static int prepare_tls_client(void)
{
    const uint8_t *chain[1] = { tls_cert_der };
    size_t lengths[1] = { sizeof tls_cert_der };
    /* zeroed each time: prepare runs at every tier, and init fills the lists it was not given */
    memset(&tls_client_config, 0, sizeof tls_client_config);
    tls_client_config.key = &tls_key;
    tls_client_config.random = tls_draw;
    memset(&tls_auth_config, 0, sizeof tls_auth_config);
    tls_auth_config.key = &tls_key;
    tls_auth_config.random = tls_draw;
    tls_auth_config.flags = HTTPASM_TLS_CLIENT_AUTH_REQUIRE;
    if (httpasm_tls13_client_config_init(&tls_client_config, chain, lengths, 1, tls_client_certificate,
                                         sizeof tls_client_certificate) != 0
        || tls_client_config.memory > sizeof tls_client_memory
        || httpasm_tls13_server_config_init(&tls_auth_config, chain, lengths, 1, tls_auth_certificate,
                                            sizeof tls_auth_certificate) != 0
        || tls_auth_config.memory > sizeof tls_auth_memory) {
        fprintf(stderr, "stack: the TLS client's or its server's configuration was refused\n");
        return 1;
    }
    run_tls13_client_hello();
    if (result != 0 || out_n < 1200) {
        fprintf(stderr, "stack: the TLS client refused to start (%ld, %zu octets out)\n", result, out_n);
        return 1;
    }
    static uint8_t hello[4096], answer[4096];
    size_t hello_n = out_n;
    memcpy(hello, out, hello_n);

    /* the server's flight: its draws follow the client's on the counter (made once, kept) */
    static httpasm_tls13_connection server;
    httpasm_tls13_event e;
    const uint8_t *queued;
    size_t at = 0;
    if (httpasm_tls13_server_init(&server, &tls_auth_config, tls_auth_memory, tls_auth_config.memory) != 0) {
        fprintf(stderr, "stack: the TLS server for the client refused to start\n");
        return 1;
    }
    while (at < hello_n) {
        int64_t r = httpasm_tls13_receive(&server, hello + at, hello_n - at, &e);
        if (r <= 0) {
            fprintf(stderr, "stack: the TLS server refused the client's hello (%lld, alert %u)\n", (long long)r, e.alert);
            httpasm_tls13_wipe(&server);
            return 1;
        }
        at += (size_t)r;
    }
    tls_flight_n = httpasm_tls13_output(&server, &queued);
    if (tls_flight_n < 1200 || tls_flight_n > sizeof tls_flight) {
        fprintf(stderr, "stack: the TLS server's flight is %zu octets\n", tls_flight_n);
        httpasm_tls13_wipe(&server);
        return 1;
    }
    memcpy(tls_flight, queued, tls_flight_n);
    httpasm_tls13_output_done(&server, tls_flight_n);

    /* the client on that flight (the reference run), then the server on the client's answer */
    run_tls13_client_flight();
    if (result != (long)tls_flight_n || out_n == 0 || out_n > sizeof answer) {
        fprintf(stderr, "stack: the TLS client did not complete on the server's flight (%ld, %zu octets out)\n",
                result, out_n);
        httpasm_tls13_wipe(&server);
        return 1;
    }
    size_t answer_n = out_n;
    memcpy(answer, out, answer_n);
    int connected = 0;
    at = 0;
    while (at < answer_n) {
        int64_t r = httpasm_tls13_receive(&server, answer + at, answer_n - at, &e);
        if (r <= 0)
            break;
        at += (size_t)r;
        if (e.kind == HTTPASM_TLS_EVENT_CONNECTED)
            connected = 1;
    }
    httpasm_tls13_wipe(&server);
    if (!connected) {
        fprintf(stderr, "stack: the TLS server did not complete on the client's flight (alert %u)\n", e.alert);
        return 1;
    }
    return 0;
}

/* ---- delegated credentials (4f3, RFC 9345) -----------------------------------------------------
 * The maker (httpasm_tls_delegated_credential_make: the leaf's Ed25519 key signing the delegation
 * over its three parts, then the result checked as a peer checks it: the certificate's extensions
 * found, the signature verified over the parts), a server configuration's init taking the
 * credential (its second Certificate message built, the credential checked again, its key
 * matched), and both engines' handshake with it: the server choosing its credential for a client
 * that offers delegated_credential (its CertificateVerify by the credential's P-256 key), and the
 * client receiving that flight (the leaf's credential checked against its clock in the leaf's
 * frame, then the CertificateVerify verified by the credential's key). The fixtures are
 * tests/native/delegation.h's; prepare_dc makes the credential and the flights once. */
static httpasm_private_key dc_leaf_key, dc_key;
static uint8_t dc_credential[512];
static size_t dc_credential_n;
static httpasm_tls13_server_config dc_server_config;
static httpasm_tls13_client_config dc_client_config;
static uint8_t dc_server_certificate[2048];
static uint8_t dc_server_memory[64 * 1024], dc_client_memory[64 * 1024];
static uint8_t dc_hello[4096], dc_hello_copy[4096], dc_flight[4096], dc_flight_copy[4096];
static size_t dc_hello_n, dc_flight_n;
static httpasm_tls13_connection dc_connection;

/* dc_clock: both configurations' clock, fixed an hour past the leaf's notBefore.
 *   context  unused. Returns DC_NOW_MS. */
static uint64_t dc_clock(void *context)
{
    (void)context;
    return DC_NOW_MS;
}

/* run_dc_make: the maker over the fixtures (Ed25519 draws nothing; tls_draw stands by): result its
 * answer, out the credential. */
static void run_dc_make(void)
{
    httpasm_tls_delegation d;
    memset(&d, 0, sizeof d);
    d.certificate = dc_leaf_der;
    d.certificate_length = sizeof dc_leaf_der;
    d.certificate_key = &dc_leaf_key;
    d.public_key = dc_spki_der;
    d.public_key_length = sizeof dc_spki_der;
    d.algorithm = HTTPASM_TLS_SCHEME_ED25519;
    d.dc_cert_verify_algorithm = HTTPASM_TLS_SCHEME_ECDSA_SECP256R1_SHA256;
    d.valid_time = DC_VALID_TIME;
    d.role = HTTPASM_TLS_DELEGATION_SERVER;
    d.random = tls_draw;
    d.now = DC_NOW_MS / 1000;
    tls_counter = 0;
    int64_t n = httpasm_tls_delegated_credential_make(out, sizeof out, &d);
    result = (long)n;
    out_n = n > 0 ? (size_t)n : 0;
}

/* run_dc_config: a server configuration's init with the credential (the leaf's key, the
 * credential's key, the clock): result its answer, out the second Certificate message. */
static void run_dc_config(void)
{
    const uint8_t *chain[1] = { dc_leaf_der };
    size_t lengths[1] = { sizeof dc_leaf_der };
    memset(&dc_server_config, 0, sizeof dc_server_config);
    dc_server_config.key = &dc_leaf_key;
    dc_server_config.random = tls_draw;
    dc_server_config.time = dc_clock;
    dc_server_config.dc = dc_credential;
    dc_server_config.dc_length = dc_credential_n;
    dc_server_config.dc_key = &dc_key;
    result = httpasm_tls13_server_config_init(&dc_server_config, chain, lengths, 1, dc_server_certificate,
                                              sizeof dc_server_certificate);
    out_n = 0;
    if (result == 0) {
        out_n = dc_server_config.certificate_length + 4 + dc_credential_n;
        memcpy(out, dc_server_config.certificate + dc_server_config.certificate_length, out_n);
    }
}

/* run_tls13_server_dc: the server on the client's hello (it offers delegated_credential): its
 * flight with the credential, signed by the credential's key, copied out. result: the hello's
 * octets taken (all of them when the server answered), or -(1000 + alert). */
static void run_tls13_server_dc(void)
{
    httpasm_tls13_event e;
    const uint8_t *queued;
    tls_counter = 1000;                         /* (the server's draws apart from the client's) */
    out_n = 0;
    if (httpasm_tls13_server_init(&dc_connection, &dc_server_config, dc_server_memory, dc_server_config.memory) != 0) {
        result = -2;
        return;
    }
    memcpy(dc_hello_copy, dc_hello, dc_hello_n);
    size_t at = 0;
    result = 0;
    while (at < dc_hello_n) {
        int64_t r = httpasm_tls13_receive(&dc_connection, dc_hello_copy + at, dc_hello_n - at, &e);
        if (r <= 0) {
            result = r < 0 ? -1000 - (long)e.alert : -4;
            break;
        }
        at += (size_t)r;
        result = (long)at;
    }
    out_n = httpasm_tls13_output(&dc_connection, &queued);
    if (out_n > sizeof out)
        out_n = sizeof out;
    memcpy(out, queued, out_n);
    httpasm_tls13_wipe(&dc_connection);
}

/* run_tls13_client_dc: the client (offering delegated_credential, its clock DC_NOW_MS) started,
 * its hello taken off, then the server's flight received record by record: CONNECTED's octets in
 * result (-2 init refused, -3 the flight ran out, -4 a cut record, -(1000 + alert) failed), the
 * client's Finished copied out. */
static void run_tls13_client_dc(void)
{
    httpasm_tls13_event e;
    const uint8_t *queued;
    tls_counter = 0;
    out_n = 0;
    if (httpasm_tls13_client_init(&dc_connection, &dc_client_config, dc_client_memory, dc_client_config.memory, NULL) != 0) {
        result = -2;
        return;
    }
    httpasm_tls13_output_done(&dc_connection, httpasm_tls13_output(&dc_connection, &queued));
    memcpy(dc_flight_copy, dc_flight, dc_flight_n);
    size_t at = 0;
    result = -3;
    while (at < dc_flight_n) {
        int64_t r = httpasm_tls13_receive(&dc_connection, dc_flight_copy + at, dc_flight_n - at, &e);
        if (r <= 0) {
            result = r < 0 ? -1000 - (long)e.alert : -4;
            break;
        }
        at += (size_t)r;
        if (e.kind == HTTPASM_TLS_EVENT_CONNECTED)
            result = (long)at;
    }
    out_n = httpasm_tls13_output(&dc_connection, &queued);
    if (out_n > sizeof out)
        out_n = sizeof out;
    memcpy(out, queued, out_n);
    httpasm_tls13_wipe(&dc_connection);
}

/* prepare_dc: the keys loaded, the credential made, the server's configuration taking it, the
 * client's (offering delegated_credential, x25519 alone: a small hello), the client's hello and
 * the server's flight recorded, and the proof that the client completes on that flight with the
 * credential reported (a refusal would leave the deep frames untaken). Returns 0, or 1 with the
 * reason printed. */
static int prepare_dc(void)
{
    if (httpasm_private_key_load(&dc_leaf_key, dc_leaf_key_der, sizeof dc_leaf_key_der) != HTTPASM_KEY_ED25519
        || httpasm_private_key_load(&dc_key, dc_key_der, sizeof dc_key_der) != HTTPASM_KEY_P256) {
        fprintf(stderr, "stack: the delegation's keys do not load\n");
        return 1;
    }
    run_dc_make();
    if (result <= 0 || out_n > sizeof dc_credential) {
        fprintf(stderr, "stack: the maker refused the fixtures (%ld)\n", result);
        return 1;
    }
    dc_credential_n = out_n;
    memcpy(dc_credential, out, out_n);
    run_dc_config();
    if (result != 0 || dc_server_config.memory > sizeof dc_server_memory) {
        fprintf(stderr, "stack: the server's configuration refused the credential (%ld)\n", result);
        return 1;
    }
    memset(&dc_client_config, 0, sizeof dc_client_config);
    dc_client_config.random = tls_draw;
    dc_client_config.time = dc_clock;
    dc_client_config.flags = HTTPASM_TLS_CLIENT_DELEGATED_CREDENTIALS;
    dc_client_config.groups[0] = HTTPASM_TLS_GROUP_X25519;
    dc_client_config.group_count = 1;
    if (httpasm_tls13_client_config_init(&dc_client_config, NULL, NULL, 0, NULL, 0) != 0
        || dc_client_config.memory > sizeof dc_client_memory) {
        fprintf(stderr, "stack: the delegation's client configuration was refused\n");
        return 1;
    }
    const uint8_t *queued;
    tls_counter = 0;
    if (httpasm_tls13_client_init(&dc_connection, &dc_client_config, dc_client_memory, dc_client_config.memory, NULL) != 0) {
        fprintf(stderr, "stack: the delegation's client refused to start\n");
        return 1;
    }
    dc_hello_n = httpasm_tls13_output(&dc_connection, &queued);
    if (dc_hello_n == 0 || dc_hello_n > sizeof dc_hello) {
        httpasm_tls13_wipe(&dc_connection);
        return 1;
    }
    memcpy(dc_hello, queued, dc_hello_n);
    httpasm_tls13_wipe(&dc_connection);
    run_tls13_server_dc();
    if (result != (long)dc_hello_n || out_n == 0 || out_n > sizeof dc_flight) {
        fprintf(stderr, "stack: the server refused the delegation's hello (%ld, %zu octets out)\n", result, out_n);
        return 1;
    }
    dc_flight_n = out_n;
    memcpy(dc_flight, out, out_n);
    run_tls13_client_dc();
    if (result != (long)dc_flight_n) {
        fprintf(stderr, "stack: the client did not complete on the server's credential (%ld)\n", result);
        return 1;
    }
    return 0;
}

/* TLS 1.3 resumption and 0-RTT (M2 step 4e): the library's default client (its 13 groups,
 * X25519MLKEM768's and x25519's shares) and a server with the Ed25519 pair, ticket keys, a fixed
 * clock, a replay filter and an allowance of 1,024 octets of 0-RTT. prepare_tls_resume runs a full
 * handshake (its tickets saved: the session), then a resumption with 0-RTT, recording every
 * flight and the counter where each side started; the calls replay them on sized stacks: the
 * server sealing its tickets after the client's Finished (HMAC-SHA256's key derivation and
 * ChaCha20-Poly1305 under the ticket frame of about 1.2 KiB), the server taking a 0-RTT hello (the
 * ticket opened, the binder's HMAC over a copy of the transcript's context, the replay filter, the
 * early secret) and its early record, the client building a resumed hello (the session checked,
 * the binder over a one-shot hash, the early traffic key, change_cipher_spec), and the client
 * taking the server's resumed flight and its ticket (EndOfEarlyData, Finished, the ticket's PSK
 * from the resumption secret). */
static httpasm_tls13_ticket_keys tls_ticket_keys;
static uint8_t tls_replay_memory[64 + 8 * 64];
static httpasm_tls13_server_config tls_resume_config;
static httpasm_tls13_client_config tls_resume_client_config;
static uint8_t tls_resume_certificate[400], tls_resume_client_certificate[400];
static uint8_t tls_resume_memory[64 * 1024], tls_resume_client_memory[64 * 1024];
static uint8_t tls_session[512];
static size_t tls_session_n;
static uint8_t tls_full_hello[4096], tls_full_answer[4096], tls_resume_first[4096], tls_resume_flight[4096];
static size_t tls_full_hello_n, tls_full_answer_n, tls_resume_first_n, tls_resume_flight_n;
static uint8_t tls_replay_copy[4096];           /* a flight's fresh copy: receive opens records in place */
static uint64_t tls_full_server_counter, tls_resume_server_counter;
static httpasm_tls13_connection tls_resume_server;
static const uint8_t tls_early[100] = { 'e', 'a', 'r', 'l', 'y' };

/* tls_clock: the configurations' clock, a fixed instant (the tickets' ages the same at every run).
 *   context  unused. Returns 2027-01-01T00:00:00Z in milliseconds. */
static uint64_t tls_clock(void *context)
{
    (void)context;
    return 1798761600000ull;
}

/* tls_feed: records to a connection, one receive each, until they are taken or a call answers
 * otherwise; the events' kinds or-ed into *kinds (1 << kind), a TICKET event's first session
 * saved into tls_session (when save is set).
 *   c  the connection; in, n  whole records (opened in place); kinds  the events seen; save
 *   whether to keep a ticket. Returns the octets taken, or -(1000 + alert) on a failure, -1 for a
 *   cut record. */
static long tls_feed(httpasm_tls13_connection *c, uint8_t *in, size_t n, unsigned *kinds, int save)
{
    size_t at = 0;
    while (at < n) {
        httpasm_tls13_event e;
        int64_t r = httpasm_tls13_receive(c, in + at, n - at, &e);
        if (r <= 0)
            return r < 0 ? -1000 - (long)e.alert : -1;
        *kinds |= 1u << e.kind;
        if (e.kind == HTTPASM_TLS_EVENT_TICKET && save && tls_session_n == 0) {
            int64_t saved = httpasm_tls13_session_save(c, 0, tls_session, sizeof tls_session);
            tls_session_n = saved > 0 ? (size_t)saved : 0;
        }
        at += (size_t)r;
    }
    return (long)at;
}

/* run_tls13_server_tickets: the server started where the full handshake's did (its counter), the
 * hello and the client's flight received (connected), its tickets sealed: the output copied out,
 * result the client flight's octets taken (or tls_feed's failure), the connection wiped. */
static void run_tls13_server_tickets(void)
{
    const uint8_t *queued;
    unsigned kinds = 0;
    tls_counter = tls_full_server_counter;
    out_n = 0;
    if (httpasm_tls13_server_init(&tls_resume_server, &tls_resume_config, tls_resume_memory, tls_resume_config.memory) != 0) {
        result = -2;
        return;
    }
    memcpy(tls_replay_copy, tls_full_hello, tls_full_hello_n);
    result = tls_feed(&tls_resume_server, tls_replay_copy, tls_full_hello_n, &kinds, 0);
    if (result > 0) {
        httpasm_tls13_output_done(&tls_resume_server, httpasm_tls13_output(&tls_resume_server, &queued));
        memcpy(tls_replay_copy, tls_full_answer, tls_full_answer_n);
        result = tls_feed(&tls_resume_server, tls_replay_copy, tls_full_answer_n, &kinds, 0);
        if (!(kinds & 1u << HTTPASM_TLS_EVENT_CONNECTED))
            result = -3;
    }
    out_n = httpasm_tls13_output(&tls_resume_server, &queued);
    if (out_n > sizeof out)
        out_n = sizeof out;
    memcpy(out, queued, out_n);
    httpasm_tls13_wipe(&tls_resume_server);
}

/* run_tls13_server_resume: the replay filter started afresh (the hello is not a replay at any run),
 * the server started where the resumption's did, the 0-RTT hello, change_cipher_spec and early
 * record received: the flight copied out, result the octets taken (or tls_feed's failure; -4 when
 * the early data was not delivered), the connection wiped. */
static void run_tls13_server_resume(void)
{
    const uint8_t *queued;
    unsigned kinds = 0;
    tls_counter = tls_resume_server_counter;
    out_n = 0;
    if (httpasm_tls13_replay_init((httpasm_tls13_replay *)tls_replay_memory, sizeof tls_replay_memory, 10000,
                                  tls_clock(NULL) - 20000) != 0
        || httpasm_tls13_server_init(&tls_resume_server, &tls_resume_config, tls_resume_memory, tls_resume_config.memory) != 0) {
        result = -2;
        return;
    }
    memcpy(tls_replay_copy, tls_resume_first, tls_resume_first_n);
    result = tls_feed(&tls_resume_server, tls_replay_copy, tls_resume_first_n, &kinds, 0);
    if (result > 0 && !(kinds & 1u << HTTPASM_TLS_EVENT_EARLY_DATA))
        result = -4;
    out_n = httpasm_tls13_output(&tls_resume_server, &queued);
    if (out_n > sizeof out)
        out_n = sizeof out;
    memcpy(out, queued, out_n);
    httpasm_tls13_wipe(&tls_resume_server);
}

/* run_tls13_client_resume_hello: a client started with the session and 0-RTT, its early data
 * sent: the hello, change_cipher_spec and early record copied out, result init's answer (or -5
 * when send took less), the connection wiped. */
static void run_tls13_client_resume_hello(void)
{
    const uint8_t *queued;
    tls_counter = 0;
    result = httpasm_tls13_client_init(&tls_client, &tls_resume_client_config, tls_resume_client_memory,
                                       tls_resume_client_config.memory,
                                       &(httpasm_tls13_client_options){ .session = tls_session, .session_length = tls_session_n,
                                                                        .flags = HTTPASM_TLS_RESUME_EARLY_DATA });
    if (result == 0 && httpasm_tls13_send(&tls_client, tls_early, sizeof tls_early) != (int64_t)sizeof tls_early)
        result = -5;
    out_n = httpasm_tls13_output(&tls_client, &queued);
    if (out_n > sizeof out)
        out_n = sizeof out;
    memcpy(out, queued, out_n);
    httpasm_tls13_wipe(&tls_client);
}

/* run_tls13_client_resume_flight: the client started as above (its first flight taken off), then
 * the server's resumed flight and ticket received: its EndOfEarlyData and Finished copied out,
 * result the octets taken (or tls_feed's failure; -3 when it did not connect, -6 without the
 * ticket's event), the connection wiped. */
static void run_tls13_client_resume_flight(void)
{
    const uint8_t *queued;
    unsigned kinds = 0;
    tls_counter = 0;
    out_n = 0;
    if (httpasm_tls13_client_init(&tls_client, &tls_resume_client_config, tls_resume_client_memory,
                                  tls_resume_client_config.memory,
                                  &(httpasm_tls13_client_options){ .session = tls_session, .session_length = tls_session_n,
                                                                   .flags = HTTPASM_TLS_RESUME_EARLY_DATA }) != 0
        || httpasm_tls13_send(&tls_client, tls_early, sizeof tls_early) != (int64_t)sizeof tls_early) {
        result = -2;
        return;
    }
    httpasm_tls13_output_done(&tls_client, httpasm_tls13_output(&tls_client, &queued));
    memcpy(tls_replay_copy, tls_resume_flight, tls_resume_flight_n);
    result = tls_feed(&tls_client, tls_replay_copy, tls_resume_flight_n, &kinds, 0);
    if (result > 0 && !(kinds & 1u << HTTPASM_TLS_EVENT_CONNECTED))
        result = -3;
    else if (result > 0 && !(kinds & 1u << HTTPASM_TLS_EVENT_TICKET))
        result = -6;
    out_n = httpasm_tls13_output(&tls_client, &queued);
    if (out_n > sizeof out)
        out_n = sizeof out;
    memcpy(out, queued, out_n);
    httpasm_tls13_wipe(&tls_client);
}

/* tls_take: a connection's whole output, copied into a buffer and taken off.
 *   c  the connection; o, room  the buffer. Returns the octets, or 0 when they do not fit. */
static size_t tls_take(httpasm_tls13_connection *c, uint8_t *o, size_t room)
{
    const uint8_t *queued;
    size_t n = httpasm_tls13_output(c, &queued);
    if (n > room)
        return 0;
    memcpy(o, queued, n);
    httpasm_tls13_output_done(c, n);
    return n;
}

/* prepare_tls_resume: the configurations; the full handshake (the hello and the client's flight
 * recorded, the server's counter at its start, the first ticket saved as the session); the
 * resumption with 0-RTT (its first flight and the server's flight recorded, the server's counter
 * at its start, the handshake completed both ways: the client gets its ticket); then the calls'
 * reference runs, each required to succeed. Runs after prepare_tls (its key loaded). Returns 0,
 * or 1 with the reason printed. */
static int prepare_tls_resume(void)
{
    static httpasm_tls13_connection server, client;
    static uint8_t buffer[8192];
    const uint8_t *chain[1] = { tls_cert_der };
    size_t lengths[1] = { sizeof tls_cert_der };
    uint8_t name[16], key[32];
    for (int k = 0; k < 16; k++)
        name[k] = (uint8_t)(0x10 + k);
    for (int k = 0; k < 32; k++)
        key[k] = (uint8_t)(0xA0 ^ (7 * k));
    memset(&tls_ticket_keys, 0, sizeof tls_ticket_keys);
    memset(&tls_resume_config, 0, sizeof tls_resume_config);
    memset(&tls_resume_client_config, 0, sizeof tls_resume_client_config);
    tls_resume_config.key = &tls_key;
    tls_resume_config.random = tls_draw;
    tls_resume_config.time = tls_clock;
    tls_resume_config.ticket_keys = &tls_ticket_keys;
    tls_resume_config.replay = (httpasm_tls13_replay *)tls_replay_memory;
    tls_resume_config.max_early_data = 1024;
    tls_resume_client_config.random = tls_draw;
    tls_resume_client_config.time = tls_clock;
    tls_session_n = 0;
    if (httpasm_tls13_ticket_keys_add(&tls_ticket_keys, name, key) != 0
        || httpasm_tls13_replay_init((httpasm_tls13_replay *)tls_replay_memory, sizeof tls_replay_memory, 10000,
                                     tls_clock(NULL) - 20000) != 0
        || httpasm_tls13_server_config_init(&tls_resume_config, chain, lengths, 1, tls_resume_certificate,
                                            sizeof tls_resume_certificate) != 0
        || tls_resume_config.memory > sizeof tls_resume_memory
        || httpasm_tls13_client_config_init(&tls_resume_client_config, NULL, NULL, 0, tls_resume_client_certificate,
                                            sizeof tls_resume_client_certificate) != 0
        || tls_resume_client_config.memory > sizeof tls_resume_client_memory) {
        fprintf(stderr, "stack: the TLS resumption configurations were refused\n");
        return 1;
    }

    /* the full handshake: the client's draws first on the counter, then the server's */
    unsigned kinds = 0;
    tls_counter = 0;
    if (httpasm_tls13_client_init(&client, &tls_resume_client_config, tls_resume_client_memory,
                                  tls_resume_client_config.memory, NULL) != 0
        || (tls_full_hello_n = tls_take(&client, tls_full_hello, sizeof tls_full_hello)) == 0) {
        fprintf(stderr, "stack: the TLS resumption client did not start\n");
        return 1;
    }
    tls_full_server_counter = tls_counter;
    long r = -1;
    if (httpasm_tls13_server_init(&server, &tls_resume_config, tls_resume_memory, tls_resume_config.memory) == 0) {
        memcpy(buffer, tls_full_hello, tls_full_hello_n);
        r = tls_feed(&server, buffer, tls_full_hello_n, &kinds, 0);
    }
    size_t n = r > 0 ? tls_take(&server, buffer, sizeof buffer) : 0;
    if (n > 0)
        r = tls_feed(&client, buffer, n, &kinds, 0);
    if (n == 0 || r <= 0 || (tls_full_answer_n = tls_take(&client, tls_full_answer, sizeof tls_full_answer)) == 0) {
        fprintf(stderr, "stack: the TLS resumption's full handshake failed at the flight (%ld)\n", r);
        return 1;
    }
    memcpy(buffer, tls_full_answer, tls_full_answer_n);
    kinds = 0;
    r = tls_feed(&server, buffer, tls_full_answer_n, &kinds, 0);
    n = r > 0 ? tls_take(&server, buffer, sizeof buffer) : 0;
    if (n > 0)
        r = tls_feed(&client, buffer, n, &kinds, 1);
    httpasm_tls13_wipe(&server);
    httpasm_tls13_wipe(&client);
    if (n == 0 || r <= 0 || tls_session_n == 0) {
        fprintf(stderr, "stack: the TLS resumption's full handshake made no session (%ld)\n", r);
        return 1;
    }

    /* the resumption with 0-RTT: the client's first flight, the server's answer, the rest */
    tls_counter = 0;
    if (httpasm_tls13_client_init(&client, &tls_resume_client_config, tls_resume_client_memory,
                                  tls_resume_client_config.memory,
                                  &(httpasm_tls13_client_options){ .session = tls_session, .session_length = tls_session_n,
                                                                   .flags = HTTPASM_TLS_RESUME_EARLY_DATA }) != 0
        || httpasm_tls13_send(&client, tls_early, sizeof tls_early) != (int64_t)sizeof tls_early
        || (tls_resume_first_n = tls_take(&client, tls_resume_first, sizeof tls_resume_first)) == 0) {
        fprintf(stderr, "stack: the TLS resumption's client did not offer its session\n");
        return 1;
    }
    tls_resume_server_counter = tls_counter;
    kinds = 0;
    r = -1;
    if (httpasm_tls13_server_init(&server, &tls_resume_config, tls_resume_memory, tls_resume_config.memory) == 0) {
        memcpy(buffer, tls_resume_first, tls_resume_first_n);
        r = tls_feed(&server, buffer, tls_resume_first_n, &kinds, 0);
    }
    if (r <= 0 || !(kinds & 1u << HTTPASM_TLS_EVENT_EARLY_DATA)
        || (tls_resume_flight_n = tls_take(&server, tls_resume_flight, sizeof tls_resume_flight)) == 0) {
        fprintf(stderr, "stack: the TLS resumption's server did not take the 0-RTT hello (%ld, kinds %#x)\n", r, kinds);
        return 1;
    }
    memcpy(buffer, tls_resume_flight, tls_resume_flight_n);
    kinds = 0;
    r = tls_feed(&client, buffer, tls_resume_flight_n, &kinds, 0);
    n = r > 0 ? tls_take(&client, buffer, sizeof buffer) : 0;
    unsigned server_kinds = 0;
    if (n > 0)
        r = tls_feed(&server, buffer, n, &server_kinds, 0);
    n = r > 0 ? tls_take(&server, buffer, sizeof buffer) : 0;
    httpasm_tls13_wipe(&server);
    httpasm_tls13_wipe(&client);
    if (n == 0 || r <= 0 || !(server_kinds & 1u << HTTPASM_TLS_EVENT_CONNECTED)) {
        fprintf(stderr, "stack: the TLS resumption did not complete (%ld, kinds %#x)\n", r, server_kinds);
        return 1;
    }
    /* the server's ticket after the resumed handshake joins its flight for the client's call */
    if (tls_resume_flight_n + n > sizeof tls_resume_flight) {
        fprintf(stderr, "stack: the TLS resumption's ticket does not fit\n");
        return 1;
    }
    memcpy(tls_resume_flight + tls_resume_flight_n, buffer, n);
    tls_resume_flight_n += n;

    /* the reference runs: each call as the sized runs will make it */
    run_tls13_server_tickets();
    long tickets = result;
    run_tls13_server_resume();
    long resumed = result;
    run_tls13_client_resume_hello();
    long hello = result;
    run_tls13_client_resume_flight();
    if (tickets != (long)tls_full_answer_n || resumed != (long)tls_resume_first_n || hello != 0 || result != (long)tls_resume_flight_n) {
        fprintf(stderr, "stack: a TLS resumption call failed its reference run (%ld %ld %ld %ld)\n", tickets, resumed, hello, result);
        return 1;
    }
    return 0;
}

/* ---- 4f4: HPKE (RFC 9180) ----
 * The deepest setups and the context's calls: a sender's and a recipient's in auth_psk mode under
 * DHKEM(P-521, HKDF-SHA512) with HKDF-SHA512 and AES-256-GCM (DeriveKeyPair's candidates, the
 * ECDHs and pk(skS) at P-521 under HPKE's frame, the schedule), an X448 sender in base mode (its
 * ladder), Seal and Open from a template context each run (the sequence at 0 every time, so each
 * returns what the main stack's did), a 4096-octet Export, and DeriveKeyPair at P-521.
 * prepare_hpke derives the keys and sets the templates up once. */
static uint8_t hp_ikm_e[66], hp_ikm_r[66], hp_ikm_s[66], hp_psk[48], hp_info[40];
static uint8_t hp_sk_r[66], hp_pk_r[133], hp_sk_s[66], hp_pk_s[133], hp_enc[133];
static uint8_t hp_x448_sk[56], hp_x448_pk[56];
static uint8_t hp_message[200], hp_sealed[216];
static httpasm_hpke_context hp_sender, hp_receiver, hp_work;

/* hp_inputs: the P-521 suite's parameters in auth_psk mode: a sender's (peer pkR, key skS, the
 * ephemeral ikm) or a recipient's (key skR, peer pkS).
 *   sender  nonzero for the sender's. Returns them. */
static httpasm_hpke_params hp_inputs(int sender)
{
    httpasm_hpke_params p;
    memset(&p, 0, sizeof p);
    p.kem = HTTPASM_HPKE_KEM_P521_SHA512;
    p.kdf = HTTPASM_HPKE_KDF_SHA512;
    p.aead = HTTPASM_HPKE_AEAD_AES256_GCM;
    p.mode = HTTPASM_HPKE_MODE_AUTH_PSK;
    p.info = hp_info;
    p.info_length = sizeof hp_info;
    p.psk = hp_psk;
    p.psk_length = sizeof hp_psk;
    p.psk_id = hp_info;
    p.psk_id_length = 7;
    p.peer = sender ? hp_pk_r : hp_pk_s;
    p.peer_length = sizeof hp_pk_r;
    p.key = sender ? hp_sk_s : hp_sk_r;
    p.key_length = sizeof hp_sk_r;
    if (sender) {
        p.ikm = hp_ikm_e;
        p.ikm_length = sizeof hp_ikm_e;
    }
    return p;
}

/* run_hpke_sender: the P-521 sender's setup: result its answer, out enc. */
static void run_hpke_sender(void)
{
    httpasm_hpke_params p = hp_inputs(1);
    int64_t n = httpasm_hpke_setup_sender(&hp_work, &p, out, sizeof out);
    result = (long)n;
    out_n = n > 0 ? (size_t)n : 0;
}

/* run_hpke_receiver: the P-521 recipient's setup: result its answer, out the context's key and
 * exporter_secret. */
static void run_hpke_receiver(void)
{
    httpasm_hpke_params p = hp_inputs(0);
    result = httpasm_hpke_setup_receiver(&hp_work, &p, hp_enc, sizeof hp_enc);
    memcpy(out, hp_work.key, 32);
    memcpy(out + 32, hp_work.exporter_secret, 64);
    out_n = 96;
}

/* run_hpke_sender_x448: an X448 sender in base mode (HKDF-SHA512, ChaCha20Poly1305): result its
 * answer, out enc. */
static void run_hpke_sender_x448(void)
{
    httpasm_hpke_params p;
    memset(&p, 0, sizeof p);
    p.kem = HTTPASM_HPKE_KEM_X448_SHA512;
    p.kdf = HTTPASM_HPKE_KDF_SHA512;
    p.aead = HTTPASM_HPKE_AEAD_CHACHA20_POLY1305;
    p.peer = hp_x448_pk;
    p.peer_length = sizeof hp_x448_pk;
    p.ikm = hp_ikm_e;
    p.ikm_length = 56;
    int64_t n = httpasm_hpke_setup_sender(&hp_work, &p, out, sizeof out);
    result = (long)n;
    out_n = n > 0 ? (size_t)n : 0;
}

/* run_hpke_seal: Seal from the sender's template (sequence 0): result its answer, out the
 * ciphertext. */
static void run_hpke_seal(void)
{
    hp_work = hp_sender;
    int64_t n = httpasm_hpke_seal(&hp_work, hp_info, sizeof hp_info, hp_message, sizeof hp_message, out);
    result = (long)n;
    out_n = n > 0 ? (size_t)n : 0;
}

/* run_hpke_open: Open of the sealed message from the recipient's template: result its answer, out
 * the plaintext. */
static void run_hpke_open(void)
{
    hp_work = hp_receiver;
    int64_t n = httpasm_hpke_open(&hp_work, hp_info, sizeof hp_info, hp_sealed, sizeof hp_sealed, out);
    result = (long)n;
    out_n = n > 0 ? (size_t)n : 0;
}

/* run_hpke_export: 4096 octets exported from the sender's template: result its answer, out them. */
static void run_hpke_export(void)
{
    result = httpasm_hpke_export(&hp_sender, hp_info, sizeof hp_info, out, 4096);
    out_n = 4096;
}

/* run_hpke_derive: DeriveKeyPair at P-521: result its answer, out the pair. */
static void run_hpke_derive(void)
{
    result = httpasm_hpke_derive_key_pair(HTTPASM_HPKE_KEM_P521_SHA512, hp_ikm_r, sizeof hp_ikm_r, out, out + 66);
    out_n = 66 + 133;
}

/* prepare_hpke: the inputs filled, the key pairs derived, the sender's and the recipient's
 * templates set up, one message sealed by a copy of the sender's. Returns 0, or 1 with the
 * reason printed. */
static int prepare_hpke(void)
{
    for (size_t k = 0; k < sizeof hp_ikm_e; k++) {
        hp_ikm_e[k] = (uint8_t)(0x31 ^ (7 * k));
        hp_ikm_r[k] = (uint8_t)(0x52 ^ (13 * k));
        hp_ikm_s[k] = (uint8_t)(0x73 ^ (17 * k));
    }
    for (size_t k = 0; k < sizeof hp_psk; k++)
        hp_psk[k] = (uint8_t)(0x94 ^ k);
    for (size_t k = 0; k < sizeof hp_info; k++)
        hp_info[k] = (uint8_t)('a' + k % 26);
    for (size_t k = 0; k < sizeof hp_message; k++)
        hp_message[k] = (uint8_t)(3 * k);
    if (httpasm_hpke_derive_key_pair(HTTPASM_HPKE_KEM_P521_SHA512, hp_ikm_r, sizeof hp_ikm_r, hp_sk_r, hp_pk_r) != 0
        || httpasm_hpke_derive_key_pair(HTTPASM_HPKE_KEM_P521_SHA512, hp_ikm_s, sizeof hp_ikm_s, hp_sk_s, hp_pk_s) != 0
        || httpasm_hpke_derive_key_pair(HTTPASM_HPKE_KEM_X448_SHA512, hp_ikm_r, 56, hp_x448_sk, hp_x448_pk) != 0) {
        fprintf(stderr, "stack: HPKE's DeriveKeyPair refused its inputs\n");
        return 1;
    }
    httpasm_hpke_params s = hp_inputs(1), r = hp_inputs(0);
    if (httpasm_hpke_setup_sender(&hp_sender, &s, hp_enc, sizeof hp_enc) != (int64_t)sizeof hp_enc
        || httpasm_hpke_setup_receiver(&hp_receiver, &r, hp_enc, sizeof hp_enc) != 0) {
        fprintf(stderr, "stack: HPKE's setups refused their inputs\n");
        return 1;
    }
    hp_work = hp_sender;
    if (httpasm_hpke_seal(&hp_work, hp_info, sizeof hp_info, hp_message, sizeof hp_message, hp_sealed) != (int64_t)sizeof hp_sealed) {
        fprintf(stderr, "stack: HPKE's seal refused its message\n");
        return 1;
    }
    return 0;
}

/* ---- Encrypted Client Hello (4f5, RFC 9849) ----------------------------------------------------
 * A P-521 ECH key (DeriveKeyPair from a fixed ikm), its ECHConfig by the maker and its list; the
 * server configuration holding it (tls_key's Ed25519 credential), the client configuration keeping
 * the ECH span; the client's outer hello, the server's flight for it, both made once by
 * prepare_ech, which also proves the handshake closes with ECH accepted (a refusal anywhere would
 * leave the deep frames untaken). */
static uint8_t ech_ikm[66], ech_sk[66], ech_pk[133], ech_config[512], ech_list[2 + 512];
static size_t ech_config_n;
static httpasm_tls_ech_key ech_key;
static httpasm_tls13_server_config ech_server_config;
static httpasm_tls13_client_config ech_client_config;
static uint8_t ech_server_certificate[512], ech_client_certificate[512];
static uint8_t ech_server_memory[160 * 1024], ech_client_memory[160 * 1024];
static uint8_t ech_hello[8192], ech_hello_copy[8192], ech_flight[8192], ech_flight_copy[8192];
static size_t ech_hello_n, ech_flight_n;
static httpasm_tls13_connection ech_connection;
static const uint16_t ech_suites[2] = { HTTPASM_HPKE_KDF_SHA512, HTTPASM_HPKE_AEAD_AES256_GCM };

/* ech_params: the maker's parameters for the P-521 key (config_id 9, maximum_name_length 64). */
static httpasm_tls_ech_config_params ech_params(void)
{
    httpasm_tls_ech_config_params params;
    memset(&params, 0, sizeof params);
    params.config_id = 9;
    params.maximum_name_length = 64;
    params.kem = HTTPASM_HPKE_KEM_P521_SHA512;
    params.suite_count = 1;
    params.suites = ech_suites;
    params.key = ech_sk;
    params.key_length = 66;
    params.public_name = (const uint8_t *)"public.example";
    params.public_name_length = 14;
    return params;
}

/* run_ech_make: the ECHConfig made (result: its octets, the config out). */
static void run_ech_make(void)
{
    httpasm_tls_ech_config_params params = ech_params();
    result = (long)httpasm_tls_ech_config_make(out, sizeof out, &params);
    out_n = result > 0 ? (size_t)result : 0;
}

/* run_ech_client_hello: a client connection offering ECH started - its inner hello built, the outer
 * sealed around it and queued - the output copied out (result: init's answer), the connection
 * wiped. */
static void run_ech_client_hello(void)
{
    const uint8_t *queued;
    tls_counter = 0;                            /* the same draws every run: the same hello */
    httpasm_tls13_client_options options;
    memset(&options, 0, sizeof options);
    options.server_name = "secret.example";
    options.server_name_length = 14;
    options.ech_configs = ech_list;
    options.ech_configs_length = 2 + ech_config_n;
    result = httpasm_tls13_client_init(&ech_connection, &ech_client_config, ech_client_memory, ech_client_config.memory, &options);
    out_n = httpasm_tls13_output(&ech_connection, &queued);
    if (out_n > sizeof out)
        out_n = sizeof out;
    memcpy(out, queued, out_n);
    httpasm_tls13_wipe(&ech_connection);
}

/* run_ech_server: a server holding the ECH key fed the client's outer hello (a fresh copy: records
 * open in place) record by record; its flight copied out; result: 1000 times httpasm_tls13_ech's
 * answer plus the octets taken, or -(1000 + alert) when it failed. */
static void run_ech_server(void)
{
    httpasm_tls13_event e;
    const uint8_t *queued;
    tls_counter = 0x1000;                       /* (the server's draws: their own run of the counter) */
    out_n = 0;
    if (httpasm_tls13_server_init(&ech_connection, &ech_server_config, ech_server_memory, ech_server_config.memory) != 0) {
        result = -2;
        return;
    }
    memcpy(ech_hello_copy, ech_hello, ech_hello_n);
    size_t at = 0;
    result = 0;
    while (at < ech_hello_n) {
        int64_t r = httpasm_tls13_receive(&ech_connection, ech_hello_copy + at, ech_hello_n - at, &e);
        if (r <= 0) {
            result = -1000 - (long)e.alert;
            break;
        }
        at += (size_t)r;
    }
    if (result == 0)
        result = 1000L * httpasm_tls13_ech(&ech_connection, NULL, NULL) + (long)at;
    out_n = httpasm_tls13_output(&ech_connection, &queued);
    if (out_n > sizeof out)
        out_n = sizeof out;
    memcpy(out, queued, out_n);
    httpasm_tls13_wipe(&ech_connection);
}

/* run_ech_client_flight: the client offering ECH started, its outer hello taken off (sent), then the
 * server's flight received record by record (a fresh copy), its own flight copied out; result: the
 * octets taken when it connected with ECH accepted, -2 init refused, -3 the flight ran out, -4 a
 * cut record, -(1000 + alert) failed. */
static void run_ech_client_flight(void)
{
    httpasm_tls13_event e;
    const uint8_t *queued;
    tls_counter = 0;
    out_n = 0;
    httpasm_tls13_client_options options;
    memset(&options, 0, sizeof options);
    options.server_name = "secret.example";
    options.server_name_length = 14;
    options.ech_configs = ech_list;
    options.ech_configs_length = 2 + ech_config_n;
    if (httpasm_tls13_client_init(&ech_connection, &ech_client_config, ech_client_memory, ech_client_config.memory, &options) != 0) {
        result = -2;
        return;
    }
    httpasm_tls13_output_done(&ech_connection, httpasm_tls13_output(&ech_connection, &queued));
    memcpy(ech_flight_copy, ech_flight, ech_flight_n);
    size_t at = 0;
    result = -3;
    while (at < ech_flight_n) {
        int64_t r = httpasm_tls13_receive(&ech_connection, ech_flight_copy + at, ech_flight_n - at, &e);
        if (r <= 0) {
            result = r < 0 ? -1000 - (long)e.alert : -4;
            break;
        }
        at += (size_t)r;
        if (e.kind == HTTPASM_TLS_EVENT_CONNECTED && httpasm_tls13_ech(&ech_connection, NULL, NULL) == HTTPASM_TLS_ECH_ACCEPTED)
            result = (long)at;
    }
    out_n = httpasm_tls13_output(&ech_connection, &queued);
    if (out_n > sizeof out)
        out_n = sizeof out;
    memcpy(out, queued, out_n);
    httpasm_tls13_wipe(&ech_connection);
}

/* prepare_ech: the key, its config and list, both configurations, the client's outer hello and the
 * server's flight, and the proof that they close with ECH accepted. Runs after prepare_tls (its key
 * and certificate). Returns 0, or 1 with the reason printed. */
static int prepare_ech(void)
{
    for (size_t k = 0; k < sizeof ech_ikm; k++)
        ech_ikm[k] = (uint8_t)(0xE4 ^ (19 * k));
    if (httpasm_hpke_derive_key_pair(HTTPASM_HPKE_KEM_P521_SHA512, ech_ikm, sizeof ech_ikm, ech_sk, ech_pk) != 0) {
        fprintf(stderr, "stack: the ECH key pair was refused\n");
        return 1;
    }
    run_ech_make();
    if (result <= 0 || (size_t)result > sizeof ech_config) {
        fprintf(stderr, "stack: the ECH config was refused (%ld)\n", result);
        return 1;
    }
    ech_config_n = (size_t)result;
    memcpy(ech_config, out, ech_config_n);
    ech_list[0] = (uint8_t)(ech_config_n >> 8);
    ech_list[1] = (uint8_t)ech_config_n;
    memcpy(ech_list + 2, ech_config, ech_config_n);
    ech_key.config = ech_config;
    ech_key.config_length = ech_config_n;
    ech_key.key = ech_sk;
    ech_key.key_length = 66;
    const uint8_t *chain[1] = { tls_cert_der };
    size_t lengths[1] = { sizeof tls_cert_der };
    memset(&ech_server_config, 0, sizeof ech_server_config);
    ech_server_config.key = &tls_key;
    ech_server_config.random = tls_draw;
    ech_server_config.ech_keys = &ech_key;
    ech_server_config.ech_key_count = 1;
    ech_server_config.ech_retry = ech_list;
    ech_server_config.ech_retry_length = 2 + ech_config_n;
    memset(&ech_client_config, 0, sizeof ech_client_config);
    ech_client_config.random = tls_draw;
    ech_client_config.flags = HTTPASM_TLS_CLIENT_ECH;
    if (httpasm_tls13_server_config_init(&ech_server_config, chain, lengths, 1, ech_server_certificate, sizeof ech_server_certificate) != 0
        || ech_server_config.memory > sizeof ech_server_memory
        || httpasm_tls13_client_config_init(&ech_client_config, NULL, NULL, 0, ech_client_certificate, sizeof ech_client_certificate) != 0
        || ech_client_config.memory > sizeof ech_client_memory) {
        fprintf(stderr, "stack: an ECH configuration was refused, or its memory is past the check's\n");
        return 1;
    }
    run_ech_client_hello();
    if (result != 0 || out_n == 0 || out_n > sizeof ech_hello) {
        fprintf(stderr, "stack: the ECH client refused to start (%ld, %zu octets out)\n", result, out_n);
        return 1;
    }
    ech_hello_n = out_n;
    memcpy(ech_hello, out, ech_hello_n);
    run_ech_server();
    if (result != 1000L * HTTPASM_TLS_ECH_ACCEPTED + (long)ech_hello_n || out_n == 0 || out_n > sizeof ech_flight) {
        fprintf(stderr, "stack: the ECH server did not accept the outer hello (%ld, %zu octets out)\n", result, out_n);
        return 1;
    }
    ech_flight_n = out_n;
    memcpy(ech_flight, out, ech_flight_n);
    run_ech_client_flight();
    if (result != (long)ech_flight_n) {
        fprintf(stderr, "stack: the ECH client did not complete on the server's flight (%ld)\n", result);
        return 1;
    }
    return 0;
}

/* ---- 4g: the certificate compression codecs and RFC 8879 in the engines ----
 * The codecs one at a time on a chain-like input (tls_cert_der seven times with a counter
 * between: matches, literals and a few KiB): each encoder (zlib's 29 KiB frame, Brotli's 39 KiB,
 * zstd's 85 KiB) into its bound, each decoder (zlib's, Brotli's 60 KiB with its 56 KiB arena,
 * zstd's 21 KiB) on its encoder's stream. Then the engines: a server configuration's init with
 * every algorithm (the three encoders under init's frames), the library's client (every
 * algorithm) taking a flight whose Certificate came compressed with Brotli (its decoder under
 * the client's message frame, then the client's own flight) and the library's server taking the
 * client's Certificate compressed with Brotli (its decoder under the server's message frame):
 * the server enables Brotli alone, so both directions decode with the deepest decoder. */
static uint8_t cc_input[8 * 400], cc_stream[3][8 * 400 + 1024];
static size_t cc_input_n, cc_stream_n[3];

/* the encoders, each with its bound's room */
static void run_cc_zlib_compress(void) { result = httpasm_zlib_compress(out, httpasm_zlib_compress_bound(cc_input_n), cc_input, cc_input_n); out_n = result > 0 ? (size_t)result : 0; }
static void run_cc_brotli_compress(void) { result = httpasm_brotli_compress(out, httpasm_brotli_compress_bound(cc_input_n), cc_input, cc_input_n); out_n = result > 0 ? (size_t)result : 0; }
static void run_cc_zstd_compress(void) { result = httpasm_zstd_compress(out, httpasm_zstd_compress_bound(cc_input_n), cc_input, cc_input_n); out_n = result > 0 ? (size_t)result : 0; }
/* the decoders, each on its encoder's stream, with the input's octets of room */
static void run_cc_zlib_decompress(void) { result = httpasm_zlib_decompress(out, cc_input_n, cc_stream[0], cc_stream_n[0]); out_n = result > 0 ? (size_t)result : 0; }
static void run_cc_brotli_decompress(void) { result = httpasm_brotli_decompress(out, cc_input_n, cc_stream[1], cc_stream_n[1]); out_n = result > 0 ? (size_t)result : 0; }
static void run_cc_zstd_decompress(void) { result = httpasm_zstd_decompress(out, cc_input_n, cc_stream[2], cc_stream_n[2]); out_n = result > 0 ? (size_t)result : 0; }

/* M3 step 2: 3DES-CBC's decryption (crypto/des.asm: a 40 KiB frame - the three keys' 2,304 round
 * planes, the bitsliced state and the pass's copies - taken a page at a time), over 1,032 octets: a
 * whole 128-block pass and a short one. Zero key, IV and ciphertext: any are as good here (the
 * frame's size and its probes do not depend on them), and the outputs must match across stacks. */
static uint8_t des_key[24], des_iv[8], des_in[1032];
static void run_des_ede3_cbc_decrypt(void) { result = httpasm_des_ede3_cbc_decrypt(des_key, des_iv, des_in, sizeof des_in, out); out_n = sizeof des_in; }

/* M4 step 2: QUIC's Retry Integrity Tag (quic/quic_protect.asm's qp_retry_gcm: a 5 KiB frame - the
 * GCM key and a 4 KiB pseudo-packet - taken a page at a time by HA_STACK_DOWN, AES-GCM's init and
 * seal below it) over a Retry of 600 octets; and a burst of 24 header protection masks (v1's 2 KiB
 * of expanded round keys, the bitsliced cipher's spill under them; AES-NI's eight lanes at the
 * best tier), the key made in the run from a zero secret. */
static uint8_t quic_retry[600] = { 0xf0, 0, 0, 0, 1, 8 };
static const uint8_t quic_odcid[8] = { 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08 };
static httpasm_quic_key quic_key;
static uint8_t quic_secret[32], quic_samples[16 * 24];
static void run_quic_retry_tag(void) { result = httpasm_quic_retry_tag(HTTPASM_QUIC_V1, quic_odcid, sizeof quic_odcid, quic_retry, sizeof quic_retry, out); out_n = 16; }

/* M4 step 4a: a Retry built by httpasm_quic_retry (quic/quic_packet.asm: five registers and 16 octets
 * above quic_retry_tag's frame) for a client's 1,200-octet Initial read by httpasm_quic_header (its
 * DCID the RFCs' 0x8394c8f03e515708, no SCID, no token, Length 1,182), with a 560-octet token. */
static uint8_t quic_initial[1200] = { 0xc0, 0, 0, 0, 1, 8, 0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08, 0, 0, 0x44, 0x9e };
static uint8_t quic_token[560];
static void run_quic_retry(void)
{
    static const uint8_t scid[8] = { 0xf0, 0x67, 0xa5, 0x50, 0x2a, 0x42, 0x62, 0xb5 };
    httpasm_quic_header_view v;
    result = httpasm_quic_header(quic_initial, sizeof quic_initial, 8, &v);
    if (result == 0)
        result = httpasm_quic_retry(&v, scid, sizeof scid, quic_token, sizeof quic_token, out, sizeof out);
    out_n = result > 0 ? (size_t)result : 0;
}
static void run_quic_hp_masks(void)
{
    result = httpasm_quic_key_init(&quic_key, HTTPASM_QUIC_V1, HTTPASM_TLS_AES_128_GCM_SHA256, quic_secret);
    httpasm_quic_hp_masks(&quic_key, quic_samples, 16, 24, out);
    out_n = 24 * 5;
}
/* run_quic_hp_masks_chacha20: 18 samples - two vertical steps of eight (v3) or four of four (v1,
 * v2), each in its 64-aligned frame, then the horizontal pair for the last two: every path of
 * ha_chacha20_masks under the one call. */
static void run_quic_hp_masks_chacha20(void)
{
    result = httpasm_quic_key_init(&quic_key, HTTPASM_QUIC_V1, HTTPASM_TLS_CHACHA20_POLY1305_SHA256, quic_secret);
    httpasm_quic_hp_masks(&quic_key, quic_samples, 16, 18, out);
    out_n = 18 * 5;
}
/* (M4 step 10) run_quic_seals: a burst of 66 short-header packets of 100 octets each sealed in one httpasm_quic_seals
 * call - the AEAD's own depth under the seals' frame, then two masks passes (64 and 2) under ha_quic_hp_apply's frame
 * of 64 samples and masks (1,352 octets) and, at v1, httpasm_quic_hp_masks' expanded keys beneath it. */
static uint8_t quic_burst[66 * 128];
static void run_quic_seals(void)
{
    static httpasm_quic_seal_item items[66];
    result = httpasm_quic_key_init(&quic_key, HTTPASM_QUIC_V1, HTTPASM_TLS_AES_128_GCM_SHA256, quic_secret);
    for (size_t p = 0; p < 66; p++) {
        quic_burst[p * 128] = 0x41;                 /* a short header, a 2-octet number: header 11, payload 100 */
        items[p] = (httpasm_quic_seal_item){ quic_burst + p * 128, 11, 100, p };
    }
    if (result == 0)
        result = (int)httpasm_quic_seals(&quic_key, items, 66);
    out_n = 0;
}
/* (M4 step 10e) quic_open_ct_suite: a short-header packet - a 2-octet number at offset 14, so the associated data's
 * second uncertain block runs (h0 = 15) - with a 284-octet payload, sealed, then unprotected and opened by the
 * length-oblivious pair: ha_quic_ct_move's frame, then the suite's verifier (AES-GCM: ha_gcm_verify_ct's 376-octet
 * frame - H's powers, the state - with httpasm_aes_encrypt_block's beneath it, v1's expanded keys; ChaCha20-Poly1305:
 * the verifier's frame - the state for blocks 0 and 1, made side by side, and Poly1305's area - and at v3, the 284
 * octets being 17 of Poly1305's blocks, cp_blocks_avx2's 640-octet table of r's powers beneath it), then the decryption
 * (ha_gcm_ctr, GCM's counter mode alone; or ChaCha20 from counter 2 after the pair's block 1). The plaintext, at
 * pn_offset + 4, is the output that must match across stacks. */
static uint8_t quic_ct_packet[400];
static void quic_open_ct_suite(int suite)
{
    result = httpasm_quic_key_init(&quic_key, HTTPASM_QUIC_V1, suite, quic_secret);
    memset(quic_ct_packet, 0, sizeof quic_ct_packet);
    quic_ct_packet[0] = 0x41;                       /* a short header, a 2-octet number: header 16 */
    for (size_t k = 0; k < 284; k++)
        quic_ct_packet[16 + k] = (uint8_t)k;
    if (result == 0)
        result = httpasm_quic_seal(&quic_key, quic_ct_packet, 16, 284, 7) == 316 ? 0 : -1;
    uint64_t pn = 0;
    uint32_t length = 0;
    if (result == 0)
        result = httpasm_quic_unprotect_ct(&quic_key, quic_ct_packet, 316, 14, 6, &pn, &length);
    if (result == 0)
        result = httpasm_quic_open_ct(&quic_key, quic_ct_packet, 316, 14, length, pn) == 284 ? 0 : -1;
    memcpy(out, quic_ct_packet + 18, 284);
    out_n = 284;
}
static void run_quic_open_ct(void) { quic_open_ct_suite(HTTPASM_TLS_AES_128_GCM_SHA256); }
static void run_quic_open_ct_chacha20(void) { quic_open_ct_suite(HTTPASM_TLS_CHACHA20_POLY1305_SHA256); }

static httpasm_tls13_client_config cc_client_config;
static httpasm_tls13_server_config cc_server_config, cc_all_config;
static uint8_t cc_client_certificate[4096], cc_server_certificate[4096], cc_all_certificate[4096];
static uint8_t cc_client_memory[64 * 1024], cc_server_memory[64 * 1024];
static uint8_t cc_hello[4096], cc_flight[4096], cc_answer[4096], cc_copy[4096];
static size_t cc_hello_n, cc_flight_n, cc_answer_n;
static uint64_t cc_server_counter;                  /* where the server's draws start (after the client's) */
static httpasm_tls13_connection cc_client, cc_server;

/* run_cc_config: a server configuration's init with every algorithm: its messages compressed
 * by the three encoders. result: init's answer; out: the compressed messages. */
static void run_cc_config(void)
{
    const uint8_t *chain[1] = { tls_cert_der };
    size_t lengths[1] = { sizeof tls_cert_der };
    memset(&cc_all_config, 0, sizeof cc_all_config);
    cc_all_config.key = &tls_key;
    cc_all_config.random = tls_draw;
    cc_all_config.compression = HTTPASM_TLS_COMPRESS_ALL;
    result = httpasm_tls13_server_config_init(&cc_all_config, chain, lengths, 1, cc_all_certificate, sizeof cc_all_certificate);
    out_n = 0;
    for (int i = 0; result == 0 && i < HTTPASM_TLS_COMPRESSED_MESSAGES; i++)
        out_n += cc_all_config.compressed_lengths[i];
    if (out_n > sizeof out)
        out_n = 0;
    if (out_n)
        memcpy(out, cc_all_config.compressed, out_n);
}

/* run_cc_client_flight: the client started (its counter from 0: the same hello), its hello taken
 * off, the server's flight received (its CompressedCertificate decoded) through the client's own
 * flight: out the client's answer; result the flight's octets taken when it connected, -2 when
 * init was refused, -3 when it did not connect, tls_feed's failure. */
static void run_cc_client_flight(void)
{
    const uint8_t *queued;
    unsigned kinds = 0;
    tls_counter = 0;
    out_n = 0;
    if (httpasm_tls13_client_init(&cc_client, &cc_client_config, cc_client_memory, cc_client_config.memory, NULL) != 0) {
        result = -2;
        return;
    }
    httpasm_tls13_output_done(&cc_client, httpasm_tls13_output(&cc_client, &queued));
    memcpy(cc_copy, cc_flight, cc_flight_n);
    result = tls_feed(&cc_client, cc_copy, cc_flight_n, &kinds, 0);
    if (result > 0 && !(kinds & 1u << HTTPASM_TLS_EVENT_CONNECTED))
        result = -3;
    out_n = httpasm_tls13_output(&cc_client, &queued);
    if (out_n > sizeof out)
        out_n = sizeof out;
    memcpy(out, queued, out_n);
    httpasm_tls13_wipe(&cc_client);
}

/* run_cc_server_answer: the server started where the prepared one did (its counter), the hello
 * received, then the client's flight (its CompressedCertificate decoded): connected. result the
 * answer's octets taken (or tls_feed's failure; -3 when not connected), out the server's last
 * output, the connection wiped. */
static void run_cc_server_answer(void)
{
    const uint8_t *queued;
    unsigned kinds = 0;
    tls_counter = cc_server_counter;
    out_n = 0;
    if (httpasm_tls13_server_init(&cc_server, &cc_server_config, cc_server_memory, cc_server_config.memory) != 0) {
        result = -2;
        return;
    }
    memcpy(cc_copy, cc_hello, cc_hello_n);
    result = tls_feed(&cc_server, cc_copy, cc_hello_n, &kinds, 0);
    if (result > 0) {
        httpasm_tls13_output_done(&cc_server, httpasm_tls13_output(&cc_server, &queued));
        memcpy(cc_copy, cc_answer, cc_answer_n);
        result = tls_feed(&cc_server, cc_copy, cc_answer_n, &kinds, 0);
        if (!(kinds & 1u << HTTPASM_TLS_EVENT_CONNECTED))
            result = -3;
    }
    out_n = httpasm_tls13_output(&cc_server, &queued);
    if (out_n > sizeof out)
        out_n = sizeof out;
    memcpy(out, queued, out_n);
    httpasm_tls13_wipe(&cc_server);
}

/* prepare_cc: the codecs' input and streams; the configurations; the hello, the server's flight
 * and the client's answer, and the proof that both directions decoded Brotli and connected (a
 * refusal anywhere would leave the decoders untaken: the calls would prove an alert's frames).
 * Runs after prepare_tls (its key and certificate). Returns 0, or 1 with the reason printed. */
static int prepare_cc(void)
{
    cc_input_n = 0;
    for (int i = 0; i < 7; i++) {
        memcpy(cc_input + cc_input_n, tls_cert_der, sizeof tls_cert_der);
        cc_input_n += sizeof tls_cert_der;
        cc_input[cc_input_n++] = (uint8_t)i;
    }
    int64_t (*encoders[3])(uint8_t *, size_t, const uint8_t *, size_t) = { httpasm_zlib_compress, httpasm_brotli_compress, httpasm_zstd_compress };
    for (int a = 0; a < 3; a++) {
        int64_t made = encoders[a](cc_stream[a], sizeof cc_stream[a], cc_input, cc_input_n);
        if (made <= 0) {
            fprintf(stderr, "stack: encoder %d refused the input (%lld)\n", a, (long long)made);
            return 1;
        }
        cc_stream_n[a] = (size_t)made;
    }
    const uint8_t *chain[1] = { tls_cert_der };
    size_t lengths[1] = { sizeof tls_cert_der };
    memset(&cc_client_config, 0, sizeof cc_client_config);
    cc_client_config.key = &tls_key;
    cc_client_config.random = tls_draw;
    cc_client_config.compression = HTTPASM_TLS_COMPRESS_ALL;
    memset(&cc_server_config, 0, sizeof cc_server_config);
    cc_server_config.key = &tls_key;
    cc_server_config.random = tls_draw;
    cc_server_config.flags = HTTPASM_TLS_CLIENT_AUTH_REQUIRE;
    cc_server_config.compression = HTTPASM_TLS_COMPRESS_BROTLI;
    if (httpasm_tls13_client_config_init(&cc_client_config, chain, lengths, 1, cc_client_certificate, sizeof cc_client_certificate) != 0
        || cc_client_config.memory > sizeof cc_client_memory
        || httpasm_tls13_server_config_init(&cc_server_config, chain, lengths, 1, cc_server_certificate, sizeof cc_server_certificate) != 0
        || cc_server_config.memory > sizeof cc_server_memory
        || cc_server_config.compressed_lengths[1] == 0) {
        fprintf(stderr, "stack: a compression configuration was refused, or made no Brotli message\n");
        return 1;
    }
    /* the hello, by the client from a counter of 0 (as run_cc_client_flight starts it) */
    const uint8_t *queued;
    tls_counter = 0;
    if (httpasm_tls13_client_init(&cc_client, &cc_client_config, cc_client_memory, cc_client_config.memory, NULL) != 0) {
        fprintf(stderr, "stack: the compressing client refused to start\n");
        return 1;
    }
    cc_hello_n = httpasm_tls13_output(&cc_client, &queued);
    if (cc_hello_n == 0 || cc_hello_n > sizeof cc_hello)
        return 1;
    memcpy(cc_hello, queued, cc_hello_n);
    httpasm_tls13_wipe(&cc_client);
    /* the server's flight, its draws after the client's */
    cc_server_counter = tls_counter;
    unsigned kinds = 0;
    if (httpasm_tls13_server_init(&cc_server, &cc_server_config, cc_server_memory, cc_server_config.memory) != 0)
        return 1;
    memcpy(cc_copy, cc_hello, cc_hello_n);
    if (tls_feed(&cc_server, cc_copy, cc_hello_n, &kinds, 0) != (long)cc_hello_n) {
        fprintf(stderr, "stack: the compressing server refused the hello\n");
        httpasm_tls13_wipe(&cc_server);
        return 1;
    }
    cc_flight_n = httpasm_tls13_output(&cc_server, &queued);
    if (cc_flight_n == 0 || cc_flight_n > sizeof cc_flight) {
        httpasm_tls13_wipe(&cc_server);
        return 1;
    }
    memcpy(cc_flight, queued, cc_flight_n);
    httpasm_tls13_output_done(&cc_server, cc_flight_n);
    /* the client on it (the reference run), then the server on the client's answer */
    run_cc_client_flight();
    if (result != (long)cc_flight_n || out_n == 0 || out_n > sizeof cc_answer) {
        fprintf(stderr, "stack: the compressing client did not complete (%ld, %zu octets out)\n", result, out_n);
        httpasm_tls13_wipe(&cc_server);
        return 1;
    }
    cc_answer_n = out_n;
    memcpy(cc_answer, out, cc_answer_n);
    memcpy(cc_copy, cc_answer, cc_answer_n);
    uint32_t received = 0;
    long taken = tls_feed(&cc_server, cc_copy, cc_answer_n, &kinds, 0);
    httpasm_tls13_compression(&cc_server, NULL, &received);
    httpasm_tls13_wipe(&cc_server);
    if (taken != (long)cc_answer_n || !(kinds & 1u << HTTPASM_TLS_EVENT_CONNECTED) || received != 2) {
        fprintf(stderr, "stack: the compressing server did not take the client's Brotli Certificate (%ld, %u)\n", taken, received);
        return 1;
    }
    return 0;
}

/* M3 step 6c's path validation: the TLS fixtures' self-signed Ed25519 certificate validated from
 * itself as the trust anchor - read, its name chained (httpasm_name_equal's 11 KiB frame), its
 * signature verified, its validity, the self-issued check and the policy graph's start, all under
 * httpasm_path_validate's own frames; its work room static (72 KiB: 6g and 7a grew it). */
static httpasm_trust_store path_store;
static uint8_t path_store_room[8192] __attribute__((aligned(64)));
static uint8_t path_work[72 * 1024];
static httpasm_path_options path_options;
static const httpasm_trust_anchor *path_anchor;

static void run_path_validate(void)
{
    httpasm_path_result r;
    const uint8_t *certificates[1] = { tls_cert_der };
    size_t lengths[1] = { sizeof tls_cert_der };
    result = httpasm_path_validate(&r, path_anchor, certificates, lengths, 1, &path_options, path_work, sizeof path_work);
    out_n = 0;
}

/* prepare_path: the anchor in a store of its own, the time its notBefore; the path must validate
 * on the main stack. Returns 0, or 1 (printed). */
static int prepare_path(void)
{
    httpasm_certificate c;
    if (httpasm_path_work(1) > sizeof path_work || httpasm_certificate_read(&c, tls_cert_der, sizeof tls_cert_der) != 0
        || httpasm_trust_store_init(&path_store, path_store_room, sizeof path_store_room) != 0
        || httpasm_trust_store_add(&path_store, tls_cert_der, sizeof tls_cert_der) != 1) {
        fprintf(stderr, "stack: the path validation's anchor was not taken\n");
        return 1;
    }
    path_anchor = httpasm_trust_store_anchor(&path_store, 0);
    memset(&path_options, 0, sizeof path_options);
    path_options.time = c.not_before;
    run_path_validate();
    if (result != 0) {
        fprintf(stderr, "stack: the self-signed path did not validate (%ld)\n", result);
        return 1;
    }
    return 0;
}

/* M3 step 6d's path building: the same certificate received as a list's end entity and held by
 * the store - trusted as itself: the search's preparation (its two names canonicalized), the
 * anchors' walk, and httpasm_path_validate under httpasm_chain_verify's frames; its room static
 * (75 KiB). */
static uint8_t chain_work_room[80 * 1024];

static void run_chain_verify(void)
{
    httpasm_chain_result r;
    const uint8_t *certificates[1] = { tls_cert_der };
    size_t lengths[1] = { sizeof tls_cert_der };
    result = httpasm_chain_verify(&r, &path_store, certificates, lengths, 1, &path_options, chain_work_room,
                                  sizeof chain_work_room);
    out_n = 0;
}

/* prepare_chain: the search over prepare_path's store must find the path on the main stack.
 * Returns 0, or 1 (printed). */
static int prepare_chain(void)
{
    if (httpasm_chain_work(1) > sizeof chain_work_room) {
        fprintf(stderr, "stack: the path building's room is too small\n");
        return 1;
    }
    run_chain_verify();
    if (result != 0) {
        fprintf(stderr, "stack: the certificate trusted as itself was not found (%ld)\n", result);
        return 1;
    }
    return 0;
}

/* M3 step 7a's revocation (revocation.h's fixtures): the root's CRL added to a store - read, its
 * extensions read, its entries indexed and sorted, its issuer's canonical form made in cs_place's
 * 8 KiB frame with httpasm_name_canonical's under it; the store searched by that name (the query's
 * own 8 KiB form); and the leaf's path validated with the CRL consulted - ha_revocation_check's
 * frames (the issuer's canonical form, the bucket walk and httpasm_name_equal, the binary search,
 * Ed25519's verification of the CRL) under httpasm_path_validate's, and again under
 * httpasm_chain_verify's search. */
static httpasm_trust_store rv_trust;
static uint8_t rv_trust_room[8192] __attribute__((aligned(64)));
static httpasm_crl_store rv_store;                  /* the validations' store: the CRL added once */
static uint8_t rv_store_room[4096] __attribute__((aligned(64)));
static httpasm_crl_store rv_scratch;                /* the add's own store, made again each run */
static uint8_t rv_scratch_room[4096] __attribute__((aligned(64)));
static httpasm_revocation rv_revocation;
static httpasm_path_options rv_options;

static void run_crl_store_add(void)
{
    result = httpasm_crl_store_init(&rv_scratch, rv_scratch_room, sizeof rv_scratch_room);
    if (result == 0)
        result = httpasm_crl_store_add(&rv_scratch, rv_crl_der, sizeof rv_crl_der);
    out_n = 0;
}

static void run_crl_store_query(void)
{
    httpasm_crl_query query;
    const httpasm_crl_record *record = httpasm_crl_store_record(&rv_store, 0);
    result = httpasm_crl_store_query(&rv_store, &query, record->crl.issuer, record->crl.issuer_length);
    if (result == 0)
        result = httpasm_crl_store_next(&rv_store, &query) == record ? 1 : 2;
    out_n = 0;
}

static void run_path_revocation(void)
{
    httpasm_path_result r;
    const uint8_t *certificates[1] = { rv_leaf_der };
    size_t lengths[1] = { sizeof rv_leaf_der };
    result = httpasm_path_validate(&r, httpasm_trust_store_anchor(&rv_trust, 0), certificates, lengths, 1, &rv_options, path_work,
                                   sizeof path_work);
    out_n = 0;
}

static void run_chain_revocation(void)
{
    httpasm_chain_result r;
    const uint8_t *certificates[1] = { rv_leaf_der };
    size_t lengths[1] = { sizeof rv_leaf_der };
    result = httpasm_chain_verify(&r, &rv_trust, certificates, lengths, 1, &rv_options, chain_work_room, sizeof chain_work_room);
    out_n = 0;
}

/* prepare_revocation: the root in a trust store, the CRL in a CRL store, the options at RV_NOW with
 * every certificate judged, hard; each call must succeed on the main stack (the add 1, the search 1,
 * both validations 0: the CRL covers the leaf and does not list it). Returns 0, or 1 (printed). */
static int prepare_revocation(void)
{
    if (httpasm_trust_store_init(&rv_trust, rv_trust_room, sizeof rv_trust_room) != 0
        || httpasm_trust_store_add(&rv_trust, rv_root_der, sizeof rv_root_der) != 1
        || httpasm_crl_store_init(&rv_store, rv_store_room, sizeof rv_store_room) != 0
        || httpasm_crl_store_add(&rv_store, rv_crl_der, sizeof rv_crl_der) != 1) {
        fprintf(stderr, "stack: the revocation fixtures were not taken\n");
        return 1;
    }
    memset(&rv_revocation, 0, sizeof rv_revocation);
    rv_revocation.crls = &rv_store;
    memset(&rv_options, 0, sizeof rv_options);
    rv_options.time = RV_NOW;
    rv_options.revocation = &rv_revocation;
    run_crl_store_add();
    long added = result;
    run_crl_store_query();
    long found = result;
    run_path_revocation();
    long path = result;
    run_chain_revocation();
    if (added != 1 || found != 1 || path != 0 || result != 0) {
        fprintf(stderr, "stack: revocation's calls answered %ld %ld %ld %ld\n", added, found, path, result);
        return 1;
    }
    return 0;
}

/* M3 step 7b's OCSP (ocsp.h's fixtures): the leaf's path validated, and built, with the delegated
 * responder's response judged - every certificate but the anchor's own, hard: the response read, its
 * responder found byName among its certs (httpasm_name_equal's frames under rv_responder's), its
 * certificate verified and its key read, the response's signature, and - no nocheck - the responder's
 * own status by the root's CRL, a nested ha_revocation_check under rv_responder: OCSP's deepest. */
static httpasm_trust_store oc_trust;
static uint8_t oc_trust_room[8192] __attribute__((aligned(64)));
static httpasm_crl_store oc_store;                  /* the root's CRL, added once */
static uint8_t oc_store_room[4096] __attribute__((aligned(64)));
static httpasm_revocation oc_revocation;
static httpasm_path_options oc_options;
static const uint8_t *oc_responses[1] = { oc_response_der };
static const size_t oc_response_lengths[1] = { sizeof oc_response_der };

static void run_path_ocsp(void)
{
    httpasm_path_result r;
    const uint8_t *certificates[1] = { oc_leaf_der };
    size_t lengths[1] = { sizeof oc_leaf_der };
    result = httpasm_path_validate(&r, httpasm_trust_store_anchor(&oc_trust, 0), certificates, lengths, 1, &oc_options, path_work,
                                   sizeof path_work);
    out_n = 0;
}

static void run_chain_ocsp(void)
{
    httpasm_chain_result r;
    const uint8_t *certificates[1] = { oc_leaf_der };
    size_t lengths[1] = { sizeof oc_leaf_der };
    result = httpasm_chain_verify(&r, &oc_trust, certificates, lengths, 1, &oc_options, chain_work_room, sizeof chain_work_room);
    out_n = 0;
}

/* prepare_ocsp: the root in a trust store, its CRL in a CRL store, the response in the options at
 * OC_NOW, every certificate judged, hard; both validations must answer 0 on the main stack (the
 * responder authorized by the CRL, the leaf good). Returns 0, or 1 (printed). */
static int prepare_ocsp(void)
{
    if (httpasm_trust_store_init(&oc_trust, oc_trust_room, sizeof oc_trust_room) != 0
        || httpasm_trust_store_add(&oc_trust, oc_root_der, sizeof oc_root_der) != 1
        || httpasm_crl_store_init(&oc_store, oc_store_room, sizeof oc_store_room) != 0
        || httpasm_crl_store_add(&oc_store, oc_crl_der, sizeof oc_crl_der) != 1) {
        fprintf(stderr, "stack: the OCSP fixtures were not taken\n");
        return 1;
    }
    memset(&oc_revocation, 0, sizeof oc_revocation);
    oc_revocation.crls = &oc_store;
    oc_revocation.ocsp = oc_responses;
    oc_revocation.ocsp_lengths = oc_response_lengths;
    oc_revocation.ocsp_count = 1;
    memset(&oc_options, 0, sizeof oc_options);
    oc_options.time = OC_NOW;
    oc_options.revocation = &oc_revocation;
    run_path_ocsp();
    long path = result;
    run_chain_ocsp();
    if (path != 0 || result != 0) {
        fprintf(stderr, "stack: OCSP's calls answered %ld %ld\n", path, result);
        return 1;
    }
    return 0;
}

/* M3 step 7d's online verification (online_pki.h's PKI, served by a responder in a process of its
 * own): an object made with NO_OCSP verifies [leaf, CA] judged hard, so both CRLs are fetched and
 * added to its cache's store - the first through the store's rebuild into a new room, the second in
 * place: httpasm_crl_store_add's frames (its issuer's canonical form) under the online
 * verification's, the deepest it stacks - then the object is destroyed. Each run makes its own
 * object, so every sized run fetches and adds as the measured one did. */
static on_pki st_pki;
static httpasm_trust_store st_trust;
static uint8_t st_trust_room[8192] __attribute__((aligned(64)));
static uint8_t st_online_work[1 << 20] __attribute__((aligned(64)));

static void run_chain_verify_online(void)
{
    httpasm_online_options settings;
    memset(&settings, 0, sizeof settings);
    settings.fetch.flags = HTTPASM_FETCH_ALLOW_LOOPBACK;
    settings.fetch.timeout_ms = 2000;
    settings.fetch.total_ms = 5000;
    settings.flags = HTTPASM_ONLINE_NO_OCSP;
    httpasm_online *online = httpasm_online_create(&settings, NULL);
    if (online == NULL) {
        result = -9;
        out_n = 0;
        return;
    }
    httpasm_revocation hard;
    memset(&hard, 0, sizeof hard);
    httpasm_path_options options;
    memset(&options, 0, sizeof options);
    options.time = ON_TIME;
    options.revocation = &hard;
    const uint8_t *chain[2] = { st_pki.leaf, st_pki.ca };
    size_t lengths[2] = { st_pki.leaf_length, st_pki.ca_length };
    httpasm_chain_result r;
    result = httpasm_chain_verify_online(&r, online, &st_trust, chain, lengths, 2, &options, st_online_work, httpasm_online_work(2));
    httpasm_online_destroy(online);
    out_n = 0;
}

/* The responses' side: an object made with NO_CRLS verifies [leaf, CA] twice - the first fetches both responses
 * (httpasm_ocsp_fetch's frames, a search a certificate), the second takes them from the cache before its first search
 * (ov_speculate: httpasm_trust_store_query's canonical form of the CA's issuer name, a page at a time - the fixtures'
 * short name touches few, so the measure is below the header's 20 KiB for a long one) - then the object is destroyed.
 * Both answers must be valid (result: the second's, or the first's when it was not). */
static void run_chain_verify_online_cached(void)
{
    httpasm_online_options settings;
    memset(&settings, 0, sizeof settings);
    settings.fetch.flags = HTTPASM_FETCH_ALLOW_LOOPBACK;
    settings.fetch.timeout_ms = 2000;
    settings.fetch.total_ms = 5000;
    settings.flags = HTTPASM_ONLINE_NO_CRLS;
    httpasm_online *online = httpasm_online_create(&settings, NULL);
    if (online == NULL) {
        result = -9;
        out_n = 0;
        return;
    }
    httpasm_revocation hard;
    memset(&hard, 0, sizeof hard);
    httpasm_path_options options;
    memset(&options, 0, sizeof options);
    options.time = ON_TIME;
    options.revocation = &hard;
    const uint8_t *chain[2] = { st_pki.leaf, st_pki.ca };
    size_t lengths[2] = { st_pki.leaf_length, st_pki.ca_length };
    httpasm_chain_result r;
    result = httpasm_chain_verify_online(&r, online, &st_trust, chain, lengths, 2, &options, st_online_work, httpasm_online_work(2));
    if (result == 0)
        result = httpasm_chain_verify_online(&r, online, &st_trust, chain, lengths, 2, &options, st_online_work, httpasm_online_work(2));
    httpasm_online_destroy(online);
    out_n = 0;
}

/* (7d3b) A server's staple: an object made with NO_CRLS staples the leaf of [leaf, CA] twice - the first fetches the
 * leaf's response (httpasm_ocsp_fetch's frames under the verification's, under httpasm_online_staple's), the second
 * copies it from the cache before its first search - then the object is destroyed. result: the second's octets (the
 * leaf's response), or the first's answer when it was none. */
static uint8_t st_staple[4096];

static void run_online_staple(void)
{
    httpasm_online_options settings;
    memset(&settings, 0, sizeof settings);
    settings.fetch.flags = HTTPASM_FETCH_ALLOW_LOOPBACK;
    settings.fetch.timeout_ms = 2000;
    settings.fetch.total_ms = 5000;
    settings.flags = HTTPASM_ONLINE_NO_CRLS;
    httpasm_online *online = httpasm_online_create(&settings, NULL);
    if (online == NULL) {
        result = -9;
        out_n = 0;
        return;
    }
    const uint8_t *chain[2] = { st_pki.leaf, st_pki.ca };
    size_t lengths[2] = { st_pki.leaf_length, st_pki.ca_length };
    httpasm_chain_result r;
    int64_t expires = 0;
    result = (long)httpasm_online_staple(online, &r, &st_trust, chain, lengths, 2, ON_TIME, st_staple, sizeof st_staple, &expires,
                                         st_online_work, httpasm_online_work(2));
    if (result > 0)
        result = (long)httpasm_online_staple(online, &r, &st_trust, chain, lengths, 2, ON_TIME, st_staple, sizeof st_staple,
                                             &expires, st_online_work, httpasm_online_work(2));
    httpasm_online_destroy(online);
    out_n = 0;
}

/* (M3 step 8a) Certificate Transparency's check over transparency.h's fixtures: the Let's Encrypt end entity's two
 * embedded SCTs (its precertificate's TBSCertificate rebuilt as parts, ECDSA P-256 under the judgment's frames) and the
 * RSA-2048 test log's TLS SCT (RSA's verification under the same frames) - httpasm_ct_check's deepest. The logs are
 * initialized once (prepare_ct); result: the check's answer, which must be 0 with three SCTs judged valid. */
static httpasm_ct_log st_ct_logs[3];
static httpasm_ct_input st_ct_input;

static void run_ct_check(void)
{
    httpasm_ct_result r;
    result = httpasm_ct_check(&r, &st_ct_input, st_ct_logs, 3, NULL);
    if (result == 0 && (r.count != 3 || r.why[0] != HTTPASM_SCT_VALID || r.why[1] != HTTPASM_SCT_VALID || r.why[2] != HTTPASM_SCT_VALID))
        result = -9;
    out_n = 0;
}

/* prepare_ct: the three logs (the end entity's two, the RSA test log) initialized and the input made; then the check on
 * the main stack, which must comply. Returns 0, or 1 (printed). */
static int prepare_ct(void)
{
    const uint8_t *keys[3] = { tr_log_a, tr_log_b, tr_rsa_log };
    size_t lengths[3] = { sizeof tr_log_a, sizeof tr_log_b, sizeof tr_rsa_log };
    memset(st_ct_logs, 0, sizeof st_ct_logs);
    for (int i = 0; i < 3; i++) {
        st_ct_logs[i].key = keys[i];
        st_ct_logs[i].key_length = lengths[i];
        st_ct_logs[i].operator_id = (uint32_t)i + 1;
        st_ct_logs[i].state = HTTPASM_CT_LOG_USABLE;
        if (httpasm_ct_log_init(&st_ct_logs[i]) != 0) {
            fprintf(stderr, "stack: the CT fixtures' log %d was refused\n", i);
            return 1;
        }
    }
    memset(&st_ct_input, 0, sizeof st_ct_input);
    st_ct_input.certificate = tr_leaf;
    st_ct_input.certificate_length = sizeof tr_leaf;
    st_ct_input.issuer_key = tr_issuer;
    st_ct_input.issuer_key_length = sizeof tr_issuer;
    st_ct_input.tls = tr_rsa_tls;
    st_ct_input.tls_length = sizeof tr_rsa_tls;
    st_ct_input.time = TR_TIME;
    run_ct_check();
    if (result != 0) {
        fprintf(stderr, "stack: the CT check answered %ld\n", result);
        return 1;
    }
    return 0;
}

/* (M3 step 8b) Certificate Transparency in the engines: tls_ct.h's client receiving its server's recorded flight - the
 * chain validated (the fixtures' root its store), then the leaf entry's two SCTs judged against the client's ct_logs (an
 * RSA-2048 log's verification and a P-256 log's under ha_tls_peer_validate's frame, under the client's message frame).
 * result: tc_client's - the flight's octets when the handshake completed with both SCTs valid and the chain compliant. */
static tc_world st_tc;

static void run_tls13_client_ct(void)
{
    result = tc_client(&st_tc, httpasm_tls13_receive, NULL);
    out_n = 0;
}

/* prepare_tls_ct: the world made (tc_prepare: the configurations, the recorded flight, a first run that must comply),
 * each tier. Returns 0, or 1 (printed). */
static int prepare_tls_ct(void)
{
    if (tc_prepare(&st_tc) != 0) {
        fprintf(stderr, "stack: the CT handshake's world was refused, or its first run did not comply\n");
        return 1;
    }
    return 0;
}

/* (M3 step 9a) TLS 1.2's key schedule and records: both record keys of the AES-256-GCM suite from a master secret (the
 * key block, 72 octets, under SHA-384's PRF: the PRF's frames under httpasm_tls12_record_keys'), a 16 KiB record sealed
 * under the client's key and opened under a copy of it. result: 0 when the keys were made and the record opened back
 * to its 16,384 octets. The key block is also the residue check's pattern (below): t12_block, made by the PRF itself
 * in prepare_tls12. */
static uint8_t t12_master[48], t12_client_random[32], t12_server_random[32], t12_block[72];
static httpasm_tls13_record_key t12_client, t12_server, t12_reader;
static uint8_t t12_content[16384], t12_record[16384 + 64];

static void run_tls12_record_keys(void)
{
    result = httpasm_tls12_record_keys(HTTPASM_TLS_ECDHE_RSA_AES_256_GCM_SHA384, t12_master, t12_client_random,
                                       t12_server_random, &t12_client, &t12_server);
    out_n = 0;
}

static void run_tls12_seal_open(void)
{
    t12_client.sequence = 0;
    t12_reader = t12_client;
    int64_t n = httpasm_tls12_seal(&t12_client, HTTPASM_TLS_CONTENT_APPLICATION_DATA, t12_content, sizeof t12_content,
                                   t12_record, sizeof t12_record);
    uint8_t *plain = NULL;
    result = n < 0 ? n : httpasm_tls12_open(&t12_reader, t12_record, (size_t)n, &plain);
    result = result == (long)sizeof t12_content && plain != NULL && memcmp(plain, t12_content, sizeof t12_content) == 0 ? 0 : -9;
    out_n = 0;
}

/* TLS 1.3's QUIC mode (M4 step 3): the engines' frames under httpasm_tls13_quic_receive - its entry shares
 * httpasm_tls13_receive's frame, then the same role message frames above ML-KEM-768 and Ed25519 - and the QUIC
 * server's init (httpasm_tls13_quic_server_init's frame above SHA-256 of the early-data context). The library's
 * default client in QUIC mode (X25519MLKEM768's and x25519's shares, ALPN h3) and a QUIC server with prepare_tls's
 * Ed25519 key: the client's hello recorded once (its counter at 0), the server's flight for it recorded once (its
 * counter at 1,000); each run replays one side with its counter reset to the same value, so every stack's run writes
 * the same output. */
static httpasm_tls13_server_config tls_quic_server_config;
static httpasm_tls13_client_config tls_quic_client_config;
static uint8_t tls_quic_server_certificate[400], tls_quic_memory[64 * 1024];
static uint8_t tls_quic_hello[4096], tls_quic_flight[4096], tls_quic_copy[4096];
static size_t tls_quic_hello_n, tls_quic_flight_n;
static int tls_quic_flight_levels[8];               /* each recorded chunk's level, its length in tls_quic_lengths */
static size_t tls_quic_lengths[8], tls_quic_chunks;
static const uint8_t tls_quic_h3[] = { 2, 'h', '3' };
static const uint8_t tls_quic_params[] = { 0x04, 0x04, 0x80, 0x10, 0x00, 0x00, 0x0f, 0x02, 's', 't' };

/* tls_quic_take: every chunk a connection queued, appended to out (each chunk's level and length kept when levels is
 * not NULL), taken off. Returns the octets, or 0 past the room. */
static size_t tls_quic_take(httpasm_tls13_connection *c, uint8_t *out, size_t room, int *levels, size_t *lengths, size_t *count)
{
    size_t n = 0;
    for (;;) {
        int level;
        const uint8_t *queued;
        size_t k = httpasm_tls13_quic_output(c, &level, &queued);
        if (k == 0)
            return n;
        if (n + k > room)
            return 0;
        memcpy(out + n, queued, k);
        if (levels != NULL && *count < 8) {
            levels[*count] = level;
            lengths[(*count)++] = k;
        }
        n += k;
        httpasm_tls13_quic_output_done(c, k);
    }
}

/* run_tls13_quic_server: a QUIC server started (its counter at 1,000), the recorded QUIC hello received at Initial,
 * its flight copied out (result: receive's answer; -2 when the start was refused), the connection wiped. */
static void run_tls13_quic_server(void)
{
    httpasm_tls13_event e;
    tls_counter = 1000;
    if (httpasm_tls13_quic_server_init(&tls_connection, &tls_quic_server_config, tls_quic_memory, tls_quic_server_config.memory,
                                       tls_quic_params, sizeof tls_quic_params, tls_quic_h3, sizeof tls_quic_h3) != 0) {
        result = -2;
        out_n = 0;
        return;
    }
    memcpy(tls_quic_copy, tls_quic_hello, tls_quic_hello_n);
    result = httpasm_tls13_quic_receive(&tls_connection, HTTPASM_QUIC_INITIAL, tls_quic_copy, tls_quic_hello_n, &e);
    out_n = tls_quic_take(&tls_connection, out, sizeof out, NULL, NULL, NULL);
    httpasm_tls13_wipe(&tls_connection);
}

/* run_tls13_quic_client: a QUIC client started (its counter at 0: the recorded hello again), the server's recorded
 * chunks received at their levels through its own Finished, which is copied out. result: 1 when it connected, -2 when
 * init was refused, -(1000 + its QUIC error) when it failed, 0 when the chunks ran out first. */
static void run_tls13_quic_client(void)
{
    httpasm_tls13_event e;
    tls_counter = 0;
    out_n = 0;
    if (httpasm_tls13_quic_client_init(&tls_client, &tls_quic_client_config, tls_client_memory, tls_quic_client_config.memory,
                                       NULL, tls_quic_params, sizeof tls_quic_params) != 0) {
        result = -2;
        return;
    }
    tls_quic_take(&tls_client, out, sizeof out, NULL, NULL, NULL);          /* the hello: sent */
    memcpy(tls_quic_copy, tls_quic_flight, tls_quic_flight_n);
    result = 0;
    size_t at = 0;
    for (size_t i = 0; i < tls_quic_chunks; i++) {
        int64_t r = httpasm_tls13_quic_receive(&tls_client, tls_quic_flight_levels[i], tls_quic_copy + at, tls_quic_lengths[i], &e);
        at += tls_quic_lengths[i];
        if (r < 0) {
            result = -1000 - (long)e.alert;
            break;
        }
        if (e.kind == HTTPASM_TLS_EVENT_CONNECTED)
            result = 1;
    }
    out_n = tls_quic_take(&tls_client, out, sizeof out, NULL, NULL, NULL);
    httpasm_tls13_wipe(&tls_client);
}

/* prepare_tls_quic: the QUIC configurations, the client's hello and the server's flight recorded, and the proof that
 * both runs close (the server answers the hello with a flight; the client connects on it). Runs after prepare_tls
 * (its key) and prepare_tls_client (its memory's size checks). Returns 0, or 1 with the reason printed. */
static int prepare_tls_quic(void)
{
    const uint8_t *chain[1] = { tls_cert_der };
    size_t lengths[1] = { sizeof tls_cert_der };
    memset(&tls_quic_server_config, 0, sizeof tls_quic_server_config);
    tls_quic_server_config.key = &tls_key;
    tls_quic_server_config.random = tls_draw;
    tls_quic_server_config.flags = HTTPASM_TLS_QUIC;
    tls_quic_server_config.alpn = tls_quic_h3;
    tls_quic_server_config.alpn_length = sizeof tls_quic_h3;
    memset(&tls_quic_client_config, 0, sizeof tls_quic_client_config);
    tls_quic_client_config.random = tls_draw;
    tls_quic_client_config.flags = HTTPASM_TLS_QUIC;
    tls_quic_client_config.alpn = tls_quic_h3;
    tls_quic_client_config.alpn_length = sizeof tls_quic_h3;
    if (httpasm_tls13_server_config_init(&tls_quic_server_config, chain, lengths, 1, tls_quic_server_certificate,
                                         sizeof tls_quic_server_certificate) != 0
        || tls_quic_server_config.memory > sizeof tls_quic_memory
        || httpasm_tls13_client_config_init(&tls_quic_client_config, NULL, NULL, 0, NULL, 0) != 0
        || tls_quic_client_config.memory > sizeof tls_client_memory) {
        fprintf(stderr, "stack: the QUIC configurations were refused\n");
        return 1;
    }
    tls_counter = 0;
    static httpasm_tls13_connection client, server;
    if (httpasm_tls13_quic_client_init(&client, &tls_quic_client_config, tls_client_memory, tls_quic_client_config.memory, NULL,
                                       tls_quic_params, sizeof tls_quic_params) != 0) {
        fprintf(stderr, "stack: the QUIC client refused to start\n");
        return 1;
    }
    tls_quic_hello_n = tls_quic_take(&client, tls_quic_hello, sizeof tls_quic_hello, NULL, NULL, NULL);
    httpasm_tls13_wipe(&client);
    run_tls13_quic_server();                    /* the reference run: the flight it writes is the one recorded */
    if (result != (long)tls_quic_hello_n || out_n < 1200) {
        fprintf(stderr, "stack: the QUIC server refused its hello (%ld, %zu octets out)\n", result, out_n);
        return 1;
    }
    /* the flight again with its chunks' levels (the run above copied the octets alone) */
    tls_counter = 1000;
    memcpy(tls_quic_copy, tls_quic_hello, tls_quic_hello_n);
    httpasm_tls13_event e;
    tls_quic_chunks = 0;
    if (httpasm_tls13_quic_server_init(&server, &tls_quic_server_config, tls_quic_memory, tls_quic_server_config.memory,
                                       tls_quic_params, sizeof tls_quic_params, tls_quic_h3, sizeof tls_quic_h3) != 0
        || httpasm_tls13_quic_receive(&server, HTTPASM_QUIC_INITIAL, tls_quic_copy, tls_quic_hello_n, &e) != (int64_t)tls_quic_hello_n) {
        fprintf(stderr, "stack: the QUIC server's second run was refused\n");
        return 1;
    }
    tls_quic_flight_n = tls_quic_take(&server, tls_quic_flight, sizeof tls_quic_flight, tls_quic_flight_levels, tls_quic_lengths,
                                      &tls_quic_chunks);
    httpasm_tls13_wipe(&server);
    run_tls13_quic_client();
    if (result != 1 || out_n == 0) {
        fprintf(stderr, "stack: the QUIC client did not connect on the server's flight (%ld, %zu octets out)\n", result, out_n);
        return 1;
    }
    return 0;
}

/* M4 step 4a-2: the QUIC connection (quic/quic_*.asm) over step 3's TLS configurations - its frames above TLS's QUIC
 * mode's: the datagram walk (ha_quic_datagram), the packet (ha_quic_packet: header protection off, the AEAD), the
 * frames, the CRYPTO intake and the TLS pump, then the send path's packets (ha_quic_datagram_out, ha_quic_packet_out:
 * the seal). The client's first flight (its counter at 0) and the server's answer (its counter at 1,000) recorded once;
 * each run replays one side's peer datagrams with its counter reset, so every stack's run writes the same octets. */
static httpasm_quic_config quic_server_config, quic_client_config;
/* (5c) The client's configuration on CUBIC (config.cc), its slow start its own (HyStart++); run_quic_client_lost's
 * configuration (run_quic_client_lost_cubic points it at the CUBIC one for its run). */
static httpasm_quic_config quic_client_cubic_config;
static const httpasm_quic_config *quic_lost_config = &quic_client_config;
static httpasm_quic_connection quic_connection __attribute__((aligned(64)));
static uint8_t quic_memory[512 * 1024] __attribute__((aligned(64)));
enum { QUIC_DATAGRAMS = 16, QUIC_DATAGRAM = 1500 };
static uint8_t quic_from_client[QUIC_DATAGRAMS][QUIC_DATAGRAM], quic_from_server[QUIC_DATAGRAMS][QUIC_DATAGRAM];
/* (5d) The server's configuration with Careful Resume (HTTPASM_QUIC_CF_RESUME): an address token key and a claims register
 * (started afresh by each run: a run's claim is the only one it holds); the client's first datagram carrying a token with
 * an observation sealed under that key (prepare_quic records it). */
static httpasm_quic_config quic_server_resume_config;
static httpasm_aes_gcm_key quic_token_key __attribute__((aligned(16)));
static uint8_t quic_claims[64 + 8 * 64] __attribute__((aligned(64)));
static uint8_t quic_resume_from_client[QUIC_DATAGRAMS][QUIC_DATAGRAM];
static size_t quic_resume_from_client_n[QUIC_DATAGRAMS], quic_resume_from_client_count;
enum { QUIC_CR_PHASE = 8952 };                      /* (5d) conn.inc's .cr_phase: 1, the Reconnaissance Phase */
/* (M4 step 10 grew the connection at its end: the offset above stands) */
_Static_assert(HTTPASM_QUIC_CONNECTION_SIZE == 9024, "conn.inc's layout moved: update QUIC_CR_PHASE");
static size_t quic_from_client_n[QUIC_DATAGRAMS], quic_from_server_n[QUIC_DATAGRAMS], quic_from_client_count, quic_from_server_count;
static uint8_t quic_datagram[QUIC_DATAGRAM], quic_burst_out[16384];
static const uint8_t quic_reset_key[32] = { 's', 't', 'a', 'c', 'k', ' ', 'r', 'e', 's', 'e', 't', ' ', 'k', 'e', 'y', '.',
                                            '.', '.', '.', '.', '.', '.', '.', '.', '.', '.', '.', '.', '.', '.', '.', '!' };
static const httpasm_quic_path quic_path = { .local = { .family = 2, .port = 443, .address = { 127, 0, 0, 1 } },
                                             .remote = { .family = 2, .port = 50000, .address = { 127, 0, 0, 2 } } };
/* (4b) The client's datagrams once connected - its Finished, then its streams' - and what each side writes. */
static uint8_t quic_finished[QUIC_DATAGRAMS][QUIC_DATAGRAM], quic_streams[QUIC_DATAGRAMS][QUIC_DATAGRAM];
static size_t quic_finished_n[QUIC_DATAGRAMS], quic_streams_n[QUIC_DATAGRAMS], quic_finished_count, quic_streams_count;
static uint8_t quic_request[3000], quic_response[1500];
/* (4d) The server's datagrams after it took the client's Finished (its HANDSHAKE_DONE among them), and the client's
 * stream datagrams once, confirmed on them, it updated its keys. */
static uint8_t quic_done[QUIC_DATAGRAMS][QUIC_DATAGRAM], quic_updated[QUIC_DATAGRAMS][QUIC_DATAGRAM];
static size_t quic_done_n[QUIC_DATAGRAMS], quic_updated_n[QUIC_DATAGRAMS], quic_done_count, quic_updated_count;
/* (5a) The client's datagrams of a 6,000-octet stream write once connected, and the server's answer to all of them but
 * the first (its packet lost on the way): acknowledgments of the later packets, three past the lost one and more. */
static uint8_t quic_lossy[QUIC_DATAGRAMS][QUIC_DATAGRAM], quic_lossy_acks[QUIC_DATAGRAMS][QUIC_DATAGRAM];
static size_t quic_lossy_n[QUIC_DATAGRAMS], quic_lossy_acks_n[QUIC_DATAGRAMS], quic_lossy_count, quic_lossy_acks_count;

/* quic_params: (4b) both roles' transport parameters - an idle timeout, flow control, 100 bidirectional and 3
 * unidirectional streams, DATAGRAM frames of up to 1,200 octets (the fuzzer's and the tests' usual ones). */
static httpasm_quic_params quic_params(void)
{
    httpasm_quic_params p;
    memset(&p, 0, sizeof p);
    p.max_idle_timeout = 30000;
    p.initial_max_data = 1 << 20;
    p.initial_max_stream_data_bidi_local = 1 << 18;
    p.initial_max_stream_data_bidi_remote = 1 << 18;
    p.initial_max_stream_data_uni = 1 << 18;
    p.initial_max_streams_bidi = 100;
    p.initial_max_streams_uni = 3;
    p.max_datagram_frame_size = 1200;
    p.present = (1ull << 0x01) | (1ull << 0x04) | (1ull << 0x05) | (1ull << 0x06) | (1ull << 0x07) | (1ull << 0x08) | (1ull << 0x09)
                | (1ull << 0x20);
    return p;
}

/* quic_drain: every datagram a connection owes now, its bursts cut into datagrams appended to a list (when given) and
 * their octets to out (from out_n on, as far as out holds them). Returns how many datagrams. */
static size_t quic_drain(httpasm_quic_connection *c, uint64_t now, uint8_t list[][QUIC_DATAGRAM], size_t *lengths, size_t *count)
{
    size_t datagrams = 0;
    for (int round = 0; round < 64; round++) {
        httpasm_quic_burst burst;
        int64_t sent = httpasm_quic_send(c, quic_burst_out, sizeof quic_burst_out, now, &burst);
        if (sent <= 0)
            break;
        for (uint64_t at = 0; at < burst.length; at += burst.size) {
            size_t size = (size_t)(burst.length - at < burst.size ? burst.length - at : burst.size);
            if (list != NULL && *count < QUIC_DATAGRAMS && size <= QUIC_DATAGRAM) {
                memcpy(list[*count], quic_burst_out + at, size);
                lengths[(*count)++] = size;
            }
            size_t room = sizeof out - out_n < size ? sizeof out - out_n : size;
            memcpy(out + out_n, quic_burst_out + at, room);
            out_n += room;
            datagrams++;
        }
    }
    return datagrams;
}

/* run_quic_server: a server connection (its counter at 1,000) accepting the client's recorded first datagram and taking
 * the rest of its first flight, its own flight sent (result: the datagrams sent; -2 when accept refused). */
static void run_quic_server(void)
{
    tls_counter = 1000;
    out_n = 0;
    memcpy(quic_datagram, quic_from_client[0], quic_from_client_n[0]);
    if (httpasm_quic_accept(&quic_connection, &quic_server_config, quic_memory, quic_server_config.memory, quic_datagram,
                            quic_from_client_n[0], &quic_path, HTTPASM_QUIC_ECN_NOT_ECT, 2000) != 0) {
        result = -2;
        return;
    }
    httpasm_quic_event events[HTTPASM_QUIC_EVENTS_MIN];
    for (size_t i = 1; i < quic_from_client_count; i++) {
        memcpy(quic_datagram, quic_from_client[i], quic_from_client_n[i]);
        httpasm_quic_receive(&quic_connection, quic_datagram, quic_from_client_n[i], &quic_path, 0, 2000, events,
                             HTTPASM_QUIC_EVENTS_MIN);
    }
    result = (long)quic_drain(&quic_connection, 2000, NULL, NULL, NULL);
    httpasm_quic_wipe(&quic_connection);
}

/* run_quic_client: a client connection (its counter at 0: the recorded first flight again) taking the server's recorded
 * datagrams, its answer (its Finished) sent. result: 1 when it connected, -2 when connect refused, -(1000 + its error)
 * when it closed, 0 when the datagrams ran out first. */
static void run_quic_client(void)
{
    tls_counter = 0;
    out_n = 0;
    httpasm_tls13_client_options options = { .server_name = "localhost", .server_name_length = 9 };
    if (httpasm_quic_connect(&quic_connection, &quic_client_config, quic_memory, quic_client_config.memory, &quic_path, &options,
                             1000) != 0) {
        result = -2;
        return;
    }
    quic_drain(&quic_connection, 1000, NULL, NULL, NULL);   /* the first flight: sent */
    out_n = 0;
    result = 0;
    httpasm_quic_event events[HTTPASM_QUIC_EVENTS_MIN];
    for (size_t i = 0; i < quic_from_server_count; i++) {
        memcpy(quic_datagram, quic_from_server[i], quic_from_server_n[i]);
        int64_t n = httpasm_quic_receive(&quic_connection, quic_datagram, quic_from_server_n[i], &quic_path, 0, 3000, events,
                                         HTTPASM_QUIC_EVENTS_MIN);
        for (int64_t e = 0; e < n; e++) {
            if (events[e].kind == HTTPASM_QUIC_EVENT_CONNECTED)
                result = 1;
            else if (events[e].kind == HTTPASM_QUIC_EVENT_CLOSED)
                result = -1000 - (long)events[e].a;
        }
    }
    quic_drain(&quic_connection, 3000, NULL, NULL, NULL);
    httpasm_quic_wipe(&quic_connection);
}

/* (4c) The path run_quic_server_moved's stream datagrams come on: quic_path's remote port another (a NAT rebinding). */
static const httpasm_quic_path quic_path_moved = { .local = { .family = 2, .port = 443, .address = { 127, 0, 0, 1 } },
                                                   .remote = { .family = 2, .port = 50001, .address = { 127, 0, 0, 2 } } };

static int64_t quic_take_on(const httpasm_quic_path *path, uint8_t list[][QUIC_DATAGRAM], const size_t *lengths,
                            size_t count, int reversed, uint64_t now);

/* quic_take: a list of recorded datagrams given to a connection in order (last first when reversed), at a time, on
 * quic_path. Returns the last receive's answer. */
static int64_t quic_take(uint8_t list[][QUIC_DATAGRAM], const size_t *lengths, size_t count, int reversed, uint64_t now)
{
    return quic_take_on(&quic_path, list, lengths, count, reversed, now);
}

/* quic_take_on: (4c) quic_take's datagrams on a path of the caller's. Returns the last receive's answer. */
static int64_t quic_take_on(const httpasm_quic_path *path, uint8_t list[][QUIC_DATAGRAM], const size_t *lengths,
                            size_t count, int reversed, uint64_t now)
{
    httpasm_quic_event events[HTTPASM_QUIC_EVENTS_MIN];
    int64_t n = 0;
    for (size_t k = 0; k < count; k++) {
        size_t i = reversed ? count - 1 - k : k;
        memcpy(quic_datagram, list[i], lengths[i]);
        n = httpasm_quic_receive(&quic_connection, quic_datagram, lengths[i], path, 0, now, events, HTTPASM_QUIC_EVENTS_MIN);
    }
    return n;
}

/* run_quic_server_streams: (4b) a server connection brought to connected on the recorded handshake (accept, the
 * client's first flight, its own flight sent, the client's Finished), then taking the client's stream datagrams last
 * first - a stream's later octets held past the gap, told from the pool once the first datagram comes, the events array
 * the minimum (4 for data: the rest waits for the report pass) - and answering 1,500 octets with the FIN on stream 0.
 * result: the datagrams its answer sent; -2 when accept refused. */
static void run_quic_server_streams(void)
{
    tls_counter = 1000;
    out_n = 0;
    memcpy(quic_datagram, quic_from_client[0], quic_from_client_n[0]);
    if (httpasm_quic_accept(&quic_connection, &quic_server_config, quic_memory, quic_server_config.memory, quic_datagram,
                            quic_from_client_n[0], &quic_path, HTTPASM_QUIC_ECN_NOT_ECT, 2000) != 0) {
        result = -2;
        return;
    }
    quic_take(quic_from_client + 1, quic_from_client_n + 1, quic_from_client_count - 1, 0, 2000);
    quic_drain(&quic_connection, 2000, NULL, NULL, NULL);
    quic_take(quic_finished, quic_finished_n, quic_finished_count, 0, 4000);
    quic_drain(&quic_connection, 4000, NULL, NULL, NULL);
    quic_take(quic_streams, quic_streams_n, quic_streams_count, 1, 5000);
    httpasm_quic_event events[HTTPASM_QUIC_EVENTS_MIN];
    httpasm_quic_expire(&quic_connection, 5000, events, HTTPASM_QUIC_EVENTS_MIN);   /* (what waited for an event) */
    httpasm_quic_stream_write(&quic_connection, 0, quic_response, sizeof quic_response, 1);
    out_n = 0;
    result = (long)quic_drain(&quic_connection, 5000, NULL, NULL, NULL);
    httpasm_quic_wipe(&quic_connection);
}

/* run_quic_server_moved: (4c) run_quic_server_streams's connection, its client's stream datagrams coming from another
 * port in order (a NAT rebinding, RFC 9000 9.3): the server moves to that path at once - validating it and poking the
 * path left, each challenge drawn from the random source - and answers on stream 0: a datagram on the path left (its
 * challenge alone, 9.1), the rest on the new one. result: the datagrams sent; -2 when accept refused. */
static void run_quic_server_moved(void)
{
    tls_counter = 1000;
    out_n = 0;
    memcpy(quic_datagram, quic_from_client[0], quic_from_client_n[0]);
    if (httpasm_quic_accept(&quic_connection, &quic_server_config, quic_memory, quic_server_config.memory, quic_datagram,
                            quic_from_client_n[0], &quic_path, HTTPASM_QUIC_ECN_NOT_ECT, 2000) != 0) {
        result = -2;
        return;
    }
    quic_take(quic_from_client + 1, quic_from_client_n + 1, quic_from_client_count - 1, 0, 2000);
    quic_drain(&quic_connection, 2000, NULL, NULL, NULL);
    quic_take(quic_finished, quic_finished_n, quic_finished_count, 0, 4000);
    quic_drain(&quic_connection, 4000, NULL, NULL, NULL);
    quic_take_on(&quic_path_moved, quic_streams, quic_streams_n, quic_streams_count, 0, 5000);
    httpasm_quic_event events[HTTPASM_QUIC_EVENTS_MIN];
    httpasm_quic_expire(&quic_connection, 5000, events, HTTPASM_QUIC_EVENTS_MIN);   /* (what waited for an event) */
    httpasm_quic_stream_write(&quic_connection, 0, quic_response, sizeof quic_response, 1);
    out_n = 0;
    result = (long)quic_drain(&quic_connection, 5000, NULL, NULL, NULL);
    httpasm_quic_wipe(&quic_connection);
}

/* run_quic_server_updated: (4d) run_quic_server_streams's connection taking, after the client's Finished, the client's
 * stream datagrams under the next key generation (the client updated its keys once confirmed): the first opens under the
 * next read key, made ahead, and the read side moves on - the generation after made at once - and, the update being the
 * client's, the write side follows (its generation after made too) before the frames are taken; then the answer on
 * stream 0 goes under the new write key. result: the datagrams its answer sent; -2 when accept refused, -3 when the
 * stream was not there to answer (the update's packets not opened). */
static void run_quic_server_updated(void)
{
    tls_counter = 1000;
    out_n = 0;
    memcpy(quic_datagram, quic_from_client[0], quic_from_client_n[0]);
    if (httpasm_quic_accept(&quic_connection, &quic_server_config, quic_memory, quic_server_config.memory, quic_datagram,
                            quic_from_client_n[0], &quic_path, HTTPASM_QUIC_ECN_NOT_ECT, 2000) != 0) {
        result = -2;
        return;
    }
    quic_take(quic_from_client + 1, quic_from_client_n + 1, quic_from_client_count - 1, 0, 2000);
    quic_drain(&quic_connection, 2000, NULL, NULL, NULL);
    quic_take(quic_finished, quic_finished_n, quic_finished_count, 0, 4000);
    quic_drain(&quic_connection, 4000, NULL, NULL, NULL);
    quic_take(quic_updated, quic_updated_n, quic_updated_count, 0, 6000);
    httpasm_quic_event events[HTTPASM_QUIC_EVENTS_MIN];
    httpasm_quic_expire(&quic_connection, 6000, events, HTTPASM_QUIC_EVENTS_MIN);   /* (what waited for an event) */
    if (httpasm_quic_stream_write(&quic_connection, 0, quic_response, sizeof quic_response, 1) != 0) {
        result = -3;
        httpasm_quic_wipe(&quic_connection);
        return;
    }
    out_n = 0;
    result = (long)quic_drain(&quic_connection, 6000, NULL, NULL, NULL);
    httpasm_quic_wipe(&quic_connection);
}

/* run_quic_client_streams: (4b) a client connection brought to connected on the recorded server flight (its Finished
 * sent), then opening a bidirectional stream with 3,000 octets and the FIN, a unidirectional one with 100, and sending an
 * 8-octet DATAGRAM. result: the datagrams sent; -2 when connect refused, -3 when a stream call refused. */
static void run_quic_client_streams(void)
{
    tls_counter = 0;
    out_n = 0;
    httpasm_tls13_client_options options = { .server_name = "localhost", .server_name_length = 9 };
    if (httpasm_quic_connect(&quic_connection, &quic_client_config, quic_memory, quic_client_config.memory, &quic_path, &options,
                             1000) != 0) {
        result = -2;
        return;
    }
    quic_drain(&quic_connection, 1000, NULL, NULL, NULL);
    quic_take(quic_from_server, quic_from_server_n, quic_from_server_count, 0, 3000);
    quic_drain(&quic_connection, 3000, NULL, NULL, NULL);   /* its Finished */
    int64_t bidi = httpasm_quic_stream_open(&quic_connection, 0);
    int64_t uni = httpasm_quic_stream_open(&quic_connection, 1);
    if (bidi < 0 || uni < 0 || httpasm_quic_stream_write(&quic_connection, (uint64_t)bidi, quic_request, sizeof quic_request, 1) != 0
        || httpasm_quic_stream_write(&quic_connection, (uint64_t)uni, quic_request, 100, 1) != 0
        || httpasm_quic_datagram_send(&quic_connection, quic_request, 8) < 0) {
        result = -3;
        httpasm_quic_wipe(&quic_connection);
        return;
    }
    out_n = 0;
    result = (long)quic_drain(&quic_connection, 3000, NULL, NULL, NULL);
    httpasm_quic_wipe(&quic_connection);
}

/* quic_lossy_write: (5a) a client's stream 0 opened and 6,000 octets written with the FIN - quic_request twice, the
 * library holding the caller's octets until they are acknowledged - as the recording and the run both make them.
 * Returns 0, or -1 when a call refused. */
static int quic_lossy_write(void)
{
    if (httpasm_quic_stream_open(&quic_connection, 0) != 0
        || httpasm_quic_stream_write(&quic_connection, 0, quic_request, sizeof quic_request, 0) != 0
        || httpasm_quic_stream_write(&quic_connection, 0, quic_request, sizeof quic_request, 1) != 0)
        return -1;
    return 0;
}

/* run_quic_client_lost: (5a) a client connection brought to connected on the recorded server flight (its Finished
 * sent), its 6,000-octet write sent (quic_lossy's datagrams), then taking the server's recorded acknowledgments of all
 * but the first: RFC 9002 6.1.1 declares the first packet lost inside that receive - its record released, its STREAM
 * frame's octets into the stream's recovery window, the stream back in its send list - and the client sends them
 * again. result: the datagrams sent again; -2 when connect refused, -3 when the write was refused. */
static void run_quic_client_lost(void)
{
    tls_counter = 0;
    out_n = 0;
    httpasm_tls13_client_options options = { .server_name = "localhost", .server_name_length = 9 };
    if (httpasm_quic_connect(&quic_connection, quic_lost_config, quic_memory, quic_lost_config->memory, &quic_path, &options,
                             1000) != 0) {
        result = -2;
        return;
    }
    quic_drain(&quic_connection, 1000, NULL, NULL, NULL);
    quic_take(quic_from_server, quic_from_server_n, quic_from_server_count, 0, 3000);
    quic_drain(&quic_connection, 3000, NULL, NULL, NULL);   /* its Finished */
    if (quic_lossy_write() != 0) {
        result = -3;
        httpasm_quic_wipe(&quic_connection);
        return;
    }
    quic_drain(&quic_connection, 3000, NULL, NULL, NULL);   /* quic_lossy's datagrams: the first one lost */
    quic_take(quic_lossy_acks, quic_lossy_acks_n, quic_lossy_acks_count, 0, 7000);
    out_n = 0;
    result = (long)quic_drain(&quic_connection, 7000, NULL, NULL, NULL);
    httpasm_quic_wipe(&quic_connection);
}

/* run_quic_server_resumed: (5d) a server configured for Careful Resume accepting the client's first Initial whose token
 * carries an observation: the token opened under the address token key, then quic_resume.asm's ha_quic_cr_arm - the
 * set's checks, SHA-256 of the claim's key, the claims register's check (its filter started afresh: the run's claim the
 * first) - the connection in the Reconnaissance Phase; then the rest of the client's first flight (the token leaves the
 * ClientHello no room in one datagram) and the server's own, armed. result: Careful Resume's phase after them (1 armed);
 * -2 when accept refused, -1 when the register refused to start. */
static void run_quic_server_resumed(void)
{
    tls_counter = 1000;
    out_n = 0;
    if (httpasm_tls13_replay_init((httpasm_tls13_replay *)quic_claims, sizeof quic_claims, 1, 0) != 0) {
        result = -1;
        return;
    }
    memcpy(quic_datagram, quic_resume_from_client[0], quic_resume_from_client_n[0]);
    if (httpasm_quic_accept(&quic_connection, &quic_server_resume_config, quic_memory, quic_server_resume_config.memory,
                            quic_datagram, quic_resume_from_client_n[0], &quic_path, HTTPASM_QUIC_ECN_NOT_ECT, 2000) != 0) {
        result = -2;
        return;
    }
    quic_take(quic_resume_from_client + 1, quic_resume_from_client_n + 1, quic_resume_from_client_count - 1, 0, 2000);
    quic_drain(&quic_connection, 2000, NULL, NULL, NULL);
    result = ((const uint8_t *)&quic_connection)[QUIC_CR_PHASE];
    httpasm_quic_wipe(&quic_connection);
}

/* run_quic_client_lost_cubic: (5c) run_quic_client_lost with the client on CUBIC and HyStart++ - its flight and the
 * server's acknowledgments the same recording (CUBIC sends as NewReno does until the first congestion event, HyStart++
 * as the standard slow start before any CSS) - the loss cut by CUBIC inside the receive (qc_cubic_event), HyStart++'s
 * watch on every acknowledgment before it. result: run_quic_client_lost's. */
static void run_quic_client_lost_cubic(void)
{
    quic_lost_config = &quic_client_cubic_config;
    run_quic_client_lost();
    quic_lost_config = &quic_client_config;
}

/* prepare_quic: the QUIC configurations over step 3's TLS ones (prepare_tls_quic's), the client's first flight and the
 * server's answer recorded, and the proof that both runs close (the server answers; the client connects); (4b) the
 * client's Finished and stream datagrams recorded, and the proof that both stream runs send. Returns 0, or 1 with the
 * reason printed. */
static int prepare_quic(void)
{
    quic_from_client_count = quic_from_server_count = 0;    /* (prepared again at each tier: recorded afresh) */
    quic_finished_count = quic_streams_count = 0;
    quic_done_count = quic_updated_count = 0;                /* (4d) */
    quic_lossy_count = quic_lossy_acks_count = 0;            /* (5a) */
    memset(&quic_server_config, 0, sizeof quic_server_config);
    quic_server_config.flags = HTTPASM_QUIC_CF_SERVER;
    quic_server_config.tls_server = &tls_quic_server_config;
    quic_server_config.random = tls_draw;
    quic_server_config.reset_key = quic_reset_key;
    quic_server_config.params = quic_params();
    memset(&quic_client_config, 0, sizeof quic_client_config);
    quic_client_config.tls_client = &tls_quic_client_config;
    quic_client_config.random = tls_draw;
    quic_client_config.params = quic_params();
    for (size_t i = 0; i < sizeof quic_request; i++)
        quic_request[i] = (uint8_t)(i * 13 + 5);
    for (size_t i = 0; i < sizeof quic_response; i++)
        quic_response[i] = (uint8_t)(i * 3 + 1);
    if (httpasm_quic_config_init(&quic_server_config) != 0 || httpasm_quic_config_init(&quic_client_config) != 0
        || quic_server_config.memory > sizeof quic_memory || quic_client_config.memory > sizeof quic_memory) {
        fprintf(stderr, "stack: the QUIC connection's configurations were refused (or need more memory)\n");
        return 1;
    }
    quic_client_cubic_config = quic_client_config;                      /* (5c) on CUBIC, its slow start its own */
    quic_client_cubic_config.cc = HTTPASM_QUIC_CC_CUBIC;
    quic_client_cubic_config.slow_start = HTTPASM_QUIC_SLOW_START_DEFAULT;
    if (httpasm_quic_config_init(&quic_client_cubic_config) != 0
        || quic_client_cubic_config.slow_start != HTTPASM_QUIC_SLOW_START_HYSTART) {
        fprintf(stderr, "stack: the QUIC client's CUBIC configuration was refused\n");
        return 1;
    }
    /* the client's first flight */
    tls_counter = 0;
    httpasm_tls13_client_options options = { .server_name = "localhost", .server_name_length = 9 };
    if (httpasm_quic_connect(&quic_connection, &quic_client_config, quic_memory, quic_client_config.memory, &quic_path, &options,
                             1000) != 0) {
        fprintf(stderr, "stack: the QUIC client refused to connect\n");
        return 1;
    }
    out_n = 0;
    quic_drain(&quic_connection, 1000, quic_from_client, quic_from_client_n, &quic_from_client_count);
    httpasm_quic_wipe(&quic_connection);
    /* the server's answer, recorded the way its run makes it */
    tls_counter = 1000;
    memcpy(quic_datagram, quic_from_client[0], quic_from_client_n[0]);
    if (quic_from_client_count == 0
        || httpasm_quic_accept(&quic_connection, &quic_server_config, quic_memory, quic_server_config.memory, quic_datagram,
                               quic_from_client_n[0], &quic_path, HTTPASM_QUIC_ECN_NOT_ECT, 2000) != 0) {
        fprintf(stderr, "stack: the QUIC server refused the client's first datagram\n");
        return 1;
    }
    httpasm_quic_event events[HTTPASM_QUIC_EVENTS_MIN];
    for (size_t i = 1; i < quic_from_client_count; i++) {
        memcpy(quic_datagram, quic_from_client[i], quic_from_client_n[i]);
        httpasm_quic_receive(&quic_connection, quic_datagram, quic_from_client_n[i], &quic_path, 0, 2000, events,
                             HTTPASM_QUIC_EVENTS_MIN);
    }
    out_n = 0;
    quic_drain(&quic_connection, 2000, quic_from_server, quic_from_server_n, &quic_from_server_count);
    httpasm_quic_wipe(&quic_connection);
    run_quic_server();
    if (result != (long)quic_from_server_count || result == 0) {
        fprintf(stderr, "stack: the QUIC server's run sent %ld datagrams, %zu recorded\n", result, quic_from_server_count);
        return 1;
    }
    run_quic_client();
    if (result != 1 || out_n == 0) {
        fprintf(stderr, "stack: the QUIC client did not connect on the server's flight (%ld, %zu octets out)\n", result, out_n);
        return 1;
    }
    /* (4b) the client connected again (its counter at 0: the same flight), its Finished recorded, then its streams' */
    tls_counter = 0;
    httpasm_tls13_client_options again = { .server_name = "localhost", .server_name_length = 9 };
    if (httpasm_quic_connect(&quic_connection, &quic_client_config, quic_memory, quic_client_config.memory, &quic_path, &again,
                             1000) != 0) {
        fprintf(stderr, "stack: the QUIC client refused to connect again\n");
        return 1;
    }
    out_n = 0;
    quic_drain(&quic_connection, 1000, NULL, NULL, NULL);
    quic_take(quic_from_server, quic_from_server_n, quic_from_server_count, 0, 3000);
    quic_drain(&quic_connection, 3000, quic_finished, quic_finished_n, &quic_finished_count);
    int64_t bidi = httpasm_quic_stream_open(&quic_connection, 0);
    int64_t uni = httpasm_quic_stream_open(&quic_connection, 1);
    if (bidi != 0 || uni != 2 || httpasm_quic_stream_write(&quic_connection, 0, quic_request, sizeof quic_request, 1) != 0
        || httpasm_quic_stream_write(&quic_connection, 2, quic_request, 100, 1) != 0
        || httpasm_quic_datagram_send(&quic_connection, quic_request, 8) < 0) {
        fprintf(stderr, "stack: the QUIC client's streams were refused (%lld, %lld)\n", (long long)bidi, (long long)uni);
        return 1;
    }
    quic_drain(&quic_connection, 3000, quic_streams, quic_streams_n, &quic_streams_count);
    httpasm_quic_wipe(&quic_connection);
    if (quic_finished_count == 0 || quic_streams_count < 3) {
        fprintf(stderr, "stack: the QUIC client sent %zu datagrams with its Finished and %zu with its streams (3 at least)\n",
                quic_finished_count, quic_streams_count);
        return 1;
    }
    run_quic_server_streams();
    if (result <= 0) {
        fprintf(stderr, "stack: the QUIC server's stream run sent nothing (%ld)\n", result);
        return 1;
    }
    run_quic_client_streams();
    if (result <= 0) {
        fprintf(stderr, "stack: the QUIC client's stream run sent nothing (%ld)\n", result);
        return 1;
    }
    run_quic_server_moved();
    if (result < 2) {
        fprintf(stderr, "stack: the QUIC server's moved run sent %ld datagrams (2 at least: one on each path)\n", result);
        return 1;
    }
    /* (4d) the server's datagrams after the client's Finished, recorded the way run_quic_server_updated makes them; the
     * client confirmed on them (HANDSHAKE_DONE), its keys updated, its stream datagrams under the next generation
     * recorded; the proof that the server's run takes the update and answers */
    tls_counter = 1000;
    memcpy(quic_datagram, quic_from_client[0], quic_from_client_n[0]);
    if (httpasm_quic_accept(&quic_connection, &quic_server_config, quic_memory, quic_server_config.memory, quic_datagram,
                            quic_from_client_n[0], &quic_path, HTTPASM_QUIC_ECN_NOT_ECT, 2000) != 0) {
        fprintf(stderr, "stack: the QUIC server refused the client's first datagram (4d's recording)\n");
        return 1;
    }
    quic_take(quic_from_client + 1, quic_from_client_n + 1, quic_from_client_count - 1, 0, 2000);
    quic_drain(&quic_connection, 2000, NULL, NULL, NULL);
    quic_take(quic_finished, quic_finished_n, quic_finished_count, 0, 4000);
    out_n = 0;
    quic_drain(&quic_connection, 4000, quic_done, quic_done_n, &quic_done_count);
    httpasm_quic_wipe(&quic_connection);
    tls_counter = 0;
    httpasm_tls13_client_options third = { .server_name = "localhost", .server_name_length = 9 };
    if (quic_done_count == 0
        || httpasm_quic_connect(&quic_connection, &quic_client_config, quic_memory, quic_client_config.memory, &quic_path,
                                &third, 1000) != 0) {
        fprintf(stderr, "stack: the QUIC server sent nothing after the Finished (%zu), or the client refused to connect\n",
                quic_done_count);
        return 1;
    }
    out_n = 0;
    quic_drain(&quic_connection, 1000, NULL, NULL, NULL);
    quic_take(quic_from_server, quic_from_server_n, quic_from_server_count, 0, 3000);
    quic_drain(&quic_connection, 3000, NULL, NULL, NULL);   /* its Finished */
    quic_take(quic_done, quic_done_n, quic_done_count, 0, 5000);   /* HANDSHAKE_DONE: confirmed */
    if (httpasm_quic_update_keys(&quic_connection, 5000) != 0 || httpasm_quic_stream_open(&quic_connection, 0) != 0
        || httpasm_quic_stream_write(&quic_connection, 0, quic_request, sizeof quic_request, 1) != 0) {
        fprintf(stderr, "stack: the QUIC client's key update or its stream was refused\n");
        httpasm_quic_wipe(&quic_connection);
        return 1;
    }
    quic_drain(&quic_connection, 5000, quic_updated, quic_updated_n, &quic_updated_count);
    httpasm_quic_wipe(&quic_connection);
    run_quic_server_updated();
    if (result <= 0) {
        fprintf(stderr, "stack: the QUIC server's updated run sent nothing (%ld; -3: the update's packets not opened)\n",
                result);
        return 1;
    }
    /* (5a) the client's 6,000-octet write recorded the way run_quic_client_lost makes it (its counter at 0: the same
     * flight); the server, connected on the recorded handshake, taking all its datagrams but the first and its answer
     * recorded - acknowledgments past the lost packet; the proof that the client's run sends the lost octets again */
    tls_counter = 0;
    httpasm_tls13_client_options fourth = { .server_name = "localhost", .server_name_length = 9 };
    if (httpasm_quic_connect(&quic_connection, &quic_client_config, quic_memory, quic_client_config.memory, &quic_path,
                             &fourth, 1000) != 0) {
        fprintf(stderr, "stack: the QUIC client refused to connect (5a's recording)\n");
        return 1;
    }
    out_n = 0;
    quic_drain(&quic_connection, 1000, NULL, NULL, NULL);
    quic_take(quic_from_server, quic_from_server_n, quic_from_server_count, 0, 3000);
    quic_drain(&quic_connection, 3000, NULL, NULL, NULL);   /* its Finished */
    if (quic_lossy_write() != 0) {
        fprintf(stderr, "stack: the QUIC client's 6,000-octet write was refused\n");
        httpasm_quic_wipe(&quic_connection);
        return 1;
    }
    quic_drain(&quic_connection, 3000, quic_lossy, quic_lossy_n, &quic_lossy_count);
    httpasm_quic_wipe(&quic_connection);
    tls_counter = 1000;
    memcpy(quic_datagram, quic_from_client[0], quic_from_client_n[0]);
    if (quic_lossy_count < 5
        || httpasm_quic_accept(&quic_connection, &quic_server_config, quic_memory, quic_server_config.memory, quic_datagram,
                               quic_from_client_n[0], &quic_path, HTTPASM_QUIC_ECN_NOT_ECT, 2000) != 0) {
        fprintf(stderr, "stack: the QUIC client's write took %zu datagrams (5 at least: the lost one, three past it and "
                "the last), or the server refused its first (5a's recording)\n", quic_lossy_count);
        return 1;
    }
    quic_take(quic_from_client + 1, quic_from_client_n + 1, quic_from_client_count - 1, 0, 2000);
    quic_drain(&quic_connection, 2000, NULL, NULL, NULL);
    quic_take(quic_finished, quic_finished_n, quic_finished_count, 0, 4000);
    quic_drain(&quic_connection, 4000, NULL, NULL, NULL);
    quic_take(quic_lossy + 1, quic_lossy_n + 1, quic_lossy_count - 1, 0, 5000);
    out_n = 0;
    quic_drain(&quic_connection, 5000, quic_lossy_acks, quic_lossy_acks_n, &quic_lossy_acks_count);
    httpasm_quic_wipe(&quic_connection);
    run_quic_client_lost();
    if (quic_lossy_acks_count == 0 || result <= 0) {
        fprintf(stderr, "stack: the QUIC server answered the lossy write with %zu datagrams, the client sent %ld again\n",
                quic_lossy_acks_count, result);
        return 1;
    }
    /* (5c) the same on CUBIC and HyStart++: the lost octets sent again too */
    run_quic_client_lost_cubic();
    if (result <= 0) {
        fprintf(stderr, "stack: the QUIC client on CUBIC sent %ld again after the lossy write's acknowledgments\n", result);
        return 1;
    }
    /* (5d) Careful Resume: the server's configuration with a token key and a claims register; a token with an observation
     * (kind 2, version 1, made at 1 ms, 400 datagrams in 1.5 ms, the server's own address) sealed for the client's address
     * without its port; the client's first datagram carrying it; and the proof that the server's accept arms on it */
    static const uint8_t token_octets[16] = { 's', 't', 'a', 'c', 'k', ' ', 't', 'o', 'k', 'e', 'n', ' ', 'k', 'e', 'y', '!' };
    if (httpasm_aes_gcm_init(&quic_token_key, token_octets, sizeof token_octets) != 0
        || httpasm_tls13_replay_init((httpasm_tls13_replay *)quic_claims, sizeof quic_claims, 1, 0) != 0) {
        fprintf(stderr, "stack: the token key or the claims register\n");
        return 1;
    }
    quic_server_resume_config = quic_server_config;
    quic_server_resume_config.flags |= HTTPASM_QUIC_CF_RESUME;
    quic_server_resume_config.token_key = &quic_token_key;
    quic_server_resume_config.resume_claims = (httpasm_tls13_replay *)quic_claims;
    if (httpasm_quic_config_init(&quic_server_resume_config) != 0 || quic_server_resume_config.memory > sizeof quic_memory) {
        fprintf(stderr, "stack: the QUIC server's Careful Resume configuration was refused\n");
        return 1;
    }
    uint8_t content[47] = { 2, 1, 0, 0, 0 };
    uint64_t made = 1000, saved_cwnd = 400 * 1200, saved_rtt = 1500;
    memcpy(content + 5, &made, 8);
    memcpy(content + 13, &saved_cwnd, 8);
    memcpy(content + 21, &saved_rtt, 8);
    memcpy(content + 29, &quic_path.local.family, 2);
    memcpy(content + 31, quic_path.local.address, 16);
    uint8_t bound[18], nonce[12] = { 'r', 'e', 's', 'u', 'm', 'e', ' ', 'n', 'o', 'n', 'c', 'e' }, token[128];
    memcpy(bound, &quic_path.remote.family, 2);
    memcpy(bound + 2, quic_path.remote.address, 16);
    int64_t token_n = httpasm_quic_token_seal(&quic_token_key, nonce, bound, sizeof bound, content, sizeof content, token,
                                              sizeof token);
    tls_counter = 0;
    httpasm_tls13_client_options resuming = { .server_name = "localhost", .server_name_length = 9 };
    quic_resume_from_client_count = 0;
    if (token_n <= 0
        || httpasm_quic_connect(&quic_connection, &quic_client_config, quic_memory, quic_client_config.memory, &quic_path,
                                &resuming, 1000) != 0
        || httpasm_quic_set_token(&quic_connection, token, (size_t)token_n) != 0) {
        fprintf(stderr, "stack: the QUIC client with a token refused to start\n");
        return 1;
    }
    out_n = 0;
    quic_drain(&quic_connection, 1000, quic_resume_from_client, quic_resume_from_client_n, &quic_resume_from_client_count);
    httpasm_quic_wipe(&quic_connection);
    if (quic_resume_from_client_count == 0) {
        fprintf(stderr, "stack: the QUIC client with a token sent nothing\n");
        return 1;
    }
    run_quic_server_resumed();
    if (result != 1) {
        fprintf(stderr, "stack: the QUIC server with Careful Resume was not armed by the token (%ld)\n", result);
        return 1;
    }
    return 0;
}

/* prepare_tls12: the master secret and randoms (counting octets), the key block made by the PRF itself (RFC 5246 6.3:
 * PRF(master, "key expansion", server_random + client_random), 72 octets), then both calls on the main stack, which must
 * succeed. Returns 0, or 1 (printed). */
static int prepare_tls12(void)
{
    uint8_t seed[64];
    for (int i = 0; i < 48; i++)
        t12_master[i] = (uint8_t)(0x90 + i);
    for (int i = 0; i < 32; i++) {
        t12_client_random[i] = (uint8_t)(0x10 + i);
        t12_server_random[i] = (uint8_t)(0x30 + i);
        seed[i] = t12_server_random[i];
        seed[32 + i] = t12_client_random[i];
    }
    for (size_t i = 0; i < sizeof t12_content; i++)
        t12_content[i] = (uint8_t)(i * 7);
    httpasm_tls12_prf_sha384(t12_master, sizeof t12_master, (const uint8_t *)"key expansion", 13, seed, sizeof seed,
                             t12_block, sizeof t12_block);
    run_tls12_record_keys();
    if (result != 0) {
        fprintf(stderr, "stack: httpasm_tls12_record_keys answered %ld\n", result);
        return 1;
    }
    run_tls12_seal_open();
    if (result != 0) {
        fprintf(stderr, "stack: a TLS 1.2 record did not open back to its content\n");
        return 1;
    }
    return 0;
}

/* (M3 step 9c) TLS 1.2's engines in a handshake: tls_ct.h's TLS 1.2 world (tls12 set) - the server
 * HTTPASM_TLS_TLS12_ONLY asking for the client's certificate, its SCT list in the ServerHello; the client validating
 * its chain and judging the SCTs, then answering with the end entity's own chain and a P-256 CertificateVerify. Two
 * calls: the client's side (tc_client: the recorded flight through the client's - tls/client12.asm's message frame
 * above the validation, CT's RSA and P-256 verifications, X25519, the PRF and P-256's signing) and the server's
 * (tc_server: the recorded hello and answer through tls/server12.asm's frames above P-256's signing, X25519 and the
 * CertificateVerify's verification). result: their answers - the octets taken when each connected. */
static tc_world st_tc12;

static void run_tls12_client_handshake(void)
{
    result = tc_client(&st_tc12, httpasm_tls13_receive, NULL);
    out_n = 0;
}

static void run_tls12_server_handshake(void)
{
    result = tc_server(&st_tc12, httpasm_tls13_receive);
    out_n = 0;
}

/* prepare_tls12_handshake: the TLS 1.2 world made each tier (tc_prepare with tls12: the exchange recorded and the
 * client's side replayed, which must comply), and the server's side replayed once on the main stack, which must
 * connect. Returns 0, or 1 (printed). */
static int prepare_tls12_handshake(void)
{
    st_tc12.tls12 = 1;
    if (tc_prepare(&st_tc12) != 0) {
        fprintf(stderr, "stack: the TLS 1.2 handshake's world was refused, or its client did not complete and comply\n");
        return 1;
    }
    run_tls12_server_handshake();
    if (result <= 0) {
        fprintf(stderr, "stack: the TLS 1.2 server's replay answered %ld\n", result);
        return 1;
    }
    return 0;
}

/* prepare_online: once, the responder: a listening socket on 127.0.0.1, the PKI made for its port,
 * and a forked process accepting on it for good (a thread would not be copied into the sized runs'
 * children, which fetch too; PR_SET_PDEATHSIG ends it with this process). Then, each tier, the
 * root in a trust store, and one verification on the main stack, which must be valid. Returns 0,
 * or 1 (printed). */
static int prepare_online(void)
{
    static int started;
    if (!started) {
        int listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
        struct sockaddr_in at = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
        socklen_t size = sizeof at;
        if (listener < 0 || bind(listener, (struct sockaddr *)&at, sizeof at) != 0 || listen(listener, 64) != 0
            || getsockname(listener, (struct sockaddr *)&at, &size) != 0) {
            fprintf(stderr, "stack: the online responder's socket\n");
            return 1;
        }
        on_pki_make(&st_pki, ntohs(at.sin_port));
        pid_t pid = fork();
        if (pid < 0) {
            fprintf(stderr, "stack: the online responder's fork\n");
            return 1;
        }
        if (pid == 0) {
            prctl(PR_SET_PDEATHSIG, SIGKILL);
            static on_server server;
            server.listener = listener;
            server.pki = &st_pki;
            server.port = ntohs(at.sin_port);
            on_serve_loop(&server);
            _exit(0);
        }
        close(listener);
        started = 1;
    }
    if (httpasm_trust_store_init(&st_trust, st_trust_room, sizeof st_trust_room) != 0
        || httpasm_trust_store_add(&st_trust, st_pki.root, st_pki.root_length) != 1) {
        fprintf(stderr, "stack: the online fixtures' root was not taken\n");
        return 1;
    }
    run_chain_verify_online();
    long crls = result;
    run_chain_verify_online_cached();
    if (crls != 0 || result != 0) {
        fprintf(stderr, "stack: the online verifications answered %ld (CRLs), %ld (responses, cached)\n", crls, result);
        return 1;
    }
    run_online_staple();
    if (result != (long)st_pki.leaf_ocsp_length) {
        fprintf(stderr, "stack: the staple answered %ld (the leaf's response is %zu octets)\n", result, st_pki.leaf_ocsp_length);
        return 1;
    }
    return 0;
}

/* M3 step 7d3's engines' search: a validating server - the online fixtures' root its store, client authentication
 * required and status_request asked (so revocation is judged with no CRL store of its own), its clock at ON_TIME -
 * whose configuration's search is httpasm_online_verify over an object each run makes with NO_OCSP: as it receives the
 * client's flight it judges the client's [leaf, CA] (online_pki.h's, under the fixtures' Ed25519 key), both CRLs fetched
 * and added to the object's store - httpasm_crl_store_add under the online verification's frames, under the engine's
 * (ha_tls_peer_validate's under the server's message frame): the deepest a configuration's search stacks. The client's
 * hello and flight are made once (prepare_tls_online); every run replays them from the server's same draws. */
static httpasm_private_key to_client_key;
static httpasm_tls13_client_config to_client_config;
static httpasm_tls13_server_config to_server_config;
static uint8_t to_client_certificate[2048], to_server_certificate[400];
static uint8_t to_client_memory[64 * 1024];
static uint8_t to_server_memory[512 * 1024] __attribute__((aligned(64)));
static uint8_t to_hello[4096], to_answer[4096], to_copy[4096];
static size_t to_hello_n, to_answer_n;
static uint64_t to_server_counter;
static httpasm_tls13_connection to_server, to_client;

/* to_clock: the validating server's clock, at the online fixtures' time.
 *   context  unused. Returns ON_TIME in milliseconds. */
static uint64_t to_clock(void *context)
{
    (void)context;
    return (uint64_t)ON_TIME * 1000;
}

/* run_tls13_server_online: an object made with NO_OCSP becomes the configuration's verify_context; the server started
 * where the prepared handshake's did (its counter), the client's hello and flight received (fresh copies: records are
 * opened in place) - the client's chain judged by httpasm_online_verify, both CRLs fetched and added; result the
 * flight's octets taken (tls_feed's failure, -2 when a start was refused, -3 when the handshake did not complete, -4
 * when the chain was not judged valid), the connection wiped and the object destroyed. */
static void run_tls13_server_online(void)
{
    const uint8_t *queued;
    unsigned kinds = 0;
    out_n = 0;
    httpasm_online_options settings;
    memset(&settings, 0, sizeof settings);
    settings.fetch.flags = HTTPASM_FETCH_ALLOW_LOOPBACK;
    settings.fetch.timeout_ms = 2000;
    settings.fetch.total_ms = 5000;
    settings.flags = HTTPASM_ONLINE_NO_OCSP;
    httpasm_online *online = httpasm_online_create(&settings, NULL);
    if (online == NULL) {
        result = -2;
        return;
    }
    to_server_config.verify_context = online;   /* (read at each handshake: no init judges the object) */
    tls_counter = to_server_counter;
    if (httpasm_tls13_server_init(&to_server, &to_server_config, to_server_memory, to_server_config.memory) != 0) {
        httpasm_online_destroy(online);
        result = -2;
        return;
    }
    memcpy(to_copy, to_hello, to_hello_n);
    result = tls_feed(&to_server, to_copy, to_hello_n, &kinds, 0);
    if (result > 0) {
        httpasm_tls13_output_done(&to_server, httpasm_tls13_output(&to_server, &queued));
        memcpy(to_copy, to_answer, to_answer_n);
        result = tls_feed(&to_server, to_copy, to_answer_n, &kinds, 0);
        if (result > 0 && !(kinds & 1u << HTTPASM_TLS_EVENT_CONNECTED))
            result = -3;
        else if (result > 0 && httpasm_tls13_peer_verified(&to_server, NULL) != 1)
            result = -4;
    }
    httpasm_tls13_wipe(&to_server);
    httpasm_online_destroy(online);
}

/* prepare_tls_online: the configurations (the client's key the fixtures' Ed25519 seed 01 02 ... 20 as PKCS#8, its
 * chain online_pki.h's [leaf, CA]; the server's tls_key with its certificate), then the handshake once on the main
 * stack - the client's hello, the server's flight from its counter, the client's flight (Certificate, CertificateVerify,
 * Finished) - and the measured run's reference: the server must complete with the chain judged valid. Runs after
 * prepare_tls (tls_key) and prepare_online (the responder, st_pki, st_trust). Returns 0, or 1 with the reason printed. */
static int prepare_tls_online(void)
{
    static const uint8_t prefix[16] = { 0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20 };
    uint8_t pkcs8[48];
    memcpy(pkcs8, prefix, sizeof prefix);
    for (int i = 0; i < 32; i++)
        pkcs8[16 + i] = (uint8_t)(i + 1);       /* the fixtures' seed: 01 02 ... 20 */
    const uint8_t *client_chain[2] = { st_pki.leaf, st_pki.ca };
    size_t client_lengths[2] = { st_pki.leaf_length, st_pki.ca_length };
    const uint8_t *server_chain[1] = { tls_cert_der };
    size_t server_lengths[1] = { sizeof tls_cert_der };
    /* zeroed each time: prepare runs at every tier, and init fills the lists it was not given */
    memset(&to_client_config, 0, sizeof to_client_config);
    memset(&to_server_config, 0, sizeof to_server_config);
    to_client_config.key = &to_client_key;
    to_client_config.random = tls_draw;
    to_server_config.key = &tls_key;
    to_server_config.random = tls_draw;
    to_server_config.flags = HTTPASM_TLS_CLIENT_AUTH_REQUIRE | HTTPASM_TLS_STATUS_REQUEST;
    to_server_config.time = to_clock;
    to_server_config.trust = &st_trust;
    to_server_config.verify = httpasm_online_verify;
    to_server_config.verify_room = httpasm_online_work(HTTPASM_TLS_CHAIN_DEFAULT);
    if (httpasm_private_key_load(&to_client_key, pkcs8, sizeof pkcs8) != HTTPASM_KEY_ED25519
        || httpasm_tls13_client_config_init(&to_client_config, client_chain, client_lengths, 2, to_client_certificate,
                                            sizeof to_client_certificate) != 0
        || to_client_config.memory > sizeof to_client_memory
        || httpasm_tls13_server_config_init(&to_server_config, server_chain, server_lengths, 1, to_server_certificate,
                                            sizeof to_server_certificate) != 0
        || to_server_config.memory > sizeof to_server_memory) {
        fprintf(stderr, "stack: the online search's client or server configuration was refused (server memory %zu)\n",
                to_server_config.memory);
        return 1;
    }
    /* the client's hello, then the server's flight from the counter where the client's draws stopped */
    const uint8_t *queued;
    unsigned kinds = 0;
    tls_counter = 0;
    if (httpasm_tls13_client_init(&to_client, &to_client_config, to_client_memory, to_client_config.memory, NULL) != 0) {
        fprintf(stderr, "stack: the online search's client refused to start\n");
        return 1;
    }
    to_hello_n = httpasm_tls13_output(&to_client, &queued);
    if (to_hello_n == 0 || to_hello_n > sizeof to_hello) {
        fprintf(stderr, "stack: the online search's client hello is %zu octets\n", to_hello_n);
        httpasm_tls13_wipe(&to_client);
        return 1;
    }
    memcpy(to_hello, queued, to_hello_n);
    httpasm_tls13_output_done(&to_client, to_hello_n);
    to_server_counter = tls_counter;
    /* (no object yet: the hello is answered without a search - the client's chain comes in its flight) */
    to_server_config.verify_context = NULL;
    long taken = -2;
    if (httpasm_tls13_server_init(&to_server, &to_server_config, to_server_memory, to_server_config.memory) == 0) {
        memcpy(to_copy, to_hello, to_hello_n);
        taken = tls_feed(&to_server, to_copy, to_hello_n, &kinds, 0);
        size_t flight_n = httpasm_tls13_output(&to_server, &queued);
        if (taken > 0 && flight_n > 0 && flight_n <= sizeof to_copy) {
            memcpy(to_copy, queued, flight_n);
            httpasm_tls13_output_done(&to_server, flight_n);
            unsigned client_kinds = 0;
            taken = tls_feed(&to_client, to_copy, flight_n, &client_kinds, 0);
            to_answer_n = httpasm_tls13_output(&to_client, &queued);
            if (taken > 0 && (client_kinds & 1u << HTTPASM_TLS_EVENT_CONNECTED) && to_answer_n > 0 && to_answer_n <= sizeof to_answer)
                memcpy(to_answer, queued, to_answer_n);
            else
                taken = -5;
        } else if (taken > 0) {
            taken = -6;
        }
        httpasm_tls13_wipe(&to_server);
    }
    httpasm_tls13_wipe(&to_client);
    if (taken <= 0) {
        fprintf(stderr, "stack: the online search's handshake did not reach the client's flight (%ld)\n", taken);
        return 1;
    }
    /* the reference: the measured run itself, on the main stack */
    run_tls13_server_online();
    if (result != (long)to_answer_n) {
        fprintf(stderr, "stack: the online search's server answered %ld on the client's flight\n", result);
        return 1;
    }
    return 0;
}

static const stack_call calls[] = {
    { "mlkem512 keypair", run_mk512_keypair }, { "mlkem512 encaps", run_mk512_encaps },
    { "mlkem512 decaps", run_mk512_decaps }, { "mlkem768 keypair", run_mk768_keypair },
    { "mlkem768 encaps", run_mk768_encaps }, { "mlkem768 decaps", run_mk768_decaps },
    { "mlkem1024 keypair", run_mk1024_keypair }, { "mlkem1024 encaps", run_mk1024_encaps },
    { "mlkem1024 decaps", run_mk1024_decaps },
    { "p256 public_key", run_p256_public_key }, { "p256 ecdh", run_p256_ecdh },
    { "p256 sign", run_p256_sign }, { "p256 verify", run_p256_verify },
    { "p384 public_key", run_p384_public_key }, { "p384 ecdh", run_p384_ecdh },
    { "p384 sign", run_p384_sign }, { "p384 verify", run_p384_verify },
    { "p521 public_key", run_p521_public_key }, { "p521 ecdh", run_p521_ecdh },
    { "p521 sign", run_p521_sign }, { "p521 verify", run_p521_verify },
    { "ed25519 public_key", run_ed_public_key }, { "ed25519 private_key_init", run_ed_key_init },
    { "ed25519 sign", run_ed_sign }, { "ed25519 verify", run_ed_verify },
    { "x25519 public_key", run_x25519_public_key }, { "x25519", run_x25519 },
    { "x448 public_key", run_x448_public_key }, { "x448", run_x448 },
    { "ed448 public_key", run_ed448_public_key }, { "ed448 private_key_init", run_ed448_key_init },
    { "ed448 sign", run_ed448_sign }, { "ed448 verify", run_ed448_verify },
    { "rsa public_key_init", run_rsa_public_key_init }, { "rsa verify_pkcs1", run_rsa_verify_pkcs1 },
    { "rsa verify_pss", run_rsa_verify_pss }, { "rsa private_key_init", run_rsa_private_key_init },
    { "rsa sign_pkcs1", run_rsa_sign_pkcs1 }, { "rsa sign_pss", run_rsa_sign_pss },
    { "ffdhe2048 public_key", run_ffdhe2048_public_key }, { "ffdhe2048 shared", run_ffdhe2048_shared },
    { "ffdhe8192 public_key", run_ffdhe8192_public_key }, { "ffdhe8192 shared", run_ffdhe8192_shared },
    { "private_key_load rsa (DER)", run_key_load_rsa_der }, { "private_key_load rsa (PEM)", run_key_load_rsa_pem },
    { "private_key_load p256", run_key_load_p256 },
    { "tls_extensions_read", run_tls_extensions_read }, { "tls13_hello_read (key_share)", run_tls13_hello_read },
    { "tls13_certificate_read", run_tls13_certificate_read },
    { "tls13 server: a ClientHello through the flight (X25519MLKEM768, Ed25519)", run_tls13_server_hello },
    { "tls13 server: a hello naming a server and protocols (the SNI callback's switch, ALPN, the key log)", run_tls13_server_names },
    { "tls13 client: init, its ClientHello (X25519MLKEM768's and x25519's shares)", run_tls13_client_hello },
    { "tls13 client: a server's flight through its own (ML-KEM-768, Ed25519 verify and sign)", run_tls13_client_flight },
    { "tls13 server: the client's Finished through its tickets (HMAC-SHA256, ChaCha20-Poly1305 sealing)", run_tls13_server_tickets },
    { "tls13 server: a 0-RTT hello and its early record (a ticket opened, the binder, the replay filter)", run_tls13_server_resume },
    { "tls13 client: a resumed hello with 0-RTT (the binder, the early traffic key)", run_tls13_client_resume_hello },
    { "tls13 client: a resumed flight and its ticket (EndOfEarlyData, Finished, the ticket's PSK)", run_tls13_client_resume_flight },
    { "delegated credential: the maker (Ed25519 over three parts, its own check)", run_dc_make },
    { "delegated credential: a server configuration's init taking it (its check, its second message)", run_dc_config },
    { "tls13 server: a hello offering delegated_credential (the credential's P-256 key signing)", run_tls13_server_dc },
    { "tls13 client: a server's flight with a delegated credential (its check, P-256 verify)", run_tls13_client_dc },
    { "hpke: a P-521 sender's setup in auth_psk mode (DeriveKeyPair, three P-521 operations, the schedule)", run_hpke_sender },
    { "hpke: a P-521 recipient's setup in auth_psk mode (pk(skR), two ECDHs, the schedule)", run_hpke_receiver },
    { "hpke: an X448 sender's setup (its ladder under HPKE's frame)", run_hpke_sender_x448 },
    { "hpke: seal (AES-256-GCM, 200 octets)", run_hpke_seal },
    { "hpke: open (AES-256-GCM, 200 octets)", run_hpke_open },
    { "hpke: export (4096 octets, HKDF-SHA512)", run_hpke_export },
    { "hpke: derive_key_pair (P-521's candidates)", run_hpke_derive },
    { "ech: the config maker (a P-521 key's public key under its frame)", run_ech_make },
    { "ech client: init offering ECH to a P-521 config (the outer hello sealed around the inner)", run_ech_client_hello },
    { "ech server: an outer hello opened by a P-521 key, the inner hello answered (the flight)", run_ech_server },
    { "ech client: the server's flight (the ServerHello's confirmation checked, its own Finished)", run_ech_client_flight },
    { "zlib compress (a chain-like input, its bound's room)", run_cc_zlib_compress },
    { "brotli compress", run_cc_brotli_compress },
    { "zstd compress", run_cc_zstd_compress },
    { "zlib decompress", run_cc_zlib_decompress },
    { "brotli decompress (its 56 KiB arena)", run_cc_brotli_decompress },
    { "zstd decompress", run_cc_zstd_decompress },
    { "tls13 config: init with every compression algorithm (the three encoders)", run_cc_config },
    { "tls13 client: a flight whose Certificate came Brotli-compressed, through its own compressed one", run_cc_client_flight },
    { "tls13 server: the client's Brotli-compressed Certificate (its decoder under the server's frame)", run_cc_server_answer },
    { "des_ede3_cbc_decrypt (40 KiB: the round planes of three keys)", run_des_ede3_cbc_decrypt },
    { "quic_retry_tag (M4 step 2: a 5 KiB frame, AES-GCM's init and seal under it)", run_quic_retry_tag },
    { "quic_retry (M4 step 4a: its frame above quic_retry_tag's, the Initial's header read first)", run_quic_retry },
    { "quic_hp_masks (M4 step 2: v1's expanded keys above the bitsliced cipher; AES-NI's has no frame)", run_quic_hp_masks },
    { "quic_hp_masks, ChaCha20 (M4 step 2: a vertical step's 64-aligned frame, then the horizontal pair)",
      run_quic_hp_masks_chacha20 },
    { "quic_seals (M4 step 10: 66 packets, the AEADs then two masks passes under ha_quic_hp_apply's 1,352-octet frame)",
      run_quic_seals },
    { "quic_unprotect_ct + quic_open_ct, AES-GCM (M4 step 10e: the move, ha_gcm_verify_ct's frame and the block cipher's under it)",
      run_quic_open_ct },
    { "quic_unprotect_ct + quic_open_ct, ChaCha20-Poly1305 (M4 step 10e: the one-time key, Poly1305's area, ChaCha20)",
      run_quic_open_ct_chacha20 },
    { "path_validate (6c: a self-signed path, name_equal and Ed25519 under it)", run_path_validate },
    { "chain_verify (6d: the end entity trusted as itself, path_validate under the search)", run_chain_verify },
    { "crl_store_add (7a: the CRL read and indexed, its issuer's canonical form under cs_place's frame)", run_crl_store_add },
    { "crl_store_query (7a: the issuer's canonical form, the bucket's name_equal)", run_crl_store_query },
    { "path_validate with revocation (7a: ha_revocation_check - the lookup, name_equal, Ed25519 - under it)", run_path_revocation },
    { "chain_verify with revocation (7a: the search, the validation and the CRL's check under it)", run_chain_revocation },
    { "path_validate with OCSP (7b: rv_responder - name_equal, the nested CRL check - under it)", run_path_ocsp },
    { "chain_verify with OCSP (7b: the search, the validation and the response's judgment under it)", run_chain_ocsp },
    { "chain_verify_online (7d: both CRLs fetched and added to the cache's store - crl_store_add under it)", run_chain_verify_online },
    { "chain_verify_online, cached (7d: both responses fetched, then taken before the first search - the trust store's query under it)",
      run_chain_verify_online_cached },
    { "tls13 server: a client's chain judged by httpasm_online_verify (7d3: both CRLs fetched and added under the engine's frames)",
      run_tls13_server_online },
    { "online_staple (7d3b: the leaf's response fetched, then copied from the cache under the verification's lock)",
      run_online_staple },
    { "ct_check (8a: a real end entity's two embedded SCTs - its precertificate rebuilt - and an RSA log's TLS SCT)",
      run_ct_check },
    { "tls13 client: a server's flight, its chain validated and its SCTs judged (8b: an RSA log's and a P-256 log's in the leaf's entry)",
      run_tls13_client_ct },
    { "tls12_record_keys (9a: the AES-256-GCM key block under SHA-384's PRF, both keys' AES schedules)", run_tls12_record_keys },
    { "tls12 seal and open (9a: a 16 KiB record under AES-256-GCM)", run_tls12_seal_open },
    { "tls12 client: a server's flight through its own (9c: validation, CT, X25519, the PRF, P-256 signing)",
      run_tls12_client_handshake },
    { "tls12 server: a hello and the client's answer (9c: P-256 signing, X25519, the CertificateVerify verified)",
      run_tls12_server_handshake },
    { "tls13 QUIC server: init and a QUIC hello through the flight (M4 step 3: the context's SHA-256, X25519MLKEM768, Ed25519)",
      run_tls13_quic_server },
    { "tls13 QUIC client: init and the server's chunks by level through its Finished (M4 step 3: ML-KEM-768, Ed25519 verify)",
      run_tls13_quic_client },
    { "quic server: accept and a first flight through its own (M4 step 4a-2: the walk, the AEAD, CRYPTO, TLS's QUIC mode)",
      run_quic_server },
    { "quic client: the server's flight through its Finished sent (M4 step 4a-2: the walk, the AEAD, CRYPTO, TLS's QUIC mode)",
      run_quic_client },
    { "quic server: stream datagrams last first, held and told from the pool, answered (M4 step 4b: intake, report, flow out)",
      run_quic_server_streams },
    { "quic client: streams opened and written, a DATAGRAM, sent (M4 step 4b: the flow frames, STREAM and DATAGRAM out)",
      run_quic_client_streams },
    { "quic server: a client's stream datagrams from another port, answered on both paths (M4 step 4c: the move, two challenges)",
      run_quic_server_moved },
    { "quic server: a client's key update taken, both generations made, its stream answered (M4 step 4d: ku_read, ku_write)",
      run_quic_server_updated },
    { "quic client: acknowledgments past a lost packet, its octets queued again and sent (M4 step 5a: detection, frames_lost)",
      run_quic_client_lost },
    { "quic client on CUBIC and HyStart++: the same, the loss cut by CUBIC inside the receive (M4 step 5c: qc_cubic_event)",
      run_quic_client_lost_cubic },
    { "quic server with Careful Resume: an Initial whose token carries an observation, armed, and its first flight (M4 step "
      "5d: ha_quic_cr_arm's claim - SHA-256, the register - under the token's open)", run_quic_server_resumed },
};

/* ---- running a call on a stack of our own ---- */
static void (*current)(void);               /* the call under test, or the control */
static ucontext_t main_ctx, call_ctx;

/* control_frame: 20,000 octets taken from the stack at once and only its lowest octet written:
 * what a frame without probes does. It must step over a 4 KiB guard into the sentinel. */
static void control_frame(void)
{
    __asm__ volatile(
        "sub $20000, %%rsp\n\t"
        "movb $1, (%%rsp)\n\t"
        "add $20000, %%rsp\n\t"
        ::: "memory");
}

/* trampoline: the context's entry: the call under test, then back to main_ctx (uc_link). */
static void trampoline(void)
{
    current();
}

/* run_on: the call under test on the stack [base, base + size). Returns 0, or -1 when the context
 * could not be made (printed). */
static int run_on(uint8_t *base, size_t size)
{
    if (getcontext(&call_ctx) != 0) {
        perror("stack: getcontext");
        return -1;
    }
    call_ctx.uc_stack.ss_sp = base;
    call_ctx.uc_stack.ss_size = size;
    call_ctx.uc_link = &main_ctx;
    makecontext(&call_ctx, trampoline, 0);
    if (swapcontext(&main_ctx, &call_ctx) != 0) {
        perror("stack: swapcontext");
        return -1;
    }
    return 0;
}

/* The fault address a child's handler saw, in a shared page the parent reads after the child dies. */
static volatile uintptr_t *fault_seen;

/* on_segv: records where the fault was and leaves at once (the stack it ran on is the alternate one:
 * the call's own is spent). */
static void on_segv(int sig, siginfo_t *info, void *context)
{
    (void)sig;
    (void)context;
    *fault_seen = (uintptr_t)info->si_addr;
    _exit(FAULTED);
}

/* The reference: what the call left on the main stack. */
static uint8_t ref_out[8192];
static size_t ref_n;
static long ref_result;

/* outputs_equal: 1 when the call left what it left on the main stack. */
static int outputs_equal(void)
{
    return out_n == ref_n && result == ref_result && memcmp(out, ref_out, out_n) == 0;
}

/* depth_of: the stack depth of the call under test: run on a painted DEEP-octet stack, the distance
 * from its top to the lowest octet that changed. Returns 0 on a setup error (printed). */
static size_t depth_of(void)
{
    uint8_t *stack = mmap(NULL, DEEP, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (stack == MAP_FAILED) {
        perror("stack: mmap");
        return 0;
    }
    memset(stack, PAINT, DEEP);
    size_t depth = 0;
    if (run_on(stack, DEEP) == 0) {
        size_t low = 0;
        while (low < DEEP && stack[low] == PAINT)
            low++;
        depth = DEEP - low;
    }
    munmap(stack, DEEP);
    return depth;
}

/* The shared region of a sized run: [sentinel][guard][stack of up to `room` octets]. */
typedef struct {
    uint8_t *base;
    size_t length;
    uint8_t *guard;
    uint8_t *stack;
} region;

/* region_make: the sentinel (filled with SENTINEL_FILL), the PROT_NONE guard above it and `room`
 * octets of stack above that, all MAP_SHARED so the parent sees what a child did. Returns 0, or -1
 * on a setup error (printed). */
static int region_make(region *r, size_t room)
{
    r->length = SENTINEL + PAGE + ((room + PAGE - 1) & ~(size_t)(PAGE - 1));
    r->base = mmap(NULL, r->length, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (r->base == MAP_FAILED) {
        perror("stack: mmap");
        return -1;
    }
    memset(r->base, SENTINEL_FILL, SENTINEL);
    r->guard = r->base + SENTINEL;
    r->stack = r->guard + PAGE;
    if (mprotect(r->guard, PAGE, PROT_NONE) != 0) {
        perror("stack: mprotect");
        return -1;
    }
    return 0;
}

/* sentinel_intact: 1 when every octet of the sentinel still holds SENTINEL_FILL. */
static int sentinel_intact(const region *r)
{
    for (size_t k = 0; k < SENTINEL; k++)
        if (r->base[k] != SENTINEL_FILL)
            return 0;
    return 1;
}

/* run_sized: the call under test in a forked child on a stack of `size` octets right above the
 * guard. Returns the child's exit status (FAULTED when it caught SIGSEGV, 0 when the call
 * returned; then *outputs_ok says whether it left the reference's outputs) and the fault address
 * in *fault, or -1 on a setup error (printed). check_outputs is 0 for the control. */
static int run_sized(region *r, size_t size, uintptr_t *fault, int *outputs_ok, int check_outputs)
{
    volatile uintptr_t *shared = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shared == MAP_FAILED) {
        perror("stack: mmap");
        return -1;
    }
    shared[0] = 0;
    shared[1] = 0;
    memset(r->base, SENTINEL_FILL, SENTINEL);
    fflush(stdout);                         /* (or a child's exit would print the parent's lines again) */
    fflush(stderr);
    pid_t child = fork();
    if (child < 0) {
        perror("stack: fork");
        return -1;
    }
    if (child == 0) {
        static uint8_t alternate[64 * 1024];
        stack_t alt = { .ss_sp = alternate, .ss_size = sizeof alternate, .ss_flags = 0 };
        struct sigaction action;
        memset(&action, 0, sizeof action);
        action.sa_sigaction = on_segv;
        action.sa_flags = SA_SIGINFO | SA_ONSTACK;
        sigemptyset(&action.sa_mask);
        fault_seen = &shared[0];
        if (sigaltstack(&alt, NULL) != 0 || sigaction(SIGSEGV, &action, NULL) != 0)
            _exit(2);
        if (run_on(r->stack, size) != 0)
            _exit(2);
        if (check_outputs)
            shared[1] = (uintptr_t)outputs_equal();
        exit(0);
    }
    int status = 0;
    if (waitpid(child, &status, 0) != child) {
        perror("stack: waitpid");
        return -1;
    }
    *fault = shared[0];
    *outputs_ok = (int)shared[1];
    munmap((void *)shared, PAGE);
    if (WIFEXITED(status))
        return WEXITSTATUS(status);
    fprintf(stderr, "stack: the child died by signal %d\n", WIFSIGNALED(status) ? WTERMSIG(status) : 0);
    return 1000;
}

/* check_call: the call under test measured, then on stacks too small (each must fault in its
 * guard, the sentinel untouched) and on one 1 KiB deeper than its depth (it must leave the
 * reference's outputs). Returns 0, 1 on a failure, 2 on a setup error (printed). */
static int check_call(const char *name, const char *tier, int *checks)
{
    current();                              /* the reference, on the main stack */
    memcpy(ref_out, out, out_n);
    ref_n = out_n;
    ref_result = result;
    size_t depth = depth_of();
    if (depth == 0)
        return 2;
    region r;
    if (region_make(&r, depth + 1024) != 0)
        return 2;
    int failed = 0;
    for (size_t short_by = 64; depth > short_by + 1024 && !failed; short_by += 1000) {
        size_t size = (depth - short_by) & ~(size_t)15;
        uintptr_t fault = 0;
        int outputs_ok = 0;
        int status = run_sized(&r, size, &fault, &outputs_ok, 1);
        if (status < 0) {
            failed = 2;
            break;
        }
        int in_guard = fault >= (uintptr_t)r.guard && fault < (uintptr_t)r.guard + PAGE;
        if (status != FAULTED || !in_guard || !sentinel_intact(&r)) {
            fprintf(stderr, "stack: %s at %s (depth %zu) on %zu octets: status %d, fault %s the guard, "
                    "sentinel %s\n", name, tier, depth, size, status, in_guard ? "in" : "outside",
                    sentinel_intact(&r) ? "intact" : "CHANGED (a stack clash)");
            failed = 1;
        }
        (*checks)++;
    }
    if (!failed) {
        uintptr_t fault = 0;
        int outputs_ok = 0;
        int status = run_sized(&r, (depth + 1024) & ~(size_t)15, &fault, &outputs_ok, 1);
        if (status < 0)
            failed = 2;
        else if (status != 0 || !outputs_ok || !sentinel_intact(&r)) {
            fprintf(stderr, "stack: %s at %s on its depth + 1 KiB: status %d, outputs %s\n", name, tier, status,
                    outputs_ok ? "equal" : "DIFFERENT");
            failed = 1;
        }
        (*checks)++;
    }
    printf("stack: %-24s at %-4s: %6zu octets deep, %s\n", name, tier, depth,
           failed ? "FAILED" : "every smaller stack faults in its guard, the sentinel intact; fits 1 KiB deeper");
    munmap(r.base, r.length);
    return failed;
}

/* prepare: every call's inputs, made once on the main stack at the current tier: ML-KEM keys and
 * ciphertexts, curve keys, peers' keys and signatures, the RSA key and its signatures. Returns 0,
 * or 1 when the library refuses its own (printed), 2 when the RSA key does not decode. */
static int prepare(void)
{
    for (size_t k = 0; k < sizeof seed; k++)
        seed[k] = (uint8_t)(0x3C ^ (29 * k));
    for (size_t k = 0; k < sizeof msg; k++)
        msg[k] = (uint8_t)(0xC3 ^ (31 * k));
    for (size_t k = 0; k < 48; k++)
        digest48[k] = (uint8_t)(0x96 ^ (37 * k));
    memcpy(digest32, digest48, 32);
    for (size_t k = 0; k < sizeof ed_message; k++)
        ed_message[k] = (uint8_t)(0x20 + (k % 64));
    for (int s = 0; s < 3; s++) {
        uint8_t key[32];
        mk_sets[s].keypair(mk_ek[s], mk_dk[s], seed);
        if (mk_sets[s].encaps(mk_ct[s], key, mk_ek[s], msg) != 0) {
            fprintf(stderr, "stack: ML-KEM refused its own key\n");
            return 1;
        }
    }
    for (size_t k = 0; k < 32; k++) {
        p256_key[k] = (uint8_t)(0x11 + k);
        ed_seed[k] = (uint8_t)(0x5D ^ (7 * k));
        x_scalar[k] = (uint8_t)(0xA9 ^ (13 * k));
    }
    for (size_t k = 0; k < 48; k++)
        p384_key[k] = (uint8_t)(0x22 + k);
    uint8_t other[48];
    for (size_t k = 0; k < 48; k++)
        other[k] = (uint8_t)(0x33 + k);
    if (httpasm_p256_public_key(p256_public, p256_key) != 0 || httpasm_p256_public_key(p256_peer, other) != 0
        || httpasm_p256_sign(p256_signature, p256_key, digest32, 32, NULL) != 0
        || httpasm_p384_public_key(p384_public, p384_key) != 0 || httpasm_p384_public_key(p384_peer, other) != 0
        || httpasm_p384_sign(p384_signature, p384_key, digest48, 48, NULL) != 0) {
        fprintf(stderr, "stack: a curve refused its own key\n");
        return 1;
    }
    uint8_t p521_other[66];
    for (size_t k = 0; k < 66; k++) {
        p521_key[k] = (uint8_t)(0x44 + k);
        p521_other[k] = (uint8_t)(0x55 + 3 * k);
    }
    p521_key[0] = 1;                    /* below 2^521, and below n */
    p521_other[0] = 0;
    for (size_t k = 0; k < 64; k++)
        digest64[k] = (uint8_t)(0x6F ^ (5 * k));
    if (httpasm_p521_public_key(p521_public, p521_key) != 0 || httpasm_p521_public_key(p521_peer, p521_other) != 0
        || httpasm_p521_sign(p521_signature, p521_key, digest64, 64, NULL) != 0) {
        fprintf(stderr, "stack: a curve refused its own key\n");
        return 1;
    }
    httpasm_ed25519_public_key(ed_public, ed_seed);
    httpasm_ed25519_private_key_init(&ed_key, ed_seed);
    httpasm_ed25519_sign(ed_signature, &ed_key, ed_message, sizeof ed_message);
    httpasm_x25519_public_key(x_point, seed);
    for (size_t k = 0; k < 56; k++)
        x448_scalar[k] = (uint8_t)(0x6D ^ (7 * k));
    uint8_t x448_other[56];
    for (size_t k = 0; k < 56; k++)
        x448_other[k] = (uint8_t)(0x91 + 3 * k);
    for (size_t k = 0; k < 57; k++)
        ed448_seed[k] = (uint8_t)(0x3C ^ (11 * k));
    httpasm_ed448_public_key(ed448_public, ed448_seed);
    httpasm_ed448_private_key_init(&ed448_key, ed448_seed);
    if (httpasm_ed448_sign(ed448_signature, &ed448_key, ed_message, sizeof ed_message, ed448_context, 3) != 0
        || httpasm_ed448_verify(ed448_public, ed_message, sizeof ed_message, ed448_context, 3, ed448_signature) != 0) {
        fprintf(stderr, "stack: Ed448 refused its own signature\n");
        return 1;
    }
    if (httpasm_x448_public_key(x448_point, x448_other) != 0) {
        fprintf(stderr, "stack: X448 refused its own key\n");
        return 1;
    }
    for (int i = 0; i < 7; i++) {
        rsa_lengths[i] = hex_octets(rsa_hex[i], rsa_octets[i]);
        if (rsa_lengths[i] == 0) {
            fprintf(stderr, "stack: the embedded RSA key does not decode\n");
            return 2;
        }
    }
    httpasm_rsa_private_numbers numbers = {
        rsa_octets[0], rsa_lengths[0], rsa_octets[1], rsa_lengths[1], rsa_octets[2], rsa_lengths[2],
        rsa_octets[3], rsa_lengths[3], rsa_octets[4], rsa_lengths[4], rsa_octets[5], rsa_lengths[5],
        rsa_octets[6], rsa_lengths[6],
    };
    for (size_t k = 0; k < sizeof rsa_salt; k++)
        rsa_salt[k] = (uint8_t)(0xE7 ^ (3 * k));
    if (httpasm_rsa_public_key_init(&rsa_public, rsa_octets[0], rsa_lengths[0], rsa_octets[1], rsa_lengths[1]) != 0
        || httpasm_rsa_private_key_init(&rsa_private, &numbers) != 0
        || httpasm_rsa_sign_pkcs1(&rsa_private, HTTPASM_HASH_SHA256, digest32, rsa_pkcs1, 256) != 0
        || httpasm_rsa_sign_pss(&rsa_private, HTTPASM_HASH_SHA256, digest32, rsa_salt, sizeof rsa_salt, rsa_pss, 256) != 0) {
        fprintf(stderr, "stack: RSA refused its own key\n");
        return 1;
    }
    /* the key files: RSAPrivateKey (version, n, e, d - q's octets stand in, p, q, dp, dq, qinv)
     * inside PKCS#8, its PEM; a P-256 ECPrivateKey inside PKCS#8 */
    {
        static uint8_t body[2400], rsakey[2400], number[260];
        static const int order[8] = { 0, 1, 3, 2, 3, 4, 5, 6 };
        static const uint8_t version0[] = { 0x02, 0x01, 0x00 };
        static const uint8_t rsa_algorithm[] = { 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00 };
        size_t at = 0;
        memcpy(body, version0, 3), at = 3;
        for (int i = 0; i < 8; i++) {
            const uint8_t *v = rsa_octets[order[i]];
            size_t m = rsa_lengths[order[i]], off = (v[0] & 0x80) ? 1 : 0;
            number[0] = 0;
            memcpy(number + off, v, m);
            at += put_tlv(body + at, 0x02, number, m + off);
        }
        size_t rl = put_tlv(rsakey, 0x30, body, at);
        at = 0;
        memcpy(body, version0, 3), at = 3;
        memcpy(body + at, rsa_algorithm, sizeof rsa_algorithm), at += sizeof rsa_algorithm;
        at += put_tlv(body + at, 0x04, rsakey, rl);
        key_rsa_der_n = put_tlv(key_rsa_der, 0x30, body, at);
        static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        size_t o = (size_t)sprintf(key_rsa_pem, "-----BEGIN PRIVATE KEY-----\n"), line = 0;
        for (size_t i = 0; i < key_rsa_der_n; i += 3) {
            const uint8_t *d = key_rsa_der;
            size_t n = key_rsa_der_n;
            uint32_t v = (uint32_t)d[i] << 16 | (i + 1 < n ? (uint32_t)d[i + 1] << 8 : 0) | (i + 2 < n ? d[i + 2] : 0);
            char q[4] = { alphabet[v >> 18], alphabet[(v >> 12) & 63], i + 1 < n ? alphabet[(v >> 6) & 63] : '=', i + 2 < n ? alphabet[v & 63] : '=' };
            for (int k = 0; k < 4; k++) {
                key_rsa_pem[o++] = q[k];
                if (++line == 64)
                    key_rsa_pem[o++] = '\n', line = 0;
            }
        }
        if (line)
            key_rsa_pem[o++] = '\n';
        o += (size_t)sprintf(key_rsa_pem + o, "-----END PRIVATE KEY-----\n");
        key_rsa_pem_n = o;
        static const uint8_t ec_algorithm[] = { 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
                                                0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
        uint8_t ec[64], d[32], inner[80];
        for (size_t k = 0; k < 32; k++)
            d[k] = (uint8_t)(0x21 + 7 * k);
        static const uint8_t one[] = { 0x02, 0x01, 0x01 };
        memcpy(ec, one, 3);
        size_t el = 3 + put_tlv(ec + 3, 0x04, d, 32);
        size_t il = put_tlv(inner, 0x30, ec, el);
        at = 0;
        memcpy(body, version0, 3), at = 3;
        memcpy(body + at, ec_algorithm, sizeof ec_algorithm), at += sizeof ec_algorithm;
        at += put_tlv(body + at, 0x04, inner, il);
        key_p256_der_n = put_tlv(key_p256_der, 0x30, body, at);
        httpasm_private_key check;
        if (httpasm_private_key_load(&check, key_rsa_der, key_rsa_der_n) != HTTPASM_KEY_RSA
            || httpasm_private_key_load(&check, (const uint8_t *)key_rsa_pem, key_rsa_pem_n) != HTTPASM_KEY_RSA
            || httpasm_private_key_load(&check, key_p256_der, key_p256_der_n) != HTTPASM_KEY_P256) {
            fprintf(stderr, "stack: the key loader refused the key files\n");
            return 1;
        }
    }
    uint8_t ff_other[64];
    for (size_t k = 0; k < sizeof ff_x; k++) {
        ff_x[k] = (uint8_t)(0x4B ^ (11 * k));
        ff_other[k] = (uint8_t)(0xB4 ^ (5 * k));
    }
    if (httpasm_ffdhe_public_key(HTTPASM_FFDHE2048, ff_peer2048, ff_other, sizeof ff_other) != 0
        || httpasm_ffdhe_public_key(HTTPASM_FFDHE8192, ff_peer8192, ff_other, sizeof ff_other) != 0) {
        fprintf(stderr, "stack: FFDHE refused its own exponent\n");
        return 1;
    }
    if (prepare_tls() != 0 || prepare_tls_client() != 0 || prepare_tls_names() != 0   /* (after prepare_tls: they use
                                                                                          the key it loads) */
        || prepare_dc() != 0 || prepare_hpke() != 0 || prepare_ech() != 0 || prepare_cc() != 0 || prepare_path() != 0
        || prepare_chain() != 0 || prepare_revocation() != 0 || prepare_ocsp() != 0 || prepare_online() != 0
        || prepare_tls_online() != 0                    /* (after prepare_online: its responder and PKI) */
        || prepare_ct() != 0 || prepare_tls_ct() != 0 || prepare_tls12() != 0
        || prepare_tls12_handshake() != 0
        || prepare_tls_quic() != 0                      /* (M4 step 3: after prepare_tls and prepare_tls_client) */
        || prepare_quic() != 0)                         /* (M4 step 4a-2: over prepare_tls_quic's configurations) */
        return 1;
    return prepare_tls_resume();
}

/* ---- what a call leaves on its stack ----
 * asn1/pem.asm's v2 stages a block's six-bit values in its frame (PF_STAGE: up to 31 of them,
 * each sixteen turned into twelve octets) and wipes the stage before it returns, on every way
 * out: a private key's base64 text is the key. Run on a painted stack, httpasm_pem_read of the
 * RSA key's PEM must leave no eight consecutive values of the key's text anywhere in the stack it
 * used, at v1 (whose values stay in registers) and at the best tier. A control that copies 32
 * of the values into a frame of its own and returns must be seen, or a clean run proves nothing. */
static uint8_t residue_values[4096];        /* the six-bit values of key_rsa_pem's base64 characters, in order */
static size_t residue_count;
static uint8_t residue_der[2048];

/* run_pem_read_key: the call under test - httpasm_pem_read of the RSA key's PEM text into a static
 * buffer (the octets the caller wipes are not the stack's business). */
static void run_pem_read_key(void)
{
    httpasm_pem block;
    result = httpasm_pem_read(&block, (const uint8_t *)key_rsa_pem, key_rsa_pem_n, residue_der, sizeof residue_der);
    out_n = 0;
}

/* residue_control: what a reader that kept its stage would leave - 32 of the key's values copied
 * into a frame of its own (volatile, so the copy is made), then a return. */
static void residue_control(void)
{
    volatile uint8_t staged[32];
    for (size_t i = 0; i < sizeof staged; i++)
        staged[i] = residue_values[100 + i];
    result = staged[0];
    out_n = 0;
}

/* residue_values_of: residue_values from key_rsa_pem: its base64 characters' values between the
 * BEGIN line and the END line (line breaks and pads left out). Returns their count. */
static size_t residue_values_of(void)
{
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const char *p = memchr(key_rsa_pem, '\n', key_rsa_pem_n), *end = key_rsa_pem + key_rsa_pem_n;
    size_t count = 0;
    for (p = p != NULL ? p + 1 : end; p < end && *p != '-' && count < sizeof residue_values; p++) {
        const char *v = *p != 0 ? strchr(alphabet, *p) : NULL;
        if (v != NULL)
            residue_values[count++] = (uint8_t)(v - alphabet);
    }
    return count;
}

/* residue_found: runs the current call on a painted DEEP-octet stack and looks through the octets
 * from the lowest it changed to the top for eight consecutive values of residue_values (any
 * eight in a row: 2^-48 a place by chance, and frames hold addresses and small integers, not
 * runs of six-bit values). *at: the offset below the top where they were. Returns 1 when found,
 * 0 when not, -1 on a setup error (printed). */
static int residue_found(size_t *at)
{
    uint8_t *stack = mmap(NULL, DEEP, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (stack == MAP_FAILED) {
        perror("stack: mmap");
        return -1;
    }
    memset(stack, PAINT, DEEP);
    int found = -1;
    if (run_on(stack, DEEP) == 0) {
        size_t low = 0;
        while (low < DEEP && stack[low] == PAINT)
            low++;
        found = 0;
        for (size_t i = low; i + 8 <= DEEP && !found; i++) {
            if (stack[i] >= 64)
                continue;                   /* (no value starts there) */
            for (size_t k = 0; k + 8 <= residue_count; k++) {
                if (memcmp(stack + i, residue_values + k, 8) == 0) {
                    found = 1;
                    *at = DEEP - i;
                    break;
                }
            }
        }
    }
    munmap(stack, DEEP);
    return found;
}

/* residue_check: the control, then httpasm_pem_read at each tier (see above). Returns 0 when the
 * control was seen and no tier left a value; 1 otherwise (printed); 2 on a setup error. */
static int residue_check(const uint64_t *caps, const char *const *names, int count)
{
    residue_count = residue_values_of();
    if (residue_count < 200) {
        fprintf(stderr, "stack: the RSA key's PEM text holds %zu base64 characters\n", residue_count);
        return 2;
    }
    size_t at = 0;
    current = residue_control;
    int found = residue_found(&at);
    if (found < 0)
        return 2;
    if (!found) {
        fprintf(stderr, "stack: the residue control's 32 values were not seen: the check sees nothing\n");
        return 1;
    }
    printf("stack: the residue control (32 of the key's values left in a frame) was seen %zu octets below the top\n", at);
    for (int t = 0; t < count; t++) {
        httpasm_cpu_limit(caps[t]);
        current = run_pem_read_key;
        found = residue_found(&at);
        if (found < 0)
            return 2;
        if (result != 0 || found) {
            fprintf(stderr, "stack: httpasm_pem_read of the RSA key at %s: %ld, %s\n", names[t], result,
                    found ? "the key's values left on its stack" : "the key did not read");
            if (found)
                fprintf(stderr, "stack: (eight of them in a row %zu octets below the top)\n", at);
            return 1;
        }
        printf("stack: httpasm_pem_read of an RSA key's PEM at %-4s: none of its %zu values left on the stack\n", names[t],
               residue_count);
    }
    httpasm_cpu_limit(HTTPASM_CPU_ALL);
    return 0;
}

/* (M3 step 9a) What TLS 1.2's key schedule leaves: httpasm_tls12_record_keys makes the key block - both directions'
 * write keys and IVs - in its frame and wipes it before it returns. Run on a painted stack at v1 and the best tier, it
 * must leave no eight consecutive octets of the key block (t12_block: the PRF's own output for the same inputs) anywhere
 * in the stack it used - 2^-64 a place by chance. A control that copies 32 of them into a frame of its own must be
 * seen, or a clean run proves nothing. */
static void block_control(void)
{
    volatile uint8_t staged[32];
    for (size_t i = 0; i < sizeof staged; i++)
        staged[i] = t12_block[20 + i];
    result = staged[0];
    out_n = 0;
}

/* block_found: runs the current call on a painted DEEP-octet stack and looks through the octets from the lowest it
 * changed to the top for eight consecutive octets of t12_block. *at: the offset below the top where they were.
 * Returns 1 when found, 0 when not, -1 on a setup error (printed). */
static int block_found(size_t *at)
{
    uint8_t *stack = mmap(NULL, DEEP, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (stack == MAP_FAILED) {
        perror("stack: mmap");
        return -1;
    }
    memset(stack, PAINT, DEEP);
    int found = -1;
    if (run_on(stack, DEEP) == 0) {
        size_t low = 0;
        while (low < DEEP && stack[low] == PAINT)
            low++;
        found = 0;
        for (size_t i = low; i + 8 <= DEEP && !found; i++) {
            for (size_t k = 0; k + 8 <= sizeof t12_block; k++) {
                if (memcmp(stack + i, t12_block + k, 8) == 0) {
                    found = 1;
                    *at = DEEP - i;
                    break;
                }
            }
        }
    }
    munmap(stack, DEEP);
    return found;
}

/* block_check: the control, then httpasm_tls12_record_keys at each tier (see above). Returns 0 when the control was
 * seen and no tier left eight octets of the key block; 1 otherwise (printed); 2 on a setup error. */
static int block_check(const uint64_t *caps, const char *const *names, int count)
{
    size_t at = 0;
    current = block_control;
    int found = block_found(&at);
    if (found < 0)
        return 2;
    if (!found) {
        fprintf(stderr, "stack: the key block control's 32 octets were not seen: the check sees nothing\n");
        return 1;
    }
    printf("stack: the key block control (32 of its octets left in a frame) was seen %zu octets below the top\n", at);
    for (int t = 0; t < count; t++) {
        httpasm_cpu_limit(caps[t]);
        current = run_tls12_record_keys;
        found = block_found(&at);
        if (found < 0)
            return 2;
        if (result != 0 || found) {
            fprintf(stderr, "stack: httpasm_tls12_record_keys at %s: %ld, %s\n", names[t], result,
                    found ? "the key block left on its stack" : "the keys were refused");
            if (found)
                fprintf(stderr, "stack: (eight of its octets in a row %zu octets below the top)\n", at);
            return 1;
        }
        printf("stack: httpasm_tls12_record_keys at %-4s: none of the key block's %zu octets left on the stack\n", names[t],
               sizeof t12_block);
    }
    httpasm_cpu_limit(HTTPASM_CPU_ALL);
    return 0;
}

/* ---- the stack of a worker's own thread ---- */

#define WORKER_STACK ((size_t)1536 * 1024)      /* server.asm's */

static size_t worker_stack;                     /* what the handler found: read once the server is gone */

/* worker_handler: goes a megabyte down the stack that the worker runs it on, a page at a time - on musl's default the first
 * steps would be a fault -, and notes how large it is. */
static void worker_handler(void *context, httpasm_exchange *exchange)
{
    (void)context;
    volatile uint8_t deep[1 << 20];
    for (size_t at = sizeof deep; at > 4096; at -= 4096)
        deep[at - 1] = 1;
    pthread_attr_t attr;
    void *low = NULL;
    if (pthread_getattr_np(pthread_self(), &attr) == 0) {
        pthread_attr_getstack(&attr, &low, &worker_stack);
        pthread_attr_destroy(&attr);
    }
    httpasm_exchange_respond(exchange, deep[4095 + 4096] == 1 ? 200 : 500, NULL, 0, NULL, 0);
}

/* worker_stack_of: the stack that a server's worker has when a thread's default is `size` octets. Returns 0 with it in worker_stack, 2 when
 * the default was not taken, or the server did not start or did not answer 200 (printed). */
static int worker_stack_of(size_t size)
{
    pthread_attr_t attr;
    if (pthread_attr_init(&attr) != 0 || pthread_attr_setstacksize(&attr, size) != 0 || pthread_setattr_default_np(&attr) != 0) {
        fprintf(stderr, "stack: a default of %zu octets for threads was refused\n", size);
        return 2;
    }
    pthread_attr_destroy(&attr);
    worker_stack = 0;
    httpasm_server_options options = { .handler = worker_handler, .workers = 1, .address4 = htonl(INADDR_LOOPBACK), .flags = HTTPASM_SERVER_IPV4 };
    int error = 0;
    httpasm_server *server = httpasm_server_create(&options, &error);
    if (server == NULL || (error = httpasm_server_start(server)) != 0) {
        fprintf(stderr, "stack: the server did not start (%d)\n", error);
        return 2;
    }
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(httpasm_server_port(server)), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    static const char ask[] = "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    char answer[64] = "";
    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int asked = s >= 0 && connect(s, (struct sockaddr *)&to, sizeof to) == 0 && write(s, ask, sizeof ask - 1) == (ssize_t)(sizeof ask - 1)
                && read(s, answer, sizeof answer - 1) > 12 && strncmp(answer, "HTTP/1.1 200", 12) == 0;
    if (s >= 0)
        close(s);
    httpasm_server_stop(server);
    httpasm_server_destroy(server);
    if (!asked) {
        fprintf(stderr, "stack: the server answered '%s'\n", answer);
        return 2;
    }
    return 0;
}

/* worker_check: a worker's stack with threads' default at musl's 128 KiB, and at 16 MiB. (What pthread_getattr_np tells may be a guard page
 * or two less than what was asked for, by the C library's version: 64 KiB are allowed.) Returns 0 when both are as they should be, 1 otherwise
 * (printed), 2 on a setup error. */
static int worker_check(void)
{
    static const struct {
        size_t common, least;
    } cases[2] = { { 128 * 1024, WORKER_STACK }, { 16 * 1024 * 1024, 16 * 1024 * 1024 } };
    for (size_t c = 0; c < 2; c++) {
        int failed = worker_stack_of(cases[c].common);
        if (failed)
            return failed;
        if (worker_stack + 65536 < cases[c].least || worker_stack > cases[c].least + (1 << 20)) {
            fprintf(stderr, "stack: with a default of %zu octets a worker's stack has %zu, not %zu\n", cases[c].common, worker_stack, cases[c].least);
            return 1;
        }
        printf("stack: where a thread's stack is %zu KiB by default, a worker's has %zu KiB\n", cases[c].common >> 10, worker_stack >> 10);
    }
    return 0;
}

int main(void)
{
    static const struct {
        const char *name;
        uint64_t cap;
    } tiers[2] = { { "v1", HTTPASM_CPU_CAP_V1 }, { "best", HTTPASM_CPU_ALL } };
    int checks = 0;

    /* The control: an unprobed frame must be seen stepping over the guard. */
    {
        current = control_frame;
        region r;
        if (region_make(&r, 4096) != 0)
            return 2;
        uintptr_t fault = 0;
        int outputs_ok = 0;
        int status = run_sized(&r, 2048, &fault, &outputs_ok, 0);
        if (status < 0)
            return 2;
        if (status != 0 || sentinel_intact(&r)) {
            fprintf(stderr, "stack: the control did not step over the guard (status %d, fault at guard %+td): the "
                    "check cannot see a clash\n", status, (ptrdiff_t)(fault - (uintptr_t)r.guard));
            return 1;
        }
        printf("stack: the control (an unprobed 20,000-octet frame on 2 KiB) stepped over the guard into the "
               "sentinel, unfaulted: a clash is visible\n");
        munmap(r.base, r.length);
    }

    for (int t = 0; t < 2; t++) {
        httpasm_cpu_limit(tiers[t].cap);
        int prepared = prepare();
        if (prepared != 0)
            return prepared;
        for (size_t c = 0; c < sizeof calls / sizeof calls[0]; c++) {
            current = calls[c].run;
            int failed = check_call(calls[c].name, tiers[t].name, &checks);
            if (failed)
                return failed;
        }
    }
    httpasm_cpu_limit(HTTPASM_CPU_ALL);
    printf("stack: %d sized runs, every one as required\n", checks);

    /* What the PEM reader leaves (prepare made key_rsa_pem; the tiers' caps and names in order), then (9a) what TLS
       1.2's key schedule leaves (prepare made t12_block). */
    const uint64_t residue_caps[2] = { tiers[0].cap, tiers[1].cap };
    const char *const residue_names[2] = { tiers[0].name, tiers[1].name };
    int residue = residue_check(residue_caps, residue_names, 2);
    if (residue == 0)
        residue = block_check(residue_caps, residue_names, 2);
    return residue != 0 ? residue : worker_check();
}
