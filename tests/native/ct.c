/*
 * ct.c - constant time, checked by valgrind's memcheck: every function of the C ABI that takes a
 * secret runs with the secret marked "undefined" (memcheck's client request MAKE_MEM_UNDEFINED),
 * at every CPU tier valgrind's own CPU offers. memcheck tracks undefinedness bit for bit through
 * every instruction it runs and reports each branch, memory address or system call argument that
 * depends on it - exactly what constant time forbids (cmov, masks, adc of masks and table scans
 * by mask are data flow, which it lets pass). The
 * library is the ConstantTime build (Directory.Build.props): its HA_DECLASSIFY sites mark public
 * the few values derived from a secret that the code branches on by design (a key refused as out
 * of range, RFC 6979's redrawn nonce, an AEAD tag's verdict, X25519's and X448's all-zero
 * output), each with its reason at the site; anything else memcheck reports is a finding.
 *
 * What runs (outputs are marked defined again after each call, so the program's own use of them
 * is not reported): SHA-256, SHA-384, SHA-512, SHA3-256 and SHAKE128/256 over secret data of
 * lengths around their blocks; HMAC-SHA256/384/512 and HKDF under secret keys; AES-128 and
 * AES-256 (key schedule and a block); AES-GCM and ChaCha20-Poly1305 seal and open (a good tag and
 * a forged one); X25519 and X448 (a secret scalar, a low-order point among the public ones);
 * P-256, P-384 and P-521 public keys, shared secrets and hedged signatures (secret keys, nonces'
 * entropy; n - 18 among P-521's keys); Ed25519 and Ed448 public keys, prepared keys and
 * signatures; ML-KEM-512/768/1024 key pairs, encapsulations and decapsulations (a valid and a
 * tampered ciphertext: implicit rejection must not branch); FFDHE's public key and shared secret
 * (ffdhe2048); RSA's prepared keys and PKCS#1 v1.5 and PSS signatures at 1024 bits (the generic
 * arithmetic) and 2048 (v3's own k = 16 square and product); the ASN.1 reader, PEM and the
 * private keys' loader over secret key files (encodings(), keys()); PKCS #12's password, its
 * KDF and PBKDF1 on secret inputs, and its two loaders over the real .p12, .pfx and encrypted key
 * files of every writer with the password secret (pkcs12(), M3 step 5); HTTP's Basic and Digest with
 * the user name and the password secret (credentials(), M5's client, C5); TLS 1.3's key schedule
 * (every derivation from a secret IKM) and record layer (keys from a secret traffic secret,
 * secret contents sealed and opened, a forged record refused) for its three suites; and the
 * server engine (engine()): 13 whole handshakes against a client of this file's own, the
 * server's key loaded from a secret PEM text and every octet its random source draws secret -
 * every group's key exchange (ffdhe2048 standing for the five FFDHE groups, whose code is one),
 * each kind of server key, each suite, a HelloRetryRequest,
 * client authentication in the handshake and after it, KeyUpdates, application data and
 * close_notify both ways, a forged Finished and a forged record (see "the engine" below for
 * what the engine publishes by design, and where); and the client engine (engine() too): 14
 * whole handshakes against the server engine, the client's key loaded from a secret PEM text and
 * every octet its random source draws secret, the server holding nothing secret - the library's
 * own two-share offer, every group, each kind of server key verified and of client key signing,
 * each suite, a HelloRetryRequest, client authentication declined, post-handshake requests
 * answered and declined, KeyUpdates, application data and close_notify both ways, a forged
 * record, a named hello with both sides' protocols and key logs (4f); resumption with 0-RTT
 * (ct_resumption: 4e's tickets, binders and early data, and a named resumption, 4f); and
 * delegated credentials (ct_delegated, 4f3: the maker with the leaf's key secret, both engines
 * with the server's credential, its key secret); and HPKE (hpke(), 4f4: every KEM in base and
 * auth_psk mode, the AEADs in turn, DeriveKeyPair's ikm, both private keys, the PSK and the
 * plaintext secret - what HPKE publishes by design is crypto/hpke.asm's HP_VERDICT: a NIST
 * candidate refused, a key or DH refused - and the AEAD's tag verdict); and Encrypted Client
 * Hello (ct_ech, 4f5: ECH keys from a secret ikm, X25519's and P-256's, the config maker over the
 * secret key, both engines' handshakes - accepted, the server opening the outer hello with its
 * secret key and the client sealing it from secret draws; rejected, ending in ech_required; and
 * GREASE; accepted and rejected again through a HelloRetryRequest, the retry's confirmation and a
 * rejecting server's 8 drawn octets - what ECH publishes by design being the decrypted
 * EncodedClientHelloInner, the server's to read, the client's confirmation verdict, and the
 * rejecting retry's octets, which go out in it); and certificate compression (4g, RFC 8879: a
 * client handshake whose two configurations compress in every algorithm - each init running the
 * encoders under a configuration with a secret key, each Certificate sent compressed and the
 * other side decoding it, then post-handshake requests carrying compress_certificate - nothing in
 * it secret: the certificates are public, the peer's messages declassified as they arrive); and
 * TLS 1.2 (ct_tls12, M3 step 9c: both engines against each other, the server TLS 1.2 alone, five
 * scenarios each run twice - the client's secrets marked, then the server's - over every ECDHE
 * group, each suite, RSA, RSASSA-PSS, ECDSA and EdDSA server keys, client authentication with
 * P-256, P-384 and RSA keys and declined, application data and close_notify both ways); and
 * QUIC's packet protection (quic(), M4 step 2: keys and their next generation from a secret
 * traffic secret, header protection masks, packets sealed with secret payloads, unprotected and
 * opened, a forged one refused - since M4 step 10e through the length-oblivious pair the receive
 * path takes too, nothing declassified from the unmasking to the tag's verdict (RFC9001-9.5-1) -
 * stateless reset tokens and address tokens under secret keys; M4 step
 * 4c's worker steering: a stateless Retry's new ID drawn under the secret multiplier's inverse, and
 * (6a) the classic BPF steering program made from the secret multiplier itself; M4 step
 * 4d's key update chained as a connection chains it - generation 2 made from the next secret the
 * first update wrote, a packet sealed and opened under it - the connection's own key update code
 * (quic/quic_rekey.asm) touching its secrets only to copy them and to hand them to this update);
 * and TLS 1.3's QUIC mode (ct_quic_tls, M4 step 3: both engines through httpasm_tls13_quic_*, every
 * draw and the server's key secret - a full handshake with its tickets, a 0-RTT resumption
 * accepted, a HelloRetryRequest, a level discarded, a forged Finished - each level's secrets
 * handed over by httpasm_tls13_quic_secret and compared only once published); and a proxy's credentials
 * (proxies(), M5's client, C5: Proxy-Authorization's value, SOCKS' user name, password and user id - SOCKS' messages
 * by hand, an upstream made with each kind's, on_tunnel's answers, and whole dials and requests through a proxy of this
 * process's own, proxy_peer.h, in the clear and over TLS. Public by design: whether a value may be a field's value, whether a user id
 * holds a NUL - each one verdict over every octet -, and what leaves in the clear for a proxy that is spoken to so).
 *
 * Outside valgrind the client requests do nothing and the run proves nothing: the program then
 * says so and exits 2. Usage: valgrind --error-exitcode=1 ct (tests/ct/run.sh).
 * Exit status: 0 when every call ran (memcheck's verdict is valgrind's exit status); 1 when a
 * call failed outright; 2 when not under valgrind or on a setup error.
 * Build: tests/ct/run.sh (cc against the ConstantTime libhttpasm.so, which it builds first).
 */
#define _GNU_SOURCE                             /* dladdr and Dl_info (dlfcn.h) */
#include <dlfcn.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "httpasm.h"
#include "delegation.h"                  /* (4f3: the delegated credential's fixtures) */
#include "proxy_peer.h"                  /* (C5) the proxy that proxies()' dials go through */

/* ---- valgrind's client requests, without valgrind.h ------------------------------------------
 * valgrind.h's amd64 sequence: rax = the request's six qwords (the code and five arguments), rdx
 * = the default answer, then rotations of rdi by 3, 13, 61 and 51 (128 bits: no change) and
 * xchg rbx, rbx, which valgrind recognises; on hardware it is a no-op and rdx keeps the default.
 * Codes: RUNNING_ON_VALGRIND 0x1001 (valgrind.h); memcheck's MAKE_MEM_UNDEFINED and
 * MAKE_MEM_DEFINED are VG_USERREQ_TOOL_BASE('M', 'C') + 1 and + 2 (memcheck.h). */
static unsigned long vg_request(unsigned long request, unsigned long a1, unsigned long a2)
{
    volatile unsigned long args[6] = { request, a1, a2, 0, 0, 0 };
    unsigned long result = 0;
    __asm__ volatile("rolq $3, %%rdi ; rolq $13, %%rdi\n\t"
                     "rolq $61, %%rdi ; rolq $51, %%rdi\n\t"
                     "xchgq %%rbx, %%rbx"
                     : "=d"(result)
                     : "a"(&args[0]), "0"(result)
                     : "cc", "memory");
    return result;
}

/* secret: memcheck treats the octets as undefined from here on. */
static void secret(const void *p, size_t n)
{
    vg_request(0x4D430001, (unsigned long)p, n);
}

/* public: memcheck treats the octets as defined again (an output the program may now read). */
static void public(const void *p, size_t n)
{
    vg_request(0x4D430002, (unsigned long)p, n);
}

/* ---- inputs ---------------------------------------------------------------------------------- */

/* fill: a deterministic pattern (inputs need values, not randomness: memcheck follows
 * definedness, whatever the octets are). */
static void fill(uint8_t *p, size_t n, unsigned seed)
{
    uint32_t x = 0x9E3779B9u * (seed + 1);
    for (size_t i = 0; i < n; i++) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        p[i] = (uint8_t)x;
    }
}

static int failures;

/* expect: a call that must succeed (or fail) did not: counted and printed. */
static void expect(int condition, const char *what, const char *tier)
{
    if (!condition) {
        fprintf(stderr, "ct: %s at %s did not answer as expected\n", what, tier);
        failures++;
    }
}

/* ---- the primitives -------------------------------------------------------------------------- */

static const size_t lengths[] = { 0, 1, 55, 56, 64, 111, 112, 128, 135, 136, 168, 200, 1000 };
#define LENGTHS (sizeof lengths / sizeof lengths[0])

/* hashes: each hash over secret data of every length above (lengths are public). */
static void hashes(void)
{
    static uint8_t data[1000];
    uint8_t out[64];
    for (size_t i = 0; i < LENGTHS; i++) {
        size_t n = lengths[i];
        fill(data, n, (unsigned)i);
        secret(data, n);
        httpasm_sha256(data, n, out);
        httpasm_sha1(data, n, out);         /* M3 step 2: PBKDF2's passwords pass through it */
        httpasm_sha224(data, n, out);       /* and through the truncated SHA-2s (PBKDF2's PRFs) */
        httpasm_sha512_224(data, n, out);
        httpasm_sha512_256(data, n, out);
        httpasm_md5(data, n, out);          /* C5: HTTP Digest's passwords pass through it */
        httpasm_sha384(data, n, out);
        httpasm_sha512(data, n, out);
        httpasm_sha3_256(data, n, out);
        httpasm_shake128(data, n, out, 64);
        httpasm_shake256(data, n, out, 64);
        public(out, sizeof out);
    }
}

/* macs: HMAC under secret keys of 0 to 200 octets (both sides of the blocks) over secret data,
 * HKDF from secret keying material and a secret PRK, PBKDF2 from secret passwords, and TLS 1.2's
 * PRF from secret secrets, labels and seeds. */
static void macs(void)
{
    static uint8_t key[200], data[300], okm[200];
    uint8_t mac[64], prk[64], salt[32] = { 1, 2, 3 };
    static const size_t key_lengths[] = { 0, 32, 64, 65, 128, 129, 200 };
    for (size_t i = 0; i < sizeof key_lengths / sizeof key_lengths[0]; i++) {
        size_t k = key_lengths[i];
        fill(key, k, (unsigned)(10 + i));
        fill(data, sizeof data, (unsigned)(20 + i));
        secret(key, k);
        secret(data, sizeof data);
        httpasm_hmac_sha256(key, k, data, sizeof data, mac);
        httpasm_hmac_sha384(key, k, data, sizeof data, mac);
        httpasm_hmac_sha512(key, k, data, sizeof data, mac);
        httpasm_hkdf_sha256_extract(salt, sizeof salt, key, k, prk);
        expect(httpasm_hkdf_sha256_expand(prk, 32, data, 20, okm, 100) == 0, "hkdf_sha256_expand", "-");
        httpasm_hkdf_sha384_extract(salt, sizeof salt, key, k, prk);
        expect(httpasm_hkdf_sha384_expand(prk, 48, data, 20, okm, 100) == 0, "hkdf_sha384_expand", "-");
        httpasm_hkdf_sha512_extract(salt, sizeof salt, key, k, prk);
        expect(httpasm_hkdf_sha512_expand(prk, 64, data, 20, okm, 200) == 0, "hkdf_sha512_expand", "-");
        httpasm_hmac_sha1(key, k, data, sizeof data, mac);      /* M3 step 2: PKCS #12's MAC */
        httpasm_hmac_sha224(key, k, data, sizeof data, mac);    /* and PBKDF2's other PRFs */
        httpasm_hmac_sha512_224(key, k, data, sizeof data, mac);
        httpasm_hmac_sha512_256(key, k, data, sizeof data, mac);
        for (int prf = 1; prf <= 7; prf++)                      /* PBKDF2 under each PRF: the key */
            expect(httpasm_pbkdf2(prf, key, k, data, 16, 3, okm, 70) == 0, "pbkdf2", "-");   /* a password */
        httpasm_hkdf_sha1_extract(salt, sizeof salt, key, k, prk);
        expect(httpasm_hkdf_sha1_expand(prk, 20, data, 20, okm, 100) == 0, "hkdf_sha1_expand", "-");
        /* TLS 1.2's PRF (M3 step 2): a secret pre-master secret and secret label and seed (the
         * randoms and session hash are public in TLS, but nothing here may depend on any of the
         * three), 13 to 200 output octets - a partial last block and several whole ones */
        httpasm_tls12_prf_sha256(key, k, data, 13, data + 13, 64, okm, 48);
        httpasm_tls12_prf_sha256(key, k, data, 13, data + 13, 64, okm, 200);
        httpasm_tls12_prf_sha384(key, k, data, 22, data + 22, 32, okm, 13);
        httpasm_tls12_prf_sha384(key, k, data, 22, data + 22, 32, okm, 200);
        public(mac, sizeof mac);
        public(prk, sizeof prk);
        public(okm, sizeof okm);
    }
}

/* ciphers: AES-128/256 schedules and blocks, AES-GCM and ChaCha20-Poly1305 seal and open (each
 * open with the real tag and a forged one: the verdict is public, the work before it is not). */
static void ciphers(const char *tier)
{
    static httpasm_aes_key aes;
    static httpasm_aes_gcm_key gcm;
    static uint8_t key[32], plain[300], sealed[300], opened[300];
    uint8_t nonce[12] = { 9, 8, 7 }, aad[20] = { 1 }, tag[16], block[16];
    for (size_t bits = 128; bits <= 256; bits += 128) {
        fill(key, sizeof key, (unsigned)bits);
        fill(plain, sizeof plain, (unsigned)bits + 1);
        secret(key, sizeof key);
        secret(plain, sizeof plain);
        expect(httpasm_aes_init(&aes, key, bits / 8) == 0, "aes_init", tier);
        httpasm_aes_encrypt_block(&aes, plain, block);
        public(block, sizeof block);
        expect(httpasm_aes_gcm_init(&gcm, key, bits / 8) == 0, "aes_gcm_init", tier);
        for (size_t n = 0; n <= 300; n += 75) {
            expect(httpasm_aes_gcm_seal(&gcm, nonce, aad, sizeof aad, plain, n, sealed, tag) == 0, "aes_gcm_seal", tier);
            public(sealed, n);                          /* the ciphertext and tag go on the wire */
            public(tag, sizeof tag);
            expect(httpasm_aes_gcm_open(&gcm, nonce, aad, sizeof aad, sealed, n, tag, opened) == 0, "aes_gcm_open", tier);
            tag[0] ^= 1;
            expect(httpasm_aes_gcm_open(&gcm, nonce, aad, sizeof aad, sealed, n, tag, opened) == -1, "aes_gcm_open (forged)", tier);
            public(opened, sizeof opened);
        }
        public(&aes, sizeof aes);
        public(&gcm, sizeof gcm);
    }
    /* M3 step 2: AES-192 and the decryption, CBC both ways (whole blocks: 0 to 288 octets, the
     * v1 decryption's eight-block passes and a partial last one), and PKCS #7's check of secret
     * padding - a valid one, and forged ones whose verdict alone is public. */
    static uint8_t iv[16], cbc[288], back[288];
    for (size_t bits = 128; bits <= 256; bits += 64) {
        fill(key, sizeof key, 400 + (unsigned)bits);
        fill(plain, sizeof plain, 401 + (unsigned)bits);
        fill(iv, sizeof iv, 402 + (unsigned)bits);
        secret(key, sizeof key);
        secret(plain, sizeof plain);
        expect(httpasm_aes_init(&aes, key, bits / 8) == 0, "aes_init (cbc)", tier);
        httpasm_aes_decrypt_block(&aes, plain, block);
        public(block, sizeof block);
        for (size_t n = 0; n <= 288; n += 144) {
            expect(httpasm_aes_cbc_encrypt(&aes, iv, plain, n, cbc) == 0, "aes_cbc_encrypt", tier);
            public(cbc, n);                             /* the ciphertext is stored or sent */
            expect(httpasm_aes_cbc_decrypt(&aes, iv, cbc, n, back) == 0, "aes_cbc_decrypt", tier);
            public(back, n);
        }
        public(&aes, sizeof aes);
    }
    for (int pad = 0; pad <= 17; pad++) {
        uint8_t padded[32];
        fill(padded, sizeof padded, 500 + (unsigned)pad);
        for (int k = 0; k < pad && k < 32; k++)
            padded[31 - k] = (uint8_t)pad;              /* valid for 1-16; 0 and 17 are not */
        secret(padded, sizeof padded);
        int64_t content = httpasm_pkcs7_unpad(padded, sizeof padded, 16);
        public(&content, sizeof content);               /* the verdict is the caller's to act on */
        expect((pad >= 1 && pad <= 16) ? content == 32 - pad : content == -1, "pkcs7_unpad", tier);
    }
    /* M3 step 2: RC2-CBC's decryption of secret ciphertext under secret keys - PKCS #12's RC2-40
     * and RC2-128, a 128-octet key at 1,024 bits (no forward expansion), a 1-octet key at 1 bit
     * - over 8 to 136 octets (a pass of eight blocks, a short one, both): the key expansion's
     * PITABLE lookups and the data's r-mash lookups must leave no secret in an address. */
    static uint8_t rc2_key[128], rc2_in[136], rc2_out[136];
    static const size_t rc2_sizes[][2] = { { 5, 40 }, { 16, 128 }, { 128, 1024 }, { 1, 1 } };
    for (size_t s = 0; s < sizeof rc2_sizes / sizeof rc2_sizes[0]; s++) {
        fill(rc2_key, sizeof rc2_key, 600 + (unsigned)s);
        fill(rc2_in, sizeof rc2_in, 610 + (unsigned)s);
        fill(iv, 8, 620 + (unsigned)s);
        secret(rc2_key, rc2_sizes[s][0]);
        secret(rc2_in, sizeof rc2_in);
        for (size_t n = 8; n <= 136; n += 64) {
            expect(httpasm_rc2_cbc_decrypt(rc2_key, rc2_sizes[s][0], rc2_sizes[s][1], iv, rc2_in, n, rc2_out) == 0, "rc2_cbc_decrypt", tier);
            public(rc2_out, n);
        }
    }
    /* M3 step 2: 3DES-CBC's decryption, bitsliced: a secret 24-octet key and secret ciphertext of
     * 8 and 1,032 octets (a pass's single lane, a whole pass of 128 blocks and a short one) - the
     * key's broadcast into planes and the S-box circuits must leave no secret in an address. */
    static uint8_t des_key[24], des_in[1032], des_out[1032];
    fill(des_key, sizeof des_key, 700);
    fill(des_in, sizeof des_in, 701);
    fill(iv, 8, 702);
    secret(des_key, sizeof des_key);
    secret(des_in, sizeof des_in);
    for (size_t n = 8; n <= sizeof des_in; n += 1024) {
        expect(httpasm_des_ede3_cbc_decrypt(des_key, iv, des_in, n, des_out) == 0, "des_ede3_cbc_decrypt", tier);
        public(des_out, n);
    }
    for (size_t n = 0; n <= 300; n += 60) {
        fill(key, sizeof key, 300 + (unsigned)n);
        fill(plain, sizeof plain, 301 + (unsigned)n);
        secret(key, sizeof key);
        secret(plain, sizeof plain);
        httpasm_chacha20(key, 1, nonce, plain, n, sealed);  /* the cipher and the MAC alone: the */
        httpasm_poly1305(key, plain, n, tag);               /* AEAD runs its own stitched code */
        public(sealed, n);
        public(tag, sizeof tag);
        expect(httpasm_chacha20_poly1305_seal(key, nonce, aad, sizeof aad, plain, n, sealed, tag) == 0, "chacha20_poly1305_seal", tier);
        public(sealed, n);
        public(tag, sizeof tag);
        expect(httpasm_chacha20_poly1305_open(key, nonce, aad, sizeof aad, sealed, n, tag, opened) == 0, "chacha20_poly1305_open", tier);
        tag[15] ^= 0x80;
        expect(httpasm_chacha20_poly1305_open(key, nonce, aad, sizeof aad, sealed, n, tag, opened) == -1, "chacha20_poly1305_open (forged)", tier);
        public(opened, sizeof opened);
    }
}

/* montgomery: X25519 and X448 with secret scalars, against a public point and a low-order one
 * (whose all-zero shared secret the functions refuse: a public verdict). */
static void montgomery(const char *tier)
{
    uint8_t scalar[56], point[56], out[56];
    fill(scalar, 32, 25519);
    secret(scalar, 32);
    httpasm_x25519_public_key(point, scalar);
    public(point, 32);
    expect(httpasm_x25519(out, scalar, point) == 0, "x25519", tier);
    public(out, 32);
    memset(point, 0, 32);                               /* u = 0: of low order, all-zero output */
    expect(httpasm_x25519(out, scalar, point) == -1, "x25519 (low order)", tier);
    public(out, 32);
    fill(scalar, 56, 448);
    secret(scalar, 56);
    expect(httpasm_x448_public_key(point, scalar) == 0, "x448_public_key", tier);
    public(point, 56);
    expect(httpasm_x448(out, scalar, point) == 0, "x448", tier);
    public(out, 56);
    memset(point, 0, 56);
    point[0] = 1;                                       /* u = 1: of low order */
    expect(httpasm_x448(out, scalar, point) == -1, "x448 (low order)", tier);
    public(out, 56);
}

/* weierstrass: P-256, P-384 and P-521: a public key, a shared secret with a public peer, a hedged
 * signature (key and entropy secret, the digest public), and a key out of range (refused: a
 * public verdict). P-521 also signs and agrees with d = n - 18 (crypto/p521.asm's doubling case). */
static void weierstrass(const char *tier)
{
    uint8_t key[66], other[66], entropy[66], digest[64], point[133], peer[133], shared[66], signature[132];
    fill(digest, sizeof digest, 77);
    /* P-256 */
    fill(key, 32, 256);
    fill(other, 32, 257);
    fill(entropy, 32, 258);
    expect(httpasm_p256_public_key(peer, other) == 0, "p256_public_key (peer)", tier);
    secret(key, 32);
    secret(entropy, 32);
    expect(httpasm_p256_public_key(point, key) == 0, "p256_public_key", tier);
    expect(httpasm_p256_ecdh(shared, key, peer) == 0, "p256_ecdh", tier);
    expect(httpasm_p256_sign(signature, key, digest, 32, entropy) == 0, "p256_sign", tier);
    public(point, 65);
    public(shared, 32);
    public(signature, 64);
    memset(key, 0xFF, 32);
    secret(key, 32);
    expect(httpasm_p256_public_key(point, key) == -1, "p256_public_key (out of range)", tier);
    public(point, 65);
    /* P-384 */
    fill(key, 48, 384);
    fill(other, 48, 385);
    fill(entropy, 48, 386);
    expect(httpasm_p384_public_key(peer, other) == 0, "p384_public_key (peer)", tier);
    secret(key, 48);
    secret(entropy, 48);
    expect(httpasm_p384_public_key(point, key) == 0, "p384_public_key", tier);
    expect(httpasm_p384_ecdh(shared, key, peer) == 0, "p384_ecdh", tier);
    expect(httpasm_p384_sign(signature, key, digest, 48, entropy) == 0, "p384_sign", tier);
    public(point, 97);
    public(shared, 48);
    public(signature, 96);
    /* P-521, and n - 18 */
    static const uint8_t n_minus_18[66] = {
        0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFA, 0x51, 0x86, 0x87, 0x83, 0xBF, 0x2F, 0x96, 0x6B, 0x7F, 0xCC, 0x01, 0x48, 0xF7, 0x09,
        0xA5, 0xD0, 0x3B, 0xB5, 0xC9, 0xB8, 0x89, 0x9C, 0x47, 0xAE, 0xBB, 0x6F, 0xB7, 0x1E, 0x91, 0x38,
        0x63, 0xF7,
    };
    fill(other, 66, 521);
    other[0] &= 1;
    expect(httpasm_p521_public_key(peer, other) == 0, "p521_public_key (peer)", tier);
    for (int round = 0; round < 2; round++) {
        if (round == 0) {
            fill(key, 66, 522);
            key[0] &= 1;
        } else {
            memcpy(key, n_minus_18, 66);
        }
        fill(entropy, 66, 523);
        secret(key, 66);
        secret(entropy, 66);
        expect(httpasm_p521_public_key(point, key) == 0, "p521_public_key", tier);
        expect(httpasm_p521_ecdh(shared, key, peer) == 0, "p521_ecdh", tier);
        expect(httpasm_p521_sign(signature, key, digest, 64, entropy) == 0, "p521_sign", tier);
        public(point, 133);
        public(shared, 66);
        public(signature, 132);
    }
}

/* edwards: Ed25519 and Ed448: public keys and prepared keys from secret seeds, signatures under
 * secret prepared keys (the messages public). */
static void edwards(const char *tier)
{
    static httpasm_ed25519_private_key k25519;
    static httpasm_ed448_private_key k448;
    uint8_t seed[57], public_key[57], signature[114], message[130];
    fill(message, sizeof message, 130);
    fill(seed, 32, 25519);
    secret(seed, 32);
    httpasm_ed25519_public_key(public_key, seed);
    httpasm_ed25519_private_key_init(&k25519, seed);
    httpasm_ed25519_sign(signature, &k25519, message, sizeof message);
    public(public_key, 32);
    public(signature, 64);
    public(&k25519, sizeof k25519);
    fill(seed, 57, 448);
    secret(seed, 57);
    httpasm_ed448_public_key(public_key, seed);
    httpasm_ed448_private_key_init(&k448, seed);
    expect(httpasm_ed448_sign(signature, &k448, message, sizeof message, (const uint8_t *)"ctx", 3) == 0, "ed448_sign", tier);
    public(public_key, 57);
    public(signature, 114);
    public(&k448, sizeof k448);
}

/* kem: ML-KEM at its three sizes: a key pair from a secret seed, an encapsulation of a secret
 * message to the public key, a decapsulation of the ciphertext and of a tampered one under the
 * secret key (the implicit rejection: the shared secret then comes from z, and nothing may
 * branch on which). */
static void kem(const char *tier)
{
    static uint8_t ek[1568], dk[3168], c[1568];
    uint8_t seed[64], m[32], shared[32], again[32];
    struct {
        void (*keypair)(uint8_t *, uint8_t *, const uint8_t *);
        int (*encaps)(uint8_t *, uint8_t *, const uint8_t *, const uint8_t *);
        int (*decaps)(uint8_t *, const uint8_t *, const uint8_t *);
        size_t ek_n, dk_n, c_n;
        const char *name;
    } sets[] = {
        { httpasm_mlkem512_keypair, httpasm_mlkem512_encaps, httpasm_mlkem512_decaps, 800, 1632, 768, "mlkem512" },
        { httpasm_mlkem768_keypair, httpasm_mlkem768_encaps, httpasm_mlkem768_decaps, 1184, 2400, 1088, "mlkem768" },
        { httpasm_mlkem1024_keypair, httpasm_mlkem1024_encaps, httpasm_mlkem1024_decaps, 1568, 3168, 1568, "mlkem1024" },
    };
    for (size_t s = 0; s < 3; s++) {
        fill(seed, sizeof seed, 203 + (unsigned)s);
        fill(m, sizeof m, 303 + (unsigned)s);
        secret(seed, sizeof seed);
        sets[s].keypair(ek, dk, seed);
        public(ek, sets[s].ek_n);                       /* the encapsulation key is published */
        secret(m, sizeof m);
        expect(sets[s].encaps(c, shared, ek, m) == 0, sets[s].name, tier);
        public(c, sets[s].c_n);                         /* the ciphertext goes on the wire */
        expect(sets[s].decaps(again, dk, c) == 0, sets[s].name, tier);
        c[17] ^= 4;                                     /* tampered: implicit rejection */
        expect(sets[s].decaps(again, dk, c) == 0, sets[s].name, tier);
        public(shared, sizeof shared);
        public(again, sizeof again);
        public(dk, sets[s].dk_n);
    }
}

/* ffdhe: ffdhe2048's public key and shared secret from a secret exponent (the peer public). */
static void ffdhe(const char *tier)
{
    static uint8_t x[64], y[256], peer[256], shared[256], other[64];
    fill(other, sizeof other, 2049);
    expect(httpasm_ffdhe_public_key(HTTPASM_FFDHE2048, peer, other, sizeof other) == 0, "ffdhe_public_key (peer)", tier);
    fill(x, sizeof x, 2048);
    secret(x, sizeof x);
    expect(httpasm_ffdhe_public_key(HTTPASM_FFDHE2048, y, x, sizeof x) == 0, "ffdhe_public_key", tier);
    expect(httpasm_ffdhe_shared(HTTPASM_FFDHE2048, shared, x, sizeof x, peer) == 0, "ffdhe_shared", tier);
    public(y, sizeof y);
    public(shared, sizeof shared);
}

/* The RSA keys: tests/native/tiers.c's (made with OpenSSL): n, e, p, q, dp, dq, q^-1. */
static const char *const rsa_1024[7] = {
    "c0101f8934307c57c9481985b2c13a4635b129c5e056d1a92223c1cfd779dfebf35416f4c8958c30dc47f0fb0bc09a53"
    "003ccda0bc20780d1385fb37a395d1d2cd31fb4cfddbd5d3c92a8dc280c064afb4949654d14c378077254b88fb05f50b"
    "0e7b1aa23725f33950ce06ddb946301ba3517e329a86fc1f834f90c395c4bdfb",
    "010001",
    "fcfbb4ac50e3f6fcdae2f17ba12b173a6181d29cd0a7cdc057388f6e9f3dbfea3abaa140bd8b162968e7bf4a5f521284"
    "232f373385a16adb5a3b41bc0777a3f3",
    "c25a717767c752d84290507bf0a549277f92fdc6b9fba9e668ceb6a500feea564f9d234f930d43fd7f25ce488f7b8c23"
    "83073343c650342a6e8bc348950c67d9",
    "6f1f54fe37cddaa8b8b0e4e7ac249460658233f403c7219e71f17b375925338e7c5b8c0736fac8324a4d397e3e9e7b59"
    "a566d0f585a6209cd7669dfa2cc185b7",
    "223b39d6f52167570dca4b52b91cf3989060bc6fff1bf35dd0c1efeb7a146c03cdbbf89730685abc5063c14488791342"
    "c1f647b23d40ad1f781f07c345f54c69",
    "e0bdd098c4795787e564eac34f8cfbc0005861c7a642ab493c90299f50c706efbc241e61d9ab09cb0c427ccbc612b3ca"
    "be48f67395a08504a38f44c720999132"
};

static const char *const rsa_2048[7] = {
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

/* hex_octets: the octets of a hex string (two digits each) into out; returns how many, or 0 on a
 * digit that does not parse. */
static size_t hex_octets(const char *hex, uint8_t *out)
{
    size_t count = strlen(hex) / 2;
    for (size_t i = 0; i < count; i++) {
        unsigned value;
        if (sscanf(hex + 2 * i, "%2x", &value) != 1)
            return 0;
        out[i] = (uint8_t)value;
    }
    return count;
}

/* rsa: a prepared key from secret numbers (n and e are public; p, q, dp, dq and q^-1 secret),
 * then PKCS#1 v1.5 and PSS signatures (a secret salt: it is random until it is published inside
 * the signature). */
static void rsa(const char *const hex[7], const char *tier)
{
    static uint8_t octets[7][256];
    static httpasm_rsa_private_key key;
    static uint8_t signature[256];
    size_t lengths7[7];
    for (int i = 0; i < 7; i++)
        lengths7[i] = hex_octets(hex[i], octets[i]);
    for (int i = 2; i < 7; i++)
        secret(octets[i], lengths7[i]);
    httpasm_rsa_private_numbers numbers = {
        octets[0], lengths7[0], octets[1], lengths7[1], octets[2], lengths7[2], octets[3], lengths7[3],
        octets[4], lengths7[4], octets[5], lengths7[5], octets[6], lengths7[6],
    };
    expect(httpasm_rsa_private_key_init(&key, &numbers) == 0, "rsa_private_key_init", tier);
    uint8_t digest[32], salt[32];
    fill(digest, sizeof digest, 32);
    fill(salt, sizeof salt, 33);
    secret(salt, sizeof salt);
    expect(httpasm_rsa_sign_pkcs1(&key, HTTPASM_HASH_SHA256, digest, signature, lengths7[0]) == 0, "rsa_sign_pkcs1", tier);
    public(signature, sizeof signature);
    expect(httpasm_rsa_sign_pss(&key, HTTPASM_HASH_SHA256, digest, salt, sizeof salt, signature, lengths7[0]) == 0, "rsa_sign_pss", tier);
    public(signature, sizeof signature);
    public(&key, sizeof key);
}

/* put_tlv: a DER element (tag, a definite length in the fewest octets, the contents) at out;
 * returns its length. */
static size_t put_tlv(uint8_t *out, uint8_t tag, const uint8_t *content, size_t n)
{
    size_t h = 0;
    out[h++] = tag;
    if (n < 128) {
        out[h++] = (uint8_t)n;
    } else if (n < 256) {
        out[h++] = 0x81, out[h++] = (uint8_t)n;
    } else {
        out[h++] = 0x82, out[h++] = (uint8_t)(n >> 8), out[h++] = (uint8_t)n;
    }
    memmove(out + h, content, n);
    return h + n;
}

/* encodings: the readers private keys go through, on secrets. PEM: the base64 text of a key
 * between its boundaries (secret; the boundaries are not), of RFC 8410's Ed25519 key and of a
 * text with every base64 character, its pads and whitespace of each kind. ASN.1: an
 * RSAPrivateKey built from the 2048-bit key's numbers, each INTEGER's contents secret (its
 * identifier and length octets are the structure: public by design), read element by element
 * under DER and BER; an OCTET STRING's secret contents gathered, primitive and BER-constructed. */
static void encodings(const char *tier)
{
    static const char *const texts[] = {
        "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n-----END PRIVATE KEY-----\n",
        "-----BEGIN TEST-----\r\nABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/\r\n\t AQID BA\v\fU =\n-----END TEST-----",
        "-----BEGIN TEST-----\nAQIDBAU=\n-----END TEST-----",
        "-----BEGIN TEST-----\nAQIDBAUG\n-----END TEST-----",
    };
    static uint8_t text[512], der[512];
    for (size_t i = 0; i < sizeof texts / sizeof texts[0]; i++) {
        size_t n = strlen(texts[i]);
        memcpy(text, texts[i], n);
        const char *body = strchr(texts[i], '\n') + 1, *end = strstr(body, "-----END");
        secret(text + (body - texts[i]), (size_t)(end - body));
        httpasm_pem block;
        expect(httpasm_pem_read(&block, text, n, der, sizeof der) == 0, "pem_read", tier);
        public(der, sizeof der);
        public(text, n);
    }

    /* M3 step 3: PEM's writer on a secret key's DER - 1 to 300 octets (v2's twelve-octet steps,
     * v1's groups and the padded last one) - its base64 characters must come out by masks and
     * register shuffles alone */
    static uint8_t secret_der[300], pem_text[600];
    static const uint8_t pem_label[] = "PRIVATE KEY";
    for (size_t n = 1; n <= sizeof secret_der; n += 59) {
        fill(secret_der, n, 800 + (unsigned)n);
        secret(secret_der, n);
        int64_t written = httpasm_pem_write(pem_text, sizeof pem_text, pem_label, sizeof pem_label - 1, secret_der, n);
        public(&written, sizeof written);
        expect(written == (int64_t)httpasm_pem_text_length(sizeof pem_label - 1, n), "pem_write", tier);
        public(pem_text, sizeof pem_text);
    }

    /* RSAPrivateKey ::= SEQUENCE { version, n, e, d, p, q, dp, dq, qinv }: the key's numbers in
     * that order (d is not among them: q's octets stand in for it) */
    static const int order[8] = { 0, 1, 3, 2, 3, 4, 5, 6 };
    static uint8_t numbers[8][257], body[2048], key[2100], scratch[600];
    size_t at = 0;
    uint8_t zero = 0;
    at += put_tlv(body + at, 0x02, &zero, 1);
    for (int i = 0; i < 8; i++) {
        uint8_t raw[256];
        size_t m = hex_octets(rsa_2048[order[i]], raw);
        size_t off = (raw[0] & 0x80) ? 1 : 0;               /* a positive INTEGER's leading zero */
        numbers[i][0] = 0;
        memcpy(numbers[i] + off, raw, m);
        at += put_tlv(body + at, 0x02, numbers[i], m + off);
    }
    size_t total = put_tlv(key, 0x30, body, at);
    size_t p = 0;
    httpasm_asn1 e;
    expect(httpasm_asn1_read(&e, key, total, HTTPASM_ASN1_DER) == 0 && e.tag == HTTPASM_ASN1_SEQUENCE, "asn1 sequence", tier);
    p = (size_t)(e.content - key);
    int index = 0;
    while (p < total) {
        httpasm_asn1 item;
        if (httpasm_asn1_read(&item, key + p, total - p, HTTPASM_ASN1_DER) != 0)
            break;
        if (index >= 3)
            secret(item.content, item.content_length);    /* d, p, q, dp, dq, qinv */
        p += item.length;
        index++;
    }
    expect(index == 9, "asn1 integers", tier);
    for (int rules = HTTPASM_ASN1_DER; rules <= HTTPASM_ASN1_BER; rules++) {
        p = (size_t)(e.content - key);
        int read = 0;
        while (p < total) {
            httpasm_asn1 item;
            int r = httpasm_asn1_read(&item, key + p, total - p, rules);
            expect(r == 0 && item.tag == HTTPASM_ASN1_INTEGER, "asn1 integer", tier);
            if (r != 0)
                break;
            p += item.length;
            read++;
        }
        expect(read == 9, "asn1 integers read", tier);
    }
    public(key, total);

    /* an OCTET STRING's secret contents: primitive, then in BER's constructed form (two segments) */
    uint8_t value[64], octets[256];
    fill(value, sizeof value, 77);
    size_t n1 = put_tlv(octets, 0x04, value, sizeof value);
    uint8_t seg[160];
    size_t s = put_tlv(seg, 0x04, value, 32);
    s += put_tlv(seg + s, 0x04, value + 32, 32);
    size_t n2 = put_tlv(octets + n1, 0x24, seg, s);
    secret(octets + 2, sizeof value);                       /* the primitive's contents */
    secret(octets + n1 + 4, 32);                             /* each segment's contents */
    secret(octets + n1 + 4 + 34, 32);
    for (int which = 0; which < 2; which++) {
        httpasm_asn1 str;
        size_t off = which ? n1 : 0, n = which ? n2 : n1;
        int rules = which ? HTTPASM_ASN1_BER : HTTPASM_ASN1_DER;
        expect(httpasm_asn1_read(&str, octets + off, n, rules) == 0, "asn1 octet string", tier);
        expect(httpasm_asn1_octets(&str, scratch, sizeof scratch, rules) == (int64_t)sizeof value, "asn1_octets", tier);
        public(scratch, sizeof scratch);
    }
    public(octets, sizeof octets);
}

/* base64: RFC 4648's encoding of in[0..n) into out, 64 characters a line (RFC 7468's strict
 * form); returns the characters written. */
static size_t base64(const uint8_t *in, size_t n, char *out)
{
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0, line = 0;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16 | (i + 1 < n ? (uint32_t)in[i + 1] << 8 : 0) | (i + 2 < n ? in[i + 2] : 0);
        char q[4] = { alphabet[v >> 18], alphabet[(v >> 12) & 63], i + 1 < n ? alphabet[(v >> 6) & 63] : '=', i + 2 < n ? alphabet[v & 63] : '=' };
        for (int k = 0; k < 4; k++) {
            out[o++] = q[k];
            if (++line == 64) {
                out[o++] = '\n';
                line = 0;
            }
        }
    }
    if (line)
        out[o++] = '\n';
    return o;
}

/* pem_key: label and DER as a PEM text in out; returns its length, *body and *body_length the
 * base64 text's place (the secret part: the boundaries are not). */
static size_t pem_key(const char *label, const uint8_t *der, size_t n, char *out, size_t *body, size_t *body_length)
{
    size_t o = (size_t)sprintf(out, "-----BEGIN %s-----\n", label);
    *body = o;
    o += base64(der, n, out + o);
    *body_length = o - *body;
    o += (size_t)sprintf(out + o, "-----END %s-----\n", label);
    return o;
}

/* keys: httpasm_private_key_load on PEM files whose whole base64 text is secret (so everything
 * decoded from it is too, the structure included: the loader and the reader must mark public
 * what is public by design, and nothing else may steer them): RSA-2048 in PKCS#8 and PKCS#1,
 * P-256 in PKCS#8 and SEC1, P-384 and P-521 in PKCS#8 (scalars below n, the top octet 1),
 * Ed25519 and Ed448 in PKCS#8, and a BER PKCS#8 of the RSA key (indefinite lengths, a
 * constructed privateKey). */
static void keys(const char *tier)
{
    static uint8_t rsakey[2100], body[2200], der[2400], seg[2400];
    static char text[4096];
    static httpasm_private_key key;
    /* RSAPrivateKey from the 2048-bit numbers (d: q's octets stand in; the init ignores d) */
    static const int order[8] = { 0, 1, 3, 2, 3, 4, 5, 6 };
    size_t at = 0;
    uint8_t zero = 0;
    at += put_tlv(body + at, 0x02, &zero, 1);
    for (int i = 0; i < 8; i++) {
        uint8_t raw[256], number[257];
        size_t m = hex_octets(rsa_2048[order[i]], raw);
        size_t off = (raw[0] & 0x80) ? 1 : 0;
        number[0] = 0;
        memcpy(number + off, raw, m);
        at += put_tlv(body + at, 0x02, number, m + off);
    }
    size_t rsa_length = put_tlv(rsakey, 0x30, body, at);
    static const uint8_t rsa_algorithm[] = { 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00 };
    static const uint8_t version0[] = { 0x02, 0x01, 0x00 };

    typedef struct { const char *label; int kind; size_t n; } key_file;   /* a PEM label, the kind expected, the DER's octets */
    key_file files[8];
    static uint8_t ders[8][2400];
    int count = 0;
    /* RSA, PKCS#8 */
    at = 0;
    memcpy(body + at, version0, 3), at += 3;
    memcpy(body + at, rsa_algorithm, sizeof rsa_algorithm), at += sizeof rsa_algorithm;
    at += put_tlv(body + at, 0x04, rsakey, rsa_length);
    files[count] = (key_file){ "PRIVATE KEY", HTTPASM_KEY_RSA, put_tlv(ders[count], 0x30, body, at) };
        count++;
    /* RSA, PKCS#1 */
    memcpy(ders[count], rsakey, rsa_length);
    files[count] = (key_file){ "RSA PRIVATE KEY", HTTPASM_KEY_RSA, rsa_length };
        count++;
    /* the curves: PKCS#8 with ECPrivateKey (no public key), P-256 also as SEC1 */
    static const struct { int kind; size_t size; uint8_t oid[10]; size_t oid_length; } curves[] = {
        { HTTPASM_KEY_P256, 32, { 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 }, 10 },
        { HTTPASM_KEY_P384, 48, { 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22 }, 7 },
        { HTTPASM_KEY_P521, 66, { 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23 }, 7 },
    };
    static const uint8_t ec_oid[] = { 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 };
    for (size_t c = 0; c < 3; c++) {
        uint8_t d[512], ec[512], alg[512];   /* (room past need: put_tlv may write 255 + 3) */
        fill(d, curves[c].size, (unsigned)(90 + c));
        d[0] = 1;                                           /* below n */
        size_t e = 0;
        uint8_t one = 1;
        e += put_tlv(ec + e, 0x02, &one, 1);
        e += put_tlv(ec + e, 0x04, d, curves[c].size);
        uint8_t inner[512];
        size_t inner_length = put_tlv(inner, 0x30, ec, e);
        size_t a = 0;
        memcpy(alg + a, ec_oid, sizeof ec_oid), a += sizeof ec_oid;
        memcpy(alg + a, curves[c].oid, curves[c].oid_length), a += curves[c].oid_length;
        at = 0;
        memcpy(body + at, version0, 3), at += 3;
        at += put_tlv(body + at, 0x30, alg, a);
        at += put_tlv(body + at, 0x04, inner, inner_length);
        files[count] = (key_file){ "PRIVATE KEY", curves[c].kind, put_tlv(ders[count], 0x30, body, at) };
        count++;
        if (c == 0) {
            /* SEC1: version, privateKey, [0] the curve */
            uint8_t params[512];
            size_t pl = put_tlv(params, 0xA0, curves[c].oid, curves[c].oid_length);
            memcpy(ec + e, params, pl);
            files[count] = (key_file){ "EC PRIVATE KEY", curves[c].kind, put_tlv(ders[count], 0x30, ec, e + pl) };
        count++;
        }
    }
    /* Ed25519 and Ed448: CurvePrivateKey inside the privateKey OCTET STRING */
    static const struct { int kind; size_t size; uint8_t oid[5]; } edwards[] = {
        { HTTPASM_KEY_ED25519, 32, { 0x06, 0x03, 0x2B, 0x65, 0x70 } },
        { HTTPASM_KEY_ED448, 57, { 0x06, 0x03, 0x2B, 0x65, 0x71 } },
    };
    for (size_t k = 0; k < 2; k++) {
        uint8_t seed[512], curve_key[512], alg[512];   /* (room past need: put_tlv may write 255 + 3) */
        fill(seed, edwards[k].size, (unsigned)(95 + k));
        size_t cl = put_tlv(curve_key, 0x04, seed, edwards[k].size);
        size_t a = put_tlv(alg, 0x30, edwards[k].oid, 5);
        at = 0;
        memcpy(body + at, version0, 3), at += 3;
        memcpy(body + at, alg, a), at += a;
        at += put_tlv(body + at, 0x04, curve_key, cl);
        files[count] = (key_file){ "PRIVATE KEY", edwards[k].kind, put_tlv(ders[count], 0x30, body, at) };
        count++;
    }
    for (int f = 0; f < count; f++) {
        size_t b, bl;
        size_t n = pem_key(files[f].label, ders[f], files[f].n, text, &b, &bl);
        secret(text + b, bl);
        expect(httpasm_private_key_load(&key, (const uint8_t *)text, n) == files[f].kind, "private_key_load (PEM)", tier);
        public(&key, sizeof key);
        public(text, n);
    }

    /* the RSA key in BER's forms: indefinite lengths, a privateKey of 100-octet segments; DER
     * input, its octets all secret */
    size_t s = 0;
    for (size_t i = 0; i < rsa_length; i += 100) {
        size_t piece = rsa_length - i < 100 ? rsa_length - i : 100;
        s += put_tlv(seg + s, 0x04, rsakey + i, piece);
    }
    at = 0;
    der[at++] = 0x30, der[at++] = 0x80;
    memcpy(der + at, version0, 3), at += 3;
    memcpy(der + at, rsa_algorithm, sizeof rsa_algorithm), at += sizeof rsa_algorithm;
    der[at++] = 0x24, der[at++] = 0x80;
    memcpy(der + at, seg, s), at += s;
    der[at++] = 0, der[at++] = 0, der[at++] = 0, der[at++] = 0;
    secret(der, at);
    expect(httpasm_private_key_load(&key, der, at) == HTTPASM_KEY_RSA, "private_key_load (BER)", tier);
    public(&key, sizeof key);
    public(der, at);
}

/* ---- PKCS #12 (M3 step 5) -------------------------------------------------------------------- */

/* fixture: tests/HttpAsm.Tests/data/pkcs12/name read into out (tests/ct/run.sh runs this program
 * from the repository's root, where the path starts). Returns its octets; 0 when it does not
 * open, or does not fit whole - a file is never cut, since a cut file would only test a refusal
 * (the caller's expect names the file then). */
static size_t fixture(const char *name, uint8_t *out, size_t capacity)
{
    char path[256];
    snprintf(path, sizeof path, "tests/HttpAsm.Tests/data/pkcs12/%s", name);
    FILE *f = fopen(path, "rb");
    if (f == NULL)
        return 0;
    size_t n = fread(out, 1, capacity, f);
    int more = fgetc(f) != EOF;                 /* past capacity: refused rather than cut */
    fclose(f);
    return more ? 0 : n;
}

/* pkcs12: M3 step 5 with its secrets undefined. RFC 7292 B.1's password formed from secret UTF-8
 * text of every shape (characters of one to four octets, the empty text; a broken sequence
 * refused); Appendix B's KDF under its seven hashes for its three purposes (a secret password of
 * 0 to 130 octets and a secret salt of 0 to 65, around both block sizes; outputs of a part
 * block, a whole one and several); PBKDF1-SHA-1 (a secret password and salt); and both loaders
 * over the fixtures' real files with the password alone secret, so that everything derived from
 * it is too - the MAC's key and the MAC, every encryption's key and IV, every plaintext, the
 * key loaded: each file OpenSSL 3.0 and 3.5, Windows and Java wrote (PBES2 with AES, 3DES, DES
 * and RC2; RFC 7292 C's PBEs; PBMAC1; no MAC; one iteration; the empty password, tried as the
 * terminator and then as no octets), each kind of MAC under a wrong password, -nomac's file
 * under one (its decryption's padding judged), and the encrypted PKCS#8 keys of every scheme
 * (scrypt's and PBES1-MD5's refused: the outcome public, the password untouched) and one under a
 * wrong password. What they publish by design, each at its site: the password's shape (its
 * characters' UTF-8 and UTF-16 lengths) and whether it is UTF-8, the MAC's verdict and each
 * decryption's padding verdict (asn1/pbe.asm); a decrypted SafeContents' structure,
 * identifiers and strings, as the reader publishes any encoding's (asn1/asn1.asm); a certificate
 * bag's certificate and localKeyId (asn1/pkcs12.asm: the certificate goes to every peer, the
 * identifier only pairs it with its key); and what the key loader publishes of a key
 * (asn1/keys.asm: its public key, its format). */
static void pkcs12(const char *tier)
{
    static uint8_t text[64], bmp[160], password[160], salt[80], out[200];
    static const char *const texts[] = {
        "",                                         /* the terminator alone */
        "P12 pass",                                 /* ASCII: an octet, a unit each */
        "p\xC3\xA4ss",                              /* a two-octet character */
        "\xE2\x82\xAC\xE6\x97\xA5",                 /* three-octet characters */
        "\xF0\x9F\x94\x91 key",                     /* a four-octet one: a surrogate pair */
        "a\xC3\xA9\xE2\x82\xAC\xF0\x9F\x98\x80z",   /* every shape in turn */
    };
    for (size_t i = 0; i < sizeof texts / sizeof texts[0]; i++) {
        size_t n = strlen(texts[i]);
        memcpy(text, texts[i], n);
        secret(text, n);
        int64_t m = httpasm_pkcs12_password(bmp, sizeof bmp, text, n);
        public(&m, sizeof m);
        expect(m >= 2, "pkcs12_password", tier);
        public(bmp, sizeof bmp);
        public(text, sizeof text);
    }
    /* a lead octet followed by ASCII: refused (the verdict public), the partial form wiped */
    memcpy(text, "a\xC3(", 3);
    secret(text, 3);
    int64_t refused = httpasm_pkcs12_password(bmp, sizeof bmp, text, 3);
    public(&refused, sizeof refused);
    expect(refused == -1, "pkcs12_password (not UTF-8)", tier);
    public(bmp, sizeof bmp);
    public(text, sizeof text);

    /* Appendix B's KDF: v is 64 octets under SHA-1, SHA-224 and SHA-256 and 128 under the
     * others, so the passwords and salts straddle both (D, S and P each fill whole blocks) */
    static const size_t password_lengths[] = { 0, 2, 18, 64, 66, 130 };
    static const size_t salt_lengths[] = { 8, 0, 20, 64, 65, 80 };
    static const size_t out_lengths[] = { 8, 24, 64, 200 };
    for (int hash = HTTPASM_HASH_SHA1; hash <= HTTPASM_HASH_SHA512_256; hash++) {
        for (size_t p = 0; p < sizeof password_lengths / sizeof password_lengths[0]; p++) {
            size_t pl = password_lengths[p], sl = salt_lengths[p];
            fill(password, pl, 900 + (unsigned)p);
            fill(salt, sl, 910 + (unsigned)p);
            secret(password, pl);
            secret(salt, sl);
            for (int id = 1; id <= 3; id++)
                for (size_t o = 0; o < sizeof out_lengths / sizeof out_lengths[0]; o++)
                    expect(httpasm_pkcs12_kdf(hash, id, password, pl, salt, sl, 2, out, out_lengths[o]) == 0, "pkcs12_kdf", tier);
            public(out, sizeof out);
            public(password, sizeof password);
            public(salt, sizeof salt);
        }
    }

    /* PBKDF1-SHA-1: passwords around SHA-1's block (T_1 hashes password || salt), 1 and 3
     * iterations */
    static const size_t pbkdf1_lengths[] = { 0, 8, 55, 56, 100 };
    for (size_t i = 0; i < sizeof pbkdf1_lengths / sizeof pbkdf1_lengths[0]; i++) {
        size_t pl = pbkdf1_lengths[i];
        fill(password, pl, 950 + (unsigned)i);
        fill(salt, 8, 960 + (unsigned)i);
        secret(password, pl);
        secret(salt, 8);
        expect(httpasm_pbkdf1_sha1(password, pl, salt, 1, out) == 0, "pbkdf1_sha1", tier);
        expect(httpasm_pbkdf1_sha1(password, pl, salt, 3, out) == 0, "pbkdf1_sha1", tier);
        public(out, sizeof out);
        public(password, sizeof password);
        public(salt, sizeof salt);
    }

    /* the loaders over real files (data/pkcs12/make-*.sh, make-windows.cs: "P12 pass" for every
     * PKCS #12 file but the empty password's, "K8 pass" for the keys) */
    static const struct { const char *file; const char *password; uint32_t flags; int answer; } files[] = {
        { "ossl30-default.p12", "P12 pass", 0, HTTPASM_KEY_P256 },       /* PBES2 AES-256, HMAC-SHA-256 */
        { "ossl30-legacy.p12", "P12 pass", 0, HTTPASM_KEY_P256 },        /* 3DES and RC2-40, HMAC-SHA-1 */
        { "ossl30-2des-rc2-128.p12", "P12 pass", 0, HTTPASM_KEY_P256 },  /* two-key 3DES, RC2-128 */
        { "ossl30-descert.p12", "P12 pass", 0, HTTPASM_KEY_P256 },       /* 3DES for both */
        { "ossl30-aes128-aes192.p12", "P12 pass", 0, HTTPASM_KEY_P256 }, /* PBES2 AES-128 and AES-192 */
        { "ossl30-pbes2-des3.p12", "P12 pass", 0, HTTPASM_KEY_P256 },    /* PBES2 3DES, HMAC-SHA-384 */
        { "ossl30-pbes2-des-rc2.p12", "P12 pass", 0, HTTPASM_KEY_P256 }, /* PBES2 DES and RC2, HMAC-SHA-512 */
        { "ossl30-unencrypted.p12", "P12 pass", 0, HTTPASM_KEY_P256 },   /* a plain key bag */
        { "ossl30-nomac.p12", "P12 pass", HTTPASM_PKCS12_ALLOW_NO_MAC, HTTPASM_KEY_P256 },
        { "ossl30-noiter.p12", "P12 pass", 0, HTTPASM_KEY_P256 },        /* one iteration each */
        { "ossl30-empty-password.p12", "", 0, HTTPASM_KEY_P256 },
        { "ossl30-certificates-only.p12", "P12 pass", 0, 0 },
        { "ossl30-rsa.p12", "P12 pass", 0, HTTPASM_KEY_RSA },
        { "ossl35-default.p12", "P12 pass", 0, HTTPASM_KEY_P256 },
        { "ossl35-pbmac1-sha256.p12", "P12 pass", 0, HTTPASM_KEY_P256 },
        { "ossl35-pbmac1-sha512.p12", "P12 pass", 0, HTTPASM_KEY_P256 },
        { "windows-ecdsa.pfx", "P12 pass", 0, HTTPASM_KEY_P256 },
        { "windows-rsa.pfx", "P12 pass", 0, HTTPASM_KEY_RSA },
        { "windows-chain.pfx", "P12 pass", 0, HTTPASM_KEY_P256 },
        { "java21.p12", "P12 pass", 0, HTTPASM_KEY_P256 },
        { "java21-legacy.p12", "P12 pass", 0, HTTPASM_KEY_P256 },
        { "java8.p12", "P12 pass", 0, HTTPASM_KEY_P256 },
        /* wrong passwords: the MAC's verdict under Appendix B's key and under PBMAC1's; without
         * a MAC the first decryption's padding (or, by chance, its plaintext) refuses it */
        { "ossl30-default.p12", "not the password", 0, -2 },
        { "ossl30-legacy.p12", "not the password", 0, -2 },
        { "ossl35-pbmac1-sha256.p12", "not the password", 0, -2 },
        { "ossl30-nomac.p12", "not the password", HTTPASM_PKCS12_ALLOW_NO_MAC, -2 },
    };
    static uint8_t file[16384], room[3 * 16384];
    static const uint8_t *certificates[8];
    static size_t certificate_lengths[8];
    static httpasm_private_key key;
    char what[96];
    for (size_t i = 0; i < sizeof files / sizeof files[0]; i++) {
        snprintf(what, sizeof what, "pkcs12_load (%s)", files[i].file);
        size_t n = fixture(files[i].file, file, sizeof file);
        expect(n > 0, what, tier);
        if (n == 0)
            continue;
        size_t pl = strlen(files[i].password);
        memcpy(password, files[i].password, pl);
        secret(password, pl);
        httpasm_pkcs12 p12 = { .room = room, .capacity = sizeof room, .certificates = certificates,
                               .lengths = certificate_lengths, .count = 8, .flags = files[i].flags };
        int r = httpasm_pkcs12_load(&p12, &key, file, n, password, pl);
        public(&r, sizeof r);
        /* (-nomac's wrong password: whichever refusal the garbage meets first) */
        expect(files[i].answer == -2 && files[i].flags != 0 ? r < 0 : r == files[i].answer, what, tier);
        public(&key, sizeof key);
        public(&p12, sizeof p12);
        public(room, sizeof room);
        public(password, sizeof password);
    }
    static const struct { const char *file; const char *password; int answer; } keys8[] = {
        { "k8-aes256-sha512.pem", "K8 pass", HTTPASM_KEY_P256 },     /* PBES2 AES-256, HMAC-SHA-512 */
        { "k8-aes128.der", "K8 pass", HTTPASM_KEY_P256 },            /* DER, PBES2 AES-128 */
        { "k8-des3.pem", "K8 pass", HTTPASM_KEY_P256 },              /* PBES2 3DES */
        { "k8-p12-3des.pem", "K8 pass", HTTPASM_KEY_P256 },          /* RFC 7292 C's 3DES */
        { "k8-pbes1-sha1-des.pem", "K8 pass", HTTPASM_KEY_P256 },    /* PBES1: PBKDF1-SHA-1 */
        { "k8-pbes1-sha1-rc2.pem", "K8 pass", HTTPASM_KEY_P256 },
        { "k8-pbes1-md5-des.pem", "K8 pass", -4 },                   /* refused before the password */
        { "k8-scrypt.pem", "K8 pass", -4 },
        { "k8-aes256-sha512.pem", "not the password", -2 },          /* the padding, or no key */
    };
    for (size_t i = 0; i < sizeof keys8 / sizeof keys8[0]; i++) {
        snprintf(what, sizeof what, "private_key_load_encrypted (%s)", keys8[i].file);
        size_t n = fixture(keys8[i].file, file, sizeof file);
        expect(n > 0, what, tier);
        if (n == 0)
            continue;
        size_t pl = strlen(keys8[i].password);
        memcpy(password, keys8[i].password, pl);
        secret(password, pl);
        int r = httpasm_private_key_load_encrypted(&key, file, n, password, pl);
        public(&r, sizeof r);
        expect(r == keys8[i].answer, what, tier);
        public(&key, sizeof key);
        public(password, sizeof password);
    }
}

/* tls13: the key schedule from a secret (EC)DHE output and PSK through every derivation
 * (Extract, Expand-Label, Derive-Secret, Finished, the update, the exporter), and the record
 * layer under a secret traffic secret: keys made, records of secret contents sealed with
 * padding (their wire octets then public), opened back (the content and its length come out:
 * the opener's scan is constant time and its result public by design), and a forged record
 * refused (the verdict public), for each of the three suites. */
static void tls13(const char *tier)
{
    static httpasm_tls13_record_key writer, reader;
    static uint8_t ikm[48], secret_in[48], derived[48], out[64], record[400], content[300];
    static const uint8_t label[] = "c hs traffic", transcript[48] = { 7 };
    for (int hash = HTTPASM_HASH_SHA256; hash <= HTTPASM_HASH_SHA384; hash++) {
        size_t n = hash == HTTPASM_HASH_SHA256 ? 32 : 48;
        fill(ikm, n, (unsigned)hash);
        secret(ikm, n);
        expect(httpasm_tls13_extract(hash, NULL, 0, ikm, n, secret_in) == 0, "tls13_extract", tier);
        expect(httpasm_tls13_extract(hash, NULL, 0, NULL, 0, derived) == 0, "tls13_extract (no IKM)", tier);
        public(derived, n);                             /* (from zeros alone: public) */
        expect(httpasm_tls13_derive_secret(hash, secret_in, label, sizeof label - 1, transcript, derived) == 0,
               "tls13_derive_secret", tier);
        expect(httpasm_tls13_derive_secret(hash, secret_in, (const uint8_t *)"derived", 7, NULL, out) == 0,
               "tls13_derive_secret (derived)", tier);
        expect(httpasm_tls13_expand_label(hash, derived, (const uint8_t *)"key", 3, NULL, 0, out, 32) == 0,
               "tls13_expand_label", tier);
        expect(httpasm_tls13_finished(hash, derived, transcript, out) == 0, "tls13_finished", tier);
        public(out, n);                                 /* verify_data goes on the wire */
        expect(httpasm_tls13_update_secret(hash, derived, out) == 0, "tls13_update_secret", tier);
        expect(httpasm_tls13_export(hash, derived, (const uint8_t *)"EXPORTER-ct", 11, transcript, 10, out, 64) == 0,
               "tls13_export", tier);
        public(out, sizeof out);
        public(secret_in, n);
        public(derived, n);
    }
    static const int suites[] = { HTTPASM_TLS_AES_128_GCM_SHA256, HTTPASM_TLS_AES_256_GCM_SHA384,
                                  HTTPASM_TLS_CHACHA20_POLY1305_SHA256 };
    for (size_t s = 0; s < 3; s++) {
        fill(secret_in, sizeof secret_in, 900 + (unsigned)s);
        secret(secret_in, sizeof secret_in);
        expect(httpasm_tls13_record_key_init(&writer, suites[s], secret_in) == 0, "tls13_record_key_init", tier);
        expect(httpasm_tls13_record_key_init(&reader, suites[s], secret_in) == 0, "tls13_record_key_init", tier);
        for (size_t len = 0; len <= 300; len += 100) {
            fill(content, len, 1000 + (unsigned)len);
            secret(content, len);
            int64_t sealed = httpasm_tls13_seal(&writer, HTTPASM_TLS_CONTENT_APPLICATION_DATA, content, len, 7, record, sizeof record);
            expect(sealed == (int64_t)(5 + len + 1 + 7 + 16), "tls13_seal", tier);
            public(record, sizeof record);              /* the record goes on the wire */
            uint8_t type = 0;
            int64_t opened = httpasm_tls13_open(&reader, record, (size_t)sealed, &type);
            expect(opened == (int64_t)len, "tls13_open", tier);
            public(record, sizeof record);              /* the content, delivered */
            public(&type, 1);
        }
        expect(httpasm_tls13_seal(&writer, HTTPASM_TLS_CONTENT_HANDSHAKE, content, 50, 0, record, sizeof record) > 0, "tls13_seal", tier);
        public(record, sizeof record);
        record[20] ^= 1;
        uint8_t type = 0;
        expect(httpasm_tls13_open(&reader, record, 5 + 50 + 1 + 16, &type) == -HTTPASM_TLS_ALERT_BAD_RECORD_MAC,
               "tls13_open (forged)", tier);
        public(record, sizeof record);
        public(&writer, sizeof writer);
        public(&reader, sizeof reader);
        public(secret_in, sizeof secret_in);
    }
}

/* ---- the engine: whole TLS 1.3 handshakes through the server engine -------------------------
 * A server connection's secrets: its key's private numbers (the key loaded from a PEM text whose
 * base64 is secret, as keys() loads one, then used as the loader left it), every octet its random
 * source draws (ct_draw marks each draw secret: the ephemeral keys, ML-KEM's message, the
 * signatures' salts and hedging - and the server random and a post-handshake request's context
 * too, which the engine itself must publish), everything derived from them (shared secrets,
 * traffic secrets, record keys), and application data (secret when the server sends it; opened
 * under a secret key when it receives it). What the engine publishes by design, each at its site
 * with its reason (HA_DECLASSIFY_MEM): the handshake messages it sends, once built (their octets
 * go to the peer and into the transcript); the handshake messages and alerts it receives, once
 * opened (it parses and acts on them); an opened record's content type and length
 * (tls/record.asm); an ECDSA signature's r and s before their DER (tls/sign.asm). Nothing else
 * of a secret may steer a branch, an address or a system call, down every path a secret takes:
 * each group's key exchange (ffdhe2048 for the five FFDHE groups, which share their code), each
 * kind of server key's CertificateVerify, the three suites, a HelloRetryRequest, middlebox
 * compatibility's change_cipher_spec, client authentication in the handshake (with a key, and
 * declined) and after it (answered, and declined), KeyUpdates both ways, application data both
 * ways, close_notify both ways, a forged Finished and a forged record.
 * The client is this file's own, built from the library's primitives (key shares, the key
 * schedule, the record layer, signatures): just enough TLS 1.3 to take the server down those
 * paths. Its own secrets are not marked (it is not under test), and it reads the server's output
 * only after marking it public (those octets are on the wire), so memcheck's reports can come
 * from the server's side only. */

#define CT_TLS_BUFFER 32768                     /* a transcript's, a flight's, a hello's room */
#define CT_NONE (-1)                            /* ct_scenario: no client key, no request */

/* The key kinds a server signs with, in ct_keys. */
enum { CK_RSA, CK_RSA_PSS, CK_P256, CK_P384, CK_P521, CK_ED25519, CK_ED448, CK_COUNT };

/* ct_key: a key of one kind: its PKCS#8 file (DER), a certificate of its public key, the scheme
 * it signs with here, and the same key prepared for this file's client, whose client
 * authentication signs with it. Built once (ct_key_files); the server's copies are loaded from
 * the files at each tier (ct_server_keys), secret. */
typedef struct {
    int kind;                                   /* HTTPASM_KEY_* */
    uint16_t scheme;                            /* the SignatureScheme (the client offers only it) */
    uint8_t der[2400];
    size_t der_length;
    uint8_t certificate[1600];
    size_t certificate_length;
    uint8_t scalar[66];                         /* a curve key's d, the curve's octets */
    httpasm_ed25519_private_key ed25519;
    httpasm_ed448_private_key ed448;
    httpasm_rsa_private_key rsa;
} ct_key;

static ct_key ct_keys[CK_COUNT];
static httpasm_private_key ct_server_keys[CK_COUNT];

/* ct_name: a Name of one attribute (CN "ct"), the certificates' issuer and subject. */
static const uint8_t ct_name[] = { 0x30, 0x0D, 0x31, 0x0B, 0x30, 0x09, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x02, 'c', 't' };

/* ct_certificate: a v1 certificate (RFC 5280 4.1: no version field, so no extensions) of a
 * subjectPublicKeyInfo, signed by nobody: its signature 64 zero octets under Ed25519's
 * identifier. The engine reads its own chain's structure and key only, and the client's leaf
 * likewise (chain validation is M3's), so nothing verifies it.
 *   spki, n  the subjectPublicKeyInfo's DER; out  1600 octets of room.
 * Returns the certificate's octets. */
static size_t ct_certificate(const uint8_t *spki, size_t n, uint8_t *out)
{
    static const uint8_t algorithm[] = { 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70 };
    static const uint8_t validity[] = {
        0x30, 0x1E, 0x17, 0x0D, '2', '6', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z',
        0x17, 0x0D, '3', '6', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z',
    };
    uint8_t tbs[1500], body[1600], signature[65] = { 0 };   /* (0 unused bits, then the zeros) */
    size_t t = 0;
    tbs[t++] = 0x02, tbs[t++] = 0x01, tbs[t++] = 0x01;      /* serialNumber 1 */
    memcpy(tbs + t, algorithm, sizeof algorithm), t += sizeof algorithm;
    memcpy(tbs + t, ct_name, sizeof ct_name), t += sizeof ct_name;
    memcpy(tbs + t, validity, sizeof validity), t += sizeof validity;
    memcpy(tbs + t, ct_name, sizeof ct_name), t += sizeof ct_name;
    memcpy(tbs + t, spki, n), t += n;
    size_t b = put_tlv(body, 0x30, tbs, t);
    memcpy(body + b, algorithm, sizeof algorithm), b += sizeof algorithm;
    b += put_tlv(body + b, 0x03, signature, sizeof signature);
    return put_tlv(out, 0x30, body, b);
}

/* ct_integer: a non-negative INTEGER of a big-endian value at out (a 0 octet first when its top
 * bit is set; leading zeros kept off but one), as DER writes RSA's numbers and ECDSA's r and s.
 *   v, m  the value's octets (at most 299); out  258 octets of room at least (put_tlv's bound).
 * Returns the element's octets. */
static size_t ct_integer(const uint8_t *v, size_t m, uint8_t *out)
{
    uint8_t number[300];
    while (m > 1 && v[0] == 0)
        v++, m--;
    size_t pad = (v[0] & 0x80) ? 1 : 0;
    number[0] = 0;
    memcpy(number + pad, v, m);
    return put_tlv(out, 0x02, number, m + pad);
}

/* ct_key_files: ct_keys, each as a PKCS#8 file, a certificate and the client's prepared key: the
 * RSA keys from the 2048-bit numbers above (rsaEncryption, then id-RSASSA-PSS without
 * parameters: PSS signatures only); P-256, P-384 and P-521 with scalars below n (the top octet 1)
 * and their public keys in the files (ECPrivateKey's [1] publicKey, which the loader compares
 * with the d G it computes); Ed25519 as OneAsymmetricKey v2 (its publicKey [1], compared
 * likewise) and Ed448 as v1. Built from public octets: the secrecy is the server's loading's.
 * Returns 0, or 1 with the reason printed. */
static int ct_key_files(void)
{
    static const uint8_t version0[] = { 0x02, 0x01, 0x00 };
    static uint8_t body[2400], inner[2400], spki[1700], bits[512], numbers[7][257];
    size_t at, lengths[7];
    for (int i = 0; i < 7; i++)
        lengths[i] = hex_octets(rsa_2048[i], numbers[i]);
    /* RSA: RSAPrivateKey { 0, n, e, d (q's octets stand in: the loader ignores d), p, q, dp, dq,
     * qinv }, RSAPublicKey { n, e }; the two algorithms */
    static const int order[8] = { 0, 1, 3, 2, 3, 4, 5, 6 };
    static uint8_t rsakey[2100], rsapub[600];
    at = 0;
    uint8_t zero = 0;
    at += put_tlv(body + at, 0x02, &zero, 1);
    for (int i = 0; i < 8; i++)
        at += ct_integer(numbers[order[i]], lengths[order[i]], body + at);
    size_t rsa_length = put_tlv(rsakey, 0x30, body, at);
    at = ct_integer(numbers[0], lengths[0], body);
    at += ct_integer(numbers[1], lengths[1], body + at);
    size_t pub_length = put_tlv(rsapub + 1, 0x30, body, at) + 1;
    rsapub[0] = 0;                                          /* the BIT STRING's unused bits */
    static const uint8_t rsa_algorithms[2][15] = {
        { 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00 },
        { 0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A },
    };
    httpasm_rsa_private_numbers prepared = {
        numbers[0], lengths[0], numbers[1], lengths[1], numbers[2], lengths[2], numbers[3], lengths[3],
        numbers[4], lengths[4], numbers[5], lengths[5], numbers[6], lengths[6],
    };
    for (int r = 0; r < 2; r++) {
        ct_key *k = &ct_keys[r == 0 ? CK_RSA : CK_RSA_PSS];
        size_t algorithm_length = r == 0 ? 15 : 13;
        k->kind = r == 0 ? HTTPASM_KEY_RSA : HTTPASM_KEY_RSA_PSS;
        k->scheme = r == 0 ? HTTPASM_TLS_SCHEME_RSA_PSS_RSAE_SHA256 : HTTPASM_TLS_SCHEME_RSA_PSS_PSS_SHA256;
        at = 0;
        memcpy(body + at, version0, 3), at += 3;
        memcpy(body + at, rsa_algorithms[r], algorithm_length), at += algorithm_length;
        at += put_tlv(body + at, 0x04, rsakey, rsa_length);
        k->der_length = put_tlv(k->der, 0x30, body, at);
        at = 0;
        memcpy(body + at, rsa_algorithms[r], algorithm_length), at += algorithm_length;
        at += put_tlv(body + at, 0x03, rsapub, pub_length);
        k->certificate_length = ct_certificate(spki, put_tlv(spki, 0x30, body, at), k->certificate);
        if (httpasm_rsa_private_key_init(&k->rsa, &prepared) != 0) {
            fprintf(stderr, "ct: the engine's RSA key did not prepare\n");
            return 1;
        }
    }
    /* the curves: PKCS#8 { 0, { id-ecPublicKey, the curve }, ECPrivateKey { 1, d, [1] point } } */
    static const struct { int index, kind; size_t size; uint8_t oid[10]; size_t oid_length; uint16_t scheme; } curves[3] = {
        { CK_P256, HTTPASM_KEY_P256, 32, { 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 }, 10,
          HTTPASM_TLS_SCHEME_ECDSA_SECP256R1_SHA256 },
        { CK_P384, HTTPASM_KEY_P384, 48, { 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x22 }, 7, HTTPASM_TLS_SCHEME_ECDSA_SECP384R1_SHA384 },
        { CK_P521, HTTPASM_KEY_P521, 66, { 0x06, 0x05, 0x2B, 0x81, 0x04, 0x00, 0x23 }, 7, HTTPASM_TLS_SCHEME_ECDSA_SECP521R1_SHA512 },
    };
    static const uint8_t ec_oid[] = { 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01 };
    for (size_t c = 0; c < 3; c++) {
        ct_key *k = &ct_keys[curves[c].index];
        size_t size = curves[c].size;
        k->kind = curves[c].kind;
        k->scheme = curves[c].scheme;
        fill(k->scalar, size, (unsigned)(600 + c));
        k->scalar[0] = 1;                                   /* below n */
        uint8_t point[133];
        int made = size == 32 ? httpasm_p256_public_key(point, k->scalar)
                 : size == 48 ? httpasm_p384_public_key(point, k->scalar) : httpasm_p521_public_key(point, k->scalar);
        if (made != 0) {
            fprintf(stderr, "ct: the engine's curve key %zu made no public key\n", c);
            return 1;
        }
        bits[0] = 0;
        memcpy(bits + 1, point, 2 * size + 1);
        uint8_t bit_string[512], ec[512], algorithm[512], alg[512];   /* (room past need: put_tlv may write 255 + 3) */
        size_t bl = put_tlv(bit_string, 0x03, bits, 2 * size + 2), e = 0;
        uint8_t one = 1;
        e += put_tlv(ec + e, 0x02, &one, 1);
        e += put_tlv(ec + e, 0x04, k->scalar, size);
        e += put_tlv(ec + e, 0xA1, bit_string, bl);
        size_t il = put_tlv(inner, 0x30, ec, e), a = 0;
        memcpy(alg + a, ec_oid, sizeof ec_oid), a += sizeof ec_oid;
        memcpy(alg + a, curves[c].oid, curves[c].oid_length), a += curves[c].oid_length;
        size_t al = put_tlv(algorithm, 0x30, alg, a);
        at = 0;
        memcpy(body + at, version0, 3), at += 3;
        memcpy(body + at, algorithm, al), at += al;
        at += put_tlv(body + at, 0x04, inner, il);
        k->der_length = put_tlv(k->der, 0x30, body, at);
        at = 0;
        memcpy(body + at, algorithm, al), at += al;
        memcpy(body + at, bit_string, bl), at += bl;
        k->certificate_length = ct_certificate(spki, put_tlv(spki, 0x30, body, at), k->certificate);
    }
    /* the Edwards keys: PKCS#8 { version, { the OID }, OCTET STRING { OCTET STRING seed } [, [1]
     * publicKey] } */
    static const struct { int index, kind; size_t size; uint8_t oid; uint16_t scheme; int v2; } edwards_keys[2] = {
        { CK_ED25519, HTTPASM_KEY_ED25519, 32, 0x70, HTTPASM_TLS_SCHEME_ED25519, 1 },
        { CK_ED448, HTTPASM_KEY_ED448, 57, 0x71, HTTPASM_TLS_SCHEME_ED448, 0 },
    };
    for (size_t d = 0; d < 2; d++) {
        ct_key *k = &ct_keys[edwards_keys[d].index];
        size_t size = edwards_keys[d].size;
        uint8_t seed[57], pub[57], curve_key[512];   /* (room past need: put_tlv may write 255 + 3) */
        k->kind = edwards_keys[d].kind;
        k->scheme = edwards_keys[d].scheme;
        fill(seed, size, (unsigned)(700 + d));
        if (size == 32) {
            httpasm_ed25519_public_key(pub, seed);
            httpasm_ed25519_private_key_init(&k->ed25519, seed);
        } else {
            httpasm_ed448_public_key(pub, seed);
            httpasm_ed448_private_key_init(&k->ed448, seed);
        }
        const uint8_t algorithm[7] = { 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, edwards_keys[d].oid };
        const uint8_t version[3] = { 0x02, 0x01, (uint8_t)edwards_keys[d].v2 };
        size_t cl = put_tlv(curve_key, 0x04, seed, size);
        bits[0] = 0;
        memcpy(bits + 1, pub, size);
        at = 0;
        memcpy(body + at, version, 3), at += 3;
        memcpy(body + at, algorithm, 7), at += 7;
        at += put_tlv(body + at, 0x04, curve_key, cl);
        if (edwards_keys[d].v2)
            at += put_tlv(body + at, 0x81, bits, size + 1);  /* [1] IMPLICIT BIT STRING */
        k->der_length = put_tlv(k->der, 0x30, body, at);
        at = 0;
        memcpy(body + at, algorithm, 7), at += 7;
        at += put_tlv(body + at, 0x03, bits, size + 1);
        k->certificate_length = ct_certificate(spki, put_tlv(spki, 0x30, body, at), k->certificate);
    }
    return 0;
}

/* A handshake to run: the client's offer, the server's configuration, what the client answers. */
typedef struct {
    const char *name;
    uint16_t suite;                             /* the client's only cipher suite */
    uint16_t share;                             /* the group of its first key share */
    uint16_t groups[2];                         /* its supported_groups (0: share's alone) */
    int server_key;                             /* CK_*: the server's key */
    uint32_t flags;                             /* the configuration's (HTTPASM_TLS_CLIENT_AUTH_*, _SERVER_GROUP_ORDER) */
    uint16_t server_groups[2];                  /* the configuration's groups (0: the library's) */
    int client_key;                             /* CK_* for the handshake's request; CT_NONE: an empty Certificate */
    int post_key;                               /* CK_* for a post-handshake request (a second one
                                                 * is then declined); CT_NONE: no request */
    int compat;                                 /* a legacy_session_id (the server's change_cipher_spec, E.4) */
    int forge;                                  /* CT_FORGE_* */
} ct_scenario;

enum { CT_FORGE_NOTHING, CT_FORGE_FINISHED, CT_FORGE_RECORD };

/* ct_client: this file's TLS 1.3 client, one connection's state (see above). */
typedef struct {
    const ct_scenario *s;
    int hash;                                   /* the suite's hash: HTTPASM_HASH_SHA256 or _SHA384 */
    size_t hash_length;
    uint16_t group;                             /* the group of the share last sent */
    uint8_t transcript[CT_TLS_BUFFER];          /* the handshake's messages so far, whole */
    size_t transcript_length;
    size_t base_length;                         /* through our Finished: post-handshake exchanges start there (4.4) */
    uint8_t scalar[66];                         /* our (EC)DH private part */
    uint8_t exponent[32];                       /* FFDHE's */
    uint8_t ek[HTTPASM_MLKEM1024_EK], dk[HTTPASM_MLKEM1024_DK];
    uint8_t share[HTTPASM_MLKEM1024_EK + 133];
    size_t share_length;
    uint8_t handshake_secret[48], client_hs[48], server_hs[48], read_secret[48], write_secret[48];
    httpasm_tls13_record_key read, write;
    int keyed;                                  /* the server's records are protected from here */
    int requested;                              /* the handshake's CertificateRequest came */
    int finished;                               /* the server's Finished came (ours is queued) */
    int answers;                                /* post-handshake requests answered */
    int key_updates;                            /* the server's KeyUpdates read */
    int alert;                                  /* the server's alert (-1: none) */
    const char *broken;                         /* what went wrong on the client's side (NULL: nothing) */
    uint8_t pending[CT_TLS_BUFFER];             /* handshake octets read, not yet a whole message */
    size_t pending_length;
    uint8_t data[4096];                         /* application data received */
    size_t data_length;
    uint8_t out[CT_TLS_BUFFER];                 /* records for the server */
    size_t out_length;
} ct_client;

static ct_client ct_the_client;
static httpasm_tls13_server_config ct_config;
static uint8_t ct_certificate_message[4096], ct_memory[160 * 1024];
static httpasm_tls13_connection ct_connection;
static unsigned ct_draws;

/* ct_draw: the server's random source: fill's octets (each draw seeded by a counter, so every
 * tier draws the same), every one of them secret until the engine publishes it. A draw never
 * fails here: the engine's refusals of a failing source are the .NET tests' (FailAt).
 *   context  unused; out, length  where the octets go. Returns 0. */
static int ct_draw(void *context, uint8_t *out, size_t length)
{
    (void)context;
    fill(out, length, 5000 + ct_draws++);
    secret(out, length);
    return 0;
}

/* ct_u16, ct_u24: v's low 16 or 24 bits as big-endian octets at p (TLS's uint16 and uint24
 * lengths; a larger v is cut, which no caller here makes).
 *   p  2 or 3 octets of room; v  the value. */
static void ct_u16(uint8_t *p, size_t v)
{
    p[0] = (uint8_t)(v >> 8), p[1] = (uint8_t)v;
}

static void ct_u24(uint8_t *p, size_t v)
{
    p[0] = (uint8_t)(v >> 16), p[1] = (uint8_t)(v >> 8), p[2] = (uint8_t)v;
}

/* ct_hash: data hashed with the suite's hash (the client hashes its whole transcript each time:
 * simpler than running hashes, and the client's cost is not under test).
 *   cl  the client (its hash); data, n  the octets; out  cl->hash_length octets of room. */
static void ct_hash(const ct_client *cl, const uint8_t *data, size_t n, uint8_t *out)
{
    if (cl->hash == HTTPASM_HASH_SHA384)
        httpasm_sha384(data, n, out);
    else
        httpasm_sha256(data, n, out);
}

/* ct_add: a whole handshake message appended to the client's transcript; one past its room
 * breaks the client (cl->broken) instead of writing past it.
 *   cl  the client; m, n  the message, its header included. */
static void ct_add(ct_client *cl, const uint8_t *m, size_t n)
{
    if (cl->transcript_length + n > sizeof cl->transcript) {
        cl->broken = "the transcript outgrew its room";
        return;
    }
    memcpy(cl->transcript + cl->transcript_length, m, n);
    cl->transcript_length += n;
}

/* ct_seal: one record sealed under the client's current write key (no padding) and appended to
 * its output for the server; a refusal (no room, a content too long) breaks the client.
 *   cl  the client; type  the inner content type; content, n  the content (2^14 at most). */
static void ct_seal(ct_client *cl, int type, const uint8_t *content, size_t n)
{
    int64_t r = httpasm_tls13_seal(&cl->write, type, content, n, 0, cl->out + cl->out_length,
                                   sizeof cl->out - cl->out_length);
    if (r < 0) {
        cl->broken = "the client's seal refused a record";
        return;
    }
    cl->out_length += (size_t)r;
}

/* ct_share: the client's private part for a group (fill's octets, fixed by the group; a curve's
 * scalar's top bits cleared so it lies below n) and its key_exchange (4.2.8.2, 4.2.8.1; the
 * hybrids' concatenations, RFC 10024: X25519MLKEM768's ML-KEM first, the SecP ones' ECDH
 * first), kept in cl->share; a group it lacks breaks the client.
 *   cl  the client; group  the NamedGroup. */
static void ct_share(ct_client *cl, uint16_t group)
{
    uint8_t seed[HTTPASM_MLKEM_SEED];
    fill(seed, sizeof seed, 910u + group);
    cl->group = group;
    switch (group) {
    case HTTPASM_TLS_GROUP_X25519:
        fill(cl->scalar, 32, 900);
        httpasm_x25519_public_key(cl->share, cl->scalar);
        cl->share_length = 32;
        break;
    case HTTPASM_TLS_GROUP_X448:
        fill(cl->scalar, 56, 901);
        httpasm_x448_public_key(cl->share, cl->scalar);
        cl->share_length = 56;
        break;
    case HTTPASM_TLS_GROUP_SECP256R1:
    case HTTPASM_TLS_GROUP_SECP256R1MLKEM768:
        fill(cl->scalar, 32, 902);
        cl->scalar[0] &= 0x7F;                              /* below n */
        httpasm_p256_public_key(cl->share, cl->scalar);
        cl->share_length = 65;
        if (group == HTTPASM_TLS_GROUP_SECP256R1MLKEM768) {
            httpasm_mlkem768_keypair(cl->ek, cl->dk, seed);
            memcpy(cl->share + 65, cl->ek, HTTPASM_MLKEM768_EK);
            cl->share_length += HTTPASM_MLKEM768_EK;
        }
        break;
    case HTTPASM_TLS_GROUP_SECP384R1:
    case HTTPASM_TLS_GROUP_SECP384R1MLKEM1024:
        fill(cl->scalar, 48, 903);
        cl->scalar[0] &= 0x7F;
        httpasm_p384_public_key(cl->share, cl->scalar);
        cl->share_length = 97;
        if (group == HTTPASM_TLS_GROUP_SECP384R1MLKEM1024) {
            httpasm_mlkem1024_keypair(cl->ek, cl->dk, seed);
            memcpy(cl->share + 97, cl->ek, HTTPASM_MLKEM1024_EK);
            cl->share_length += HTTPASM_MLKEM1024_EK;
        }
        break;
    case HTTPASM_TLS_GROUP_SECP521R1:
        fill(cl->scalar, 66, 904);
        cl->scalar[0] = 0;                                  /* below n */
        httpasm_p521_public_key(cl->share, cl->scalar);
        cl->share_length = 133;
        break;
    case HTTPASM_TLS_GROUP_FFDHE2048:
        fill(cl->exponent, sizeof cl->exponent, 905);
        httpasm_ffdhe_public_key(HTTPASM_FFDHE2048, cl->share, cl->exponent, sizeof cl->exponent);
        cl->share_length = 256;
        break;
    case HTTPASM_TLS_GROUP_X25519MLKEM768:
        httpasm_mlkem768_keypair(cl->ek, cl->dk, seed);
        memcpy(cl->share, cl->ek, HTTPASM_MLKEM768_EK);
        fill(cl->scalar, 32, 906);
        httpasm_x25519_public_key(cl->share + HTTPASM_MLKEM768_EK, cl->scalar);
        cl->share_length = HTTPASM_MLKEM768_EK + 32;
        break;
    default:
        cl->broken = "a group the client lacks";
    }
}

/* ct_shared: the shared secret of the client's share and the server's key_exchange (its length
 * checked against the group's; the hybrids' secrets concatenated in their shares' order).
 *   cl  the client (its group and private parts); share, n  the server's key_exchange; out
 *   1100 octets of room (ffdhe2048's 256 at most here). Returns the secret's octets, or 0 with
 *   cl->broken set (a wrong length, or a primitive's refusal). */
static size_t ct_shared(ct_client *cl, const uint8_t *share, size_t n, uint8_t *out)
{
    int ok = -1;
    size_t length = 0;
    switch (cl->group) {
    case HTTPASM_TLS_GROUP_X25519:
        ok = n == 32 ? httpasm_x25519(out, cl->scalar, share) : -1, length = 32;
        break;
    case HTTPASM_TLS_GROUP_X448:
        ok = n == 56 ? httpasm_x448(out, cl->scalar, share) : -1, length = 56;
        break;
    case HTTPASM_TLS_GROUP_SECP256R1:
        ok = n == 65 ? httpasm_p256_ecdh(out, cl->scalar, share) : -1, length = 32;
        break;
    case HTTPASM_TLS_GROUP_SECP384R1:
        ok = n == 97 ? httpasm_p384_ecdh(out, cl->scalar, share) : -1, length = 48;
        break;
    case HTTPASM_TLS_GROUP_SECP521R1:
        ok = n == 133 ? httpasm_p521_ecdh(out, cl->scalar, share) : -1, length = 66;
        break;
    case HTTPASM_TLS_GROUP_FFDHE2048:
        ok = n == 256 ? httpasm_ffdhe_shared(HTTPASM_FFDHE2048, out, cl->exponent, sizeof cl->exponent, share) : -1;
        length = 256;
        break;
    case HTTPASM_TLS_GROUP_X25519MLKEM768:
        if (n == HTTPASM_MLKEM768_CT + 32 && httpasm_mlkem768_decaps(out, cl->dk, share) == 0)
            ok = httpasm_x25519(out + 32, cl->scalar, share + HTTPASM_MLKEM768_CT);
        length = 64;
        break;
    case HTTPASM_TLS_GROUP_SECP256R1MLKEM768:
        if (n == 65 + HTTPASM_MLKEM768_CT && httpasm_p256_ecdh(out, cl->scalar, share) == 0)
            ok = httpasm_mlkem768_decaps(out + 32, cl->dk, share + 65);
        length = 64;
        break;
    case HTTPASM_TLS_GROUP_SECP384R1MLKEM1024:
        if (n == 97 + HTTPASM_MLKEM1024_CT && httpasm_p384_ecdh(out, cl->scalar, share) == 0)
            ok = httpasm_mlkem1024_decaps(out + 48, cl->dk, share + 97);
        length = 80;
        break;
    }
    if (ok != 0) {
        cl->broken = "the server's share made no secret";
        return 0;
    }
    return length;
}

/* ct_hello: the client's ClientHello for a share in `group` (the first one, or the second after a
 * HelloRetryRequest: the same octets but the share, 4.1.2), into the transcript and the output as
 * one plaintext record: TLS 1.3 only, the scenario's suite, its groups, the server key's scheme
 * alone (so the server's choice is known), the share, post_handshake_auth when a post-handshake
 * request is to come, and a legacy_session_id under middlebox compatibility.
 *   cl  the client (its scenario); group  the NamedGroup of its one share. */
static void ct_hello(ct_client *cl, uint16_t group)
{
    const ct_scenario *s = cl->s;
    static uint8_t m[4096];
    ct_share(cl, group);
    size_t at = 4;
    m[at++] = 3, m[at++] = 3;
    fill(m + at, 32, 800), at += 32;                        /* random */
    m[at++] = s->compat ? 32 : 0;
    if (s->compat)
        fill(m + at, 32, 801), at += 32;
    ct_u16(m + at, 2), ct_u16(m + at + 2, s->suite), at += 4;
    m[at++] = 1, m[at++] = 0;                               /* compression: null */
    size_t extensions = at;
    at += 2;
    static const uint8_t versions[] = { 0, 43, 0, 3, 2, 3, 4 };
    memcpy(m + at, versions, sizeof versions), at += sizeof versions;
    size_t count = s->groups[1] ? 2 : 1;
    ct_u16(m + at, 10), ct_u16(m + at + 2, 2 + 2 * count), ct_u16(m + at + 4, 2 * count), at += 6;
    for (size_t g = 0; g < count; g++)
        ct_u16(m + at, s->groups[0] ? s->groups[g] : s->share), at += 2;
    ct_u16(m + at, 13), ct_u16(m + at + 2, 4), ct_u16(m + at + 4, 2), ct_u16(m + at + 6, ct_keys[s->server_key].scheme), at += 8;
    ct_u16(m + at, 51), ct_u16(m + at + 2, 2 + 4 + cl->share_length), ct_u16(m + at + 4, 4 + cl->share_length);
    ct_u16(m + at + 6, group), ct_u16(m + at + 8, cl->share_length), at += 10;
    memcpy(m + at, cl->share, cl->share_length), at += cl->share_length;
    if (s->post_key != CT_NONE)
        ct_u16(m + at, 49), ct_u16(m + at + 2, 0), at += 4;   /* post_handshake_auth */
    ct_u16(m + extensions, at - extensions - 2);
    m[0] = HTTPASM_TLS_CLIENT_HELLO;
    ct_u24(m + 1, at - 4);
    ct_add(cl, m, at);
    uint8_t *r = cl->out + cl->out_length;
    r[0] = HTTPASM_TLS_CONTENT_HANDSHAKE, r[1] = 3, r[2] = 1;
    ct_u16(r + 3, at);
    memcpy(r + 5, m, at);
    cl->out_length += 5 + at;
}

/* ct_extension: a ServerHello's (or HelloRetryRequest's) extension, found by walking the fixed
 * fields then the extensions block (bounds checked: a short message finds nothing).
 *   m, n  the message, its header included; type  the ExtensionType; length  its data's octets
 *   when found. Returns its extension_data, or NULL when absent. */
static const uint8_t *ct_extension(const uint8_t *m, size_t n, unsigned type, size_t *length)
{
    size_t at = 4 + 2 + 32;
    if (at >= n)
        return NULL;
    at += 1 + m[at] + 2 + 1;                                /* session id echo, suite, compression */
    if (at + 2 > n)
        return NULL;
    size_t end = at + 2 + ((size_t)m[at] << 8 | m[at + 1]);
    at += 2;
    while (at + 4 <= end && end <= n) {
        unsigned t = (unsigned)m[at] << 8 | m[at + 1];
        size_t l = (size_t)m[at + 2] << 8 | m[at + 3];
        if (t == type) {
            *length = l;
            return m + at + 4;
        }
        at += 4 + l;
    }
    return NULL;
}

/* ct_derive: Derive-Secret (7.1) with the suite's hash; a refusal breaks the client.
 *   cl  the client; secret_in  the secret (hash_length octets); label  without "tls13 "; h  the
 *   transcript hash, or NULL for the hash of no messages; out  hash_length octets of room. */
static void ct_derive(ct_client *cl, const uint8_t *secret_in, const char *label, const uint8_t *h, uint8_t *out)
{
    if (httpasm_tls13_derive_secret(cl->hash, secret_in, (const uint8_t *)label, strlen(label), h, out) != 0)
        cl->broken = "Derive-Secret refused";
}

/* ct_sign: a CertificateVerify's content signed with one of ct_keys under its scheme: EdDSA over
 * the content itself, ECDSA (r || s, then DER's ECDSA-Sig-Value) and RSA-PSS (SHA-256, a salt of
 * its length) over its digest; the entropy and salt are fill's (the client's are not secret).
 *   k  CK_*; content, n  what is signed; out  512 octets of room. Returns the signature's
 *   octets, or 0 when the signer refused. */
static size_t ct_sign(int k, const uint8_t *content, size_t n, uint8_t *out)
{
    const ct_key *key = &ct_keys[k];
    uint8_t digest[64], raw[132], entropy[66], body[512];   /* (room past need: put_tlv may write 255 + 3) */
    fill(entropy, sizeof entropy, 990);
    size_t size = 0;
    switch (key->kind) {
    case HTTPASM_KEY_ED25519:
        httpasm_ed25519_sign(out, &key->ed25519, content, n);
        return 64;
    case HTTPASM_KEY_ED448:
        return httpasm_ed448_sign(out, &key->ed448, content, n, NULL, 0) == 0 ? 114 : 0;
    case HTTPASM_KEY_RSA:
    case HTTPASM_KEY_RSA_PSS:
        httpasm_sha256(content, n, digest);
        return httpasm_rsa_sign_pss(&key->rsa, HTTPASM_HASH_SHA256, digest, entropy, 32, out, 256) == 0 ? 256 : 0;
    case HTTPASM_KEY_P256:
        httpasm_sha256(content, n, digest);
        if (httpasm_p256_sign(raw, key->scalar, digest, 32, entropy) != 0)
            return 0;
        size = 32;
        break;
    case HTTPASM_KEY_P384:
        httpasm_sha384(content, n, digest);
        if (httpasm_p384_sign(raw, key->scalar, digest, 48, entropy) != 0)
            return 0;
        size = 48;
        break;
    case HTTPASM_KEY_P521:
        httpasm_sha512(content, n, digest);
        entropy[0] &= 1;
        if (httpasm_p521_sign(raw, key->scalar, digest, 64, entropy) != 0)
            return 0;
        size = 66;
        break;
    default:
        return 0;
    }
    size_t b = ct_integer(raw, size, body);
    b += ct_integer(raw + size, size, body + b);
    return put_tlv(out, 0x30, body, b);
}

/* ct_authenticate: the client's Certificate (the request's context; the key's certificate, or an
 * empty list for CT_NONE: declined) and, with a key, its CertificateVerify over the transcript
 * through that Certificate (4.4.3), each into the transcript and sealed under the current write
 * key (the handshake's, or after it the application's).
 *   cl  the client; key  CK_* or CT_NONE; context, context_length  the request's context (NULL
 *   and 0 for the handshake's). */
static void ct_authenticate(ct_client *cl, int key, const uint8_t *context, size_t context_length)
{
    static uint8_t m[4096];
    size_t at = 4;
    m[at++] = (uint8_t)context_length;
    memcpy(m + at, context, context_length), at += context_length;
    if (key == CT_NONE) {
        ct_u24(m + at, 0), at += 3;
    } else {
        size_t n = ct_keys[key].certificate_length;
        ct_u24(m + at, 3 + n + 2), ct_u24(m + at + 3, n), at += 6;
        memcpy(m + at, ct_keys[key].certificate, n), at += n;
        ct_u16(m + at, 0), at += 2;                         /* the entry's extensions: none */
    }
    m[0] = 11;
    ct_u24(m + 1, at - 4);
    ct_add(cl, m, at);
    ct_seal(cl, HTTPASM_TLS_CONTENT_HANDSHAKE, m, at);
    if (key == CT_NONE)
        return;
    uint8_t content[64 + 34 + 48];
    memset(content, 0x20, 64);
    memcpy(content + 64, "TLS 1.3, client CertificateVerify", 34);   /* (its 0 octet too) */
    ct_hash(cl, cl->transcript, cl->transcript_length, content + 98);
    size_t signature = ct_sign(key, content, 98 + cl->hash_length, m + 8);
    if (signature == 0) {
        cl->broken = "the client's key did not sign";
        return;
    }
    m[0] = 15;
    ct_u24(m + 1, 4 + signature);
    ct_u16(m + 4, ct_keys[key].scheme);
    ct_u16(m + 6, signature);
    ct_add(cl, m, 8 + signature);
    ct_seal(cl, HTTPASM_TLS_CONTENT_HANDSHAKE, m, 8 + signature);
}

/* ct_finished: the client's Finished over its transcript, into the transcript and sealed.
 *   cl  the client; base  the Base Key (4.4: its handshake traffic secret, or after the handshake
 *   its current application one); forged  nonzero to flip verify_data's first bit (the server
 *   must answer decrypt_error, its verdict the only public outcome of the compare). */
static void ct_finished(ct_client *cl, const uint8_t *base, int forged)
{
    uint8_t m[4 + 48], h[48];
    ct_hash(cl, cl->transcript, cl->transcript_length, h);
    httpasm_tls13_finished(cl->hash, base, h, m + 4);
    m[0] = 20;
    ct_u24(m + 1, cl->hash_length);
    if (forged)
        m[4] ^= 1;
    ct_add(cl, m, 4 + cl->hash_length);
    ct_seal(cl, HTTPASM_TLS_CONTENT_HANDSHAKE, m, 4 + cl->hash_length);
}

/* ct_next_key: an application traffic secret replaced by its next generation (7.2), and its
 * record key made from it (sequence 0 again).
 *   cl  the client (its suite and hash); secret_io  the secret, replaced; key  the key, remade. */
static void ct_next_key(ct_client *cl, uint8_t *secret_io, httpasm_tls13_record_key *key)
{
    uint8_t next[48];
    httpasm_tls13_update_secret(cl->hash, secret_io, next);
    memcpy(secret_io, next, cl->hash_length);
    httpasm_tls13_record_key_init(key, cl->s->suite, secret_io);
}

/* ct_key_update: a KeyUpdate of the client's sealed under its current write key, then its next
 * write key (the order 4.7.3 gives: the message is the old key's last record).
 *   cl  the client; request  1 for update_requested (the server must answer with its own). */
static void ct_key_update(ct_client *cl, int request)
{
    const uint8_t m[5] = { 24, 0, 0, 1, (uint8_t)request };
    ct_seal(cl, HTTPASM_TLS_CONTENT_HANDSHAKE, m, sizeof m);
    ct_next_key(cl, cl->write_secret, &cl->write);
}

/* ct_message: one whole handshake message from the server, handled: ServerHello (the handshake
 * keys), HelloRetryRequest (message_hash, the second hello), EncryptedExtensions,
 * CertificateRequest (in the handshake: noted; after it: answered at once, the first with the
 * scenario's post_key, later ones declined), Certificate and CertificateVerify (taken into the
 * transcript: the server's proofs are the other tests'), Finished (verified; the application
 * keys; our Certificate and CertificateVerify when asked, our Finished), KeyUpdate (our read key
 * moved; ours when asked). Anything else breaks the client.
 *   cl  the client; m, n  the message, its header included. */
static void ct_message(ct_client *cl, const uint8_t *m, size_t n)
{
    static const uint8_t hrr_random[32] = {
        0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
        0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
    };
    uint8_t h[48], expected[48];
    size_t length = 0;
    const uint8_t *p;
    switch (m[0]) {
    case 2:
        if (n >= 38 && memcmp(m + 6, hrr_random, 32) == 0) {
            /* HelloRetryRequest: the first hello becomes message_hash (4.4.1), then the second */
            ct_hash(cl, cl->transcript, cl->transcript_length, h);
            cl->transcript[0] = 254, cl->transcript[1] = 0, cl->transcript[2] = 0;
            cl->transcript[3] = (uint8_t)cl->hash_length;
            memcpy(cl->transcript + 4, h, cl->hash_length);
            cl->transcript_length = 4 + cl->hash_length;
            ct_add(cl, m, n);
            p = ct_extension(m, n, 51, &length);
            if (p == NULL || length != 2) {
                cl->broken = "a HelloRetryRequest without its group";
                return;
            }
            ct_hello(cl, (uint16_t)(p[0] << 8 | p[1]));
            return;
        }
        ct_add(cl, m, n);
        p = ct_extension(m, n, 51, &length);
        if (p == NULL || length < 4) {
            cl->broken = "a ServerHello without its share";
            return;
        }
        {
            static uint8_t shared[1100], early[48], derived[48];
            size_t secret_length = ct_shared(cl, p + 4, length - 4, shared);
            if (secret_length == 0)
                return;
            httpasm_tls13_extract(cl->hash, NULL, 0, NULL, 0, early);
            ct_derive(cl, early, "derived", NULL, derived);
            httpasm_tls13_extract(cl->hash, derived, cl->hash_length, shared, secret_length, cl->handshake_secret);
            ct_hash(cl, cl->transcript, cl->transcript_length, h);
            ct_derive(cl, cl->handshake_secret, "c hs traffic", h, cl->client_hs);
            ct_derive(cl, cl->handshake_secret, "s hs traffic", h, cl->server_hs);
            httpasm_tls13_record_key_init(&cl->read, cl->s->suite, cl->server_hs);
            httpasm_tls13_record_key_init(&cl->write, cl->s->suite, cl->client_hs);
            cl->keyed = 1;
        }
        return;
    case 8:                                                 /* EncryptedExtensions */
    case 11:                                                /* the server's Certificate */
    case 15:                                                /* its CertificateVerify */
        ct_add(cl, m, n);
        return;
    case 13:
        if (!cl->finished) {
            cl->requested = 1;
            ct_add(cl, m, n);
            return;
        }
        /* post-handshake (4.7.2): over ClientHello .. our Finished + the request, each answer */
        {
            uint8_t context[256];
            size_t context_length = n > 4 ? m[4] : 0;
            memcpy(context, m + 5, context_length);
            cl->transcript_length = cl->base_length;
            ct_add(cl, m, n);
            ct_authenticate(cl, cl->answers == 0 ? cl->s->post_key : CT_NONE, context, context_length);
            ct_finished(cl, cl->write_secret, 0);
            cl->transcript_length = cl->base_length;
            cl->answers++;
        }
        return;
    case 20:
        ct_hash(cl, cl->transcript, cl->transcript_length, h);
        httpasm_tls13_finished(cl->hash, cl->server_hs, h, expected);
        if (n != 4 + cl->hash_length || memcmp(m + 4, expected, cl->hash_length) != 0) {
            cl->broken = "the server's Finished did not verify";
            return;
        }
        ct_add(cl, m, n);
        {
            static uint8_t derived[48], master[48];
            ct_derive(cl, cl->handshake_secret, "derived", NULL, derived);
            httpasm_tls13_extract(cl->hash, derived, cl->hash_length, NULL, 0, master);
            ct_hash(cl, cl->transcript, cl->transcript_length, h);
            ct_derive(cl, master, "c ap traffic", h, cl->write_secret);
            ct_derive(cl, master, "s ap traffic", h, cl->read_secret);
            httpasm_tls13_record_key_init(&cl->read, cl->s->suite, cl->read_secret);
        }
        if (cl->requested)
            ct_authenticate(cl, cl->s->client_key, NULL, 0);
        ct_finished(cl, cl->client_hs, cl->s->forge == CT_FORGE_FINISHED);
        httpasm_tls13_record_key_init(&cl->write, cl->s->suite, cl->write_secret);
        cl->base_length = cl->transcript_length;
        cl->finished = 1;
        return;
    case 24:
        if (n != 5) {
            cl->broken = "a KeyUpdate of the wrong length";
            return;
        }
        ct_next_key(cl, cl->read_secret, &cl->read);
        cl->key_updates++;
        if (m[4] == 1)
            ct_key_update(cl, 0);
        return;
    default:
        cl->broken = "a handshake message the client does not take";
    }
}

/* ct_read: the server's octets taken by the client, record by record (the engine queues whole
 * records): protected ones opened under the read key in force at each (a key changes at a
 * record's end), handshake octets gathered into whole messages and each handled at once
 * (ct_message), alerts and application data kept; anything else breaks the client.
 *   cl  the client; in, n  the octets (public: on the wire). */
static void ct_read(ct_client *cl, const uint8_t *in, size_t n)
{
    static uint8_t record[HTTPASM_TLS_RECORD_HEADER + HTTPASM_TLS_CIPHERTEXT_MAX];
    size_t at = 0;
    while (at < n && cl->broken == NULL) {
        int64_t length = httpasm_tls_record_length(in + at, n - at);
        if (length <= 0) {
            cl->broken = "the server's output is not whole records";
            return;
        }
        memcpy(record, in + at, (size_t)length);
        at += (size_t)length;
        uint8_t type = record[0];
        int64_t content = length - HTTPASM_TLS_RECORD_HEADER;
        if (type == HTTPASM_TLS_CONTENT_CHANGE_CIPHER_SPEC)
            continue;                                       /* (E.4: dropped) */
        if (type == HTTPASM_TLS_CONTENT_APPLICATION_DATA) {
            content = cl->keyed ? httpasm_tls13_open(&cl->read, record, (size_t)length, &type) : -1;
            if (content < 0) {
                cl->broken = "a server record did not open";
                return;
            }
        }
        const uint8_t *c = record + HTTPASM_TLS_RECORD_HEADER;
        if (type == HTTPASM_TLS_CONTENT_ALERT) {
            cl->alert = content == 2 ? c[1] : 256;
            continue;
        }
        if (type == HTTPASM_TLS_CONTENT_APPLICATION_DATA) {
            if (cl->data_length + (size_t)content > sizeof cl->data) {
                cl->broken = "more application data than the test sent";
                return;
            }
            memcpy(cl->data + cl->data_length, c, (size_t)content);
            cl->data_length += (size_t)content;
            continue;
        }
        if (type != HTTPASM_TLS_CONTENT_HANDSHAKE || cl->pending_length + (size_t)content > sizeof cl->pending) {
            cl->broken = "a record the client cannot take";
            return;
        }
        memcpy(cl->pending + cl->pending_length, c, (size_t)content);
        cl->pending_length += (size_t)content;
        while (cl->pending_length >= 4 && cl->broken == NULL) {
            static uint8_t message[CT_TLS_BUFFER];
            size_t m = 4 + ((size_t)cl->pending[1] << 16 | (size_t)cl->pending[2] << 8 | cl->pending[3]);
            if (m > cl->pending_length)
                break;
            memcpy(message, cl->pending, m);
            memmove(cl->pending, cl->pending + m, cl->pending_length - m);
            cl->pending_length -= m;
            ct_message(cl, message, m);
        }
    }
}

/* What the server reported over one ct_pump. */
typedef struct {
    unsigned kinds;                             /* 1 << each HTTPASM_TLS_EVENT_* seen */
    uint32_t alert;                             /* a failure's alert */
    uint8_t data[4096];                         /* application data delivered (public once taken) */
    size_t data_length;
    uint8_t early[4096];                        /* 0-RTT data delivered (4e: EARLY_DATA, public once taken) */
    size_t early_length;
    uint32_t connected;                         /* CONNECTED's flags (4e: RESUMED, EARLY_*) */
} ct_events;

/* ct_pump: the client's records to the server, one receive each (what it reports kept in ev; a
 * failure stops the feeding), then the server's output to the client (marked public first: it
 * is on the wire); again until neither side has anything to send (32 rounds at most).
 *   cl  the client; ev  zeroed, then the events, a failure's alert, the data delivered. */
static void ct_pump(ct_client *cl, ct_events *ev)
{
    memset(ev, 0, sizeof *ev);
    for (int round = 0; round < 32 && cl->broken == NULL; round++) {
        int moved = 0;
        size_t at = 0;
        while (at < cl->out_length) {
            httpasm_tls13_event e;
            int64_t taken = httpasm_tls13_receive(&ct_connection, cl->out + at, cl->out_length - at, &e);
            ev->kinds |= 1u << e.kind;
            if (taken <= 0) {
                ev->alert = e.alert;
                break;
            }
            if (e.kind == HTTPASM_TLS_EVENT_DATA) {
                public(e.data, e.length);                   /* the caller's to read now */
                if (ev->data_length + e.length <= sizeof ev->data) {
                    memcpy(ev->data + ev->data_length, e.data, e.length);
                    ev->data_length += e.length;
                }
            }
            at += (size_t)taken;
            moved = 1;
        }
        cl->out_length = 0;
        const uint8_t *queued;
        size_t n = httpasm_tls13_output(&ct_connection, &queued);
        if (n > 0) {
            public(queued, n);
            ct_read(cl, queued, n);
            httpasm_tls13_output_done(&ct_connection, n);
            moved = 1;
        }
        if (!moved)
            break;
    }
}

/* ct_handshake: one scenario: the server configured and started, the handshake pumped through,
 * then (unless a forgery ends it) application data each way, a KeyUpdate asked by each side,
 * the post-handshake requests, a forged record, close_notify each way; each step's outcome
 * checked (a failure is counted and printed with the scenario's name), the connection wiped.
 *   s  the scenario; tier  its name, for the messages. */
static void ct_handshake(const ct_scenario *s, const char *tier)
{
    ct_client *cl = &ct_the_client;
    memset(cl, 0, sizeof *cl);
    cl->s = s;
    cl->alert = -1;
    cl->hash = s->suite == HTTPASM_TLS_AES_256_GCM_SHA384 ? HTTPASM_HASH_SHA384 : HTTPASM_HASH_SHA256;
    cl->hash_length = cl->hash == HTTPASM_HASH_SHA384 ? 48 : 32;
    char what[200];
    memset(&ct_config, 0, sizeof ct_config);
    ct_config.key = &ct_server_keys[s->server_key];
    ct_config.random = ct_draw;
    ct_config.flags = s->flags;
    for (int g = 0; g < 2 && s->server_groups[g]; g++)
        ct_config.groups[ct_config.group_count++] = s->server_groups[g];
    const uint8_t *chain[1] = { ct_keys[s->server_key].certificate };
    size_t lengths[1] = { ct_keys[s->server_key].certificate_length };
    snprintf(what, sizeof what, "the engine (%s): its configuration", s->name);
    if (httpasm_tls13_server_config_init(&ct_config, chain, lengths, 1, ct_certificate_message, sizeof ct_certificate_message) != 0
        || ct_config.memory > sizeof ct_memory
        || httpasm_tls13_server_init(&ct_connection, &ct_config, ct_memory, ct_config.memory) != 0) {
        expect(0, what, tier);
        return;
    }
    ct_events ev;
    ct_hello(cl, s->share);
    ct_pump(cl, &ev);
    if (s->forge == CT_FORGE_FINISHED) {
        snprintf(what, sizeof what, "the engine (%s): decrypt_error", s->name);
        expect(cl->broken == NULL && (ev.kinds & 1u << HTTPASM_TLS_EVENT_FAILED) && ev.alert == HTTPASM_TLS_ALERT_DECRYPT_ERROR
               && cl->alert == HTTPASM_TLS_ALERT_DECRYPT_ERROR, what, tier);
        httpasm_tls13_wipe(&ct_connection);
        return;
    }
    uint32_t suite = 0, group = 0, scheme = 0;
    snprintf(what, sizeof what, "the engine (%s): the handshake (%s)", s->name, cl->broken ? cl->broken : "the server refused");
    expect(cl->broken == NULL && (ev.kinds & 1u << HTTPASM_TLS_EVENT_CONNECTED)
           && httpasm_tls13_negotiated(&ct_connection, &suite, &group, &scheme) == 2 && suite == s->suite
           && scheme == ct_keys[s->server_key].scheme, what, tier);
    if (cl->broken || !(ev.kinds & 1u << HTTPASM_TLS_EVENT_CONNECTED)) {
        httpasm_tls13_wipe(&ct_connection);
        return;
    }
    int expected_count = (s->flags & (HTTPASM_TLS_CLIENT_AUTH_REQUEST | HTTPASM_TLS_CLIENT_AUTH_REQUIRE)) == 0 ? -1
                       : s->client_key == CT_NONE ? 0 : 1;
    snprintf(what, sizeof what, "the engine (%s): the client's chain", s->name);
    expect(httpasm_tls13_peer_certificates(&ct_connection, NULL, NULL) == expected_count, what, tier);

    /* application data each way: ours secret, the client's opened under the server's secret key */
    static uint8_t data[300], back[200];
    fill(data, sizeof data, 1100);
    secret(data, sizeof data);
    snprintf(what, sizeof what, "the engine (%s): application data out", s->name);
    expect(httpasm_tls13_send(&ct_connection, data, sizeof data) == (int64_t)sizeof data, what, tier);
    public(data, sizeof data);
    ct_pump(cl, &ev);
    expect(cl->broken == NULL && cl->data_length == sizeof data && memcmp(cl->data, data, sizeof data) == 0, what, tier);
    fill(back, sizeof back, 1101);
    ct_seal(cl, HTTPASM_TLS_CONTENT_APPLICATION_DATA, back, sizeof back);
    ct_pump(cl, &ev);
    snprintf(what, sizeof what, "the engine (%s): application data in", s->name);
    expect(ev.data_length == sizeof back && memcmp(ev.data, back, sizeof back) == 0, what, tier);

    /* KeyUpdates: the client's asking for the server's (which its next send carries), then the
     * server's asking for the client's; data under the new keys each way */
    ct_key_update(cl, 1);
    ct_pump(cl, &ev);
    cl->data_length = 0;
    secret(data, 100);
    snprintf(what, sizeof what, "the engine (%s): KeyUpdates", s->name);
    expect(httpasm_tls13_send(&ct_connection, data, 100) == 100, what, tier);
    public(data, 100);
    ct_pump(cl, &ev);
    expect(cl->key_updates == 1 && cl->data_length == 100 && memcmp(cl->data, data, 100) == 0, what, tier);
    expect(httpasm_tls13_key_update(&ct_connection, 1) == 0, what, tier);
    ct_pump(cl, &ev);
    ct_seal(cl, HTTPASM_TLS_CONTENT_APPLICATION_DATA, back, 50);
    ct_pump(cl, &ev);
    expect(cl->broken == NULL && cl->key_updates == 2 && ev.data_length == 50 && memcmp(ev.data, back, 50) == 0, what, tier);

    /* post-handshake authentication: answered with post_key's certificate, then declined */
    if (s->post_key != CT_NONE) {
        for (int round = 0; round < 2; round++) {
            snprintf(what, sizeof what, "the engine (%s): post-handshake authentication %d", s->name, round + 1);
            expect(httpasm_tls13_request_certificate(&ct_connection) == 0, what, tier);
            ct_pump(cl, &ev);
            expect(cl->broken == NULL && (ev.kinds & 1u << HTTPASM_TLS_EVENT_AUTHENTICATED)
                   && httpasm_tls13_peer_certificates(&ct_connection, NULL, NULL) == (round == 0 ? 1 : 0), what, tier);
        }
    }

    if (s->forge == CT_FORGE_RECORD) {
        /* a record whose tag does not verify: bad_record_mac, the verdict public by design */
        ct_seal(cl, HTTPASM_TLS_CONTENT_APPLICATION_DATA, back, 60);
        cl->out[cl->out_length - 1] ^= 1;
        ct_pump(cl, &ev);
        snprintf(what, sizeof what, "the engine (%s): bad_record_mac", s->name);
        expect((ev.kinds & 1u << HTTPASM_TLS_EVENT_FAILED) && ev.alert == HTTPASM_TLS_ALERT_BAD_RECORD_MAC
               && cl->alert == HTTPASM_TLS_ALERT_BAD_RECORD_MAC, what, tier);
        httpasm_tls13_wipe(&ct_connection);
        return;
    }

    /* close_notify each way */
    snprintf(what, sizeof what, "the engine (%s): close_notify", s->name);
    expect(httpasm_tls13_close(&ct_connection) == 0, what, tier);
    ct_pump(cl, &ev);
    expect(cl->alert == 0, what, tier);
    static const uint8_t close_notify[2] = { 1, 0 };
    ct_seal(cl, HTTPASM_TLS_CONTENT_ALERT, close_notify, 2);
    ct_pump(cl, &ev);
    expect(cl->broken == NULL && (ev.kinds & 1u << HTTPASM_TLS_EVENT_CLOSED), what, tier);
    httpasm_tls13_wipe(&ct_connection);
}

/* The handshakes: every group (the client's share in it; the server takes it), each server key
 * kind, each suite, and the paths around them. */
static const ct_scenario ct_scenarios[] = {
    { "x25519, AES-128-GCM, Ed25519, compatibility mode", HTTPASM_TLS_AES_128_GCM_SHA256, HTTPASM_TLS_GROUP_X25519,
      { 0 }, CK_ED25519, 0, { 0 }, CT_NONE, CT_NONE, 1, CT_FORGE_NOTHING },
    { "x448, AES-256-GCM, Ed448", HTTPASM_TLS_AES_256_GCM_SHA384, HTTPASM_TLS_GROUP_X448,
      { 0 }, CK_ED448, 0, { 0 }, CT_NONE, CT_NONE, 0, CT_FORGE_NOTHING },
    { "secp256r1, ChaCha20-Poly1305, ECDSA P-256", HTTPASM_TLS_CHACHA20_POLY1305_SHA256, HTTPASM_TLS_GROUP_SECP256R1,
      { 0 }, CK_P256, 0, { 0 }, CT_NONE, CT_NONE, 0, CT_FORGE_NOTHING },
    { "secp384r1, AES-256-GCM, ECDSA P-384", HTTPASM_TLS_AES_256_GCM_SHA384, HTTPASM_TLS_GROUP_SECP384R1,
      { 0 }, CK_P384, 0, { 0 }, CT_NONE, CT_NONE, 0, CT_FORGE_NOTHING },
    { "secp521r1, AES-128-GCM, ECDSA P-521", HTTPASM_TLS_AES_128_GCM_SHA256, HTTPASM_TLS_GROUP_SECP521R1,
      { 0 }, CK_P521, 0, { 0 }, CT_NONE, CT_NONE, 0, CT_FORGE_NOTHING },
    { "ffdhe2048, AES-128-GCM, RSA-PSS (rsaEncryption)", HTTPASM_TLS_AES_128_GCM_SHA256, HTTPASM_TLS_GROUP_FFDHE2048,
      { 0 }, CK_RSA, 0, { 0 }, CT_NONE, CT_NONE, 0, CT_FORGE_NOTHING },
    { "X25519MLKEM768, ChaCha20-Poly1305, RSA-PSS (id-RSASSA-PSS)", HTTPASM_TLS_CHACHA20_POLY1305_SHA256,
      HTTPASM_TLS_GROUP_X25519MLKEM768, { 0 }, CK_RSA_PSS, 0, { 0 }, CT_NONE, CT_NONE, 0, CT_FORGE_NOTHING },
    { "SecP256r1MLKEM768, AES-128-GCM, Ed25519, a P-256 client", HTTPASM_TLS_AES_128_GCM_SHA256,
      HTTPASM_TLS_GROUP_SECP256R1MLKEM768, { 0 }, CK_ED25519, HTTPASM_TLS_CLIENT_AUTH_REQUEST, { 0 }, CK_P256, CT_NONE, 0,
      CT_FORGE_NOTHING },
    { "SecP384r1MLKEM1024, AES-256-GCM, ECDSA P-256, an RSA client required", HTTPASM_TLS_AES_256_GCM_SHA384,
      HTTPASM_TLS_GROUP_SECP384R1MLKEM1024, { 0 }, CK_P256, HTTPASM_TLS_CLIENT_AUTH_REQUIRE, { 0 }, CK_RSA, CT_NONE, 0,
      CT_FORGE_NOTHING },
    { "a HelloRetryRequest (x25519's share, secp256r1 the server's first)", HTTPASM_TLS_AES_128_GCM_SHA256,
      HTTPASM_TLS_GROUP_X25519, { HTTPASM_TLS_GROUP_X25519, HTTPASM_TLS_GROUP_SECP256R1 }, CK_ED25519,
      HTTPASM_TLS_SERVER_GROUP_ORDER, { HTTPASM_TLS_GROUP_SECP256R1, HTTPASM_TLS_GROUP_X25519 }, CT_NONE, CT_NONE, 1,
      CT_FORGE_NOTHING },
    { "post-handshake authentication (declined in the handshake; Ed448, then declined)", HTTPASM_TLS_AES_128_GCM_SHA256,
      HTTPASM_TLS_GROUP_X25519, { 0 }, CK_ED25519, HTTPASM_TLS_CLIENT_AUTH_REQUEST, { 0 }, CT_NONE, CK_ED448, 0,
      CT_FORGE_NOTHING },
    { "a forged Finished", HTTPASM_TLS_AES_128_GCM_SHA256, HTTPASM_TLS_GROUP_X25519,
      { 0 }, CK_ED25519, 0, { 0 }, CT_NONE, CT_NONE, 0, CT_FORGE_FINISHED },
    { "a forged record", HTTPASM_TLS_CHACHA20_POLY1305_SHA256, HTTPASM_TLS_GROUP_X25519,
      { 0 }, CK_ED25519, 0, { 0 }, CT_NONE, CT_NONE, 0, CT_FORGE_RECORD },
};

/* ---- the engine: whole TLS 1.3 handshakes through the client engine -------------------------
 * The client engine (M2 step 4d) against the server engine. A client connection's secrets: its
 * key for client authentication (ct_server_keys: loaded from the secret PEM texts above), every
 * octet its random source draws (ct_draw: the client random and the legacy_session_id, which the
 * engine publishes as parts of its ClientHello once built; the shares' private parts; the
 * signatures' salts and hedging), everything derived from them (shared secrets, traffic secrets,
 * record keys), and application data (secret when the client sends it; opened under a secret key
 * when it receives it). What the client engine publishes by design is what the server engine
 * does (see above): the handshake messages it sends once built, those it receives once opened, an
 * opened record's content type and length, ECDSA's r and s before their DER. The server is the
 * library's 4c engine with no secret of its own - its key loaded from the public DER file
 * (ct_peer_keys), its draws unmarked (ct_peer_draw) - and the client's output reaches it marked
 * public (on the wire), so memcheck's reports can come from the client's side only. Down every
 * path a client secret takes: the library's own offer (two shares, X25519MLKEM768's and x25519's,
 * the one not taken wiped), each group's key exchange, each kind of server key's CertificateVerify
 * verified, each kind of client key signing its own, the three suites, a HelloRetryRequest (a
 * second share drawn), client authentication declined (an empty Certificate), post-handshake
 * requests answered and declined, KeyUpdates both ways, application data both ways, close_notify
 * both ways, a forged record. No forged Finished: the server engine cannot be made to send one,
 * and the client's comparison of a bad one runs a good one's instructions up to its verdict,
 * which is public by design. */

/* A client handshake to run: the client's offer and key, the server's configuration. */
typedef struct {
    const char *name;
    uint16_t suite;                             /* the client's only suite (0: the library's three) */
    uint16_t groups[2];                         /* its groups, a share for the first alone (0: the
                                                 * library's 13, two shares) */
    uint16_t group;                             /* the group the handshake must end in */
    int server_key;                             /* CK_*: the server's key (its public copy) */
    uint32_t flags;                             /* the server configuration's */
    uint16_t server_groups[2];                  /* the server configuration's groups (0: the library's) */
    int client_key;                             /* CK_*: the client's key, secret; CT_NONE: none, a
                                                 * request declined with an empty Certificate */
    int post;                                   /* post_handshake_auth offered: two requests after */
    int forge;                                  /* CT_FORGE_RECORD: a server record forged */
    int names;                                  /* 4f: a server_name through the server's SNI
                                                 * callback, both sides' protocols and key logs
                                                 * (ct_name_both); 0 in the scenarios before 4f */
    int compress;                               /* 4g: both configurations compress their
                                                 * Certificates in every algorithm, each side's
                                                 * going compressed and decoded by the other (RFC
                                                 * 8879); 0 in the scenarios before 4g */
} ct_client_scenario;

static httpasm_private_key ct_peer_keys[CK_COUNT];
static httpasm_tls13_client_config ct_client_config;
static httpasm_tls13_server_config ct_peer_config;
static uint8_t ct_client_certificate_message[8192], ct_peer_certificate_message[8192];  /* (4g: the compressed ones too) */
static uint8_t ct_client_memory[160 * 1024], ct_peer_memory[160 * 1024];
static uint8_t ct_wire[CT_TLS_BUFFER];          /* one side's output, in flight to the other */
static httpasm_tls13_connection ct_client_connection, ct_peer;
static unsigned ct_peer_draws;
static int ct_forge_next;                       /* the server's next output: its last octet flipped */
static int ct_server_secret;                    /* (M3 step 9c) the server's secrets are the ones under test (ct_tls12's
                                                   second pass): its output is marked public before the client - then
                                                   the side holding nothing secret - takes it, as the client's is */

/* ct_peer_draw: the server's random source here: fill's octets, unmarked (the server's secrets are
 * not under test in these handshakes).
 *   context  unused; out, length  where the octets go. Returns 0. */
static int ct_peer_draw(void *context, uint8_t *out, size_t length)
{
    (void)context;
    fill(out, length, 9000 + ct_peer_draws++);
    return 0;
}

/* The sessions a client saved from its TICKET events (4e: ct_resumption's), the last first out of
 * room: each holds its PSK, secret as the resumption secret it came from. */
static uint8_t ct_sessions[8][512];
static size_t ct_session_lengths[8];
static unsigned ct_session_count;

/* ct_keep_tickets: a TICKET event's tickets saved (httpasm_tls13_session_save) while they are
 * still the connection's (until its next receive).
 *   c  the client connection; count  the event's length. */
static void ct_keep_tickets(httpasm_tls13_connection *c, size_t count)
{
    for (size_t i = 0; i < count && ct_session_count < 8; i++) {
        int64_t n = httpasm_tls13_session_save(c, i, ct_sessions[ct_session_count], sizeof ct_sessions[0]);
        if (n > 0)
            ct_session_lengths[ct_session_count++] = (size_t)n;
    }
}

/* ct_feed: octets to a connection, one receive each, until they are taken or it fails; what it
 * reports kept in ev (application data marked public first: the caller's to read).
 *   c  the connection; in, n  whole records (opened in place: the caller's copy); ev  the
 *   events so far. */
static void ct_feed(httpasm_tls13_connection *c, uint8_t *in, size_t n, ct_events *ev)
{
    size_t at = 0;
    while (at < n) {
        httpasm_tls13_event e;
        int64_t taken = httpasm_tls13_receive(c, in + at, n - at, &e);
        ev->kinds |= 1u << e.kind;
        if (taken <= 0) {                       /* a failure (whole records never answer 0) */
            ev->alert = e.alert;
            return;
        }
        if (e.kind == HTTPASM_TLS_EVENT_DATA) {
            public(e.data, e.length);
            if (ev->data_length + e.length <= sizeof ev->data) {
                memcpy(ev->data + ev->data_length, e.data, e.length);
                ev->data_length += e.length;
            }
        }
        if (e.kind == HTTPASM_TLS_EVENT_EARLY_DATA) {
            public(e.data, e.length);           /* (the caller's to read, as DATA's) */
            if (ev->early_length + e.length <= sizeof ev->early) {
                memcpy(ev->early + ev->early_length, e.data, e.length);
                ev->early_length += e.length;
            }
        }
        if (e.kind == HTTPASM_TLS_EVENT_CONNECTED)
            ev->connected = e.flags;
        if (e.kind == HTTPASM_TLS_EVENT_TICKET)
            ct_keep_tickets(c, e.length);
        at += (size_t)taken;
    }
}

/* ct_pair_pump: the client's output to the server (marked public first: it is on the wire), then
 * the server's to the client (its last octet flipped once when ct_forge_next is set); again until
 * neither side has anything to send (32 rounds at most). Each side's output is copied to ct_wire
 * before it is fed: the receiver opens records in place, and the sender's span is not its to write.
 *   client_ev, server_ev  zeroed, then what each side reported. */
static void ct_pair_pump(ct_events *client_ev, ct_events *server_ev)
{
    memset(client_ev, 0, sizeof *client_ev);
    memset(server_ev, 0, sizeof *server_ev);
    for (int round = 0; round < 32; round++) {
        int moved = 0;
        const uint8_t *queued;
        size_t n = httpasm_tls13_output(&ct_client_connection, &queued);
        if (n > 0 && n <= sizeof ct_wire) {
            public(queued, n);
            memcpy(ct_wire, queued, n);
            httpasm_tls13_output_done(&ct_client_connection, n);
            ct_feed(&ct_peer, ct_wire, n, server_ev);
            moved = 1;
        }
        n = httpasm_tls13_output(&ct_peer, &queued);
        if (n > 0 && n <= sizeof ct_wire) {
            if (ct_server_secret)
                public(queued, n);              /* (M3 step 9c: on the wire, as the client's output above) */
            memcpy(ct_wire, queued, n);
            httpasm_tls13_output_done(&ct_peer, n);
            if (ct_forge_next) {
                ct_wire[n - 1] ^= 1;            /* the last record's tag */
                ct_forge_next = 0;
            }
            ct_feed(&ct_client_connection, ct_wire, n, client_ev);
            moved = 1;
        }
        if (!moved)
            break;
    }
}

/* ---- 4f's names, protocols and key logs under the check ----------------------------------------
 * A named hello (the client's server_name, the server's SNI callback, both sides' name hashes),
 * both sides' protocol lists (the server's choice, its hash, a ticket's and a session's copies),
 * and both sides' key logs, whose callback gets every secret of the schedule as it is made: the
 * engines hand each over by pointer and length, and memcheck checks here that nothing of theirs
 * branches on its octets or addresses memory by them on the way (RFC 9850's log is a deliberate
 * export of the secrets: what the callback does with them is the caller's). The name, the
 * protocols, the labels and the client random are public by design (all on the wire). */
static const uint8_t ct_alpn[] = { 2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1' };
static const char ct_server_name[] = "ct.example";
static uint8_t ct_logged[64];                   /* the last secret logged: a copy, never read */
static unsigned ct_log_lines, ct_sni_calls;     /* the key logs' lines and the SNI callback's calls */
static int ct_naming;                           /* ct_resume_pair's pairs named (ct_name_both) */

/* ct_keylog: both configurations' key log: the secret copied as a caller's log would take it
 * (memcpy: nothing branches on its octets; the length, the suite's hash's, is public), the line
 * counted.
 *   context  unused; label  the line's label; client_random  the hello's random; secret, length
 *   the secret (48 octets at most: SHA-384's). */
static void ct_keylog(void *context, const char *label, const uint8_t client_random[32], const uint8_t *secret,
                      size_t length)
{
    (void)context;
    (void)label;
    (void)client_random;
    memcpy(ct_logged, secret, length <= sizeof ct_logged ? length : sizeof ct_logged);
    ct_log_lines++;
}

/* ct_sni: the server's SNI callback: the configuration kept for ct_server_name (the hello's name,
 * public), unrecognized_name for any other.
 *   context  unused; name, length  the hello's host_name; config  the connection's (unchanged).
 *   Returns 0, or 112 (unrecognized_name). */
static int ct_sni(void *context, const uint8_t *name, size_t length, const httpasm_tls13_server_config **config)
{
    (void)context;
    (void)config;
    ct_sni_calls++;
    return length == sizeof ct_server_name - 1 && memcmp(name, ct_server_name, length) == 0 ? 0 : 112;
}

/* ct_name_both: 4f's settings on both configurations, after their memsets and before their
 * inits: the same two protocols on each (h2 first: the server's choice), both key logs, and the
 * server's SNI callback (which also makes its init keep the peer-chain span). */
static void ct_name_both(void)
{
    ct_peer_config.alpn = ct_alpn;
    ct_peer_config.alpn_length = sizeof ct_alpn;
    ct_peer_config.keylog = ct_keylog;
    ct_peer_config.sni = ct_sni;
    ct_client_config.alpn = ct_alpn;
    ct_client_config.alpn_length = sizeof ct_alpn;
    ct_client_config.keylog = ct_keylog;
}

/* ct_named: whether both connections report 4f's outcome: the server the hello's name, both the
 * protocol h2 (the server's first, which the client offered).
 *   Returns 1 when they do, else 0. */
static int ct_named(void)
{
    const uint8_t *name = NULL, *client_protocol = NULL, *server_protocol = NULL;
    return httpasm_tls13_server_name(&ct_peer, &name) == sizeof ct_server_name - 1
        && memcmp(name, ct_server_name, sizeof ct_server_name - 1) == 0
        && httpasm_tls13_alpn(&ct_client_connection, &client_protocol) == 2 && memcmp(client_protocol, "h2", 2) == 0
        && httpasm_tls13_alpn(&ct_peer, &server_protocol) == 2 && memcmp(server_protocol, "h2", 2) == 0;
}

/* ct_client_handshake: one client scenario: both sides configured and started, the handshake
 * pumped through, then (unless a forgery ends it) application data each way, a KeyUpdate asked by
 * each side, the post-handshake requests, a forged record, close_notify each way; each step's
 * outcome checked (a failure counted and printed with the scenario's name), both connections
 * wiped.
 *   s  the scenario; tier  its name, for the messages. */
static void ct_client_handshake(const ct_client_scenario *s, const char *tier)
{
    char what[200];
    snprintf(what, sizeof what, "the client engine (%s): its configurations", s->name);
    memset(&ct_peer_config, 0, sizeof ct_peer_config);
    ct_peer_config.key = &ct_peer_keys[s->server_key];
    ct_peer_config.random = ct_peer_draw;
    ct_peer_config.flags = s->flags;
    for (int g = 0; g < 2 && s->server_groups[g]; g++)
        ct_peer_config.groups[ct_peer_config.group_count++] = s->server_groups[g];
    const uint8_t *chain[1] = { ct_keys[s->server_key].certificate };
    size_t lengths[1] = { ct_keys[s->server_key].certificate_length };
    memset(&ct_client_config, 0, sizeof ct_client_config);
    ct_client_config.random = ct_draw;
    if (s->suite) {
        ct_client_config.suites[0] = s->suite;
        ct_client_config.suite_count = 1;
    }
    if (s->groups[0]) {
        for (int g = 0; g < 2 && s->groups[g]; g++)
            ct_client_config.groups[ct_client_config.group_count++] = s->groups[g];
        ct_client_config.share_count = 1;
    }
    if (s->post)
        ct_client_config.flags = HTTPASM_TLS_CLIENT_POST_AUTH;
    if (s->names) {
        ct_name_both();
        ct_log_lines = 0;
        ct_sni_calls = 0;
    }
    if (s->compress) {
        /* (4g) every algorithm on both sides: each init compresses its Certificate message (the
           client's under its secret key's configuration: the message is public), each side
           decodes the other's */
        ct_peer_config.compression = HTTPASM_TLS_COMPRESS_ALL;
        ct_client_config.compression = HTTPASM_TLS_COMPRESS_ALL;
    }
    const uint8_t *client_chain[1] = { NULL };
    size_t client_lengths[1] = { 0 }, client_count = 0;
    if (s->client_key != CT_NONE) {
        ct_client_config.key = &ct_server_keys[s->client_key];  /* secret: loaded from its PEM in engine() */
        client_chain[0] = ct_keys[s->client_key].certificate;
        client_lengths[0] = ct_keys[s->client_key].certificate_length;
        client_count = 1;
    }
    if (httpasm_tls13_server_config_init(&ct_peer_config, chain, lengths, 1, ct_peer_certificate_message,
                                         sizeof ct_peer_certificate_message) != 0
        || ct_peer_config.memory > sizeof ct_peer_memory
        || httpasm_tls13_client_config_init(&ct_client_config, client_chain, client_lengths, client_count,
                                            ct_client_certificate_message, sizeof ct_client_certificate_message) != 0
        || ct_client_config.memory > sizeof ct_client_memory
        || httpasm_tls13_server_init(&ct_peer, &ct_peer_config, ct_peer_memory, ct_peer_config.memory) != 0) {
        expect(0, what, tier);
        return;
    }
    snprintf(what, sizeof what, "the client engine (%s): init", s->name);
    /* (a named scenario's server_name: the options need not outlive init, which copies it) */
    httpasm_tls13_client_options named = { .server_name = ct_server_name, .server_name_length = sizeof ct_server_name - 1 };
    if (httpasm_tls13_client_init(&ct_client_connection, &ct_client_config, ct_client_memory, ct_client_config.memory,
                                  s->names ? &named : NULL) != 0) {
        expect(0, what, tier);
        httpasm_tls13_wipe(&ct_peer);
        return;
    }
    ct_events cev, sev;
    ct_pair_pump(&cev, &sev);
    uint32_t suite = 0, group = 0, scheme = 0;
    uint32_t expected_suite = s->suite ? s->suite : HTTPASM_TLS_AES_128_GCM_SHA256;
    snprintf(what, sizeof what, "the client engine (%s): the handshake (client %#x alert %u, server %#x alert %u)",
             s->name, cev.kinds, cev.alert, sev.kinds, sev.alert);
    int connected = (cev.kinds & 1u << HTTPASM_TLS_EVENT_CONNECTED) && (sev.kinds & 1u << HTTPASM_TLS_EVENT_CONNECTED);
    expect(connected && httpasm_tls13_negotiated(&ct_client_connection, &suite, &group, &scheme) == 2
           && suite == expected_suite && group == s->group && scheme == ct_keys[s->server_key].scheme, what, tier);
    if (!connected) {
        httpasm_tls13_wipe(&ct_client_connection);
        httpasm_tls13_wipe(&ct_peer);
        return;
    }
    int expected_count = (s->flags & (HTTPASM_TLS_CLIENT_AUTH_REQUEST | HTTPASM_TLS_CLIENT_AUTH_REQUIRE)) == 0 ? -1
                       : s->client_key == CT_NONE ? 0 : 1;
    snprintf(what, sizeof what, "the client engine (%s): the chains", s->name);
    expect(httpasm_tls13_peer_certificates(&ct_client_connection, NULL, NULL) == 1
           && httpasm_tls13_peer_certificates(&ct_peer, NULL, NULL) == expected_count, what, tier);
    if (s->names) {
        /* the callback asked once; each side logged its five secrets (no 0-RTT: no early one) */
        snprintf(what, sizeof what, "the client engine (%s): the name, the protocol, %u key log lines", s->name, ct_log_lines);
        expect(ct_named() && ct_sni_calls == 1 && ct_log_lines == 10, what, tier);
    }
    if (s->compress) {
        /* (4g) each Certificate went compressed and the other side took it in that algorithm */
        uint32_t client_sent = 0, client_received = 0, server_sent = 0, server_received = 0;
        httpasm_tls13_compression(&ct_client_connection, &client_sent, &client_received);
        httpasm_tls13_compression(&ct_peer, &server_sent, &server_received);
        snprintf(what, sizeof what, "the client engine (%s): compression (client %u/%u, server %u/%u)", s->name,
                 client_sent, client_received, server_sent, server_received);
        expect(client_sent != 0 && client_sent == server_received && server_sent != 0 && server_sent == client_received,
               what, tier);
    }

    /* application data each way: the client's secret, the server's opened under the client's
       secret key */
    static uint8_t data[300], back[200];
    fill(data, sizeof data, 1200);
    fill(back, sizeof back, 1201);
    secret(data, sizeof data);
    snprintf(what, sizeof what, "the client engine (%s): application data out", s->name);
    expect(httpasm_tls13_send(&ct_client_connection, data, sizeof data) == (int64_t)sizeof data, what, tier);
    public(data, sizeof data);
    ct_pair_pump(&cev, &sev);
    expect(sev.data_length == sizeof data && memcmp(sev.data, data, sizeof data) == 0, what, tier);
    snprintf(what, sizeof what, "the client engine (%s): application data in", s->name);
    expect(httpasm_tls13_send(&ct_peer, back, sizeof back) == (int64_t)sizeof back, what, tier);
    ct_pair_pump(&cev, &sev);
    expect(cev.data_length == sizeof back && memcmp(cev.data, back, sizeof back) == 0, what, tier);

    /* KeyUpdates: the client's asking for the server's (which the server's next send carries),
       then the server's asking for the client's; data under the new keys each way */
    snprintf(what, sizeof what, "the client engine (%s): KeyUpdates", s->name);
    expect(httpasm_tls13_key_update(&ct_client_connection, 1) == 0, what, tier);
    ct_pair_pump(&cev, &sev);
    expect(httpasm_tls13_send(&ct_peer, back, 100) == 100, what, tier);
    ct_pair_pump(&cev, &sev);
    expect(cev.data_length == 100 && memcmp(cev.data, back, 100) == 0, what, tier);
    expect(httpasm_tls13_key_update(&ct_peer, 1) == 0, what, tier);
    ct_pair_pump(&cev, &sev);
    secret(data, 50);
    expect(httpasm_tls13_send(&ct_client_connection, data, 50) == 50, what, tier);
    public(data, 50);
    ct_pair_pump(&cev, &sev);
    expect(sev.data_length == 50 && memcmp(sev.data, data, 50) == 0, what, tier);

    /* post-handshake authentication: two requests, each answered with the client's key (or
       declined without one) */
    if (s->post) {
        for (int round = 0; round < 2; round++) {
            snprintf(what, sizeof what, "the client engine (%s): post-handshake authentication %d", s->name, round + 1);
            expect(httpasm_tls13_request_certificate(&ct_peer) == 0, what, tier);
            ct_pair_pump(&cev, &sev);
            expect((sev.kinds & 1u << HTTPASM_TLS_EVENT_AUTHENTICATED) && !(cev.kinds & 1u << HTTPASM_TLS_EVENT_FAILED)
                   && httpasm_tls13_peer_certificates(&ct_peer, NULL, NULL) == (s->client_key == CT_NONE ? 0 : 1), what, tier);
        }
    }

    if (s->forge == CT_FORGE_RECORD) {
        /* a server record whose tag does not verify: bad_record_mac, the verdict public by design */
        expect(httpasm_tls13_send(&ct_peer, back, 60) == 60, what, tier);
        ct_forge_next = 1;
        ct_pair_pump(&cev, &sev);
        snprintf(what, sizeof what, "the client engine (%s): bad_record_mac", s->name);
        expect((cev.kinds & 1u << HTTPASM_TLS_EVENT_FAILED) && cev.alert == HTTPASM_TLS_ALERT_BAD_RECORD_MAC
               && (sev.kinds & 1u << HTTPASM_TLS_EVENT_FAILED) && sev.alert == HTTPASM_TLS_ALERT_BAD_RECORD_MAC, what, tier);
        httpasm_tls13_wipe(&ct_client_connection);
        httpasm_tls13_wipe(&ct_peer);
        return;
    }

    /* close_notify each way */
    snprintf(what, sizeof what, "the client engine (%s): close_notify", s->name);
    expect(httpasm_tls13_close(&ct_client_connection) == 0, what, tier);
    ct_pair_pump(&cev, &sev);
    expect(sev.kinds & 1u << HTTPASM_TLS_EVENT_CLOSED, what, tier);
    expect(httpasm_tls13_close(&ct_peer) == 0, what, tier);
    ct_pair_pump(&cev, &sev);
    expect(cev.kinds & 1u << HTTPASM_TLS_EVENT_CLOSED, what, tier);
    httpasm_tls13_wipe(&ct_client_connection);
    httpasm_tls13_wipe(&ct_peer);
}

/* The client's handshakes: the library's own offer, every group (the client's one share in it),
 * each server key kind verified, each client key kind signing, each suite, and the paths around
 * them. */
static const ct_client_scenario ct_client_scenarios[] = {
    { "the library's offer (X25519MLKEM768's and x25519's shares), Ed25519", 0, { 0 }, HTTPASM_TLS_GROUP_X25519MLKEM768,
      CK_ED25519, 0, { 0 }, CT_NONE, 0, CT_FORGE_NOTHING, 0, 0 },
    { "x448, AES-256-GCM, Ed448, an Ed25519 client", HTTPASM_TLS_AES_256_GCM_SHA384, { HTTPASM_TLS_GROUP_X448 },
      HTTPASM_TLS_GROUP_X448, CK_ED448, HTTPASM_TLS_CLIENT_AUTH_REQUEST, { 0 }, CK_ED25519, 0, CT_FORGE_NOTHING, 0, 0 },
    { "secp256r1, ChaCha20-Poly1305, ECDSA P-256, a P-384 client", HTTPASM_TLS_CHACHA20_POLY1305_SHA256,
      { HTTPASM_TLS_GROUP_SECP256R1 }, HTTPASM_TLS_GROUP_SECP256R1, CK_P256, HTTPASM_TLS_CLIENT_AUTH_REQUEST, { 0 },
      CK_P384, 0, CT_FORGE_NOTHING, 0, 0 },
    { "secp384r1, AES-256-GCM, ECDSA P-384, a P-521 client required", HTTPASM_TLS_AES_256_GCM_SHA384,
      { HTTPASM_TLS_GROUP_SECP384R1 }, HTTPASM_TLS_GROUP_SECP384R1, CK_P384, HTTPASM_TLS_CLIENT_AUTH_REQUIRE, { 0 },
      CK_P521, 0, CT_FORGE_NOTHING, 0, 0 },
    { "secp521r1, AES-128-GCM, ECDSA P-521, an RSA-PSS (id-RSASSA-PSS) client", HTTPASM_TLS_AES_128_GCM_SHA256,
      { HTTPASM_TLS_GROUP_SECP521R1 }, HTTPASM_TLS_GROUP_SECP521R1, CK_P521, HTTPASM_TLS_CLIENT_AUTH_REQUEST, { 0 },
      CK_RSA_PSS, 0, CT_FORGE_NOTHING, 0, 0 },
    { "ffdhe2048, AES-128-GCM, RSA-PSS (rsaEncryption)", HTTPASM_TLS_AES_128_GCM_SHA256, { HTTPASM_TLS_GROUP_FFDHE2048 },
      HTTPASM_TLS_GROUP_FFDHE2048, CK_RSA, 0, { 0 }, CT_NONE, 0, CT_FORGE_NOTHING, 0, 0 },
    { "X25519MLKEM768, ChaCha20-Poly1305, RSA-PSS (id-RSASSA-PSS), an RSA client required",
      HTTPASM_TLS_CHACHA20_POLY1305_SHA256, { HTTPASM_TLS_GROUP_X25519MLKEM768 }, HTTPASM_TLS_GROUP_X25519MLKEM768,
      CK_RSA_PSS, HTTPASM_TLS_CLIENT_AUTH_REQUIRE, { 0 }, CK_RSA, 0, CT_FORGE_NOTHING, 0, 0 },
    { "SecP256r1MLKEM768, AES-128-GCM, Ed25519, a P-256 client", HTTPASM_TLS_AES_128_GCM_SHA256,
      { HTTPASM_TLS_GROUP_SECP256R1MLKEM768 }, HTTPASM_TLS_GROUP_SECP256R1MLKEM768, CK_ED25519,
      HTTPASM_TLS_CLIENT_AUTH_REQUEST, { 0 }, CK_P256, 0, CT_FORGE_NOTHING, 0, 0 },
    { "SecP384r1MLKEM1024, AES-256-GCM, ECDSA P-256, a request declined", HTTPASM_TLS_AES_256_GCM_SHA384,
      { HTTPASM_TLS_GROUP_SECP384R1MLKEM1024 }, HTTPASM_TLS_GROUP_SECP384R1MLKEM1024, CK_P256,
      HTTPASM_TLS_CLIENT_AUTH_REQUEST, { 0 }, CT_NONE, 0, CT_FORGE_NOTHING, 0, 0 },
    { "a HelloRetryRequest (x25519's share, secp256r1 the server's first)", HTTPASM_TLS_AES_128_GCM_SHA256,
      { HTTPASM_TLS_GROUP_X25519, HTTPASM_TLS_GROUP_SECP256R1 }, HTTPASM_TLS_GROUP_SECP256R1, CK_ED25519,
      HTTPASM_TLS_SERVER_GROUP_ORDER, { HTTPASM_TLS_GROUP_SECP256R1, HTTPASM_TLS_GROUP_X25519 }, CT_NONE, 0,
      CT_FORGE_NOTHING, 0, 0 },
    { "post-handshake authentication (an Ed448 client: in the handshake, then twice after)",
      HTTPASM_TLS_AES_128_GCM_SHA256, { HTTPASM_TLS_GROUP_X25519 }, HTTPASM_TLS_GROUP_X25519, CK_ED25519,
      HTTPASM_TLS_CLIENT_AUTH_REQUEST, { 0 }, CK_ED448, 1, CT_FORGE_NOTHING, 0, 0 },
    { "post-handshake authentication declined (no client key)", HTTPASM_TLS_CHACHA20_POLY1305_SHA256,
      { HTTPASM_TLS_GROUP_X25519 }, HTTPASM_TLS_GROUP_X25519, CK_ED25519, HTTPASM_TLS_CLIENT_AUTH_REQUEST, { 0 },
      CT_NONE, 1, CT_FORGE_NOTHING, 0, 0 },
    { "a forged record", HTTPASM_TLS_CHACHA20_POLY1305_SHA256, { HTTPASM_TLS_GROUP_X25519 }, HTTPASM_TLS_GROUP_X25519,
      CK_ED25519, 0, { 0 }, CT_NONE, 0, CT_FORGE_RECORD, 0, 0 },
    { "a named hello, both protocol lists, both key logs (4f: x25519, AES-256-GCM, Ed25519)",
      HTTPASM_TLS_AES_256_GCM_SHA384, { HTTPASM_TLS_GROUP_X25519 }, HTTPASM_TLS_GROUP_X25519, CK_ED25519, 0, { 0 },
      CT_NONE, 0, CT_FORGE_NOTHING, 1, 0 },
    { "certificate compression both ways (4g: an Ed448 server, an Ed25519 client required, then two requests)",
      HTTPASM_TLS_AES_128_GCM_SHA256, { HTTPASM_TLS_GROUP_X25519 }, HTTPASM_TLS_GROUP_X25519, CK_ED448,
      HTTPASM_TLS_CLIENT_AUTH_REQUIRE, { 0 }, CK_ED25519, 1, CT_FORGE_NOTHING, 0, 1 },
};

/* ---- the engine: resumption and 0-RTT (M2 step 4e) --------------------------------------------
 * Both engines with every 4e secret marked: the server's ticket keys (their secrets: loaded into
 * httpasm_tls13_ticket_keys by plain moves, read under its sequence lock), both sides' draws
 * (ct_draw: the server's ticket_age_add and ticket salts among them, the client's shares), the
 * client's sessions (their PSKs, from the resumption secret through session_save), the early
 * data the client sends; the server's key is the engine scenarios' (secret, from its PEM). What
 * 4e publishes by design: a NewSessionTicket once built (its sealed ticket, salt and age_add go to
 * the client), an opened ticket's state but its PSK (the suite, times and flags steer the
 * handshake), the binder the client sends (its hello is on the wire), the AEAD's and the binder
 * comparison's verdicts, and the replay filter (keyed by the verified binder, public on the
 * wire). Down every 4e path: tickets sealed after a full handshake and saved by the client; a
 * resumption with 0-RTT accepted (the binder made and checked, the early secret and keys, early
 * data both ways of the record layer, EndOfEarlyData), new tickets after it; 0-RTT rejected (its
 * records skipped by trial decryption); a resumption after a HelloRetryRequest (the binder over
 * the transcript's copy); a binder forged on the wire (decrypt_error). */
static httpasm_tls13_ticket_keys ct_ticket_keys;
static uint8_t ct_replay_memory[64 + 8 * 64];

/* ct_clock: the configurations' clock (a fixed instant: every tier sees the same tickets' ages).
 *   context  unused. Returns 2027-01-01T00:00:00Z in milliseconds. */
static uint64_t ct_clock(void *context)
{
    (void)context;
    return 1798761600000ull;
}

/* ct_resume_pair: both sides configured for 4e and started: the server (ct_peer) with the engine
 * scenarios' secret Ed25519 key, ct_draw, the ticket keys, the replay filter and max_early_data;
 * the client (ct_client_connection) with ct_draw and the clock, offering a session when given;
 * with ct_naming set, both named as ct_name_both says and the client's hello naming
 * ct_server_name (4f).
 *   early  the server's max_early_data (0: no 0-RTT); groups, server_groups  the client's two
 *   groups (one share: the first's) and the server's one group; session, length  the session (NULL:
 *   none); flags  client_init's. Returns 0, or 1 when a configuration or a start was refused. */
static int ct_resume_pair(uint32_t early, const uint16_t groups[2], uint16_t server_group, const uint8_t *session,
                          size_t length, uint32_t flags)
{
    memset(&ct_peer_config, 0, sizeof ct_peer_config);
    ct_peer_config.key = &ct_server_keys[CK_ED25519];
    ct_peer_config.random = ct_draw;
    ct_peer_config.groups[0] = server_group;
    ct_peer_config.group_count = 1;
    ct_peer_config.time = ct_clock;
    ct_peer_config.ticket_keys = &ct_ticket_keys;
    ct_peer_config.replay = (httpasm_tls13_replay *)ct_replay_memory;
    ct_peer_config.max_early_data = early;
    const uint8_t *chain[1] = { ct_keys[CK_ED25519].certificate };
    size_t lengths[1] = { ct_keys[CK_ED25519].certificate_length };
    memset(&ct_client_config, 0, sizeof ct_client_config);
    ct_client_config.random = ct_draw;
    ct_client_config.time = ct_clock;
    ct_client_config.suites[0] = HTTPASM_TLS_AES_128_GCM_SHA256;
    ct_client_config.suite_count = 1;
    ct_client_config.groups[0] = groups[0];
    ct_client_config.groups[1] = groups[1];
    ct_client_config.group_count = 2;
    ct_client_config.share_count = 1;
    if (ct_naming)
        ct_name_both();
    if (httpasm_tls13_server_config_init(&ct_peer_config, chain, lengths, 1, ct_peer_certificate_message,
                                         sizeof ct_peer_certificate_message) != 0
        || ct_peer_config.memory > sizeof ct_peer_memory
        || httpasm_tls13_client_config_init(&ct_client_config, NULL, NULL, 0, ct_client_certificate_message,
                                            sizeof ct_client_certificate_message) != 0
        || ct_client_config.memory > sizeof ct_client_memory
        || httpasm_tls13_server_init(&ct_peer, &ct_peer_config, ct_peer_memory, ct_peer_config.memory) != 0)
        return 1;
    if (httpasm_tls13_client_init(&ct_client_connection, &ct_client_config, ct_client_memory, ct_client_config.memory,
                                  &(httpasm_tls13_client_options){ .session = session, .session_length = length,
                                                                   .flags = flags,
                                                                   .server_name = ct_naming ? ct_server_name : NULL,
                                                                   .server_name_length = ct_naming ? sizeof ct_server_name - 1 : 0 }) != 0) {
        httpasm_tls13_wipe(&ct_peer);
        return 1;
    }
    return 0;
}

/* ct_resumption: the 4e scenarios at this tier (see the section's header), each step's outcome
 * checked, both connections wiped after each, the keys and sessions made public and zeroed at the
 * end.
 *   tier  its name, for the messages. */
static void ct_resumption(const char *tier)
{
    static const uint16_t x25519[2] = { HTTPASM_TLS_GROUP_X25519, HTTPASM_TLS_GROUP_SECP256R1 };
    char what[200];
    uint8_t name[16], key[32];
    fill(name, sizeof name, 7000);
    fill(key, sizeof key, 7001);
    secret(key, sizeof key);
    memset(&ct_ticket_keys, 0, sizeof ct_ticket_keys);
    expect(httpasm_tls13_ticket_keys_add(&ct_ticket_keys, name, key) == 0, "4e: the ticket key", tier);
    expect(httpasm_tls13_replay_init((httpasm_tls13_replay *)ct_replay_memory, sizeof ct_replay_memory, 10000,
                                     ct_clock(NULL) - 20000) == 0, "4e: the replay filter", tier);
    ct_session_count = 0;
    ct_events cev, sev;

    /* a full handshake: two tickets sealed under the secret key, saved by the client */
    snprintf(what, sizeof what, "4e: a full handshake's tickets");
    if (ct_resume_pair(4096, x25519, HTTPASM_TLS_GROUP_X25519, NULL, 0, 0) != 0) {
        expect(0, what, tier);
        return;
    }
    ct_pair_pump(&cev, &sev);
    expect((cev.kinds & 1u << HTTPASM_TLS_EVENT_CONNECTED) && (sev.kinds & 1u << HTTPASM_TLS_EVENT_CONNECTED)
           && (cev.kinds & 1u << HTTPASM_TLS_EVENT_TICKET) && ct_session_count == 2, what, tier);
    httpasm_tls13_wipe(&ct_client_connection);
    httpasm_tls13_wipe(&ct_peer);
    if (ct_session_count < 2)
        return;

    /* a resumption with 0-RTT accepted: early data out under the early key, in at the server */
    static uint8_t early[700];
    fill(early, sizeof early, 7002);
    snprintf(what, sizeof what, "4e: a resumption with 0-RTT accepted");
    if (ct_resume_pair(4096, x25519, HTTPASM_TLS_GROUP_X25519, ct_sessions[0], ct_session_lengths[0],
                       HTTPASM_TLS_RESUME_EARLY_DATA) != 0) {
        expect(0, what, tier);
        return;
    }
    secret(early, sizeof early);
    expect(httpasm_tls13_send(&ct_client_connection, early, sizeof early) == (int64_t)sizeof early, what, tier);
    public(early, sizeof early);
    ct_pair_pump(&cev, &sev);
    expect(cev.connected == (HTTPASM_TLS_EVENT_RESUMED | HTTPASM_TLS_EVENT_EARLY_ACCEPTED)
           && sev.connected == (HTTPASM_TLS_EVENT_RESUMED | HTTPASM_TLS_EVENT_EARLY_ACCEPTED)
           && sev.early_length == sizeof early && memcmp(sev.early, early, sizeof early) == 0
           && httpasm_tls13_resumed(&ct_client_connection, NULL) == 2 && httpasm_tls13_resumed(&ct_peer, NULL) == 1, what, tier);
    httpasm_tls13_wipe(&ct_client_connection);
    httpasm_tls13_wipe(&ct_peer);

    /* 0-RTT rejected (the server allows none now): the early records skipped by trial decryption */
    snprintf(what, sizeof what, "4e: a resumption with 0-RTT rejected");
    if (ct_resume_pair(0, x25519, HTTPASM_TLS_GROUP_X25519, ct_sessions[1], ct_session_lengths[1],
                       HTTPASM_TLS_RESUME_EARLY_DATA) != 0) {
        expect(0, what, tier);
        return;
    }
    secret(early, sizeof early);
    expect(httpasm_tls13_send(&ct_client_connection, early, sizeof early) == (int64_t)sizeof early, what, tier);
    public(early, sizeof early);
    ct_pair_pump(&cev, &sev);
    expect(cev.connected == (HTTPASM_TLS_EVENT_RESUMED | HTTPASM_TLS_EVENT_EARLY_REJECTED)
           && sev.connected == (HTTPASM_TLS_EVENT_RESUMED | HTTPASM_TLS_EVENT_EARLY_REJECTED) && sev.early_length == 0, what, tier);
    httpasm_tls13_wipe(&ct_client_connection);
    httpasm_tls13_wipe(&ct_peer);

    /* a resumption after a HelloRetryRequest (x25519 shared, secp256r1 the server's one group) */
    snprintf(what, sizeof what, "4e: a resumption after a retry");
    if (ct_resume_pair(4096, x25519, HTTPASM_TLS_GROUP_SECP256R1, ct_sessions[2], ct_session_lengths[2], 0) != 0) {
        expect(0, what, tier);
        return;
    }
    ct_pair_pump(&cev, &sev);
    expect(cev.connected == HTTPASM_TLS_EVENT_RESUMED && sev.connected == HTTPASM_TLS_EVENT_RESUMED, what, tier);
    httpasm_tls13_wipe(&ct_client_connection);
    httpasm_tls13_wipe(&ct_peer);

    /* a binder forged on the wire: its last octet flipped (the hello's last: pre_shared_key is
       the last extension, its binder the last field): decrypt_error, the verdict public */
    snprintf(what, sizeof what, "4e: a forged binder");
    if (ct_resume_pair(4096, x25519, HTTPASM_TLS_GROUP_X25519, ct_sessions[3], ct_session_lengths[3], 0) != 0) {
        expect(0, what, tier);
        return;
    }
    const uint8_t *queued;
    size_t n = httpasm_tls13_output(&ct_client_connection, &queued);
    public(queued, n);
    memcpy(ct_wire, queued, n);
    httpasm_tls13_output_done(&ct_client_connection, n);
    ct_wire[n - 1] ^= 1;
    memset(&sev, 0, sizeof sev);
    ct_feed(&ct_peer, ct_wire, n, &sev);
    expect((sev.kinds & 1u << HTTPASM_TLS_EVENT_FAILED) && sev.alert == HTTPASM_TLS_ALERT_DECRYPT_ERROR, what, tier);
    httpasm_tls13_wipe(&ct_client_connection);
    httpasm_tls13_wipe(&ct_peer);

    /* 4f: a named full handshake (the SNI callback, both protocol lists, both key logs) whose
       tickets carry the name's and the protocol's hashes, saved afresh (the earlier sessions are
       spent: the room holds 8), then a named resumption of the first with 0-RTT accepted, the
       early secret logged on both sides (RFC 9850 2.1: the server's only as it accepts) */
    ct_naming = 1;
    ct_session_count = 0;
    ct_log_lines = 0;
    ct_sni_calls = 0;
    snprintf(what, sizeof what, "4f: a named full handshake's tickets");
    if (ct_resume_pair(4096, x25519, HTTPASM_TLS_GROUP_X25519, NULL, 0, 0) != 0) {
        expect(0, what, tier);
        ct_naming = 0;
        return;
    }
    ct_pair_pump(&cev, &sev);
    expect((cev.kinds & 1u << HTTPASM_TLS_EVENT_CONNECTED) && (sev.kinds & 1u << HTTPASM_TLS_EVENT_CONNECTED)
           && ct_session_count == 2 && ct_named() && ct_sni_calls == 1 && ct_log_lines == 10, what, tier);
    httpasm_tls13_wipe(&ct_client_connection);
    httpasm_tls13_wipe(&ct_peer);
    if (ct_session_count < 1) {
        ct_naming = 0;
        return;
    }
    snprintf(what, sizeof what, "4f: a named resumption with 0-RTT accepted");
    ct_log_lines = 0;                           /* (the client logs its early secret at init) */
    if (ct_resume_pair(4096, x25519, HTTPASM_TLS_GROUP_X25519, ct_sessions[0], ct_session_lengths[0],
                       HTTPASM_TLS_RESUME_EARLY_DATA) != 0) {
        expect(0, what, tier);
        ct_naming = 0;
        return;
    }
    secret(early, sizeof early);
    expect(httpasm_tls13_send(&ct_client_connection, early, sizeof early) == (int64_t)sizeof early, what, tier);
    public(early, sizeof early);
    ct_pair_pump(&cev, &sev);
    expect(cev.connected == (HTTPASM_TLS_EVENT_RESUMED | HTTPASM_TLS_EVENT_EARLY_ACCEPTED)
           && sev.connected == (HTTPASM_TLS_EVENT_RESUMED | HTTPASM_TLS_EVENT_EARLY_ACCEPTED)
           && sev.early_length == sizeof early && memcmp(sev.early, early, sizeof early) == 0
           && ct_named() && ct_sni_calls == 2 && ct_log_lines == 12, what, tier);
    httpasm_tls13_wipe(&ct_client_connection);
    httpasm_tls13_wipe(&ct_peer);
    ct_naming = 0;
    public(ct_logged, sizeof ct_logged);
    memset(ct_logged, 0, sizeof ct_logged);

    public(&ct_ticket_keys, sizeof ct_ticket_keys);
    memset(&ct_ticket_keys, 0, sizeof ct_ticket_keys);
    public(key, sizeof key);
    public(ct_sessions, sizeof ct_sessions);
    memset(ct_sessions, 0, sizeof ct_sessions);
}

/* ---- delegated credentials (4f3, RFC 9345) under the check ------------------------------------
 * The maker with the delegating leaf's Ed25519 key loaded from a PEM text whose base64 is secret:
 * its delegation signed over three parts (ha_tls_sign_parts, ha_ed25519_sign_parts), then the
 * result checked as a peer checks it (public). Both engines with the server's credential: its
 * P-256 key loaded secret the same way, the server choosing it for a client that offers
 * delegated_credential and signing its CertificateVerify by it (ECDSA, its hedge drawn by ct_draw:
 * secret), the client checking the credential against its clock and verifying by its key (all
 * public), every draw secret. What 4f3 publishes by design: the credential (made to be sent),
 * the delegation's and the CertificateVerify's signatures. The fixtures:
 * tests/native/delegation.h. */
static httpasm_private_key ct_dc_leaf_key, ct_dc_key;
static uint8_t ct_dc[512];
static httpasm_tls13_server_config ct_dc_server;
static httpasm_tls13_client_config ct_dc_client;
static uint8_t ct_dc_certificate[2048];

/* ct_dc_clock: both configurations' clock (the fixtures' time: an hour past the leaf's notBefore).
 *   context  unused. Returns DC_NOW_MS. */
static uint64_t ct_dc_clock(void *context)
{
    (void)context;
    return DC_NOW_MS;
}

/* ct_dc_load: a fixture's key loaded from a PEM text whose base64 is secret (the loader's outputs
 * as the engines use them), the text made public again.
 *   key  where it goes; der, n  its PKCS#8; kind  the kind it must load as; what, tier  for the
 *   message. */
static void ct_dc_load(httpasm_private_key *key, const uint8_t *der, size_t n, int kind, const char *what, const char *tier)
{
    static char text[1024];
    size_t body, body_length;
    size_t length = pem_key("PRIVATE KEY", der, n, text, &body, &body_length);
    secret(text + body, body_length);
    expect(httpasm_private_key_load(key, (const uint8_t *)text, length) == kind, what, tier);
    public(text, length);
}

/* ct_delegated: 4f3 at this tier (see the section's header), each step's outcome checked, the
 * connections wiped, the keys made public and zeroed at the end.
 *   tier  its name, for the messages. */
static void ct_delegated(const char *tier)
{
    char what[200];
    ct_dc_load(&ct_dc_leaf_key, dc_leaf_key_der, sizeof dc_leaf_key_der, HTTPASM_KEY_ED25519, "4f3: the leaf's key", tier);
    ct_dc_load(&ct_dc_key, dc_key_der, sizeof dc_key_der, HTTPASM_KEY_P256, "4f3: the credential's key", tier);

    /* the maker: the delegation signed by the secret leaf key over three parts */
    httpasm_tls_delegation d;
    memset(&d, 0, sizeof d);
    d.certificate = dc_leaf_der;
    d.certificate_length = sizeof dc_leaf_der;
    d.certificate_key = &ct_dc_leaf_key;
    d.public_key = dc_spki_der;
    d.public_key_length = sizeof dc_spki_der;
    d.algorithm = HTTPASM_TLS_SCHEME_ED25519;
    d.dc_cert_verify_algorithm = HTTPASM_TLS_SCHEME_ECDSA_SECP256R1_SHA256;
    d.valid_time = DC_VALID_TIME;
    d.role = HTTPASM_TLS_DELEGATION_SERVER;
    d.random = ct_draw;
    d.now = DC_NOW_MS / 1000;
    int64_t made = httpasm_tls_delegated_credential_make(ct_dc, sizeof ct_dc, &d);
    snprintf(what, sizeof what, "4f3: the maker (%lld)", (long long)made);
    expect(made > 0, what, tier);
    if (made > 0) {
        /* both engines: the server's credential chosen, its key signing; the client checking it */
        const uint8_t *chain[1] = { dc_leaf_der };
        size_t lengths[1] = { sizeof dc_leaf_der };
        memset(&ct_dc_server, 0, sizeof ct_dc_server);
        ct_dc_server.key = &ct_dc_leaf_key;
        ct_dc_server.random = ct_draw;
        ct_dc_server.time = ct_dc_clock;
        ct_dc_server.dc = ct_dc;
        ct_dc_server.dc_length = (size_t)made;
        ct_dc_server.dc_key = &ct_dc_key;
        memset(&ct_dc_client, 0, sizeof ct_dc_client);
        ct_dc_client.random = ct_draw;
        ct_dc_client.time = ct_dc_clock;
        ct_dc_client.flags = HTTPASM_TLS_CLIENT_DELEGATED_CREDENTIALS;
        ct_dc_client.groups[0] = HTTPASM_TLS_GROUP_X25519;
        ct_dc_client.group_count = 1;
        snprintf(what, sizeof what, "4f3: the configurations and the starts");
        if (httpasm_tls13_server_config_init(&ct_dc_server, chain, lengths, 1, ct_dc_certificate, sizeof ct_dc_certificate) != 0
            || ct_dc_server.memory > sizeof ct_peer_memory
            || httpasm_tls13_client_config_init(&ct_dc_client, NULL, NULL, 0, NULL, 0) != 0
            || ct_dc_client.memory > sizeof ct_client_memory
            || httpasm_tls13_server_init(&ct_peer, &ct_dc_server, ct_peer_memory, ct_dc_server.memory) != 0) {
            expect(0, what, tier);
        } else if (httpasm_tls13_client_init(&ct_client_connection, &ct_dc_client, ct_client_memory, ct_dc_client.memory, NULL) != 0) {
            expect(0, what, tier);
            httpasm_tls13_wipe(&ct_peer);
        } else {
            ct_events cev, sev;
            ct_pair_pump(&cev, &sev);
            const uint8_t *dc = NULL;
            uint32_t suite = 0, group = 0, scheme = 0;
            snprintf(what, sizeof what, "4f3: a handshake by the server's credential (client %#x alert %u, server %#x alert %u)",
                     cev.kinds, cev.alert, sev.kinds, sev.alert);
            expect((cev.kinds & 1u << HTTPASM_TLS_EVENT_CONNECTED) && (sev.kinds & 1u << HTTPASM_TLS_EVENT_CONNECTED)
                   && httpasm_tls13_peer_delegated(&ct_client_connection, &dc) == (size_t)made && dc != NULL
                   && memcmp(dc, ct_dc, (size_t)made) == 0
                   && httpasm_tls13_negotiated(&ct_client_connection, &suite, &group, &scheme) == 2
                   && scheme == HTTPASM_TLS_SCHEME_ECDSA_SECP256R1_SHA256, what, tier);
            httpasm_tls13_wipe(&ct_client_connection);
            httpasm_tls13_wipe(&ct_peer);
        }
    }

    public(&ct_dc_leaf_key, sizeof ct_dc_leaf_key);
    memset(&ct_dc_leaf_key, 0, sizeof ct_dc_leaf_key);
    public(&ct_dc_key, sizeof ct_dc_key);
    memset(&ct_dc_key, 0, sizeof ct_dc_key);
    public(ct_dc, sizeof ct_dc);
    memset(ct_dc, 0, sizeof ct_dc);
}

/* ---- 4f5's Encrypted Client Hello under the check -----------------------------------------------
 * Two ECH keys whose private keys come from secret ikm (DeriveKeyPair: X25519's and P-256's, the
 * DHKEM families), each ECHConfig made by the maker over the secret key (its public key, and so
 * the config, published by design: the maker's HA_DECLASSIFY); then four handshakes of the
 * engines, every draw secret (ct_draw) and the server's Ed25519 key secret (engine()'s): ECH
 * accepted under each key - the client sealing its inner hello (the outer random, the HPKE ikm
 * drawn secret), the server opening it with its secret key, rebuilding and answering the inner
 * hello, confirming, the client checking the confirmation (its verdict published) - ECH rejected
 * (the client offering the other key's config: the outer handshake, then ech_required), and
 * GREASE (its config_id, scalar and payload drawn secret, published once the hello is). */
static uint8_t ct_ech_config[2][256], ct_ech_list[2][2 + 256], ct_ech_sk[2][32];
static size_t ct_ech_config_n[2];
static httpasm_tls_ech_key ct_ech_keys[2];
static httpasm_tls13_server_config ct_ech_server;
static httpasm_tls13_client_config ct_ech_client;
static uint8_t ct_ech_certificate[4096];

/* ct_ech: the section's keys and handshakes at this tier (engine()'s keys loaded), each outcome
 * checked, the connections wiped after each, the secrets published and zeroed at the end.
 *   tier  its name, for the messages. */
static void ct_ech(const char *tier)
{
    static const uint16_t kems[2] = { HTTPASM_HPKE_KEM_X25519_SHA256, HTTPASM_HPKE_KEM_P256_SHA256 };
    static const uint16_t suites[2] = { HTTPASM_HPKE_KDF_SHA256, HTTPASM_HPKE_AEAD_AES128_GCM };
    char what[200];
    for (int k = 0; k < 2; k++) {
        uint8_t ikm[32], pk[65];
        fill(ikm, sizeof ikm, (unsigned)(7300 + k));
        secret(ikm, sizeof ikm);
        expect(httpasm_hpke_derive_key_pair(kems[k], ikm, sizeof ikm, ct_ech_sk[k], pk) == 0, "4f5: the ECH key pair", tier);
        httpasm_tls_ech_config_params params;
        memset(&params, 0, sizeof params);
        params.config_id = (uint8_t)(1 + k);
        params.maximum_name_length = 32;
        params.kem = kems[k];
        params.suite_count = 1;
        params.suites = suites;
        params.key = ct_ech_sk[k];
        params.key_length = 32;
        params.public_name = (const uint8_t *)"public.example";
        params.public_name_length = 14;
        int64_t made = httpasm_tls_ech_config_make(ct_ech_config[k], sizeof ct_ech_config[k], &params);
        expect(made > 0, "4f5: the ECH config maker", tier);
        ct_ech_config_n[k] = made > 0 ? (size_t)made : 0;
        ct_ech_list[k][0] = (uint8_t)(ct_ech_config_n[k] >> 8);
        ct_ech_list[k][1] = (uint8_t)ct_ech_config_n[k];
        memcpy(ct_ech_list[k] + 2, ct_ech_config[k], ct_ech_config_n[k]);
        ct_ech_keys[k].config = ct_ech_config[k];
        ct_ech_keys[k].config_length = ct_ech_config_n[k];
        ct_ech_keys[k].key = ct_ech_sk[k];
        ct_ech_keys[k].key_length = 32;
    }
    /* 0, 1: accepted under each key; 2: rejected (the client's config for key 1, the server holding
       key 0); 3: GREASE; 4, 5: accepted and rejected through a HelloRetryRequest (the server takes
       P-256 alone, the client shares X25519): the retry's confirmation, and the 8 octets a
       rejecting server draws for it (RFC 9849 7.1) */
    for (int s = 0; s < 6; s++) {
        int held = s == 1 ? 1 : 0;
        int retried = s >= 4;
        memset(&ct_ech_server, 0, sizeof ct_ech_server);
        ct_ech_server.key = &ct_server_keys[CK_ED25519];
        ct_ech_server.random = ct_draw;
        ct_ech_server.ech_keys = &ct_ech_keys[held];
        ct_ech_server.ech_key_count = 1;
        ct_ech_server.ech_retry = ct_ech_list[held];
        ct_ech_server.ech_retry_length = 2 + ct_ech_config_n[held];
        if (retried) {
            ct_ech_server.groups[0] = HTTPASM_TLS_GROUP_SECP256R1;
            ct_ech_server.group_count = 1;
        }
        memset(&ct_ech_client, 0, sizeof ct_ech_client);
        ct_ech_client.random = ct_draw;
        ct_ech_client.flags = HTTPASM_TLS_CLIENT_ECH;
        ct_ech_client.groups[0] = HTTPASM_TLS_GROUP_X25519;
        ct_ech_client.groups[1] = HTTPASM_TLS_GROUP_SECP256R1;
        ct_ech_client.group_count = retried ? 2 : 1;
        ct_ech_client.share_count = 1;
        const uint8_t *chain[1] = { ct_keys[CK_ED25519].certificate };
        size_t lengths[1] = { ct_keys[CK_ED25519].certificate_length };
        httpasm_tls13_client_options options;
        memset(&options, 0, sizeof options);
        options.server_name = "secret.example";
        options.server_name_length = 14;
        if (s == 3) {
            options.flags = HTTPASM_TLS_GREASE_ECH;
        } else {
            int offered = s == 2 || s == 5 ? 1 : s == 4 ? 0 : s;
            options.ech_configs = ct_ech_list[offered];
            options.ech_configs_length = 2 + ct_ech_config_n[offered];
        }
        snprintf(what, sizeof what, "4f5: ECH scenario %d: the configurations and the starts", s);
        if (httpasm_tls13_server_config_init(&ct_ech_server, chain, lengths, 1, ct_ech_certificate, sizeof ct_ech_certificate) != 0
            || ct_ech_server.memory > sizeof ct_peer_memory
            || httpasm_tls13_client_config_init(&ct_ech_client, NULL, NULL, 0, NULL, 0) != 0
            || ct_ech_client.memory > sizeof ct_client_memory
            || httpasm_tls13_server_init(&ct_peer, &ct_ech_server, ct_peer_memory, ct_ech_server.memory) != 0) {
            expect(0, what, tier);
            continue;
        }
        if (httpasm_tls13_client_init(&ct_client_connection, &ct_ech_client, ct_client_memory, ct_ech_client.memory, &options) != 0) {
            expect(0, what, tier);
            httpasm_tls13_wipe(&ct_peer);
            continue;
        }
        ct_events cev, sev;
        ct_pair_pump(&cev, &sev);
        int client_state = httpasm_tls13_ech(&ct_client_connection, NULL, NULL);
        int server_state = httpasm_tls13_ech(&ct_peer, NULL, NULL);
        int connected = (cev.kinds & 1u << HTTPASM_TLS_EVENT_CONNECTED) && (sev.kinds & 1u << HTTPASM_TLS_EVENT_CONNECTED);
        snprintf(what, sizeof what, "4f5: ECH scenario %d (client %#x alert %u ech %d, server %#x alert %u ech %d)", s,
                 cev.kinds, cev.alert, client_state, sev.kinds, sev.alert, server_state);
        if (s < 2 || s == 4)
            expect(connected && client_state == HTTPASM_TLS_ECH_ACCEPTED && server_state == HTTPASM_TLS_ECH_ACCEPTED, what, tier);
        else if (s == 2 || s == 5)
            expect(cev.alert == HTTPASM_TLS_ALERT_ECH_REQUIRED && client_state == HTTPASM_TLS_ECH_REJECTED
                   && server_state == HTTPASM_TLS_ECH_REJECTED, what, tier);
        else
            expect(connected && client_state == HTTPASM_TLS_ECH_NONE && server_state == HTTPASM_TLS_ECH_REJECTED, what, tier);
        httpasm_tls13_wipe(&ct_client_connection);
        httpasm_tls13_wipe(&ct_peer);
    }
    public(ct_ech_sk, sizeof ct_ech_sk);
    memset(ct_ech_sk, 0, sizeof ct_ech_sk);
}

/* engine: the server engine's handshakes (ct_scenarios), then the client engine's
 * (ct_client_scenarios), then 4e's (ct_resumption), at this tier: the keys loaded from PEM texts whose base64 is secret (so
 * the loader's own outputs are checked as the engines use them: what it leaves secret stays so)
 * for the engine under test, and from their DER files unmarked for the client engine's server;
 * made public and zeroed again after the last.
 *   tier  the tier's name, for the messages. */
/* ---- (M3 step 9c) TLS 1.2 under the check -------------------------------------------------------
 * Both engines against each other in TLS 1.2, the server HTTPASM_TLS_TLS12_ONLY: each scenario twice - first the
 * client's secrets marked (it draws from ct_draw, its key the secret one engine() loaded from its PEM; the server's
 * public: ct_peer_draw, ct_peer_keys), then the server's (it draws from ct_draw with its secret key; the client
 * public). Each run: the handshake - the ServerKeyExchange's ECDHE share and signature, the client's ClientKeyExchange
 * (its private parts wiped as soon as used), the pre-master and extended master secrets (RFC 7627's PRF), both record
 * keys, the client's CertificateVerify over the dual transcript when asked, both Finished messages checked as an OR of
 * XORs - then application data each way (the side under test's secret) and close_notify each way. What TLS 1.2
 * publishes by design, beside what TLS 1.3's paths do: each Finished's verdict (tls/client12.asm, tls/server12.asm),
 * the messages each side sends once built (its ClientKeyExchange's point, its signatures), and with TLS 1.2 offered
 * the client random (tls/client.asm: the hello's clear text, which the ServerKeyExchange's signature covers). */
typedef struct ct_tls12_scenario {
    const char *name;
    uint16_t suite;                             /* the server's one TLS 1.3 suite: its TLS 1.2 twins the offer */
    uint16_t group;                             /* both sides' ECDHE group (the client lists an ECDSA server key's
                                                   curve after it: RFC 8422 2.1, ct_tls12_run) */
    int server_key;                             /* CK_* */
    int client_key;                             /* CK_* for the server's request, CT_NONE: none (declined) */
    uint32_t flags;                             /* the server's, beside TLS12_ONLY: client authentication's */
} ct_tls12_scenario;

static const ct_tls12_scenario ct_tls12_scenarios[] = {
    { "TLS 1.2: x25519, AES-128-GCM, ECDSA P-256, a P-256 client", HTTPASM_TLS_AES_128_GCM_SHA256, HTTPASM_TLS_GROUP_X25519,
      CK_P256, CK_P256, HTTPASM_TLS_CLIENT_AUTH_REQUEST },
    { "TLS 1.2: secp384r1, AES-256-GCM (SHA-384's PRF), RSA, an RSA client required", HTTPASM_TLS_AES_256_GCM_SHA384,
      HTTPASM_TLS_GROUP_SECP384R1, CK_RSA, CK_RSA, HTTPASM_TLS_CLIENT_AUTH_REQUIRE },
    { "TLS 1.2: x448, ChaCha20-Poly1305, Ed25519, a request declined", HTTPASM_TLS_CHACHA20_POLY1305_SHA256,
      HTTPASM_TLS_GROUP_X448, CK_ED25519, CT_NONE, HTTPASM_TLS_CLIENT_AUTH_REQUEST },
    { "TLS 1.2: secp521r1, AES-128-GCM, RSA-PSS (id-RSASSA-PSS), a P-384 client", HTTPASM_TLS_AES_128_GCM_SHA256,
      HTTPASM_TLS_GROUP_SECP521R1, CK_RSA_PSS, CK_P384, HTTPASM_TLS_CLIENT_AUTH_REQUEST },
    { "TLS 1.2: secp256r1, AES-256-GCM, Ed448, no request", HTTPASM_TLS_AES_256_GCM_SHA384, HTTPASM_TLS_GROUP_SECP256R1,
      CK_ED448, CT_NONE, 0 },
};

/* ct_tls12_run: one scenario, one side's secrets under the check.
 *   s  the scenario; server_secret  0: the client's secrets, 1: the server's; tier  for the messages. */
static void ct_tls12_run(const ct_tls12_scenario *s, int server_secret, const char *tier)
{
    char what[240];
    const char *side = server_secret ? "the server's secrets" : "the client's secrets";
    snprintf(what, sizeof what, "%s, %s: the configurations", s->name, side);
    memset(&ct_peer_config, 0, sizeof ct_peer_config);
    ct_peer_config.key = server_secret ? &ct_server_keys[s->server_key] : &ct_peer_keys[s->server_key];
    ct_peer_config.random = server_secret ? ct_draw : ct_peer_draw;
    ct_peer_config.flags = HTTPASM_TLS_TLS12_ONLY | s->flags;
    ct_peer_config.suites[0] = s->suite;
    ct_peer_config.suite_count = 1;
    ct_peer_config.groups[0] = s->group;
    ct_peer_config.group_count = 1;
    const uint8_t *chain[1] = { ct_keys[s->server_key].certificate };
    size_t lengths[1] = { ct_keys[s->server_key].certificate_length };
    memset(&ct_client_config, 0, sizeof ct_client_config);
    ct_client_config.random = server_secret ? ct_peer_draw : ct_draw;
    ct_client_config.groups[0] = s->group;
    ct_client_config.group_count = 1;
    ct_client_config.share_count = 1;
    /* (M3 step 9d) an ECDSA server key's curve among the client's groups, after the scenario's: TLS 1.2 names the
       curves a client takes by supported_groups alone - its signature schemes bind none - so a server whose key's
       curve the hello does not list refuses it with handshake_failure (RFC 8422 2.1, server12.asm's .key_curve). The
       ECDHE group stays the scenario's: the server's one group, the client's first (share_count 1: TLS 1.3's alone) */
    uint16_t curve = s->server_key == CK_P256 ? HTTPASM_TLS_GROUP_SECP256R1
                   : s->server_key == CK_P384 ? HTTPASM_TLS_GROUP_SECP384R1
                   : s->server_key == CK_P521 ? HTTPASM_TLS_GROUP_SECP521R1 : 0;
    if (curve != 0 && curve != s->group)
        ct_client_config.groups[ct_client_config.group_count++] = curve;
    const uint8_t *client_chain[1] = { NULL };
    size_t client_lengths[1] = { 0 }, client_count = 0;
    if (s->client_key != CT_NONE) {
        ct_client_config.key = server_secret ? &ct_peer_keys[s->client_key] : &ct_server_keys[s->client_key];
        client_chain[0] = ct_keys[s->client_key].certificate;
        client_lengths[0] = ct_keys[s->client_key].certificate_length;
        client_count = 1;
    }
    if (httpasm_tls13_server_config_init(&ct_peer_config, chain, lengths, 1, ct_peer_certificate_message,
                                         sizeof ct_peer_certificate_message) != 0
        || ct_peer_config.memory > sizeof ct_peer_memory
        || httpasm_tls13_client_config_init(&ct_client_config, client_chain, client_lengths, client_count,
                                            ct_client_certificate_message, sizeof ct_client_certificate_message) != 0
        || ct_client_config.memory > sizeof ct_client_memory
        || httpasm_tls13_server_init(&ct_peer, &ct_peer_config, ct_peer_memory, ct_peer_config.memory) != 0) {
        expect(0, what, tier);
        return;
    }
    snprintf(what, sizeof what, "%s, %s: init", s->name, side);
    if (httpasm_tls13_client_init(&ct_client_connection, &ct_client_config, ct_client_memory, ct_client_config.memory, NULL) != 0) {
        expect(0, what, tier);
        httpasm_tls13_wipe(&ct_peer);
        return;
    }
    ct_server_secret = server_secret;
    ct_events cev, sev;
    ct_pair_pump(&cev, &sev);
    /* the TLS 1.2 suite: the TLS 1.3 suite's twin of the server key's kind (ECDHE_RSA for RSA keys) */
    int rsa = s->server_key == CK_RSA || s->server_key == CK_RSA_PSS;
    uint32_t twin = s->suite == HTTPASM_TLS_AES_128_GCM_SHA256 ? (rsa ? 0xC02F : 0xC02B)
                  : s->suite == HTTPASM_TLS_AES_256_GCM_SHA384 ? (rsa ? 0xC030 : 0xC02C) : (rsa ? 0xCCA8 : 0xCCA9);
    uint32_t suite = 0, group = 0;
    snprintf(what, sizeof what, "%s, %s: the handshake (client %#x alert %u, server %#x alert %u)", s->name, side, cev.kinds,
             cev.alert, sev.kinds, sev.alert);
    int connected = (cev.kinds & 1u << HTTPASM_TLS_EVENT_CONNECTED) && (sev.kinds & 1u << HTTPASM_TLS_EVENT_CONNECTED);
    expect(connected && httpasm_tls13_version(&ct_client_connection) == 0x0303 && httpasm_tls13_version(&ct_peer) == 0x0303
           && httpasm_tls13_negotiated(&ct_client_connection, &suite, &group, NULL) == 2 && suite == twin && group == s->group,
           what, tier);
    if (connected) {
        int expected_count = (s->flags & (HTTPASM_TLS_CLIENT_AUTH_REQUEST | HTTPASM_TLS_CLIENT_AUTH_REQUIRE)) == 0 ? -1
                           : s->client_key == CT_NONE ? 0 : 1;
        snprintf(what, sizeof what, "%s, %s: the chains", s->name, side);
        expect(httpasm_tls13_peer_certificates(&ct_client_connection, NULL, NULL) == 1
               && httpasm_tls13_peer_certificates(&ct_peer, NULL, NULL) == expected_count, what, tier);

        /* application data each way, the side under test's secret */
        static uint8_t data[300], back[200];
        fill(data, sizeof data, 1300);
        fill(back, sizeof back, 1301);
        snprintf(what, sizeof what, "%s, %s: application data", s->name, side);
        if (!server_secret)
            secret(data, sizeof data);
        expect(httpasm_tls13_send(&ct_client_connection, data, sizeof data) == (int64_t)sizeof data, what, tier);
        public(data, sizeof data);
        ct_pair_pump(&cev, &sev);
        expect(sev.data_length == sizeof data && memcmp(sev.data, data, sizeof data) == 0, what, tier);
        if (server_secret)
            secret(back, sizeof back);
        expect(httpasm_tls13_send(&ct_peer, back, sizeof back) == (int64_t)sizeof back, what, tier);
        public(back, sizeof back);
        ct_pair_pump(&cev, &sev);
        expect(cev.data_length == sizeof back && memcmp(cev.data, back, sizeof back) == 0, what, tier);

        /* close_notify each way */
        snprintf(what, sizeof what, "%s, %s: close_notify", s->name, side);
        expect(httpasm_tls13_close(&ct_client_connection) == 0, what, tier);
        ct_pair_pump(&cev, &sev);
        expect(sev.kinds & 1u << HTTPASM_TLS_EVENT_CLOSED, what, tier);
        expect(httpasm_tls13_close(&ct_peer) == 0, what, tier);
        ct_pair_pump(&cev, &sev);
        expect(cev.kinds & 1u << HTTPASM_TLS_EVENT_CLOSED, what, tier);
    }
    ct_server_secret = 0;
    httpasm_tls13_wipe(&ct_client_connection);
    httpasm_tls13_wipe(&ct_peer);
}

/* ct_tls12: every TLS 1.2 scenario, the client's secrets under the check, then the server's.
 *   tier  for the messages. */
static void ct_tls12(const char *tier)
{
    for (size_t s = 0; s < sizeof ct_tls12_scenarios / sizeof ct_tls12_scenarios[0]; s++) {
        ct_tls12_run(&ct_tls12_scenarios[s], 0, tier);
        ct_tls12_run(&ct_tls12_scenarios[s], 1, tier);
    }
}

/* ---- TLS 1.3's QUIC mode (M4 step 3) under the check ------------------------------------------
 * Both engines in QUIC mode (httpasm_tls13_quic_*), their CRYPTO data moved by level - each side's
 * chunks published as they leave (handshake messages are public: on the wire inside QUIC's
 * packets), given to the peer once it reads that level - every draw secret (ct_draw) and the
 * server's Ed25519 key loaded secret: a full handshake (tickets sealed under the secret ticket
 * key), a 0-RTT resumption accepted (the early secret handed over at the client's init and at
 * the server's acceptance), a HelloRetryRequest, a level discarded, and a forged Finished. Each
 * level's secrets are taken through httpasm_tls13_quic_secret - the install copying them into the
 * QUIC span and the call copying them out must not branch on them or address memory by them -
 * and compared across the two sides only after being published. */
static httpasm_tls13_server_config ct_quic_server;
static httpasm_tls13_client_config ct_quic_client;
static httpasm_tls13_connection ct_quic_peer, ct_quic_me;
static uint8_t ct_quic_streams[2][4][CT_TLS_BUFFER];  /* [0] to the server, [1] to the client; by level */
static size_t ct_quic_lengths[2][4];
static uint8_t ct_quic_certificate[2048];
static const uint8_t ct_quic_params[] = { 0x04, 0x04, 0x80, 0x10, 0x00, 0x00, 0x0f, 0x02, 'c', 't' };
static const uint8_t ct_h3[] = { 2, 'h', '3' };

/* ct_quic_level: the level a connection reads, as a transport learns it from its read secrets
 * (whose answers - their lengths, the suite's - are public; the octets copied are left unread).
 *   c  the connection. Returns HTTPASM_QUIC_INITIAL, _HANDSHAKE or _APPLICATION. */
static int ct_quic_level(httpasm_tls13_connection *c)
{
    uint8_t s[48];
    if (httpasm_tls13_quic_secret(c, HTTPASM_QUIC_APPLICATION, 0, s, NULL) > 0)
        return HTTPASM_QUIC_APPLICATION;
    if (httpasm_tls13_quic_secret(c, HTTPASM_QUIC_HANDSHAKE, 0, s, NULL) > 0)
        return HTTPASM_QUIC_HANDSHAKE;
    return HTTPASM_QUIC_INITIAL;
}

/* ct_quic_feed: a connection given what its peer sent at the levels it reads, one call a level
 * (copied to ct_wire: read in place); its events kept in ev, a TICKET's sessions saved.
 *   c  the receiver; side  its inbox (0 the server's, 1 the client's); ev  its events. Returns
 *   whether anything was given. */
static int ct_quic_feed(httpasm_tls13_connection *c, int side, ct_events *ev)
{
    int given = 0;
    for (int level = 0; level < 4; level++) {
        size_t n = ct_quic_lengths[side][level];
        if (n == 0)
            continue;
        if (level > ct_quic_level(c))
            break;                              /* held until it reads that level (RFC 9001 4.1.3) */
        memcpy(ct_wire, ct_quic_streams[side][level], n);
        ct_quic_lengths[side][level] = 0;
        given = 1;
        httpasm_tls13_event e;
        int64_t r = httpasm_tls13_quic_receive(c, level, ct_wire, n, &e);
        ev->kinds |= 1u << e.kind;
        if (r < 0) {
            ev->alert = e.alert;
            return given;
        }
        if (e.kind == HTTPASM_TLS_EVENT_CONNECTED)
            ev->connected = e.flags;
        if (e.kind == HTTPASM_TLS_EVENT_TICKET)
            ct_keep_tickets(c, e.length);
        level = -1;                             /* (the level read may have moved: from the lowest again) */
    }
    return given;
}

/* ct_quic_take: a connection's chunks, published (on the wire) and appended to its peer's inbox by
 * level; the server's last octet of its Handshake data flipped once when forge is set (its
 * Finished's verify_data).
 *   c  the sender; side  the receiver's inbox; forge  flip that octet. Returns whether anything
 *   was taken. */
static int ct_quic_take(httpasm_tls13_connection *c, int side, int *forge)
{
    int taken = 0;
    for (;;) {
        int level;
        const uint8_t *out;
        size_t n = httpasm_tls13_quic_output(c, &level, &out);
        if (n == 0)
            break;
        public(out, n);
        if (level >= 0 && level < 4 && ct_quic_lengths[side][level] + n <= CT_TLS_BUFFER) {
            memcpy(ct_quic_streams[side][level] + ct_quic_lengths[side][level], out, n);
            ct_quic_lengths[side][level] += n;
        }
        httpasm_tls13_quic_output_done(c, n);
        taken = 1;
    }
    if (*forge && ct_quic_lengths[side][HTTPASM_QUIC_HANDSHAKE] > 0) {
        ct_quic_streams[side][HTTPASM_QUIC_HANDSHAKE][ct_quic_lengths[side][HTTPASM_QUIC_HANDSHAKE] - 1] ^= 1;
        *forge = 0;
    }
    return taken;
}

/* ct_quic_pair: both QUIC sides configured and started - the server with the secret Ed25519 key,
 * ct_draw, the ticket keys, the replay filter, 0-RTT allowed, its one group; the client with
 * ct_draw and the clock, two groups and one share, a session when given.
 *   server_group  the server's group; session, length  a session (NULL: none); flags
 *   client_init's. Returns 0, or 1 when anything was refused. */
static int ct_quic_pair(uint16_t server_group, const uint8_t *session, size_t length, uint32_t flags)
{
    memset(&ct_quic_server, 0, sizeof ct_quic_server);
    ct_quic_server.key = &ct_server_keys[CK_ED25519];
    ct_quic_server.random = ct_draw;
    ct_quic_server.groups[0] = server_group;
    ct_quic_server.group_count = 1;
    ct_quic_server.time = ct_clock;
    ct_quic_server.ticket_keys = &ct_ticket_keys;
    ct_quic_server.replay = (httpasm_tls13_replay *)ct_replay_memory;
    ct_quic_server.max_early_data = 4096;
    ct_quic_server.flags = HTTPASM_TLS_QUIC;
    ct_quic_server.alpn = ct_h3;
    ct_quic_server.alpn_length = sizeof ct_h3;
    const uint8_t *chain[1] = { ct_keys[CK_ED25519].certificate };
    size_t lengths[1] = { ct_keys[CK_ED25519].certificate_length };
    memset(&ct_quic_client, 0, sizeof ct_quic_client);
    ct_quic_client.random = ct_draw;
    ct_quic_client.time = ct_clock;
    ct_quic_client.suites[0] = HTTPASM_TLS_AES_128_GCM_SHA256;
    ct_quic_client.suite_count = 1;
    ct_quic_client.groups[0] = HTTPASM_TLS_GROUP_X25519;
    ct_quic_client.groups[1] = HTTPASM_TLS_GROUP_SECP256R1;
    ct_quic_client.group_count = 2;
    ct_quic_client.share_count = 1;
    ct_quic_client.flags = HTTPASM_TLS_QUIC;
    ct_quic_client.alpn = ct_h3;
    ct_quic_client.alpn_length = sizeof ct_h3;
    memset(ct_quic_lengths, 0, sizeof ct_quic_lengths);
    if (httpasm_tls13_server_config_init(&ct_quic_server, chain, lengths, 1, ct_quic_certificate, sizeof ct_quic_certificate) != 0
        || ct_quic_server.memory > sizeof ct_peer_memory
        || httpasm_tls13_client_config_init(&ct_quic_client, NULL, NULL, 0, NULL, 0) != 0
        || ct_quic_client.memory > sizeof ct_client_memory
        || httpasm_tls13_quic_server_init(&ct_quic_peer, &ct_quic_server, ct_peer_memory, ct_quic_server.memory, ct_quic_params,
                                          sizeof ct_quic_params, ct_h3, sizeof ct_h3) != 0)
        return 1;
    if (httpasm_tls13_quic_client_init(&ct_quic_me, &ct_quic_client, ct_client_memory, ct_quic_client.memory,
                                       &(httpasm_tls13_client_options){ .session = session, .session_length = length, .flags = flags },
                                       ct_quic_params, sizeof ct_quic_params) != 0) {
        httpasm_tls13_wipe(&ct_quic_peer);
        return 1;
    }
    return 0;
}

/* ct_quic_pump: the two sides' chunks moved until neither moves (32 rounds at most).
 *   cev, sev  zeroed, then each side's events; forge  the server's Finished flipped once. */
static void ct_quic_pump(ct_events *cev, ct_events *sev, int forge)
{
    memset(cev, 0, sizeof *cev);
    memset(sev, 0, sizeof *sev);
    for (int round = 0; round < 32; round++) {
        int moved = ct_quic_take(&ct_quic_me, 0, &(int){ 0 });
        moved |= ct_quic_feed(&ct_quic_peer, 0, sev);
        moved |= ct_quic_take(&ct_quic_peer, 1, &forge);
        moved |= ct_quic_feed(&ct_quic_me, 1, cev);
        if (!moved)
            break;
    }
}

/* ct_quic_agree: a level's secrets equal across the sides (the client's write the server's read,
 * and the reverse), each published before the comparison.
 *   level  the level; both  whether both directions are made (0-RTT's goes one way). */
static int ct_quic_agree(int level, int both)
{
    int agree = 1;
    for (int write = both ? 0 : 1; write <= 1; write++) {
        uint8_t mine[48], theirs[48];
        int n = httpasm_tls13_quic_secret(&ct_quic_me, level, write, mine, NULL);
        int m = httpasm_tls13_quic_secret(&ct_quic_peer, level, 1 - write, theirs, NULL);
        public(mine, sizeof mine);
        public(theirs, sizeof theirs);
        agree &= n > 0 && n == m && memcmp(mine, theirs, (size_t)n) == 0;
    }
    return agree;
}

/* ct_quic_tls: this section's scenarios at a tier (the engine()'s keys loaded), each outcome
 * checked, both connections wiped after each; the ticket key and the sessions published and
 * zeroed at the end.
 *   tier  its name, for the messages. */
static void ct_quic_tls(const char *tier)
{
    char what[160];
    uint8_t name[16], key[32];
    fill(name, sizeof name, 7100);
    fill(key, sizeof key, 7101);
    secret(key, sizeof key);
    memset(&ct_ticket_keys, 0, sizeof ct_ticket_keys);
    expect(httpasm_tls13_ticket_keys_add(&ct_ticket_keys, name, key) == 0, "M4 step 3: the ticket key", tier);
    expect(httpasm_tls13_replay_init((httpasm_tls13_replay *)ct_replay_memory, sizeof ct_replay_memory, 10000,
                                     ct_clock(NULL) - 20000) == 0, "M4 step 3: the replay filter", tier);
    ct_session_count = 0;
    ct_events cev, sev;

    snprintf(what, sizeof what, "M4 step 3: a QUIC full handshake, its secrets and tickets");
    if (ct_quic_pair(HTTPASM_TLS_GROUP_X25519, NULL, 0, 0) != 0) {
        expect(0, what, tier);
        return;
    }
    ct_quic_pump(&cev, &sev, 0);
    expect(cev.connected == 0 && (cev.kinds & 1u << HTTPASM_TLS_EVENT_CONNECTED) && (sev.kinds & 1u << HTTPASM_TLS_EVENT_CONNECTED)
           && ct_session_count == 2 && ct_quic_agree(HTTPASM_QUIC_HANDSHAKE, 1) && ct_quic_agree(HTTPASM_QUIC_APPLICATION, 1),
           what, tier);
    /* a level discarded: its two slots wiped, the next level's kept */
    httpasm_tls13_quic_discard(&ct_quic_me, HTTPASM_QUIC_HANDSHAKE);
    uint8_t gone[48];
    expect(httpasm_tls13_quic_secret(&ct_quic_me, HTTPASM_QUIC_HANDSHAKE, 1, gone, NULL) == 0
           && ct_quic_agree(HTTPASM_QUIC_APPLICATION, 1), "M4 step 3: a QUIC level discarded", tier);
    httpasm_tls13_wipe(&ct_quic_me);
    httpasm_tls13_wipe(&ct_quic_peer);
    if (ct_session_count < 2)
        return;

    snprintf(what, sizeof what, "M4 step 3: a QUIC resumption with 0-RTT accepted");
    if (ct_quic_pair(HTTPASM_TLS_GROUP_X25519, ct_sessions[0], ct_session_lengths[0], HTTPASM_TLS_RESUME_EARLY_DATA) != 0) {
        expect(0, what, tier);
        return;
    }
    ct_quic_pump(&cev, &sev, 0);
    expect(cev.connected == (HTTPASM_TLS_EVENT_RESUMED | HTTPASM_TLS_EVENT_EARLY_ACCEPTED)
           && sev.connected == (HTTPASM_TLS_EVENT_RESUMED | HTTPASM_TLS_EVENT_EARLY_ACCEPTED)
           && ct_quic_agree(HTTPASM_QUIC_EARLY, 0) && ct_quic_agree(HTTPASM_QUIC_HANDSHAKE, 1)
           && ct_quic_agree(HTTPASM_QUIC_APPLICATION, 1), what, tier);
    httpasm_tls13_wipe(&ct_quic_me);
    httpasm_tls13_wipe(&ct_quic_peer);

    snprintf(what, sizeof what, "M4 step 3: a QUIC handshake after a HelloRetryRequest");
    if (ct_quic_pair(HTTPASM_TLS_GROUP_SECP256R1, NULL, 0, 0) != 0) {
        expect(0, what, tier);
        return;
    }
    ct_quic_pump(&cev, &sev, 0);
    expect((cev.kinds & 1u << HTTPASM_TLS_EVENT_CONNECTED) && (sev.kinds & 1u << HTTPASM_TLS_EVENT_CONNECTED)
           && ct_quic_agree(HTTPASM_QUIC_APPLICATION, 1), what, tier);
    httpasm_tls13_wipe(&ct_quic_me);
    httpasm_tls13_wipe(&ct_quic_peer);

    /* the server's Finished forged: decrypt_error as CRYPTO_ERROR 0x0133 (the verdict public by
       design), every secret forgotten */
    snprintf(what, sizeof what, "M4 step 3: a QUIC Finished forged");
    if (ct_quic_pair(HTTPASM_TLS_GROUP_X25519, NULL, 0, 0) != 0) {
        expect(0, what, tier);
        return;
    }
    ct_quic_pump(&cev, &sev, 1);
    expect((cev.kinds & 1u << HTTPASM_TLS_EVENT_FAILED) && cev.alert == HTTPASM_QUIC_CRYPTO_ERROR + HTTPASM_TLS_ALERT_DECRYPT_ERROR
           && httpasm_tls13_quic_secret(&ct_quic_me, HTTPASM_QUIC_HANDSHAKE, 1, gone, NULL) == 0, what, tier);
    httpasm_tls13_wipe(&ct_quic_me);
    httpasm_tls13_wipe(&ct_quic_peer);

    public(&ct_ticket_keys, sizeof ct_ticket_keys);
    memset(&ct_ticket_keys, 0, sizeof ct_ticket_keys);
    public(key, sizeof key);
    public(ct_sessions, sizeof ct_sessions);
    memset(ct_sessions, 0, sizeof ct_sessions);
}

static void engine(const char *tier)
{
    static char text[4096];
    for (int k = 0; k < CK_COUNT; k++) {
        size_t body, body_length;
        size_t n = pem_key("PRIVATE KEY", ct_keys[k].der, ct_keys[k].der_length, text, &body, &body_length);
        secret(text + body, body_length);
        expect(httpasm_private_key_load(&ct_server_keys[k], (const uint8_t *)text, n) == ct_keys[k].kind,
               "private_key_load (the engine's keys)", tier);
        public(text, n);
        expect(httpasm_private_key_load(&ct_peer_keys[k], ct_keys[k].der, ct_keys[k].der_length) == ct_keys[k].kind,
               "private_key_load (the client engine's server's keys)", tier);
    }
    for (size_t s = 0; s < sizeof ct_scenarios / sizeof ct_scenarios[0]; s++)
        ct_handshake(&ct_scenarios[s], tier);
    for (size_t s = 0; s < sizeof ct_client_scenarios / sizeof ct_client_scenarios[0]; s++)
        ct_client_handshake(&ct_client_scenarios[s], tier);
    ct_resumption(tier);
    ct_delegated(tier);
    ct_ech(tier);
    ct_tls12(tier);                             /* (M3 step 9c) */
    ct_quic_tls(tier);                          /* (M4 step 3) */
    for (int k = 0; k < CK_COUNT; k++) {
        public(&ct_server_keys[k], sizeof ct_server_keys[k]);
        memset(&ct_server_keys[k], 0, sizeof ct_server_keys[k]);
        memset(&ct_peer_keys[k], 0, sizeof ct_peer_keys[k]);
    }
}

/* hpke: RFC 9180 under memcheck (4f4): for each KEM (P-256, P-384, P-521, X25519, X448, on
 * HKDF-SHA256/384/512 in turn) in base and auth_psk mode, the AEADs rotated (AES-128-GCM,
 * AES-256-GCM, ChaCha20Poly1305, export-only): DeriveKeyPair of a secret ikm for both parties'
 * keys (the public keys published after), the sender's setup from a secret ephemeral ikm with
 * the secret skS and PSK, the recipient's with the secret skR, a secret plaintext sealed and
 * opened, a forged ciphertext refused, an export from each side. Outputs are published before
 * the program compares them (its own branches are not the library's). */
static void hpke(const char *tier)
{
    static const struct {
        uint16_t kem, kdf;
        size_t nsk, npk;
    } suites[] = {
        { HTTPASM_HPKE_KEM_P256_SHA256, HTTPASM_HPKE_KDF_SHA256, 32, 65 },
        { HTTPASM_HPKE_KEM_P384_SHA384, HTTPASM_HPKE_KDF_SHA384, 48, 97 },
        { HTTPASM_HPKE_KEM_P521_SHA512, HTTPASM_HPKE_KDF_SHA512, 66, 133 },
        { HTTPASM_HPKE_KEM_X25519_SHA256, HTTPASM_HPKE_KDF_SHA384, 32, 32 },
        { HTTPASM_HPKE_KEM_X448_SHA512, HTTPASM_HPKE_KDF_SHA256, 56, 56 },
    };
    static const uint16_t aeads[] = { HTTPASM_HPKE_AEAD_AES128_GCM, HTTPASM_HPKE_AEAD_AES256_GCM,
                                      HTTPASM_HPKE_AEAD_CHACHA20_POLY1305, HTTPASM_HPKE_AEAD_EXPORT_ONLY };
    static httpasm_hpke_context sender, receiver;
    for (size_t k = 0; k < sizeof suites / sizeof suites[0]; k++) {
        for (uint8_t mode = 0; mode <= 3; mode = (uint8_t)(mode + 3)) {
            size_t nsk = suites[k].nsk, npk = suites[k].npk;
            uint8_t ikm_r[66], ikm_s[66], ikm_e[66], sk_r[66], pk_r[133], sk_s[66], pk_s[133], enc[133];
            uint8_t psk[40], info[23], aad[9], plain[77], sealed[93], opened[77], ex_s[48], ex_r[48];
            fill(ikm_r, nsk, (unsigned)(300 + k));
            fill(ikm_s, nsk, (unsigned)(310 + k));
            fill(ikm_e, nsk, (unsigned)(320 + k + mode));
            fill(psk, sizeof psk, (unsigned)(330 + k));
            fill(info, sizeof info, 340);
            fill(aad, sizeof aad, 341);
            fill(plain, sizeof plain, (unsigned)(350 + k));
            secret(ikm_r, nsk);
            secret(ikm_s, nsk);
            expect(httpasm_hpke_derive_key_pair(suites[k].kem, ikm_r, nsk, sk_r, pk_r) == 0, "hpke_derive_key_pair", tier);
            expect(httpasm_hpke_derive_key_pair(suites[k].kem, ikm_s, nsk, sk_s, pk_s) == 0, "hpke_derive_key_pair", tier);
            public(pk_r, npk);                  /* the parties' public keys: published */
            public(pk_s, npk);
            secret(ikm_e, nsk);
            secret(psk, sizeof psk);
            secret(plain, sizeof plain);
            uint16_t aead = aeads[(k + mode) % 4];
            httpasm_hpke_params s, r;
            memset(&s, 0, sizeof s);
            s.kem = suites[k].kem;
            s.kdf = suites[k].kdf;
            s.aead = aead;
            s.mode = mode;
            s.info = info;
            s.info_length = sizeof info;
            if (mode & HTTPASM_HPKE_MODE_PSK) {
                s.psk = psk;
                s.psk_length = sizeof psk;
                s.psk_id = info;
                s.psk_id_length = 5;
            }
            r = s;
            s.peer = pk_r;
            s.peer_length = npk;
            s.ikm = ikm_e;
            s.ikm_length = nsk;
            r.key = sk_r;
            r.key_length = nsk;
            if (mode & HTTPASM_HPKE_MODE_AUTH) {
                s.key = sk_s;
                s.key_length = nsk;
                r.peer = pk_s;
                r.peer_length = npk;
            }
            int64_t n = httpasm_hpke_setup_sender(&sender, &s, enc, sizeof enc);
            public(enc, npk);                   /* enc is sent */
            expect(n == (int64_t)npk, "hpke_setup_sender", tier);
            expect(httpasm_hpke_setup_receiver(&receiver, &r, enc, npk) == 0, "hpke_setup_receiver", tier);
            if (aead != HTTPASM_HPKE_AEAD_EXPORT_ONLY) {
                int64_t c = httpasm_hpke_seal(&sender, aad, sizeof aad, plain, sizeof plain, sealed);
                public(sealed, sizeof sealed);  /* the ciphertext is sent */
                expect(c == (int64_t)sizeof sealed, "hpke_seal", tier);
                sealed[17] ^= 0x10;
                expect(httpasm_hpke_open(&receiver, aad, sizeof aad, sealed, sizeof sealed, opened) == -1, "hpke_open (forged)", tier);
                sealed[17] ^= 0x10;
                expect(httpasm_hpke_open(&receiver, aad, sizeof aad, sealed, sizeof sealed, opened) == (int64_t)sizeof opened, "hpke_open", tier);
                public(opened, sizeof opened);
                public(plain, sizeof plain);
                expect(memcmp(opened, plain, sizeof plain) == 0, "hpke_open's plaintext", tier);
            }
            expect(httpasm_hpke_export(&sender, aad, sizeof aad, ex_s, sizeof ex_s) == 0
                       && httpasm_hpke_export(&receiver, aad, sizeof aad, ex_r, sizeof ex_r) == 0, "hpke_export", tier);
            public(ex_s, sizeof ex_s);
            public(ex_r, sizeof ex_r);
            expect(memcmp(ex_s, ex_r, sizeof ex_s) == 0, "hpke_export's secrets", tier);
            httpasm_hpke_wipe(&sender);
            httpasm_hpke_wipe(&receiver);
        }
    }
}

/* ct_digest_hex: the digits of a text's digest by one of Digest's hashes (0 MD5, 1 SHA-256, 2 SHA-512-256), for the server's side of
 * credentials() below: on public octets. */
static void ct_digest_hex(int hash, const char *text, char out[65])
{
    uint8_t raw[32];
    size_t n = hash == 0 ? 16 : 32;
    if (hash == 0)
        httpasm_md5((const uint8_t *)text, strlen(text), raw);
    else if (hash == 1)
        httpasm_sha256((const uint8_t *)text, strlen(text), raw);
    else
        httpasm_sha512_256((const uint8_t *)text, strlen(text), raw);
    for (size_t i = 0; i < n; i++)
        snprintf(out + 2 * i, 3, "%02x", raw[i]);
}

/* credentials (M5's client, C5): HTTP's Basic and Digest with the user name and the password secret, as clients keep them. Basic at
 * lengths around its groups, and refused for a colon and a control character (the verdict is public, where the octet stands is not).
 * Digest with each hash, plain and -sess, with and without a qop, with auth-int over a secret content: a session made, two requests
 * answered, the server's proof checked, right and wrong, another nonce taken, the session wiped. A user name that the challenge lets go
 * hashed (userhash) stays secret throughout; one that goes out in the clear is public where it is written (digest.asm says where). */
static void credentials(const char *tier)
{
    static const char *const users[] = { "Mufasa", "", "a \"name\" with \\", "J\xC3\xA4s\xC3\xB8n Doe" };
    static const char *const passwords[] = { "Circle of Life", "", "p\xC3\xA4ss:w\"\\", "a password that is longer than any hash's block is, for one of them has a hundred and twenty-eight octets: here they are ." };
    static uint8_t user[64], password[160], text[1024], expected[1024];
    for (size_t i = 0; i < 4; i++)
        for (size_t j = 0; j < 4; j++) {
            size_t u = strlen(users[i]), p = strlen(passwords[j]), n = httpasm_basic_text_length(u, p);
            memcpy(user, users[i], u);
            memcpy(password, passwords[j], p);
            expect(httpasm_basic_write(expected, sizeof expected, user, u, password, p) == (int64_t)n, "basic_write (public)", tier);
            secret(user, u);
            secret(password, p);
            expect(httpasm_basic_write(text, sizeof text, user, u, password, p) == (int64_t)n, "basic_write", tier);
            public(text, sizeof text);
            expect(memcmp(text, expected, n) == 0, "basic_write (the text)", tier);
            public(user, sizeof user);
            public(password, sizeof password);
        }
    memcpy(user, "Mu:asa", 6);
    memcpy(password, "Circle\x01of", 9);
    secret(user, 6);
    secret(password, 9);
    expect(httpasm_basic_write(text, sizeof text, user, 6, password, 9) == -HTTPASM_ERROR_AUTH_USER, "basic_write (a colon)", tier);
    expect(httpasm_basic_write(text, sizeof text, user, 2, password, 9) == -HTTPASM_ERROR_AUTH_PASSWORD, "basic_write (a control character)", tier);
    public(user, sizeof user);
    public(password, sizeof password);

    static const struct { int hash; int session; const char *qop; const char *value; } challenges[] = {
        { 0, 0, "auth", "Digest realm=\"a \\\"realm\\\"\", nonce=\"dcd98b7102dd2f0e8b11d0f600bfb0c093\", qop=\"auth,auth-int\", opaque=\"5ccc\", userhash=true" },
        { 0, 0, NULL, "Digest realm=\"a \\\"realm\\\"\", nonce=\"short\"" },
        { 0, 1, "auth", "Digest realm=\"a \\\"realm\\\"\", nonce=\"n\", qop=auth, algorithm=MD5-sess" },
        { 1, 0, "auth", "Digest realm=\"a \\\"realm\\\"\", nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\", qop=auth, algorithm=SHA-256" },
        { 1, 1, "auth-int", "Digest realm=\"a \\\"realm\\\"\", nonce=\"n\", qop=auth-int, algorithm=SHA-256-sess, userhash=true" },
        { 2, 0, "auth", "Digest realm=\"a \\\"realm\\\"\", nonce=\"5TsQWLVdgBdmrQ0XsxbDODV+57QdFR34I9HAbC/RVvkK\", qop=auth, algorithm=SHA-512-256, userhash=true" },
        { 2, 1, "auth-int", "Digest realm=\"a \\\"realm\\\"\", nonce=\"n\", qop=auth-int, algorithm=SHA-512-256-sess" },
    };
    static const uint8_t draw[12] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    static const char target[] = "/dir/index.html?a=b";
    static uint8_t memory[4096] __attribute__((aligned(16))), next[4096] __attribute__((aligned(16))), content[100], digest[32];
    for (size_t c = 0; c < sizeof challenges / sizeof challenges[0]; c++)
        for (size_t i = 0; i < 4; i++) {
            const char *value = challenges[c].value;
            size_t offset = 0, u = strlen(users[i]), p = strlen(passwords[i]);
            httpasm_challenge challenge;
            expect(httpasm_challenge_next((const uint8_t *)value, strlen(value), &offset, &challenge) == 1, "challenge_next", tier);
            memcpy(user, users[i], u);
            memcpy(password, passwords[i], p);
            secret(user, u);
            secret(password, p);
            httpasm_digest *session = (httpasm_digest *)memory;
            expect(httpasm_digest_init(session, sizeof memory, &challenge, user, u, password, p, draw, sizeof draw) == 0, "digest_init", tier);
            httpasm_digest_request request = { .method = (const uint8_t *)"POST", .method_length = 4, .target = (const uint8_t *)target, .target_length = sizeof target - 1 };
            httpasm_sha512_ctx h;
            fill(content, sizeof content, (unsigned)c);
            secret(content, sizeof content);
            httpasm_digest_content_init(session, &h);
            httpasm_digest_content_update(session, &h, content, sizeof content);
            httpasm_digest_content_final(session, &h, digest);
            const char *qop = challenges[c].qop;
            int integrity = qop != NULL && strcmp(qop, "auth-int") == 0;
            request.content = integrity ? digest : NULL;
            int64_t n = 0;
            for (int twice = 0; twice < 2; twice++) {
                n = httpasm_digest_write(session, &request, text, sizeof text);
                public(&n, sizeof n);
                expect(n > 0, "digest_write", tier);
                public(text, sizeof text);
            }
            /* The server's proof for the second request, made here of public copies by the RFC's formulas. */
            char a1[65], a2[65], line[700], proof[65], cnonce[20] = "", nonce[80];
            text[n] = 0;
            const char *at = strstr((const char *)text, "cnonce=\"");
            if (at != NULL)
                memcpy(cnonce, at + 8, 16);
            at = strstr(value, "nonce=\"") + 7;
            snprintf(nonce, sizeof nonce, "%.*s", (int)strcspn(at, "\""), at);
            snprintf(line, sizeof line, "%s:a \"realm\":%s", users[i], passwords[i]);
            ct_digest_hex(challenges[c].hash, line, a1);
            if (challenges[c].session) {
                snprintf(line, sizeof line, "%s:%s:%s", a1, nonce, cnonce);
                ct_digest_hex(challenges[c].hash, line, a1);
            }
            public(content, sizeof content);
            public(digest, sizeof digest);
            char body[65] = "";
            if (integrity)
                for (size_t k = 0; k < 32; k++)
                    snprintf(body + 2 * k, 3, "%02x", digest[k]);
            snprintf(line, sizeof line, integrity ? ":%s:%s" : ":%s%s", target, body);
            ct_digest_hex(challenges[c].hash, line, a2);
            if (qop != NULL)
                snprintf(line, sizeof line, "%s:%s:00000002:%s:%s:%s", a1, nonce, cnonce, qop, a2);
            else
                snprintf(line, sizeof line, "%s:%s:%s", a1, nonce, a2);
            ct_digest_hex(challenges[c].hash, line, proof);
            snprintf(line, sizeof line, "rspauth=\"%s\", nextnonce=\"another nonce, longer than the one before it was\"", proof);
            expect(httpasm_digest_verify(session, &request, (const uint8_t *)line, strlen(line)) == 1, "digest_verify", tier);
            line[9 + 5] ^= 1;
            expect(httpasm_digest_verify(session, &request, (const uint8_t *)line, strlen(line)) == -HTTPASM_ERROR_AUTH_PROOF, "digest_verify (another's)", tier);
            /* the next nonce's session */
            httpasm_digest *after = (httpasm_digest *)next;
            expect(httpasm_digest_next(session, (const uint8_t *)line, strlen(line), after, sizeof next) == 1, "digest_next", tier);
            n = httpasm_digest_write(after, &request, text, sizeof text);
            public(&n, sizeof n);
            expect(n > 0, "digest_write (the next nonce)", tier);
            public(text, sizeof text);
            httpasm_digest_wipe(session);
            httpasm_digest_wipe(after);
            public(memory, sizeof memory);
            public(next, sizeof next);
            public(user, sizeof user);
            public(password, sizeof password);
        }
    /* a user name refused: the verdict alone is public */
    size_t offset = 0;
    httpasm_challenge challenge;
    httpasm_challenge_next((const uint8_t *)challenges[0].value, strlen(challenges[0].value), &offset, &challenge);
    memcpy(user, "Mu:asa", 6);
    secret(user, 6);
    expect(httpasm_digest_init((httpasm_digest *)memory, sizeof memory, &challenge, user, 6, password, 0, draw, sizeof draw) == -HTTPASM_ERROR_AUTH_USER,
           "digest_init (a colon)", tier);
    public(user, sizeof user);
}

/* checks: every primitive at every tier valgrind's CPU offers (a tier whose features equal the
 * one before is skipped: valgrind's CPU tops out below it). */
static void quic(const char *tier);         /* QUIC's packet protection: defined below */

/* ---- a proxy's credentials (M5's client, C5) --------------------------------------------------- */

/* The credentials: letters, for no value may hold a control character and no user id a NUL. */
static uint8_t px_value[48], px_user[24], px_password[40];

/* The worker the dials run on, and TLS between it and the proxy, whose Ed25519 key is no secret here (engine() loads them as ones). */
static httpasm_server *px_client;
static httpasm_private_key px_key;
static httpasm_tls13_server_config px_server_tls;
static httpasm_tls13_client_config px_client_tls;
static uint8_t px_certificate[2048];

/* px_end: how a posted request ended: done()'s status, or its error. */
struct px_end {
    pthread_mutex_t lock;
    pthread_cond_t cond;
    int ended;
    int answer;
};

/* px_done: a posted request's done(). */
static void px_done(void *context, httpasm_exchange *exchange, const httpasm_client_response *response, int error)
{
    struct px_end *end = context;
    (void)exchange;
    pthread_mutex_lock(&end->lock);
    end->ended = 1;
    end->answer = response != NULL ? response->head.status : error;
    pthread_cond_signal(&end->cond);
    pthread_mutex_unlock(&end->lock);
}

/* px_handler: the origin behind the proxy: "ok" to everything. */
static void px_handler(void *context, httpasm_exchange *exchange)
{
    (void)context;
    httpasm_exchange_respond(exchange, 200, NULL, 0, (const uint8_t *)"ok", 2);
}

/* px_asked: on_tunnel: a refusal is answered with the secret value, from inside the call; how the way ended (number 0) changes nothing. */
static int px_asked(void *context, httpasm_upstream *upstream, uint64_t number, const httpasm_client_response *refusal)
{
    (void)context;
    (void)upstream;
    return number != 0 && refusal != NULL && httpasm_upstream_tunnel_authorize(px_client, number, px_value, sizeof px_value) == 0;
}

/* px_serve: a server of one worker, started, or NULL. */
static httpasm_server *px_serve(httpasm_handler run, uint16_t flags)
{
    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.handler = run;
    o.workers = 1;
    o.flags = flags;
    o.address4 = htonl(INADDR_LOOPBACK);
    int error = 0;
    httpasm_server *s = httpasm_server_create(&o, &error);
    if (s != NULL && httpasm_server_start(s) != 0) {
        httpasm_server_destroy(s);
        s = NULL;
    }
    return s;
}

/* px_upstream: an upstream of one proxy at port, as its settings say. Returns it, or NULL with *error. */
static httpasm_upstream *px_upstream(uint16_t port, const httpasm_upstream_proxy *proxy, int *error)
{
    httpasm_upstream_member member;
    memset(&member, 0, sizeof member);
    member.address.family = AF_INET;
    member.address.port = port;
    member.address.address[0] = 127;
    member.address.address[3] = 1;
    httpasm_upstream_options uo;
    memset(&uo, 0, sizeof uo);
    uo.members = &member;
    uo.member_count = 1;
    uo.connect_timeout_ms = uo.response_timeout_ms = 60000;     /* (valgrind runs some fifty times slower) */
    uo.flags = HTTPASM_UPSTREAM_FAIL_FAST;
    uo.proxy = proxy;
    return httpasm_upstream_create(&uo, error);
}

/* px_dial: this process's proxy as script says, an upstream through it as proxy says, a GET on it twice - the dial, then the open
 * connection. what, tier: for the report. */
static void px_dial(const pp_script *script, const httpasm_upstream_proxy *proxy, const char *what, const char *tier)
{
    int port = pp_start(script), error = 0;
    httpasm_upstream *upstream = px_upstream((uint16_t)port, proxy, &error);
    for (int i = 0; i < 2 && upstream != NULL; i++) {
        struct px_end end = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, 0 };
        httpasm_request get;
        memset(&get, 0, sizeof get);
        get.method = (const uint8_t *)"GET";
        get.method_length = 3;
        get.target = (const uint8_t *)"/";
        get.target_length = 1;
        get.authority = (const uint8_t *)"a";
        get.authority_length = 1;
        error = httpasm_upstream_post(px_client, upstream, &get, NULL, 0, px_done, &end);
        if (error != 0)
            break;
        pthread_mutex_lock(&end.lock);
        while (!end.ended)
            pthread_cond_wait(&end.cond, &end.lock);
        pthread_mutex_unlock(&end.lock);
        error = end.answer == 200 ? 0 : end.answer;
    }
    expect(upstream != NULL && error == 0, what, tier);
    httpasm_upstream_destroy(upstream);
    pp_stop();
}

/* px_socks: a SOCKS handshake by hand, its messages made of secrets: version (HTTPASM_SOCKS_*), the origin, whether the credentials go. */
static void px_socks(uint8_t version, const char *host, int named, const char *tier)
{
    static const uint8_t method[2] = { 5, 2 }, status[2] = { 1, 0 }, reply5[10] = { 5, 0, 0, 1 }, reply4[8] = { 0, 90 };
    uint8_t message[HTTPASM_SOCKS_MESSAGE_MAX];
    httpasm_socks s;
    memset(&s, 0, sizeof s);
    s.version = version;
    s.host = (const uint8_t *)host;
    s.host_length = (uint32_t)strlen(host);
    s.port = 443;
    if (named) {
        s.user = px_user;
        s.user_length = sizeof px_user;
        s.password = version == HTTPASM_SOCKS_5 ? px_password : NULL;
        s.password_length = version == HTTPASM_SOCKS_5 ? sizeof px_password : 0;
    }
    int rounds = 0;
    while (s.state != HTTPASM_SOCKS_OPEN && rounds < 4) {
        int n = httpasm_socks_write(&s, message, sizeof message);
        expect(n > 0, "a SOCKS message", tier);
        if (n <= 0)
            return;
        public(message, (size_t)n);
        const uint8_t *answer = version != HTTPASM_SOCKS_5 ? reply4 : rounds == 0 ? method : rounds == 1 ? status : reply5;
        size_t length = version != HTTPASM_SOCKS_5 ? sizeof reply4 : rounds < 2 ? 2 : sizeof reply5;
        expect(httpasm_socks_read(&s, answer, length) > 0, "a SOCKS answer", tier);
        rounds++;
    }
    expect(s.state == HTTPASM_SOCKS_OPEN, "a SOCKS handshake", tier);
}

/* proxies: a proxy's credentials from the call that takes them to the socket: each kind's, by hand and in whole dials (this file's header
 * says which). A request's own Proxy-Authorization is not here: it is one of the request's fields, which the request writer judges as it
 * judges every other, and nothing tells it that one of them is a secret. */
static void proxies(const char *tier)
{
    for (size_t i = 0; i < sizeof px_value; i++)
        px_value[i] = (uint8_t)('A' + i % 26);
    for (size_t i = 0; i < sizeof px_user; i++)
        px_user[i] = (uint8_t)('a' + i % 26);
    for (size_t i = 0; i < sizeof px_password; i++)
        px_password[i] = (uint8_t)('0' + i % 10);
    memset(&px_server_tls, 0, sizeof px_server_tls);
    memset(&px_client_tls, 0, sizeof px_client_tls);
    expect(httpasm_private_key_load(&px_key, ct_keys[CK_ED25519].der, ct_keys[CK_ED25519].der_length) == ct_keys[CK_ED25519].kind, "the proxy's key", tier);
    px_server_tls.key = &px_key;
    px_server_tls.random = px_client_tls.random = httpasm_tls_random;
    px_server_tls.time = px_client_tls.time = httpasm_tls_time;
    const uint8_t *chain[1] = { ct_keys[CK_ED25519].certificate };
    size_t lengths[1] = { ct_keys[CK_ED25519].certificate_length };
    const int server_tls = httpasm_tls13_server_config_init(&px_server_tls, chain, lengths, 1, px_certificate, sizeof px_certificate);
    const int client_tls = httpasm_tls13_client_config_init(&px_client_tls, NULL, NULL, 0, NULL, 0);
    httpasm_server *origin = px_serve(px_handler, 0);
    px_client = px_serve(NULL, HTTPASM_SERVER_NO_LISTEN);
    expect(server_tls == 0, "the proxy's TLS configuration", tier);
    expect(client_tls == 0, "the TLS configuration towards it", tier);
    expect(origin != NULL, "the origin behind the proxies", tier);
    expect(px_client != NULL, "the worker of the proxies' dials", tier);
    if (server_tls != 0 || client_tls != 0 || origin == NULL || px_client == NULL)
        return;
    secret(px_value, sizeof px_value);
    secret(px_user, sizeof px_user);
    secret(px_password, sizeof px_password);

    px_socks(HTTPASM_SOCKS_5, "origin.test", 1, tier);
    px_socks(HTTPASM_SOCKS_4, "192.0.2.1", 1, tier);
    px_socks(HTTPASM_SOCKS_4A, "origin.test", 1, tier);
    /* A user id with a NUL, and a value with a line's end: refused, each verdict public. */
    uint8_t message[HTTPASM_SOCKS_MESSAGE_MAX];
    httpasm_socks s;
    memset(&s, 0, sizeof s);
    s.version = HTTPASM_SOCKS_4;
    s.host = (const uint8_t *)"192.0.2.1";
    s.host_length = 9;
    s.port = 443;
    static uint8_t wrong[24];
    memcpy(wrong, px_user, sizeof wrong);
    wrong[5] = 0;
    secret(wrong, sizeof wrong);
    s.user = wrong;
    s.user_length = sizeof wrong;
    expect(httpasm_socks_write(&s, message, sizeof message) == -1, "a user id with a NUL", tier);
    httpasm_upstream_proxy proxy;
    memset(&proxy, 0, sizeof proxy);
    proxy.kind = HTTPASM_UPSTREAM_PROXY_SOCKS4;
    proxy.host = (const uint8_t *)"192.0.2.1";
    proxy.host_length = 9;
    proxy.port = 443;
    proxy.user = wrong;
    proxy.user_length = sizeof wrong;
    int error = 0;
    expect(px_upstream(1, &proxy, &error) == NULL && error == -EINVAL, "an upstream with such a user id", tier);
    proxy.user = px_user;
    httpasm_upstream *made = px_upstream(1, &proxy, &error);
    expect(made != NULL, "an upstream with a user id", tier);
    httpasm_upstream_destroy(made);
    memset(&proxy, 0, sizeof proxy);
    proxy.kind = HTTPASM_UPSTREAM_PROXY_FORWARD;
    wrong[5] = '\n';
    secret(wrong, sizeof wrong);
    proxy.authorization = wrong;
    proxy.authorization_length = sizeof wrong;
    expect(px_upstream(1, &proxy, &error) == NULL && error == -EINVAL, "an upstream with no field's value", tier);
    expect(httpasm_upstream_tunnel_authorize(px_client, (uint64_t)1 << 24, wrong, sizeof wrong) == -EINVAL, "an answer that is no field's value", tier);
    expect(httpasm_upstream_tunnel_authorize(px_client, (uint64_t)1 << 24, px_value, sizeof px_value) == 0, "an answer nobody waits for", tier);

    /* Whole dials, and a request on the open connection. */
    static const char refused[] = "HTTP/1.1 407 No\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    static const pp_refusal refusal = { refused, sizeof refused - 1, 1 };
    const uint16_t port = httpasm_server_port(origin);
    proxy.authorization = px_value;
    proxy.authorization_length = sizeof px_value;
    px_dial(&(pp_script){ .reads = 1 }, &proxy, "requests to a proxy that reads them", tier);
    proxy.tls = &px_client_tls;
    px_dial(&(pp_script){ .reads = 1, .tls = &px_server_tls }, &proxy, "requests to a proxy that reads them, over TLS", tier);
    proxy.kind = HTTPASM_UPSTREAM_PROXY_CONNECT;
    proxy.host = (const uint8_t *)"origin.test";
    proxy.host_length = 11;
    proxy.port = 80;
    px_dial(&(pp_script){ .origin = port, .tls = &px_server_tls }, &proxy, "a tunnel through a proxy over TLS", tier);
    proxy.tls = NULL;
    px_dial(&(pp_script){ .origin = port }, &proxy, "a tunnel through a proxy", tier);
    proxy.authorization = NULL;
    proxy.authorization_length = 0;
    proxy.on_tunnel = px_asked;
    px_dial(&(pp_script){ .origin = port, .refusals = &refusal, .refusal_count = 1 }, &proxy, "a tunnel with on_tunnel's answer", tier);
    memset(&proxy, 0, sizeof proxy);
    proxy.kind = HTTPASM_UPSTREAM_PROXY_SOCKS5;
    proxy.host = (const uint8_t *)"origin.test";
    proxy.host_length = 11;
    proxy.port = 80;
    proxy.user = px_user;
    proxy.user_length = sizeof px_user;
    proxy.password = px_password;
    proxy.password_length = sizeof px_password;
    px_dial(&(pp_script){ .origin = port, .socks = 1 }, &proxy, "a tunnel through a SOCKS 5 server", tier);

    httpasm_server_stop(px_client);
    httpasm_server_destroy(px_client);
    httpasm_server_stop(origin);
    httpasm_server_destroy(origin);
    public(px_value, sizeof px_value);
    public(px_user, sizeof px_user);
    public(px_password, sizeof px_password);
    public(wrong, sizeof wrong);
}

static void *checks(void *unused)
{
    (void)unused;
    static const uint64_t caps[] = { HTTPASM_CPU_CAP_V1, HTTPASM_CPU_CAP_V2, HTTPASM_CPU_CAP_V3, HTTPASM_CPU_CAP_V4 };
    static const char *const names[] = { "v1", "v2", "v3", "v4" };
    uint64_t seen = ~(uint64_t)0;
    /* the engine's keys and certificates, once (public octets: the server's loading of them at
     * each tier is what is secret) */
    if (ct_key_files() != 0) {
        failures++;
        return NULL;
    }
    for (size_t t = 0; t < sizeof caps / sizeof caps[0]; t++) {
        uint64_t features = httpasm_cpu_limit(caps[t]);
        if (features == seen)
            continue;
        seen = features;
        fprintf(stderr, "ct: %s (features %#llx)\n", names[t], (unsigned long long)features);
        hashes();
        macs();
        ciphers(names[t]);
        montgomery(names[t]);
        weierstrass(names[t]);
        edwards(names[t]);
        kem(names[t]);
        hpke(names[t]);
        ffdhe(names[t]);
        rsa(rsa_1024, names[t]);
        rsa(rsa_2048, names[t]);
        encodings(names[t]);
        keys(names[t]);
        pkcs12(names[t]);
        credentials(names[t]);
        tls13(names[t]);
        quic(names[t]);
        engine(names[t]);
        proxies(names[t]);
    }
    return NULL;
}

/* quic_steering_draw: the steering case's random source - a public pattern (the drawn octets become an ID on the
 * wire, so memcheck may follow them; only the multiplier's inverse is secret there). Always 0. */
static int quic_steering_draw(void *context, uint8_t *out, size_t length)
{
    (void)context;
    fill(out, length, 935);
    return 0;
}

/* quic_steering: (M4 step 4c) worker steering's secret - a stateless Retry's new ID drawn as every ID of ours is
 * (ha_quic_cid_draw), its first four octets f = M' x ((worker << S) | r) mod 2^32 under the inverse M' of the secret
 * multiplier M, marked secret: no branch, address or system call may depend on it. The configuration is filled by
 * hand with the fields httpasm_quic_send_retry reads (config_init's own use of M - its parity test, the rule that an
 * even M has no inverse, and Newton's iteration - runs once, at configuration, on a value whose parity is public by
 * that rule). M itself stays defined: an ID's draw only tests whether steering is on. Once the Retry is published,
 * its ID must name the worker to the classic BPF program's (f x M) >> S. M is 3 mod 8 - right in 3 bits at
 * Newton's start, so the inverse here takes every step, as config_init's does. (M4 step 6a) Then the steering
 * program made from M with every bit secret but its lowest (odd by the rule: memcheck follows definedness bit by
 * bit, so ORing a defined 1 into the secret value makes that bit alone public): httpasm_quic_steer_program tests the
 * parity and copies M into its multiply - no other bit may reach a branch or an address; the program, published,
 * must carry M whole.
 *   token_key  the case's address token key (initialized; still secret); tier  the tier's name, for messages. */
static void quic_steering(const httpasm_aes_gcm_key *token_key, const char *tier)
{
    static httpasm_quic_config steered;
    static httpasm_quic_header_view initial;
    static uint8_t original_dcid[8], client_scid[8], retry[256];
    memset(&steered, 0, sizeof steered);
    steered.flags = HTTPASM_QUIC_CF_SERVER;
    steered.cid_length = 8;
    steered.random = quic_steering_draw;
    steered.token_key = token_key;
    steered.steer = 0x9E3779B3u;
    steered.steer_shift = 28;
    steered.worker = 5;
    uint32_t inverse = steered.steer;               /* Newton's x = x (2 - M x): 3, 6, 12, 24, 48 correct bits */
    for (int i = 0; i < 5; i++)
        inverse *= 2u - steered.steer * inverse;
    steered.steer_inverse = inverse;
    secret(&steered.steer_inverse, sizeof steered.steer_inverse);
    fill(original_dcid, sizeof original_dcid, 933);
    fill(client_scid, sizeof client_scid, 934);
    memset(&initial, 0, sizeof initial);
    initial.version = HTTPASM_QUIC_V1;
    initial.type = HTTPASM_QUIC_PACKET_INITIAL;
    initial.dcid_length = sizeof original_dcid;
    initial.dcid = original_dcid;
    initial.scid_length = sizeof client_scid;
    initial.scid = client_scid;
    httpasm_quic_path from;
    memset(&from, 0, sizeof from);
    from.remote.family = 2;
    from.remote.port = 4433;
    from.remote.address[0] = 10;
    from.remote.address[3] = 2;
    int64_t n = httpasm_quic_send_retry(&steered, &initial, &from, 1000, retry, sizeof retry);
    expect(n > 0, "quic_send_retry (steered)", tier);
    public(retry, sizeof retry);
    public(&steered.steer_inverse, sizeof steered.steer_inverse);
    if (n > 0) {
        /* the Retry's first octet, version, the client's ID with its length, then ours with its length */
        const uint8_t *id = retry + 1 + 4 + 1 + sizeof client_scid + 1;
        uint32_t f = (uint32_t)id[0] << 24 | (uint32_t)id[1] << 16 | (uint32_t)id[2] << 8 | id[3];
        expect((f * steered.steer) >> 28 == 5, "the steered ID's worker", tier);
    }

    /* (6a) the steering program: M secret but for its parity */
    static uint8_t program[HTTPASM_QUIC_STEER_LENGTH * 8];
    static uint32_t multiplier;
    multiplier = steered.steer;
    secret(&multiplier, sizeof multiplier);
    multiplier |= 1u;                               /* the lowest bit defined again (odd: public by the rule) */
    int written = httpasm_quic_steer_program(multiplier, 28, program);
    expect(written == HTTPASM_QUIC_STEER_LENGTH, "quic_steer_program", tier);
    public(program, sizeof program);
    uint32_t k;
    memcpy(&k, program + 7 * 8 + 4, sizeof k);      /* the multiply's constant (quic_steer.asm's STEER_MUL) */
    expect(k == steered.steer, "the steering program's multiplier", tier);
}

/* ---- QUIC's packet protection (quic/quic_protect.asm, M4 step 2) -------------------------------
 * A traffic secret of each suite and version marked secret: the keys made from it and its next
 * generation (HKDF-Expand-Label), header protection masks a burst and one at a time over public
 * samples (they come off the wire), packets of every packet-number length sealed with secret
 * payloads, unprotected - the mask is secret, so the first octet's unmasked bits and the number's
 * length and value are, and nothing may branch on them until httpasm_quic_unprotect's
 * declassified header length (the residual quic/quic_protect.asm's header records) - opened, and
 * a forged one refused (the verdict alone public); (M4 step 10e) the same through the
 * length-oblivious pair the receive path takes, httpasm_quic_unprotect_ct then
 * httpasm_quic_open_ct, with nothing declassified between the unmasking and the tag's verdict -
 * the number's length and value secret through the move, the tag check and the decryption
 * (RFC9001-9.5-1) - over headers whose length reaches every public branch of the verifiers (the
 * associated data's second uncertain block, and its first one decided by mask alone), a forged
 * payload and flipped length bits refused; stateless reset tokens made under a secret
 * static key and compared, equal and one bit off (the verdict public by design); address tokens
 * sealed with secret content under a secret key and opened, a forged one refused. */
static void quic(const char *tier)
{
    static const int suites[] = { HTTPASM_TLS_AES_128_GCM_SHA256, HTTPASM_TLS_AES_256_GCM_SHA384,
                                  HTTPASM_TLS_CHACHA20_POLY1305_SHA256 };
    static httpasm_quic_key key, next, third;
    static uint8_t traffic[48], next_secret[48], third_secret[48], samples[16 * 20], masks[5 * 20], payload[100], packet[160];
    for (size_t s = 0; s < 3; s++) {
        for (unsigned v = 0; v < 2; v++) {
            uint32_t version = v ? HTTPASM_QUIC_V2 : HTTPASM_QUIC_V1;
            size_t n = suites[s] == HTTPASM_TLS_AES_256_GCM_SHA384 ? 48 : 32;
            fill(traffic, n, 900 + (unsigned)s * 2 + v);
            secret(traffic, n);
            expect(httpasm_quic_key_init(&key, version, suites[s], traffic) == 0, "quic_key_init", tier);
            expect(httpasm_quic_key_update(&key, traffic, next_secret, &next) == 0, "quic_key_update", tier);
            /* (4d) the generation after, from the next secret the update above wrote (ha_quic_ku_next's chain) */
            expect(httpasm_quic_key_update(&next, next_secret, third_secret, &third) == 0, "quic_key_update (generation 2)",
                   tier);
            fill(samples, sizeof samples, 910 + (unsigned)s);
            /* bursts whose counts reach every path of every version: AES-NI's partial and whole
             * passes of eight; ChaCha20's horizontal pair alone (1, 2), vertical steps of four or
             * eight whole and partial (3, 5, 6, 9, 11, 20), and the one or two left after them for
             * the pair (5, 6, 9, 10) */
            static const size_t counts[] = { 1, 2, 3, 5, 6, 9, 10, 11, 20 };
            for (size_t c = 0; c < sizeof counts / sizeof counts[0]; c++) {
                httpasm_quic_hp_masks(&key, samples, 16, counts[c], masks);
                public(masks, sizeof masks);
            }
            httpasm_quic_hp_mask(&key, samples, masks);
            public(masks, sizeof masks);
            for (size_t pn_length = 1; pn_length <= 4; pn_length++) {
                size_t header = 9 + pn_length, total = header + sizeof payload + 16;
                uint64_t full = 1000 + pn_length;
                memset(packet, 0, sizeof packet);
                packet[0] = (uint8_t)(0x40 | (pn_length - 1));
                for (size_t k = 0; k < pn_length; k++)          /* the number's low octets, big-endian */
                    packet[9 + k] = (uint8_t)(full >> (8 * (pn_length - 1 - k)));
                fill(payload, sizeof payload, 920 + (unsigned)pn_length);
                secret(payload, sizeof payload);
                memcpy(packet + header, payload, sizeof payload);
                expect(httpasm_quic_seal(&next, packet, header, sizeof payload, full) == (int64_t)total, "quic_seal", tier);
                public(packet, sizeof packet);              /* it goes on the wire */
                uint64_t pn = 0;
                int64_t hl = httpasm_quic_unprotect(&next, packet, total, 9, 999, &pn);
                expect(hl == (int64_t)header, "quic_unprotect", tier);
                /* pn stays as unprotect left it - derived from the secret mask - through both opens,
                 * which use it as the nonce's data only */
                expect(httpasm_quic_open(&next, packet, (size_t)hl, total, pn) == (int64_t)sizeof payload, "quic_open", tier);
                public(packet, sizeof packet);
                packet[header + 3] ^= 1;                    /* forged: the verdict alone is public */
                expect(httpasm_quic_open(&next, packet, (size_t)hl, total, pn) == -1, "quic_open (forged)", tier);
                public(packet, sizeof packet);
                public(&pn, sizeof pn);
                expect(pn == full, "quic_unprotect (the packet number)", tier);
            }
            /* (M4 step 10) a burst: four packets of secret payloads, numbers of 1 to 4 octets, sealed in one
             * httpasm_quic_seals call (the AEADs, then one masks pass), each then unprotected and opened back */
            {
                static uint8_t burst[4][160];
                httpasm_quic_seal_item items[4];
                for (size_t p = 0; p < 4; p++) {
                    size_t pl = p + 1, header = 9 + pl;
                    uint64_t full = 3000 + p;
                    memset(burst[p], 0, sizeof burst[p]);
                    burst[p][0] = (uint8_t)(0x40 | (pl - 1));
                    for (size_t k = 0; k < pl; k++)
                        burst[p][9 + k] = (uint8_t)(full >> (8 * (pl - 1 - k)));
                    fill(payload, sizeof payload, 930 + (unsigned)p);
                    secret(payload, sizeof payload);
                    memcpy(burst[p] + header, payload, sizeof payload);
                    items[p] = (httpasm_quic_seal_item){ burst[p], (uint32_t)header, (uint32_t)sizeof payload, full };
                }
                expect(httpasm_quic_seals(&next, items, 4) == 0, "quic_seals", tier);
                public(burst, sizeof burst);                /* they go on the wire */
                for (size_t p = 0; p < 4; p++) {
                    size_t header = 9 + p + 1, total = header + sizeof payload + 16;
                    uint64_t pn = 0;
                    int64_t hl = httpasm_quic_unprotect(&next, burst[p], total, 9, 2999, &pn);
                    expect(hl == (int64_t)header, "quic_unprotect (a burst's)", tier);
                    expect(httpasm_quic_open(&next, burst[p], (size_t)hl, total, pn) == (int64_t)sizeof payload,
                           "quic_open (a burst's)", tier);
                    public(burst[p], sizeof burst[p]);
                    public(&pn, sizeof pn);
                    expect(pn == 3000 + p, "quic_unprotect (a burst's number)", tier);
                }
            }
            /* (4d) a packet under generation 2: sealed with a secret payload, unprotected and opened */
            {
                size_t header = 9 + 4, total = header + sizeof payload + 16;
                memset(packet, 0, sizeof packet);
                packet[0] = 0x40 | 3;
                for (size_t k = 0; k < 4; k++)
                    packet[9 + k] = (uint8_t)(2000u >> (8 * (3 - k)));
                fill(payload, sizeof payload, 925);
                secret(payload, sizeof payload);
                memcpy(packet + header, payload, sizeof payload);
                expect(httpasm_quic_seal(&third, packet, header, sizeof payload, 2000) == (int64_t)total, "quic_seal (generation 2)",
                       tier);
                public(packet, sizeof packet);
                uint64_t pn = 0;
                int64_t hl = httpasm_quic_unprotect(&third, packet, total, 9, 1999, &pn);
                expect(hl == (int64_t)header, "quic_unprotect (generation 2)", tier);
                expect(httpasm_quic_open(&third, packet, (size_t)hl, total, pn) == (int64_t)sizeof payload, "quic_open (generation 2)",
                       tier);
                public(packet, sizeof packet);
                public(&pn, sizeof pn);
            }
            /* (M4 step 10e) the length-oblivious pair: packets of numbers 1 to 4 octets long sealed with secret
             * payloads, then unprotected by httpasm_quic_unprotect_ct - which declassifies nothing: the first octet's
             * unmasked bits, the number's length and its value stay secret - and opened by httpasm_quic_open_ct, whose
             * move, tag check and decryption may follow none of them until the verdict (memcheck sees every branch
             * and address in between). Numbers at offsets 9, 13, 14 and 15 - the associated data's length h0 + s
             * from h0 = 10, 14, 15 and 16: the verifiers' second uncertain block runs at 14 and 15 (public by h0),
             * and at 16 the first one is there or not by the mask alone. Each packet then forged twice from its wire
             * copy - a payload bit, and its first octet's protected length bit (another length, so other associated
             * data and another split) - and refused: the verdict alone made public. Payloads of 100 and 300 octets:
             * 6 and 18 of the ciphertext's whole blocks, below and above the count from which ChaCha20-Poly1305's
             * verifier hashes them four a step in AVX2 at v3 (cp_blocks_avx2: 12), so memcheck sees both passes. */
            {
                static const size_t offsets[] = { 9, 13, 14, 15 }, lengths[] = { 100, 300 };
                static uint8_t text[300], frame[352], wire[352];
                for (size_t z = 0; z < sizeof lengths / sizeof lengths[0]; z++) {
                    size_t plen = lengths[z];
                    for (size_t o = 0; o < sizeof offsets / sizeof offsets[0]; o++) {
                        for (size_t pn_length = 1; pn_length <= 4; pn_length++) {
                            size_t at = offsets[o], header = at + pn_length, total = header + plen + 16;
                            uint64_t full = 4000 + pn_length;
                            memset(frame, 0, sizeof frame);
                            frame[0] = (uint8_t)(0x40 | (pn_length - 1));
                            for (size_t k = 0; k < pn_length; k++)
                                frame[at + k] = (uint8_t)(full >> (8 * (pn_length - 1 - k)));
                            fill(text, plen, 940 + (unsigned)(z * 16 + o * 4 + pn_length));
                            secret(text, plen);
                            memcpy(frame + header, text, plen);
                            expect(httpasm_quic_seal(&next, frame, header, plen, full) == (int64_t)total,
                                   "quic_seal (for the length-oblivious pair)", tier);
                            public(frame, sizeof frame);    /* it goes on the wire */
                            memcpy(wire, frame, sizeof wire);
                            uint64_t pn = 0;
                            uint32_t length = 0;
                            expect(httpasm_quic_unprotect_ct(&next, frame, total, at, 3999, &pn, &length) == 0,
                                   "quic_unprotect_ct", tier);
                            expect(httpasm_quic_open_ct(&next, frame, total, at, length, pn) == (int64_t)plen, "quic_open_ct",
                                   tier);
                            public(frame, sizeof frame);
                            public(&pn, sizeof pn);
                            public(&length, sizeof length);
                            expect(pn == full && length == pn_length, "quic_unprotect_ct (the number and its length)", tier);
                            for (int f = 0; f < 2; f++) {
                                memcpy(frame, wire, sizeof frame);
                                if (f == 0)
                                    frame[header + 3] ^= 1;     /* a payload bit */
                                else
                                    frame[0] ^= 1;              /* the number's length, under its mask */
                                pn = 0;
                                length = 0;
                                expect(httpasm_quic_unprotect_ct(&next, frame, total, at, 3999, &pn, &length) == 0,
                                       "quic_unprotect_ct (forged)", tier);
                                expect(httpasm_quic_open_ct(&next, frame, total, at, length, pn) == -1, "quic_open_ct (forged)",
                                       tier);
                                public(frame, sizeof frame);
                                public(&pn, sizeof pn);
                                public(&length, sizeof length);
                            }
                        }
                    }
                }
            }
            public(&key, sizeof key);
            public(&next, sizeof next);
            public(&third, sizeof third);
            public(next_secret, sizeof next_secret);
            public(third_secret, sizeof third_secret);
        }
    }
    static uint8_t reset_key[32], cid[8] = { 1, 2, 3, 4, 5, 6, 7, 8 }, token[16], other[16];
    fill(reset_key, sizeof reset_key, 930);
    secret(reset_key, sizeof reset_key);
    httpasm_quic_reset_token(reset_key, sizeof reset_key, cid, sizeof cid, token);
    memcpy(other, token, sizeof other);
    expect(httpasm_quic_reset_token_equal(token, other) == 1, "quic_reset_token_equal (equal)", tier);
    other[15] ^= 0x80;
    expect(httpasm_quic_reset_token_equal(token, other) == 0, "quic_reset_token_equal (one bit off)", tier);
    public(token, sizeof token);
    public(other, sizeof other);
    static httpasm_aes_gcm_key token_key;
    static uint8_t key16[16], nonce[12] = { 7 }, address[18] = { 10, 0, 0, 1 }, content[24], sealed[64];
    fill(key16, sizeof key16, 931);
    fill(content, sizeof content, 932);
    secret(key16, sizeof key16);
    secret(content, sizeof content);
    expect(httpasm_aes_gcm_init(&token_key, key16, sizeof key16) == 0, "aes_gcm_init (token key)", tier);
    expect(httpasm_quic_token_seal(&token_key, nonce, address, sizeof address, content, sizeof content, sealed, sizeof sealed)
           == 52, "quic_token_seal", tier);
    public(sealed, sizeof sealed);
    expect(httpasm_quic_token_open(&token_key, address, sizeof address, sealed, 52) == 24, "quic_token_open", tier);
    public(sealed, sizeof sealed);
    sealed[30] ^= 1;
    expect(httpasm_quic_token_open(&token_key, address, sizeof address, sealed, 52) == -1, "quic_token_open (forged)", tier);
    public(sealed, sizeof sealed);
    quic_steering(&token_key, tier);
    public(&token_key, sizeof token_key);
}

/* control: the negative control (ct --control): a branch on a secret octet, which memcheck must
 * report (tests/ct/run.sh requires valgrind to fail this run before it trusts a clean one: the
 * client requests reach memcheck and it sees through them). Returns what the branch chose, so the
 * compiler keeps it. */
static int control(void)
{
    static volatile uint8_t octet = 0x5A;
    uint8_t copy = octet;
    secret(&copy, 1);
    if (copy & 1)
        return 1;
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--control") == 0) {
        int chose = control();
        fprintf(stderr, "ct: control ran (%d)\n", chose);
        return 0;
    }
    if (vg_request(0x1001, 0, 0) == 0) {
        fprintf(stderr, "ct: not running under valgrind, so nothing is checked: run tests/ct/run.sh\n");
        return 2;
    }
    /* The library's load address, for tests/ct/run.sh's naming of the internal routines that
     * memcheck reports as ??? (NASM's labels carry no sizes, which valgrind's names need). */
    Dl_info info;
    if (dladdr((void *)httpasm_sha256, &info) == 0) {
        fprintf(stderr, "ct: dladdr found no library\n");
        return 2;
    }
    fprintf(stderr, "ct: base %p %s\n", info.dli_fbase, info.dli_fname);
    /* The checks run on a thread whose 16 MiB stack pthread maps whole: the large frames (RSA's
     * and FFDHE's, about 45 KiB, touched a page at a time) need no growth of the main thread's
     * stack, which valgrind refuses below its first mapping. */
    pthread_attr_t attributes;
    pthread_t thread;
    if (pthread_attr_init(&attributes) != 0 || pthread_attr_setstacksize(&attributes, 16u << 20) != 0
        || pthread_create(&thread, &attributes, checks, NULL) != 0 || pthread_join(thread, NULL) != 0) {
        fprintf(stderr, "ct: the checking thread did not run\n");
        return 2;
    }
    return failures ? 1 : 0;
}
