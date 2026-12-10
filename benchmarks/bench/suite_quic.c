/*
 * suite_quic.c - the quic suite (docs/DESIGN.md M4 step 2): QUIC's packet protection, HttpAsm's
 * against OpenSSL's libcrypto doing the same work the way QUIC stacks built on it do (ngtcp2's and
 * quiche's crypto callbacks: one EVP call per packet for the header protection mask, an EVP AEAD
 * per packet), in one process, one thread.
 *
 * The cases (each at every tier: the header protection's eight-lane AES-NI version and v1's
 * bitsliced one are the point):
 *   quic/hp_mask_aes128/<n> packets    the masks of n packets of a GSO burst (samples 1,252
 *                                      octets apart): httpasm_quic_hp_masks in one call against
 *                                      OpenSSL's EVP_EncryptUpdate of one AES-128-ECB block per
 *                                      packet, the context keyed once;
 *   quic/hp_mask_chacha20/<n> packets  the same under ChaCha20: ours one block per packet (two
 *                                      horizontal blocks side by side for one or two packets,
 *                                      vertical steps of four or eight packets for more);
 *                                      OpenSSL's EVP_chacha20 re-initialised with each sample as
 *                                      its IV (counter and nonce: the sample's layout) and run
 *                                      over five zeros;
 *   quic/seal_<aead>/<payload>         one 1-RTT packet (a short header: 8-octet DCID, a 2-octet
 *                                      packet number) sealed from its plaintext - ours
 *                                      httpasm_quic_seal; OpenSSL's the AEAD (EVP_EncryptInit_ex
 *                                      with the nonce, the header as AAD, the payload, the tag)
 *                                      then the header protection mask and its XOR - both
 *                                      copying the plaintext into the packet first;
 *   quic/open_<aead>/<payload>         the same packet opened: ours httpasm_quic_unprotect and
 *                                      httpasm_quic_open; OpenSSL's the mask, the header unmasked,
 *                                      the AEAD's decryption with the tag set - both from a copy
 *                                      of the protected packet;
 *   quic/open_ct_<aead>/<payload>      (M4 step 10e) the same packet opened by the length-oblivious
 *                                      pair the receive path takes, httpasm_quic_unprotect_ct and
 *                                      httpasm_quic_open_ct (RFC9001-9.5-1), beside the same rival;
 *                                      a build without the pair has no rows here (an A/B's older
 *                                      build keeps every other case);
 * for AES-128-GCM and ChaCha20-Poly1305, payloads of 50 octets (an ACK-sized packet) and 1,200
 * (a full one). The rival's output is checked once against ours before its row is timed (a seal
 * whose octets differ, or an open that fails, would time the wrong work). And (M4 step 11a)
 * AF_XDP's frames, no rival (the kernel does this work inside its UDP path, where no call
 * isolates it):
 *   quic/xdp_frame_parse/<family>      a frame carrying a 1,200-octet payload read by
 *                                      httpasm_xdp_frame_parse: every length and address, IPv4's
 *                                      header checksum, and UDP's over the whole datagram - the sum
 *                                      is its cost;
 *   quic/xdp_frame_build/<family>      the same frame's headers written by httpasm_xdp_frame_build
 *                                      before the payload in place: the same sum, and the headers;
 * over IPv4 and IPv6 - the codec's share of the AF_XDP datapath's cost a datagram, which no
 * zero-copy NIC here can measure whole. A build without the codec has no rows for them.
 *
 * The rival: OpenSSL's libcrypto.so.3 (the machine's, or HTTPASM_BENCH_OPENSSL's build through
 * bench.sh's library path), loaded with dlopen: no headers. A libcrypto without one of the calls
 * leaves those rows out.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bench.h"

enum {
    QS_STRIDE = 1252,                       /* a full packet's octets: one GSO segment */
    QS_MAX_BURST = 64,
    QS_DCID = 8,
    QS_PN = 2,
    QS_HEADER = 1 + QS_DCID + QS_PN,
    QS_PAYLOAD_MAX = 1200,
    QS_PACKET_MAX = QS_HEADER + QS_PAYLOAD_MAX + 16,
};

/* The fixed traffic secret both sides' keys come from (octets 0, 1, ...), and what the rival's
 * contexts are keyed with: the same key, IV and header protection key ours derives from it,
 * read out of the first build's httpasm_quic_key (the AEAD key and the hp key are the first
 * octets of their schedules, the IV its own field). */
static uint8_t qs_secret[48];

/* qs_case: what a case measures beyond its input. */
typedef struct qs_case {
    int suite;                              /* HTTPASM_TLS_* */
    size_t count;                           /* hp_mask: the burst's packets */
    size_t payload;                         /* seal/open: the payload's octets */
    uint8_t plain[QS_PACKET_MAX];           /* seal: header (unprotected) and payload */
    uint8_t sealed[QS_PACKET_MAX];          /* open: the protected packet, made with the first build */
} qs_case;

static uint8_t qs_samples[QS_MAX_BURST * QS_STRIDE + 16];
static uint8_t qs_work[QS_PACKET_MAX], qs_masks[QS_MAX_BURST * 5];

/* qs_key_aes128 / qs_key_chacha: a build's key for its batches, made by its own init. */
static int qs_key_aes128(const bench_build *b, void *memory, size_t size)
{
    (void)size;
    return b->api.httpasm_quic_key_init(memory, HTTPASM_QUIC_V1, HTTPASM_TLS_AES_128_GCM_SHA256, qs_secret);
}
static int qs_key_chacha(const bench_build *b, void *memory, size_t size)
{
    (void)size;
    return b->api.httpasm_quic_key_init(memory, HTTPASM_QUIC_V1, HTTPASM_TLS_CHACHA20_POLY1305_SHA256, qs_secret);
}

/* qs_key: the build's key for the case's suite (NULL: the build refused it). */
static httpasm_quic_key *qs_key(const bench_build *b, const qs_case *q)
{
    int chacha = q->suite == HTTPASM_TLS_CHACHA20_POLY1305_SHA256;
    return bench_state(b, chacha ? (const void *)qs_key_chacha : (const void *)qs_key_aes128, sizeof(httpasm_quic_key),
                       chacha ? qs_key_chacha : qs_key_aes128);
}

/* bench_quic_hp: the burst's masks in one call, `calls` times. */
static void bench_quic_hp(const bench_build *b, const bench_case *c, long calls)
{
    const qs_case *q = c->state;
    httpasm_quic_key *k = qs_key(b, q);
    if (k == NULL)
        return;
    for (long i = 0; i < calls; i++) {
        b->api.httpasm_quic_hp_masks(k, qs_samples, QS_STRIDE, q->count, qs_masks);
        bench_sink += qs_masks[0];
    }
}

/* bench_quic_seal: the plaintext copied into the packet and sealed, `calls` times (the key's
 * sealed count reset each call: a long run would otherwise reach AES-GCM's 2^23). */
static void bench_quic_seal(const bench_build *b, const bench_case *c, long calls)
{
    const qs_case *q = c->state;
    httpasm_quic_key *k = qs_key(b, q);
    if (k == NULL)
        return;
    for (long i = 0; i < calls; i++) {
        memcpy(qs_work, q->plain, QS_HEADER + q->payload);
        k->sealed = 0;
        bench_sink += (size_t)b->api.httpasm_quic_seal(k, qs_work, QS_HEADER, q->payload, 0x1234);
    }
}

/* bench_quic_open: the protected packet copied, unprotected and opened, `calls` times. */
static void bench_quic_open(const bench_build *b, const bench_case *c, long calls)
{
    const qs_case *q = c->state;
    httpasm_quic_key *k = qs_key(b, q);
    if (k == NULL)
        return;
    size_t n = QS_HEADER + q->payload + 16;
    for (long i = 0; i < calls; i++) {
        memcpy(qs_work, q->sealed, n);
        uint64_t pn = 0;
        int64_t hl = b->api.httpasm_quic_unprotect(k, qs_work, n, 1 + QS_DCID, 0x1200, &pn);
        bench_sink += (size_t)b->api.httpasm_quic_open(k, qs_work, (size_t)hl, n, pn);
    }
}

/* qs_key_ct_aes128 / qs_key_ct_chacha: (M4 step 10e) as qs_key_aes128 / qs_key_chacha, for the
 * length-oblivious open's cases - a state of their own (bench_state's key), which refuses a build
 * without httpasm_quic_unprotect_ct and httpasm_quic_open_ct (an A/B's older build): that build then
 * has no rows for these cases, and keeps every other. Returns 0, or -1 for such a build. */
static int qs_key_ct_aes128(const bench_build *b, void *memory, size_t size)
{
    if (b->api.httpasm_quic_unprotect_ct == NULL || b->api.httpasm_quic_open_ct == NULL) {
        fprintf(stderr, "bench: build %s has no length-oblivious QUIC open: no open_ct rows\n", b->name);
        return -1;
    }
    return qs_key_aes128(b, memory, size);
}
static int qs_key_ct_chacha(const bench_build *b, void *memory, size_t size)
{
    if (b->api.httpasm_quic_unprotect_ct == NULL || b->api.httpasm_quic_open_ct == NULL) {
        fprintf(stderr, "bench: build %s has no length-oblivious QUIC open: no open_ct rows\n", b->name);
        return -1;
    }
    return qs_key_chacha(b, memory, size);
}

/* bench_quic_open_ct: (M4 step 10e) the protected packet copied, unprotected and opened by the
 * length-oblivious pair the receive path takes (httpasm_quic_unprotect_ct, then httpasm_quic_open_ct:
 * the move, the tag checked with every count the longest number's, the decryption after it), `calls`
 * times - against quic/open_<aead>'s step-by-step pair, the price of RFC9001-9.5-1. */
static void bench_quic_open_ct(const bench_build *b, const bench_case *c, long calls)
{
    const qs_case *q = c->state;
    int chacha = q->suite == HTTPASM_TLS_CHACHA20_POLY1305_SHA256;
    httpasm_quic_key *k = bench_state(b, chacha ? (const void *)qs_key_ct_chacha : (const void *)qs_key_ct_aes128,
                                      sizeof(httpasm_quic_key), chacha ? qs_key_ct_chacha : qs_key_ct_aes128);
    if (k == NULL)
        return;
    size_t n = QS_HEADER + q->payload + 16;
    for (long i = 0; i < calls; i++) {
        memcpy(qs_work, q->sealed, n);
        uint64_t pn = 0;
        uint32_t length = 0;
        b->api.httpasm_quic_unprotect_ct(k, qs_work, n, 1 + QS_DCID, 0x1200, &pn, &length);
        bench_sink += (size_t)b->api.httpasm_quic_open_ct(k, qs_work, n, 1 + QS_DCID, length, pn);
    }
}

/* ---- (M4 step 11a) AF_XDP's frames ------------------------------------------------------------ */

/* One frame case: the family and the frame, built once by the first build (the parse case's input; the build case's
 * payload). */
typedef struct xq_case {
    uint16_t family;                            /* 2 or 10 */
    size_t length;                              /* the frame's octets: its headers and QS_PAYLOAD_MAX */
    uint8_t frame[HTTPASM_XDP_IPV6_HEADERS + QS_PAYLOAD_MAX];
} xq_case;

/* The build case's frame: the payload copied in once a batch, the headers rewritten by every call. */
static uint8_t xq_work[HTTPASM_XDP_IPV6_HEADERS + QS_PAYLOAD_MAX];

/* IPv6's flow label in the frames (IPv4 ignores it): any label costs the same. */
#define XQ_FLOW_LABEL 0x12345u

/* The frames' MACs: the sender's (locally administered) and the receiver's. */
static const uint8_t xq_mac_from[6] = { 0x02, 0x00, 0x5e, 0x00, 0x53, 0x01 };
static const uint8_t xq_mac_to[6] = { 0x02, 0x00, 0x5e, 0x00, 0x53, 0x02 };

/* xq_path: the path the frames go on - 192.0.2.1 or 2001:db8::1 port 443 to 198.51.100.7 or 2001:db8::7 port 50000
 * (documentation addresses: RFC 5737, RFC 3849), as a server answering a client sends.
 *   family  2 or 10; p  receives the path. */
static void xq_path(uint16_t family, httpasm_quic_path *p)
{
    memset(p, 0, sizeof *p);
    p->local.family = p->remote.family = family;
    p->local.port = 443;
    p->remote.port = 50000;
    if (family == 2) {
        memcpy(p->local.address, (const uint8_t[]){ 192, 0, 2, 1 }, 4);
        memcpy(p->remote.address, (const uint8_t[]){ 198, 51, 100, 7 }, 4);
    } else {
        memcpy(p->local.address, (const uint8_t[]){ 0x20, 0x01, 0x0d, 0xb8, [15] = 1 }, 16);
        memcpy(p->remote.address, (const uint8_t[]){ 0x20, 0x01, 0x0d, 0xb8, [15] = 7 }, 16);
    }
}

/* xq_state: the frame cases' state - none to make, only a build without httpasm_xdp_frame_parse and _build (an A/B's
 * older build) refused, so that build has no rows for them and keeps every other. Returns 0, or -1 for such a
 * build. */
static int xq_state(const bench_build *b, void *memory, size_t size)
{
    (void)memory;
    (void)size;
    if (b->api.httpasm_xdp_frame_parse == NULL || b->api.httpasm_xdp_frame_build == NULL) {
        fprintf(stderr, "bench: build %s has no AF_XDP frame codec: no xdp_frame rows\n", b->name);
        return -1;
    }
    return 0;
}

/* bench_xdp_parse: the case's frame read `calls` times (it is never written: a parse reads only). */
static void bench_xdp_parse(const bench_build *b, const bench_case *c, long calls)
{
    const xq_case *x = c->state;
    if (bench_state(b, (const void *)xq_state, 8, xq_state) == NULL)
        return;
    httpasm_xdp_frame_view view;
    for (long i = 0; i < calls; i++) {
        b->api.httpasm_xdp_frame_parse(x->frame, x->length, &view);
        bench_sink += view.payload_length;
    }
}

/* bench_xdp_build: the case's frame's headers written `calls` times before its payload, copied in once (a build
 * reads the payload for UDP's checksum and writes only the headers, so every call does the same work). */
static void bench_xdp_build(const bench_build *b, const bench_case *c, long calls)
{
    const xq_case *x = c->state;
    if (bench_state(b, (const void *)xq_state, 8, xq_state) == NULL)
        return;
    httpasm_quic_path path;
    xq_path(x->family, &path);
    memcpy(xq_work, x->frame, x->length);
    for (long i = 0; i < calls; i++)
        bench_sink += (size_t)b->api.httpasm_xdp_frame_build(xq_work, &path, xq_mac_from, xq_mac_to, QS_PAYLOAD_MAX, 2,
                                                             XQ_FLOW_LABEL);
}

/* ---- OpenSSL's libcrypto, through dlopen ----------------------------------------------------- */

typedef void *(*ossl_cipher_fn)(void);
typedef void *(*ossl_ctx_new_fn)(void);
typedef int (*ossl_init_fn)(void *ctx, const void *cipher, void *engine, const uint8_t *key, const uint8_t *iv);
typedef int (*ossl_update_fn)(void *ctx, uint8_t *out, int *outl, const uint8_t *in, int inl);
typedef int (*ossl_final_fn)(void *ctx, uint8_t *out, int *outl);
typedef int (*ossl_ctrl_fn)(void *ctx, int type, int arg, void *ptr);

static ossl_init_fn ossl_enc_init, ossl_dec_init;
static ossl_update_fn ossl_enc_update, ossl_dec_update;
static ossl_final_fn ossl_enc_final, ossl_dec_final;
static ossl_ctrl_fn ossl_ctrl;
/* The contexts, keyed once: AES-128-ECB (hp), AES-128-GCM (encrypt and decrypt), ChaCha20 (hp),
 * ChaCha20-Poly1305 (encrypt and decrypt). */
static void *ossl_ecb, *ossl_gcm_e, *ossl_gcm_d, *ossl_cc_hp, *ossl_cc_e, *ossl_cc_d;
static uint8_t ossl_iv_aes[12], ossl_iv_cc[12];
static char ossl_name[64];

/* qs_material: the AEAD key (its schedule's first octets), IV and hp key of a built key. */
static void qs_material(const httpasm_quic_key *k, int chacha, uint8_t key[32], uint8_t iv[12], uint8_t hp[32])
{
    memcpy(key, chacha ? k->aead.chacha20 : k->aead.gcm.aes.round_keys, chacha ? 32 : 16);
    memcpy(iv, k->iv, 12);
    memcpy(hp, chacha ? k->hp.chacha20 : k->hp.aes.round_keys, chacha ? 32 : 16);
}

/* ossl_load: libcrypto's calls and the six contexts, keyed from the first build's keys. Returns
 * 0, or -1 when something is missing (the rows are then left out, with a line saying why). */
static int ossl_load(void)
{
    static int state;
    if (state != 0)
        return state > 0 ? 0 : -1;
    state = -1;
    const bench_build *first = bench_first_build();
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL);
    if (crypto == NULL || first == NULL) {
        fprintf(stderr, "bench: quic: no libcrypto.so.3 or no build: the quic cases run without OpenSSL\n");
        return -1;
    }
    ossl_ctx_new_fn ctx_new = (ossl_ctx_new_fn)dlsym(crypto, "EVP_CIPHER_CTX_new");
    ossl_enc_init = (ossl_init_fn)dlsym(crypto, "EVP_EncryptInit_ex");
    ossl_dec_init = (ossl_init_fn)dlsym(crypto, "EVP_DecryptInit_ex");
    ossl_enc_update = (ossl_update_fn)dlsym(crypto, "EVP_EncryptUpdate");
    ossl_dec_update = (ossl_update_fn)dlsym(crypto, "EVP_DecryptUpdate");
    ossl_enc_final = (ossl_final_fn)dlsym(crypto, "EVP_EncryptFinal_ex");
    ossl_dec_final = (ossl_final_fn)dlsym(crypto, "EVP_DecryptFinal_ex");
    ossl_ctrl = (ossl_ctrl_fn)dlsym(crypto, "EVP_CIPHER_CTX_ctrl");
    ossl_cipher_fn ecb = (ossl_cipher_fn)dlsym(crypto, "EVP_aes_128_ecb");
    ossl_cipher_fn gcm = (ossl_cipher_fn)dlsym(crypto, "EVP_aes_128_gcm");
    ossl_cipher_fn cc = (ossl_cipher_fn)dlsym(crypto, "EVP_chacha20");
    ossl_cipher_fn ccp = (ossl_cipher_fn)dlsym(crypto, "EVP_chacha20_poly1305");
    const char *(*version)(int) = (const char *(*)(int))dlsym(crypto, "OpenSSL_version");
    if (ctx_new == NULL || ossl_enc_init == NULL || ossl_dec_init == NULL || ossl_enc_update == NULL || ossl_dec_update == NULL
        || ossl_enc_final == NULL || ossl_dec_final == NULL || ossl_ctrl == NULL || ecb == NULL || gcm == NULL || cc == NULL
        || ccp == NULL || version == NULL) {
        fprintf(stderr, "bench: quic: libcrypto.so.3 lacks an EVP call the quic rivals need\n");
        return -1;
    }
    snprintf(ossl_name, sizeof ossl_name, "%s", version(0));
    char *space = strchr(ossl_name, ' ');
    if (space != NULL && (space = strchr(space + 1, ' ')) != NULL)
        *space = 0;                         /* "OpenSSL 3.5.9" */
    static httpasm_quic_key aes, chacha;
    if (first->api.httpasm_quic_key_init(&aes, HTTPASM_QUIC_V1, HTTPASM_TLS_AES_128_GCM_SHA256, qs_secret) != 0
        || first->api.httpasm_quic_key_init(&chacha, HTTPASM_QUIC_V1, HTTPASM_TLS_CHACHA20_POLY1305_SHA256, qs_secret) != 0)
        return -1;
    uint8_t key[32], hp[32];
    qs_material(&aes, 0, key, ossl_iv_aes, hp);
    ossl_ecb = ctx_new(), ossl_gcm_e = ctx_new(), ossl_gcm_d = ctx_new();
    int ok = ossl_enc_init(ossl_ecb, ecb(), NULL, hp, NULL) == 1
          && ossl_enc_init(ossl_gcm_e, gcm(), NULL, key, NULL) == 1 && ossl_dec_init(ossl_gcm_d, gcm(), NULL, key, NULL) == 1;
    qs_material(&chacha, 1, key, ossl_iv_cc, hp);
    ossl_cc_hp = ctx_new(), ossl_cc_e = ctx_new(), ossl_cc_d = ctx_new();
    static uint8_t cc_hp_key[32];
    memcpy(cc_hp_key, hp, 32);
    ok = ok && ossl_enc_init(ossl_cc_hp, cc(), NULL, cc_hp_key, NULL) == 1
            && ossl_enc_init(ossl_cc_e, ccp(), NULL, key, NULL) == 1 && ossl_dec_init(ossl_cc_d, ccp(), NULL, key, NULL) == 1;
    explicit_bzero(key, sizeof key);
    explicit_bzero(hp, sizeof hp);
    if (!ok) {
        fprintf(stderr, "bench: quic: an EVP context refused its key\n");
        return -1;
    }
    state = 1;
    return 0;
}

/* ossl_mask: one packet's header protection mask, OpenSSL's way. */
static void ossl_mask(int chacha, const uint8_t sample[16], uint8_t mask[16])
{
    static const uint8_t zeros[16];
    int n;
    if (chacha) {
        ossl_enc_init(ossl_cc_hp, NULL, NULL, NULL, sample);     /* the IV: counter, then nonce */
        ossl_enc_update(ossl_cc_hp, mask, &n, zeros, 5);
    } else {
        ossl_enc_update(ossl_ecb, mask, &n, sample, 16);
    }
}

/* ossl_nonce: the IV xored with the packet number (RFC 9001 5.3). */
static void ossl_nonce(int chacha, uint64_t pn, uint8_t nonce[12])
{
    memcpy(nonce, chacha ? ossl_iv_cc : ossl_iv_aes, 12);
    for (int i = 0; i < 8; i++)
        nonce[4 + i] ^= (uint8_t)(pn >> (56 - 8 * i));
}

/* ossl_seal: the plaintext copied into out and sealed OpenSSL's way; returns the packet's length. */
static size_t ossl_seal(int chacha, const uint8_t *plain, size_t payload, uint8_t *out)
{
    memcpy(out, plain, QS_HEADER + payload);
    uint8_t nonce[12], mask[16];
    int n;
    void *ctx = chacha ? ossl_cc_e : ossl_gcm_e;
    ossl_nonce(chacha, 0x1234, nonce);
    ossl_enc_init(ctx, NULL, NULL, NULL, nonce);
    ossl_enc_update(ctx, NULL, &n, out, QS_HEADER);
    ossl_enc_update(ctx, out + QS_HEADER, &n, out + QS_HEADER, (int)payload);
    ossl_enc_final(ctx, out + QS_HEADER + payload, &n);
    ossl_ctrl(ctx, 0x10, 16, out + QS_HEADER + payload);         /* EVP_CTRL_AEAD_GET_TAG */
    ossl_mask(chacha, out + QS_HEADER - QS_PN + 4, mask);
    out[0] ^= mask[0] & 0x1F;
    out[QS_HEADER - 2] ^= mask[1];
    out[QS_HEADER - 1] ^= mask[2];
    return QS_HEADER + payload + 16;
}

/* ossl_open: the protected packet copied into out and opened OpenSSL's way; returns 1 when the tag held. */
static int ossl_open(int chacha, const uint8_t *sealed, size_t payload, uint8_t *out)
{
    size_t n = QS_HEADER + payload + 16;
    memcpy(out, sealed, n);
    uint8_t mask[16], nonce[12];
    int l;
    ossl_mask(chacha, out + QS_HEADER - QS_PN + 4, mask);
    out[0] ^= mask[0] & 0x1F;
    out[QS_HEADER - 2] ^= mask[1];
    out[QS_HEADER - 1] ^= mask[2];
    uint64_t pn = (uint64_t)out[QS_HEADER - 2] << 8 | out[QS_HEADER - 1];
    pn |= 0x1200 & ~0xFFFFull;              /* the decoding near 0x1200 (its low 16 bits are all of it here) */
    void *ctx = chacha ? ossl_cc_d : ossl_gcm_d;
    ossl_nonce(chacha, pn, nonce);
    ossl_dec_init(ctx, NULL, NULL, NULL, nonce);
    ossl_dec_update(ctx, NULL, &l, out, QS_HEADER);
    ossl_dec_update(ctx, out + QS_HEADER, &l, out + QS_HEADER, (int)payload);
    ossl_ctrl(ctx, 0x11, 16, out + QS_HEADER + payload);         /* EVP_CTRL_AEAD_SET_TAG */
    return ossl_dec_final(ctx, out + QS_HEADER + payload, &l) == 1;
}

/* The rivals' batches. */
static void ossl_hp(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    const qs_case *q = c->state;
    int chacha = q->suite == HTTPASM_TLS_CHACHA20_POLY1305_SHA256;
    uint8_t mask[16];
    for (long i = 0; i < calls; i++) {
        for (size_t s = 0; s < q->count; s++)
            ossl_mask(chacha, qs_samples + s * QS_STRIDE, mask);
        bench_sink += mask[0];
    }
}
static void ossl_seal_batch(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    const qs_case *q = c->state;
    for (long i = 0; i < calls; i++)
        bench_sink += ossl_seal(q->suite == HTTPASM_TLS_CHACHA20_POLY1305_SHA256, q->plain, q->payload, qs_work);
}
static void ossl_open_batch(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    const qs_case *q = c->state;
    for (long i = 0; i < calls; i++)
        bench_sink += (size_t)ossl_open(q->suite == HTTPASM_TLS_CHACHA20_POLY1305_SHA256, q->sealed, q->payload, qs_work);
}
static bench_rival ossl_hp_rivals[1], ossl_seal_rivals[1], ossl_open_rivals[1];

/* bench_suite_quic: the cases, with OpenSSL's rows when its libcrypto loads and agrees with ours. */
void bench_suite_quic(void)
{
    for (size_t i = 0; i < sizeof qs_secret; i++)
        qs_secret[i] = (uint8_t)i;
    for (size_t i = 0; i < sizeof qs_samples; i++)
        qs_samples[i] = (uint8_t)(i * 131 + 7);
    const bench_build *first = bench_first_build();
    int rivals = ossl_load() == 0;
    ossl_hp_rivals[0] = (bench_rival){ ossl_name, ossl_hp };
    ossl_seal_rivals[0] = (bench_rival){ ossl_name, ossl_seal_batch };
    ossl_open_rivals[0] = (bench_rival){ ossl_name, ossl_open_batch };
    static const int suites[2] = { HTTPASM_TLS_AES_128_GCM_SHA256, HTTPASM_TLS_CHACHA20_POLY1305_SHA256 };
    static const char *const aeads[2] = { "aes128", "chacha20" };
    static const size_t bursts[3] = { 1, 8, 64 };
    static const char *const burst_labels[3] = { "1 packet", "8 packets", "64 packets" };
    static const size_t payloads[2] = { 50, 1200 };
    static const char *const payload_labels[2] = { "50-octet payload", "1200-octet payload" };
    static qs_case cases[2 * 3 + 2 * 2];
    static char names[2 * 3 + 2 * 2][40];
    size_t made = 0;
    for (int a = 0; a < 2; a++) {
        for (int k = 0; k < 3; k++) {
            qs_case *q = &cases[made];
            q->suite = suites[a], q->count = bursts[k];
            snprintf(names[made], sizeof names[made], "hp_mask_%s", aeads[a]);
            bench_case c = { .suite = "quic", .name = names[made], .input = burst_labels[k], .data = qs_samples,
                             .length = bursts[k] * 16, .octets = 0, .state = q, .ours = bench_quic_hp,
                             .tiers = BENCH_TIERS_ALL, .rivals = rivals ? ossl_hp_rivals : NULL, .rival_count = rivals ? 1 : 0 };
            bench_add(&c);
            made++;
        }
        for (int p = 0; p < 2; p++) {
            qs_case *q = &cases[made];
            q->suite = suites[a], q->payload = payloads[p];
            q->plain[0] = 0x40 | (QS_PN - 1);
            for (int i = 1; i <= QS_DCID; i++)
                q->plain[i] = (uint8_t)(0x30 + i);
            q->plain[QS_HEADER - 2] = 0x12, q->plain[QS_HEADER - 1] = 0x34;
            for (size_t i = 0; i < payloads[p]; i++)
                q->plain[QS_HEADER + i] = (uint8_t)(i * 7);
            /* the protected packet, made once by the first build (the open cases' input), and
             * the rival held to it */
            int agree = 0;
            if (first != NULL) {
                static httpasm_quic_key k;
                if (first->api.httpasm_quic_key_init(&k, HTTPASM_QUIC_V1, suites[a], qs_secret) == 0) {
                    memcpy(q->sealed, q->plain, QS_HEADER + payloads[p]);
                    first->api.httpasm_quic_seal(&k, q->sealed, QS_HEADER, payloads[p], 0x1234);
                    if (rivals) {
                        static uint8_t theirs[QS_PACKET_MAX];
                        ossl_seal(a == 1, q->plain, payloads[p], theirs);
                        agree = memcmp(theirs, q->sealed, QS_HEADER + payloads[p] + 16) == 0
                             && ossl_open(a == 1, q->sealed, payloads[p], theirs) == 1;
                        if (!agree)
                            fprintf(stderr, "bench: quic: OpenSSL's %s packet differs from ours: its rows are left out\n", aeads[a]);
                    }
                }
            }
            snprintf(names[made], sizeof names[made], "seal_%s", aeads[a]);
            bench_case s = { .suite = "quic", .name = names[made], .input = payload_labels[p], .data = q->plain,
                             .length = QS_HEADER + payloads[p], .octets = payloads[p], .state = q, .ours = bench_quic_seal,
                             .tiers = BENCH_TIERS_ALL, .rivals = agree ? ossl_seal_rivals : NULL, .rival_count = agree ? 1 : 0 };
            bench_add(&s);
            static char open_names[2 * 2][40];
            snprintf(open_names[a * 2 + p], sizeof open_names[0], "open_%s", aeads[a]);
            bench_case o = s;
            o.name = open_names[a * 2 + p];
            o.ours = bench_quic_open;
            o.rivals = agree ? ossl_open_rivals : NULL;
            bench_add(&o);
            /* (M4 step 10e) the same packet through the length-oblivious pair, beside the same rival */
            static char open_ct_names[2 * 2][40];
            snprintf(open_ct_names[a * 2 + p], sizeof open_ct_names[0], "open_ct_%s", aeads[a]);
            bench_case oc = o;
            oc.name = open_ct_names[a * 2 + p];
            oc.ours = bench_quic_open_ct;
            bench_add(&oc);
            made++;
        }
    }

    /* (M4 step 11a) AF_XDP's frames: each family's frame built once by the first build, which must have the codec
     * (the parse case needs a frame that checks, and only the codec makes one here); without it, no rows. */
    static xq_case frames[2];
    static const char *const frame_labels[2] = { "1200-octet payload, IPv4", "1200-octet payload, IPv6" };
    for (int f = 0; f < 2; f++) {
        xq_case *x = &frames[f];
        x->family = f == 0 ? 2 : 10;
        size_t h = f == 0 ? HTTPASM_XDP_IPV4_HEADERS : HTTPASM_XDP_IPV6_HEADERS;
        x->length = h + QS_PAYLOAD_MAX;
        for (size_t i = 0; i < QS_PAYLOAD_MAX; i++)
            x->frame[h + i] = (uint8_t)(i * 7 + 3);
        httpasm_quic_path path;
        xq_path(x->family, &path);
        if (first == NULL || first->api.httpasm_xdp_frame_build == NULL ||
            first->api.httpasm_xdp_frame_build(x->frame, &path, xq_mac_from, xq_mac_to, QS_PAYLOAD_MAX, 2, XQ_FLOW_LABEL) !=
                (int64_t)h) {
            fprintf(stderr, "bench: quic: the first build has no AF_XDP frame codec: no xdp_frame rows\n");
            return;
        }
        bench_case p = { .suite = "quic", .name = "xdp_frame_parse", .input = frame_labels[f], .data = x->frame,
                         .length = x->length, .octets = QS_PAYLOAD_MAX, .state = x, .ours = bench_xdp_parse,
                         .tiers = BENCH_TIERS_BEST_V1 };
        bench_add(&p);
        bench_case w = p;
        w.name = "xdp_frame_build";
        w.ours = bench_xdp_build;
        bench_add(&w);
    }
}
