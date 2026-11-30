/*
 * hpke.c - fuzzes HPKE (RFC 9180; crypto/hpke.asm, M2 step 4f4): what a setup's caller and an
 * attacker hand it - the parameters (suite, mode, every field and length), the encapsulated key
 * enc, and the ciphertexts. The input's first eight octets choose the KEM, the KDF, the AEAD and
 * the mode, which parameter is damaged and how, and an edit of enc and of a ciphertext; the rest
 * becomes the key material (ikmR, ikmS, ikmE), the PSK and its id, info, the aad and a plaintext
 * (stretched by a hash of the input when it is short, so every input reaches the setups).
 *
 * For every input, at every CPU tier, it requires:
 *   - DeriveKeyPair of each ikm succeeding (the fuzzer's ikm are Nsk octets) the same at every tier;
 *   - each setup's answer the model's (model_refuses: the parameter rules written apart from the
 *     assembly): -1 exactly when a rule refuses, -2 for enc's room one short, else Npk (the
 *     sender) or 0 (the recipient); a refused setup leaves the context zeroed;
 *   - with valid parameters, the recipient set up from the sender's enc holding the sender's
 *     key, base_nonce and exporter_secret; Seal and Open round-tripping the plaintext; an edited
 *     ciphertext refused with the output zeroed and the sequence kept, the right one opening
 *     after; an edited enc either refused or setting up a recipient that opens nothing the
 *     sender sealed; both sides' exports equal;
 *   - enc, the ciphertext and the export the same octets at every tier;
 *   - no read past the input: it sits against an inaccessible page (the plaintext and the aad
 *     are read from it in place).
 */
#include "fuzz.h"

/* The KEMs by the input's choice: id, Nsk, Npk. */
static const struct {
    uint16_t id;
    size_t nsk, npk;
} kems[] = {
    { HTTPASM_HPKE_KEM_P256_SHA256, 32, 65 },
    { HTTPASM_HPKE_KEM_P384_SHA384, 48, 97 },
    { HTTPASM_HPKE_KEM_P521_SHA512, 66, 133 },
    { HTTPASM_HPKE_KEM_X25519_SHA256, 32, 32 },
    { HTTPASM_HPKE_KEM_X448_SHA512, 56, 56 },
};
static const uint16_t aeads[] = { HTTPASM_HPKE_AEAD_AES128_GCM, HTTPASM_HPKE_AEAD_AES256_GCM,
                                  HTTPASM_HPKE_AEAD_CHACHA20_POLY1305, HTTPASM_HPKE_AEAD_EXPORT_ONLY };

/* The damage the input's fifth octet asks for (one at a time: its value mod DAMAGES). */
enum {
    DAMAGE_NONE,
    DAMAGE_UNKNOWN_KDF,         /* kdf 4 */
    DAMAGE_UNKNOWN_AEAD,        /* aead 4 */
    DAMAGE_MODE,                /* mode 4 */
    DAMAGE_RESERVED0,
    DAMAGE_RESERVED,
    DAMAGE_INFO_POINTER,        /* info's length without its pointer */
    DAMAGE_SHORT_PSK,           /* a PSK of 31 octets */
    DAMAGE_PSK_ALONE,           /* the PSK without its id (or, without PSK inputs, an id alone) */
    DAMAGE_PEER_LENGTH,         /* the peer's key one octet short */
    DAMAGE_KEY_LENGTH,          /* our key one octet long */
    DAMAGE_SHORT_IKM,           /* the sender's ikm one octet short */
    DAMAGE_FOREIGN_FIELD,       /* a field the role and mode do not read, given */
    DAMAGE_NO_SOURCE,           /* the sender: no ikm and no random source */
    DAMAGE_SMALL_ENC,           /* enc's room one octet short */
    DAMAGES
};

static uint8_t material[8192];                 /* the input stretched */

/* stretch: material[0..size) = the input repeated, each round xored with a hash of the round,
 * so a short input still gives keys, PSKs and messages of every length. */
static void stretch(const uint8_t *data, size_t n, uint64_t hash)
{
    for (size_t i = 0; i < sizeof material; i++) {
        uint64_t round = i / (n ? n : 1);
        material[i] = (uint8_t)((n ? data[i % n] : 0) ^ (uint8_t)((hash + round * 0x9E3779B97F4A7C15ull) >> 56));
    }
}

/* fuzz_hpke_draw: a random source that fails (the model's "no source" is a NULL pointer; this one
 * is never called with an ikm given). */
static int fuzz_hpke_draw(void *context, uint8_t *out, size_t n)
{
    (void)context;
    memset(out, 0x5C, n);
    return 0;
}

/* model_refuses: RFC 9180 5.1, 5.1.2 and httpasm.h's rules for a setup's parameters, apart from
 * the assembly: 1 when a rule refuses them.
 *   p  the parameters; sender  nonzero for the sender's; nsk, npk  the KEM's sizes (0 when the
 *   KEM is unknown). */
static int model_refuses(const httpasm_hpke_params *p, int sender, size_t nsk, size_t npk)
{
    if (nsk == 0 || p->kdf < 1 || p->kdf > 3)
        return 1;
    if (!(p->aead >= 1 && p->aead <= 3) && p->aead != 0xFFFF)
        return 1;
    if (p->mode > 3 || p->reserved0 != 0 || p->reserved[0] != 0 || p->reserved[1] != 0)
        return 1;
    if ((p->info == NULL && p->info_length) || (p->psk == NULL && p->psk_length) || (p->psk_id == NULL && p->psk_id_length)
        || (p->peer == NULL && p->peer_length) || (p->key == NULL && p->key_length) || (p->ikm == NULL && p->ikm_length))
        return 1;
    int got_psk = p->psk_length != 0, got_id = p->psk_id_length != 0;
    if (got_psk != got_id || got_psk != (p->mode & 1))
        return 1;
    if (got_psk && p->psk_length < HTTPASM_HPKE_PSK_MIN)
        return 1;
    int auth = (p->mode & 2) != 0;
    if (sender) {
        if (p->peer_length != npk || (auth ? p->key_length != nsk : p->key_length != 0))
            return 1;
        if (p->ikm != NULL)
            return p->ikm_length < nsk;
        return p->random == NULL;
    }
    if (p->key_length != nsk || p->ikm_length != 0)
        return 1;
    return auth ? p->peer_length != npk : p->peer_length != 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n)
{
    if (n > FUZZ_MAX || n < 8)
        return 0;
    uint64_t hash = fuzz_hash(data, n);
    const uint8_t *in = fuzz_place(data, n);
    size_t k = in[0] % (sizeof kems / sizeof kems[0]);
    size_t nsk = kems[k].nsk, npk = kems[k].npk;
    uint16_t kdf = (uint16_t)(1 + in[1] % 3);
    uint16_t aead = aeads[in[2] % 4];
    uint8_t mode = (uint8_t)(in[3] % 4);
    int damage = in[4] % DAMAGES;
    uint8_t enc_edit = in[5], ct_edit = in[6];
    size_t lengths = in[7];
    stretch(in + 8, n - 8, hash);
    /* the material's parts: three ikm, the PSK, its id, info; the aad and the plaintext are the
     * input's own tail, read in place against the guard page */
    const uint8_t *ikm_r = material, *ikm_s = material + 66, *ikm_e = material + 132;
    const uint8_t *psk = material + 198, *psk_id = material + 262, *info = material + 300;
    size_t psk_n = 32 + lengths % 33, psk_id_n = 1 + lengths % 13, info_n = (size_t)(hash >> 20) % 700;
    size_t tail = n - 8, aad_n = tail < 16 ? tail : tail % 17;
    const uint8_t *aad = in + 8, *plaintext = in + 8 + aad_n;
    size_t plaintext_n = tail - aad_n;

    static uint8_t enc0[133], sealed0[FUZZ_MAX + 16], export0[96];
    long answers0[2] = { 0, 0 };
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        uint8_t sk_r[66], pk_r[133], sk_s[66], pk_s[133];
        FUZZ_CHECK(httpasm_hpke_derive_key_pair(kems[k].id, ikm_r, nsk, sk_r, pk_r) == 0
                       && httpasm_hpke_derive_key_pair(kems[k].id, ikm_s, nsk, sk_s, pk_s) == 0,
                   "kem %04x: DeriveKeyPair refused an ikm of Nsk octets", kems[k].id);
        /* the parameters, each role's, then the input's damage to both */
        httpasm_hpke_params s, r;
        memset(&s, 0, sizeof s);
        s.kem = kems[k].id;
        s.kdf = kdf;
        s.aead = aead;
        s.mode = mode;
        s.info = info;
        s.info_length = info_n;
        if (mode & 1) {
            s.psk = psk;
            s.psk_length = psk_n;
            s.psk_id = psk_id;
            s.psk_id_length = psk_id_n;
        }
        r = s;
        s.peer = pk_r;
        s.peer_length = npk;
        s.ikm = ikm_e;
        s.ikm_length = nsk + lengths % 3;
        s.random = fuzz_hpke_draw;
        r.key = sk_r;
        r.key_length = nsk;
        if (mode & 2) {
            s.key = sk_s;
            s.key_length = nsk;
            r.peer = pk_s;
            r.peer_length = npk;
        }
        size_t capacity = sizeof enc0;
        switch (damage) {
        case DAMAGE_UNKNOWN_KDF: s.kdf = r.kdf = 4; break;
        case DAMAGE_UNKNOWN_AEAD: s.aead = r.aead = 4; break;
        case DAMAGE_MODE: s.mode = r.mode = 4; break;
        case DAMAGE_RESERVED0: s.reserved0 = r.reserved0 = 1; break;
        case DAMAGE_RESERVED: s.reserved[hash & 1] = r.reserved[hash & 1] = 1; break;
        case DAMAGE_INFO_POINTER: s.info = r.info = NULL; s.info_length = r.info_length = 1 + info_n; break;
        case DAMAGE_SHORT_PSK: s.psk = r.psk = psk; s.psk_length = r.psk_length = 31; s.psk_id = r.psk_id = psk_id; s.psk_id_length = r.psk_id_length = psk_id_n; break;
        case DAMAGE_PSK_ALONE:
            if (mode & 1) {
                s.psk_id = r.psk_id = NULL;
                s.psk_id_length = r.psk_id_length = 0;
            } else {
                s.psk_id = r.psk_id = psk_id;
                s.psk_id_length = r.psk_id_length = psk_id_n;
            }
            break;
        case DAMAGE_PEER_LENGTH: s.peer_length = npk - 1; r.peer = pk_s; r.peer_length = npk - 1; break;
        case DAMAGE_KEY_LENGTH: s.key = r.key = sk_r; s.key_length = r.key_length = nsk + 1; break;
        case DAMAGE_SHORT_IKM: s.ikm_length = nsk - 1; break;
        case DAMAGE_FOREIGN_FIELD:
            if (mode & 2) {
                r.ikm = ikm_e;          /* the recipient never takes an ikm */
                r.ikm_length = nsk;
            } else {
                s.key = sk_s;           /* base and psk modes take no sender key, */
                s.key_length = nsk;
                r.peer = pk_s;          /* nor a recipient's pkS */
                r.peer_length = npk;
            }
            break;
        case DAMAGE_NO_SOURCE: s.ikm = NULL; s.ikm_length = 0; s.random = NULL; break;
        case DAMAGE_SMALL_ENC: capacity = npk - 1; break;
        default: break;
        }

        static httpasm_hpke_context sender, receiver, edited;
        memset(&sender, 0xA5, sizeof sender);   /* (a refusal must zero it, a -2 leave it) */
        uint8_t enc[133];
        int64_t sent = httpasm_hpke_setup_sender(&sender, &s, enc, capacity);
        int sender_refused = model_refuses(&s, 1, nsk, npk);
        if (sender_refused) {
            FUZZ_CHECK(sent == -1, "a sender's setup the model refuses answered %lld", (long long)sent);
        } else if (capacity < npk) {
            FUZZ_CHECK(sent == -2, "enc's room short: %lld", (long long)sent);
            FUZZ_CHECK(sender.role == 0xA5, "a -2 changed the context");
        } else {
            FUZZ_CHECK(sent == (int64_t)npk, "a sender's setup the model takes answered %lld", (long long)sent);
        }
        if (sent == -1) {
            static const httpasm_hpke_context zero;
            FUZZ_CHECK(memcmp(&sender, &zero, sizeof zero) == 0, "a refused sender's context not zeroed");
        }
        memset(&receiver, 0xA5, sizeof receiver);
        int got = httpasm_hpke_setup_receiver(&receiver, &r, sent == (int64_t)npk ? enc : pk_r, npk);
        int receiver_refused = model_refuses(&r, 0, nsk, npk);
        FUZZ_CHECK(receiver_refused ? got == -1 : got == 0, "the recipient's setup answered %d (the model: %s)", got,
                   receiver_refused ? "refused" : "taken");
        if (t == 0) {
            answers0[0] = (long)sent;
            answers0[1] = got;
        }
        FUZZ_CHECK(answers0[0] == (long)sent && answers0[1] == got, "tier %zu: other answers", t);
        if (sent != (int64_t)npk || got != 0)
            continue;

        /* both sides' secrets */
        FUZZ_CHECK(memcmp(sender.key, receiver.key, 32) == 0 && memcmp(sender.base_nonce, receiver.base_nonce, 12) == 0
                       && memcmp(sender.exporter_secret, receiver.exporter_secret, 64) == 0 && receiver.role == HTTPASM_HPKE_RECEIVER
                       && sender.role == HTTPASM_HPKE_SENDER,
                   "the recipient's context is not the sender's");
        if (t == 0)
            memcpy(enc0, enc, npk);
        FUZZ_CHECK(memcmp(enc0, enc, npk) == 0, "tier %zu: another enc", t);

        /* exports from both sides */
        uint8_t ex_s[96], ex_r[96];
        FUZZ_CHECK(httpasm_hpke_export(&sender, aad, aad_n, ex_s, sizeof ex_s) == 0
                       && httpasm_hpke_export(&receiver, aad, aad_n, ex_r, sizeof ex_r) == 0 && memcmp(ex_s, ex_r, sizeof ex_s) == 0,
                   "the exports differ");
        if (t == 0)
            memcpy(export0, ex_s, sizeof ex_s);
        FUZZ_CHECK(memcmp(export0, ex_s, sizeof ex_s) == 0, "tier %zu: another export", t);

        if (aead == HTTPASM_HPKE_AEAD_EXPORT_ONLY) {
            FUZZ_CHECK(httpasm_hpke_seal(&sender, aad, aad_n, plaintext, plaintext_n, sealed0) == -1, "export-only sealed");
            continue;
        }
        /* Seal, an edited ciphertext refused (zeroed, the sequence kept), the right one opened */
        static uint8_t sealed[FUZZ_MAX + 16], opened[FUZZ_MAX];
        int64_t c = httpasm_hpke_seal(&sender, aad, aad_n, plaintext, plaintext_n, sealed);
        FUZZ_CHECK(c == (int64_t)(plaintext_n + 16) && sender.sequence == 1, "seal answered %lld", (long long)c);
        if (t == 0)
            memcpy(sealed0, sealed, (size_t)c);
        FUZZ_CHECK(memcmp(sealed0, sealed, (size_t)c) == 0, "tier %zu: another ciphertext", t);
        if (ct_edit != 0) {
            size_t at = (size_t)(hash >> 32) % (size_t)c;
            sealed[at] ^= ct_edit;
            memset(opened, 0xEE, plaintext_n);
            FUZZ_CHECK(httpasm_hpke_open(&receiver, aad, aad_n, sealed, (size_t)c, opened) == -1, "an edited ciphertext opened");
            for (size_t i = 0; i < plaintext_n; i++)
                FUZZ_CHECK(opened[i] == 0, "a refused open left octet %zu", i);
            FUZZ_CHECK(receiver.sequence == 0, "a refused open moved the sequence");
            sealed[at] ^= ct_edit;
        }
        FUZZ_CHECK(httpasm_hpke_open(&receiver, aad, aad_n, sealed, (size_t)c, opened) == (int64_t)plaintext_n
                       && memcmp(opened, plaintext, plaintext_n) == 0 && receiver.sequence == 1,
                   "the ciphertext did not open to the plaintext");

        /* an edited enc: refused, or a recipient that opens nothing the sender sealed */
        if (enc_edit != 0) {
            enc[(size_t)(hash >> 40) % npk] ^= enc_edit;
            int e = httpasm_hpke_setup_receiver(&edited, &r, enc, npk);
            FUZZ_CHECK(e == 0 || e == -1, "an edited enc answered %d", e);
            if (e == 0)
                FUZZ_CHECK(httpasm_hpke_open(&edited, aad, aad_n, sealed, (size_t)c, opened) == -1, "an edited enc opened the message");
            httpasm_hpke_wipe(&edited);
        }
        httpasm_hpke_wipe(&sender);
        httpasm_hpke_wipe(&receiver);
    }
    httpasm_cpu_limit(HTTPASM_CPU_ALL);
    return 0;
}
