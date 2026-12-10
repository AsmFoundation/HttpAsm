/*
 * quic_protect.c - fuzzes QUIC's integers and packet protection (quic/quic_wire.asm, quic/quic_protect.asm; M4
 * step 2): httpasm_quic_varint_read over what a frame parser reads, httpasm_quic_unprotect and httpasm_quic_open over
 * hostile packets, and httpasm_quic_seal with unprotect and open together over the headers, packet numbers and
 * payloads an input picks.
 *
 * The input: octet 0 picks the suite (its value mod 3) and the version (bit 2: version 2), octet 1 the packet
 * number's offset (its low six bits) and the sealed packet number's length (its top two bits: 1 to 4 octets),
 * octets 2-9 the receiver's largest packet number (little-endian, masked below 2^62; all ones: none yet), the rest
 * both a packet as read from the wire - unprotected and opened under the suite's key - and the header and payload a
 * sealed packet is made of. The keys come from one fixed traffic secret, octets 0x00, 0x01 ... (QuicProtectTests'
 * WritesTheFuzzersSeeds seals the seeds' packets under the same keys, so mutations start from packets that open).
 * For every input, at every CPU tier (fuzz.h), it requires:
 *   - each variable-length integer read at each offset of the input either 0 (the first octet announces more
 *     octets than are left) or the announced 1, 2, 4 or 8 octets with the model's value;
 *   - a wire packet's unprotect answering -1 exactly when it holds no sample (fewer than offset + 20 octets), else
 *     a header length of offset + 1 to offset + 4 and a packet number below 2^62; its open either -1 - the payload's
 *     octets then zeros and the key's forged count one higher - or the payload's length, n - header - 16;
 *   - a sealed packet of header + payload + 16 octets, unprotected back to the same header and packet number and
 *     opened back to the same payload (the seal is refused only where the rules say: no sample);
 *   - (M4 step 10e) the length-oblivious pair, httpasm_quic_unprotect_ct and httpasm_quic_open_ct, answering as the
 *     step-by-step pair does on both packets - refusing exactly what it refuses, the refused region zeros, the same
 *     number, length and plaintext, the payload at offset + 4 - each copy against an inaccessible page;
 *   - the same answers and octets at every tier;
 *   - no read past the input: it sits against an inaccessible page.
 */
#include "fuzz.h"

static const int suites[3] = {
    HTTPASM_TLS_AES_128_GCM_SHA256, HTTPASM_TLS_AES_256_GCM_SHA384, HTTPASM_TLS_CHACHA20_POLY1305_SHA256,
};
/* The keys, [version][suite], made once from the fixed secret 0x00, 0x01, ... (the hash's length of it). */
static httpasm_quic_key keys[2][3];
static uint8_t work[FUZZ_TIERS][FUZZ_MAX + 32], plain[FUZZ_MAX + 32];
/* v1's sealed packet, kept apart: each tier's own copy is unprotected and opened in place right
 * after its seal, so the tiers' sealed octets are compared with this one. */
static uint8_t sealed_v1[FUZZ_MAX + 32];

/* make_keys: the six keys, once. Aborts when the library refuses one (no fuzzing then). */
static void make_keys(void)
{
    static int made;
    if (made)
        return;
    uint8_t secret[48];
    for (size_t i = 0; i < sizeof secret; i++)
        secret[i] = (uint8_t)i;
    for (int v = 0; v < 2; v++)
        for (int s = 0; s < 3; s++)
            if (httpasm_quic_key_init(&keys[v][s], v ? HTTPASM_QUIC_V2 : HTTPASM_QUIC_V1, suites[s], secret) != 0)
                abort();
    made = 1;
}

/* model_varint: RFC 9000 A.1's ReadVarint, refusing what runs past n: the octets taken, 0 when cut short. */
static int64_t model_varint(const uint8_t *p, size_t n, uint64_t *value)
{
    if (n == 0)
        return 0;
    size_t length = (size_t)1 << (p[0] >> 6);
    if (n < length)
        return 0;
    uint64_t v = p[0] & 0x3F;
    for (size_t i = 1; i < length; i++)
        v = v << 8 | p[i];
    *value = v;
    return (int64_t)length;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > FUZZ_MAX)
        return 0;
    make_keys();
    uint8_t *in = fuzz_place(data, size);

    /* Every offset's variable-length integer against the model (one version: no tiers). */
    for (size_t at = 0; at < size; at++) {
        uint64_t expected = 0, value = 0x5555;
        int64_t model = model_varint(in + at, size - at, &expected);
        int64_t taken = httpasm_quic_varint_read(in + at, size - at, &value);
        FUZZ_CHECK(taken == model, "varint at %zu: took %lld, the model %lld", at, (long long)taken, (long long)model);
        FUZZ_CHECK(taken == 0 ? value == 0x5555 : value == expected, "varint at %zu: %llu, the model %llu", at,
                   (unsigned long long)value, (unsigned long long)expected);
    }
    if (size < 10)
        return 0;

    int s = data[0] % 3, v = (data[0] >> 2) & 1;
    size_t offset = data[1] & 63, pn_length = 1 + (size_t)(data[1] >> 6);
    uint64_t raw;
    memcpy(&raw, data + 2, 8);
    int64_t largest = raw == ~(uint64_t)0 ? -1 : (int64_t)(raw & ((1ull << 62) - 1));
    const uint8_t *packet = in + 10;
    size_t n = size - 10;

    /* The wire packet: unprotected and opened at every tier, the same at each. */
    int64_t first_hl = 0, first_ol = 0;
    uint64_t first_pn = 0;
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        httpasm_quic_key k = keys[v][s];
        memcpy(work[t], packet, n);
        uint64_t pn = 0;
        int64_t hl = httpasm_quic_unprotect(&k, work[t], n, offset, largest, &pn);
        if (n < offset + 20)
            FUZZ_CHECK(hl == -1 && memcmp(work[t], packet, n) == 0, "no sample in %zu octets at offset %zu: %lld", n, offset,
                       (long long)hl);
        else
            FUZZ_CHECK(hl >= (int64_t)offset + 1 && hl <= (int64_t)offset + 4 && pn < (1ull << 62),
                       "header %lld at offset %zu, packet number %llu", (long long)hl, offset, (unsigned long long)pn);
        int64_t ol = -3;
        if (hl > 0) {
            ol = httpasm_quic_open(&k, work[t], (size_t)hl, n, pn);
            if (ol == -1) {
                if (n >= (size_t)hl + 16) {
                    FUZZ_CHECK(k.forged == keys[v][s].forged + 1, "a refused packet left forged at %llu",
                               (unsigned long long)k.forged);
                    for (size_t i = (size_t)hl; i < n - 16; i++)
                        FUZZ_CHECK(work[t][i] == 0, "a refused packet's payload octet %zu is %#x", i, work[t][i]);
                }
            } else {
                FUZZ_CHECK(ol == (int64_t)(n - (size_t)hl - 16), "opened %lld of %zu octets after a %lld-octet header",
                           (long long)ol, n, (long long)hl);
            }
        }
        /* (M4 step 10e) the length-oblivious pair on the same wire packet, its copy against an inaccessible page:
         * refused with nothing changed exactly when unprotect refused; else the same unmasked header, number and
         * length (hl - offset), and an open that refuses exactly when open did - the region from offset + 4 to the
         * packet's last 13 octets zeros, a forgery counted - or opens the same payload, at offset + 4. */
        {
            httpasm_quic_key kc = keys[v][s];
            uint8_t *edge = fuzz_out(n);
            memcpy(edge, packet, n);
            uint64_t pn_ct = 0;
            uint32_t length_ct = 0;
            int ub = httpasm_quic_unprotect_ct(&kc, edge, n, offset, largest, &pn_ct, &length_ct);
            if (hl < 0) {
                FUZZ_CHECK(ub == -1 && memcmp(edge, packet, n) == 0, "unprotect_ct answered %d where unprotect refused", ub);
            } else {
                FUZZ_CHECK(ub == 0 && pn_ct == pn && (int64_t)length_ct == hl - (int64_t)offset
                               && memcmp(edge, work[t], (size_t)hl) == 0,
                           "unprotect_ct: %d, number %llu, length %u; unprotect: header %lld, number %llu", ub,
                           (unsigned long long)pn_ct, length_ct, (long long)hl, (unsigned long long)pn);
                int64_t oc = httpasm_quic_open_ct(&kc, edge, n, offset, length_ct, pn_ct);
                if (ol == -1) {
                    FUZZ_CHECK(oc == -1 && kc.forged == keys[v][s].forged + 1, "open_ct answered %lld (forged %llu) where open "
                               "refused", (long long)oc, (unsigned long long)kc.forged);
                    for (size_t i = offset + 4; i < n - 13; i++)
                        FUZZ_CHECK(edge[i] == 0, "a refused packet's region octet %zu is %#x", i, edge[i]);
                } else {
                    FUZZ_CHECK(oc == ol && memcmp(edge + offset + 4, work[t] + hl, (size_t)ol) == 0,
                               "open_ct answered %lld where open opened %lld", (long long)oc, (long long)ol);
                }
            }
        }
        if (t == 0) {
            first_hl = hl, first_ol = ol, first_pn = pn;
        } else {
            FUZZ_CHECK(hl == first_hl && ol == first_ol && pn == first_pn && memcmp(work[t], work[0], n) == 0,
                       "tier %zu answers %lld %lld %llu, v1 %lld %lld %llu", t, (long long)hl, (long long)ol,
                       (unsigned long long)pn, (long long)first_hl, (long long)first_ol, (unsigned long long)first_pn);
        }
    }

    /* A sealed packet: the input's first offset + pn_length octets as the header (its number's octets last, the
     * first octet's low bits saying their count), the rest as the payload; sealed, unprotected and opened back. */
    size_t header = offset + pn_length;
    if (offset < 1 || n < header || n - header + pn_length < 4 || n + 16 > sizeof plain)
        return 0;
    size_t payload = n - header;
    uint64_t full = largest < 0 ? 0 : ((uint64_t)largest + 1) & ((1ull << 62) - 1);
    memcpy(plain, packet, n);
    plain[0] = (uint8_t)((plain[0] & ~3u) | (pn_length - 1));
    for (size_t i = 0; i < pn_length; i++)
        plain[offset + i] = (uint8_t)(full >> (8 * (pn_length - 1 - i)));
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        httpasm_quic_key k = keys[v][s];
        memcpy(work[t], plain, n);
        int64_t sealed = httpasm_quic_seal(&k, work[t], header, payload, full);
        FUZZ_CHECK(sealed == (int64_t)(n + 16) && k.sealed == keys[v][s].sealed + 1, "sealed %lld of %zu octets", (long long)sealed, n);
        if (t == 0)
            memcpy(sealed_v1, work[0], n + 16);
        else
            FUZZ_CHECK(memcmp(work[t], sealed_v1, n + 16) == 0, "tier %zu sealed other octets than v1", t);
        uint64_t pn = 0;
        int64_t hl = httpasm_quic_unprotect(&k, work[t], n + 16, offset, (int64_t)full - 1, &pn);
        FUZZ_CHECK(hl == (int64_t)header && pn == full, "unprotected to %lld, packet number %llu (sealed %llu)", (long long)hl,
                   (unsigned long long)pn, (unsigned long long)full);
        FUZZ_CHECK(httpasm_quic_open(&k, work[t], header, n + 16, pn) == (int64_t)payload, "the sealed packet did not open");
        FUZZ_CHECK(memcmp(work[t], plain, n) == 0, "the opened packet differs from what was sealed");
        /* (M4 step 10e) v1's sealed octets through the length-oblivious pair, against an inaccessible page: the same
         * header, number and length back, and the payload at offset + 4 */
        uint8_t *edge = fuzz_out(n + 16);
        memcpy(edge, sealed_v1, n + 16);
        uint64_t pn_ct = 0;
        uint32_t length_ct = 0;
        FUZZ_CHECK(httpasm_quic_unprotect_ct(&k, edge, n + 16, offset, (int64_t)full - 1, &pn_ct, &length_ct) == 0
                       && pn_ct == full && length_ct == pn_length,
                   "unprotect_ct: number %llu, length %u (sealed %llu, %zu)", (unsigned long long)pn_ct, length_ct,
                   (unsigned long long)full, pn_length);
        FUZZ_CHECK(httpasm_quic_open_ct(&k, edge, n + 16, offset, length_ct, pn_ct) == (int64_t)payload,
                   "the sealed packet did not open length-obliviously");
        FUZZ_CHECK(memcmp(edge, plain, header) == 0 && memcmp(edge + offset + 4, plain + header, payload) == 0,
                   "the packet opened length-obliviously differs from what was sealed");
    }
    return 0;
}
