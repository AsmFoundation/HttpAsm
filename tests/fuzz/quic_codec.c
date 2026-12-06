/*
 * quic_codec.c - fuzzes QUIC's codecs (quic/quic_frame.asm, quic/quic_params.asm, quic/quic_packet.asm; M4 step 4a):
 * frames read and written back, transport parameters read and written back, packet headers read across coalesced
 * packets, and the three packets a server sends with no connection built from what was read.
 *
 * The input: octet 0 picks the codec (its value mod 3), octet 1 its parameter, the rest is what the codec reads.
 *   0 frames: octet 1's low two bits the packet's encryption level (bit 7 set: the raw octet, so levels past 3 are
 *     tried too); the rest a payload, read frame by frame.
 *   1 transport parameters: octet 1's low bit whether a server sent them; the rest the extension's contents.
 *   2 headers: octet 1 mod 24 our connection IDs' length (21-23: lengths the reader must refuse); the rest a datagram.
 * For every input it requires:
 *   - frames: each answer the frame's octets (within what is left), 0 at the end, or -FRAME_ENCODING_ERROR or
 *     -PROTOCOL_VIOLATION; each frame read of a type the level permits (RFC 9000 Table 3, 12.5; RFC 9221), its fields
 *     within section 19's rules (ACK's first range at most its largest, CRYPTO and STREAM data within 2^62 - 1, a
 *     NEW_TOKEN not empty, stream counts at most 2^60, a NEW_CONNECTION_ID's ID 1 to 20 octets and its retire point at
 *     most its sequence, PATH_* 8 octets), its octets fields inside the input; written back no longer than it came
 *     (shortest encodings) and read back from that to the same frame;
 *   - transport parameters: 0 or -TRANSPORT_PARAMETER_ERROR; when read, only known present bits, every value within
 *     its bound, no server-only parameter from a client, version_information's versions inside the input and none 0
 *     (a client's chosen one among its available ones); written back and read back to the same values;
 *   - headers: 0 or -1; when read, the packet's octets within what is left, its IDs and token inside the input, its
 *     kind as its first octet and version say, a version 1 or 2 ID at most 20 octets, a short header's ID our length;
 *     the next coalesced packet read from where it ends; a Version Negotiation built for an unknown version's packet
 *     exactly when its datagram is 1,200 octets or more (the IDs swapped, read back as a Version Negotiation), a Retry
 *     built for an Initial or 0-RTT packet (its tag verifying over the packet's DCID, read back as a Retry), a
 *     Stateless Reset smaller than the datagram and 21 octets at least, its token last;
 *   - no read past the input: it sits against an inaccessible page; no write past an output: likewise.
 * These routines have one version (no CPU tiers to compare).
 */
#include "fuzz.h"

#define VARINT_MAX 0x3fffffffffffffffull
#define STREAMS_MAX (1ull << 60)

/* permitted: RFC 9000 Table 3 and 12.5 (0-RTT refusing RETIRE_CONNECTION_ID too: the library's choice of 12.5's
 * MAY), RFC 9221 4: whether a frame type may appear at a level. */
static int permitted(uint64_t type, int level)
{
    int datagram = type == 0x30 || type == 0x31;
    switch (level) {
    case 0:
    case 2:
        return type <= 0x03 || type == 0x06 || type == 0x1c;
    case 1:
        return datagram || type == 0x00 || type == 0x01 || type == 0x04 || type == 0x05 ||
               (type >= 0x08 && type <= 0x18) || type == 0x1a || type == 0x1c || type == 0x1d;
    case 3:
        return 1;
    default:
        return 0;
    }
}

/* same_frame: whether two views hold the same frame (octets fields by content). */
static int same_frame(const httpasm_quic_frame *a, const httpasm_quic_frame *b)
{
    if (a->type != b->type || a->v1 != b->v1 || a->v2 != b->v2 || a->v3 != b->v3 || a->v4 != b->v4 ||
        a->ecn[0] != b->ecn[0] || a->ecn[1] != b->ecn[1] || a->ecn[2] != b->ecn[2] || a->length != b->length)
        return 0;
    if (a->length != 0 && memcmp(a->data, b->data, a->length) != 0)
        return 0;
    if (a->type == HTTPASM_QUIC_FRAME_NEW_CONNECTION_ID && memcmp(a->data + a->length, b->data + b->length, 16) != 0)
        return 0;
    return 1;
}

static void fuzz_frames(const uint8_t *in, size_t size, int level)
{
    size_t at = 0;
    for (;;) {
        httpasm_quic_frame f;
        int64_t taken = httpasm_quic_frame_read(in + at, size - at, level, &f);
        FUZZ_CHECK(taken >= -HTTPASM_QUIC_PROTOCOL_VIOLATION, "frame at %zu: %lld", at, (long long)taken);
        if (taken <= 0) {
            FUZZ_CHECK(taken == 0 || taken == -HTTPASM_QUIC_FRAME_ENCODING_ERROR || taken == -HTTPASM_QUIC_PROTOCOL_VIOLATION,
                       "frame at %zu: %lld", at, (long long)taken);
            FUZZ_CHECK(taken != 0 || at == size, "0 before the end, at %zu", at);
            return;
        }
        FUZZ_CHECK((size_t)taken <= size - at, "frame at %zu took %lld of %zu", at, (long long)taken, size - at);
        FUZZ_CHECK(permitted(f.type, level), "type %llx read at level %d", (unsigned long long)f.type, level);
        FUZZ_CHECK(fuzz_within(f.data, f.length, in + at, (size_t)taken), "octets outside the frame (type %llx)",
                   (unsigned long long)f.type);
        switch (f.type) {
        case 0x02:
        case 0x03:
            FUZZ_CHECK(f.v4 <= f.v1, "ACK's first range %llu past %llu", (unsigned long long)f.v4, (unsigned long long)f.v1);
            break;
        case 0x06:
            FUZZ_CHECK(f.v1 <= VARINT_MAX - f.length, "CRYPTO past 2^62 - 1");
            break;
        case 0x07:
            FUZZ_CHECK(f.length > 0, "an empty NEW_TOKEN");
            break;
        case 0x12:
        case 0x13:
        case 0x16:
        case 0x17:
            FUZZ_CHECK(f.v1 <= STREAMS_MAX, "a stream count past 2^60");
            break;
        case 0x18:
            FUZZ_CHECK(f.length >= 1 && f.length <= 20 && f.v2 <= f.v1, "NEW_CONNECTION_ID's fields");
            FUZZ_CHECK(fuzz_within(f.data, f.length + 16, in + at, (size_t)taken), "the token outside the frame");
            break;
        case 0x1a:
        case 0x1b:
            FUZZ_CHECK(f.length == 8, "PATH_* of %llu octets", (unsigned long long)f.length);
            break;
        default:
            if (f.type >= 0x08 && f.type <= 0x0f)
                FUZZ_CHECK(f.v2 <= VARINT_MAX - f.length, "STREAM past 2^62 - 1");
            break;
        }

        /* Written back: no longer than it came, and read back to the same frame. */
        uint8_t *out = fuzz_out((size_t)taken);
        int64_t written = httpasm_quic_frame_write(&f, out, (size_t)taken);
        FUZZ_CHECK(written > 0 && written <= taken, "frame %llx written back in %lld of %lld octets",
                   (unsigned long long)f.type, (long long)written, (long long)taken);
        httpasm_quic_frame g;
        int64_t again = httpasm_quic_frame_read(out, (size_t)written, level, &g);
        FUZZ_CHECK(again == written && same_frame(&f, &g), "frame %llx read back as %lld", (unsigned long long)f.type,
                   (long long)again);
        at += (size_t)taken;
    }
}

/* same_params: whether two readings hold the same values (the versions by content). */
static int same_params(const httpasm_quic_params *a, const httpasm_quic_params *b)
{
    if (a->max_idle_timeout != b->max_idle_timeout || a->max_udp_payload_size != b->max_udp_payload_size ||
        a->initial_max_data != b->initial_max_data ||
        a->initial_max_stream_data_bidi_local != b->initial_max_stream_data_bidi_local ||
        a->initial_max_stream_data_bidi_remote != b->initial_max_stream_data_bidi_remote ||
        a->initial_max_stream_data_uni != b->initial_max_stream_data_uni ||
        a->initial_max_streams_bidi != b->initial_max_streams_bidi || a->initial_max_streams_uni != b->initial_max_streams_uni ||
        a->ack_delay_exponent != b->ack_delay_exponent || a->max_ack_delay != b->max_ack_delay ||
        a->active_connection_id_limit != b->active_connection_id_limit ||
        a->max_datagram_frame_size != b->max_datagram_frame_size || a->present != b->present ||
        a->available_count != b->available_count || a->chosen_version != b->chosen_version)
        return 0;
    if (a->available_count != 0 && memcmp(a->available_versions, b->available_versions, 4 * (size_t)a->available_count) != 0)
        return 0;
    /* Every octet from original_dcid_length to the end (the IDs, the token, the preferred address). */
    size_t from = offsetof(httpasm_quic_params, original_dcid_length);
    return memcmp((const uint8_t *)a + from, (const uint8_t *)b + from, offsetof(httpasm_quic_params, padding) - from) == 0;
}

static void fuzz_params(const uint8_t *in, size_t size, int from_server)
{
    httpasm_quic_params p;
    int result = httpasm_quic_params_read(in, size, from_server, &p);
    FUZZ_CHECK(result == 0 || result == -HTTPASM_QUIC_TRANSPORT_PARAMETER_ERROR, "params read %d", result);
    if (result != 0)
        return;
    uint64_t known = ((1ull << 0x12) - 1) | (1ull << 0x20) | (1ull << HTTPASM_QUIC_TP_GREASE_BIT);
    FUZZ_CHECK((p.present & ~known) == 0, "unknown present bits %llx", (unsigned long long)p.present);
    FUZZ_CHECK(p.max_udp_payload_size >= 1200 && p.ack_delay_exponent <= 20 && p.max_ack_delay < 16384 &&
               p.initial_max_streams_bidi <= STREAMS_MAX && p.initial_max_streams_uni <= STREAMS_MAX &&
               p.active_connection_id_limit >= 2, "a value out of its bound");
    FUZZ_CHECK(p.original_dcid_length <= 20 && p.initial_scid_length <= 20 && p.retry_scid_length <= 20, "an ID past 20 octets");
    uint64_t server_only = (1ull << 0x00) | (1ull << 0x02) | (1ull << 0x0d) | (1ull << 0x10);
    FUZZ_CHECK(from_server || (p.present & server_only) == 0, "a server-only parameter from a client");
    if (p.present & (1ull << 0x0d))
        FUZZ_CHECK(p.preferred_cid_length >= 1 && p.preferred_cid_length <= 20, "preferred_address's ID length");
    if (p.present & (1ull << 0x11)) {
        FUZZ_CHECK(fuzz_within(p.available_versions, 4 * (size_t)p.available_count, in, size), "versions outside the input");
        FUZZ_CHECK(p.chosen_version != 0, "a chosen version of 0");
        int found = 0;
        for (uint32_t i = 0; i < p.available_count; i++) {
            uint32_t v = (uint32_t)p.available_versions[4 * i] << 24 | (uint32_t)p.available_versions[4 * i + 1] << 16 |
                         (uint32_t)p.available_versions[4 * i + 2] << 8 | p.available_versions[4 * i + 3];
            FUZZ_CHECK(v != 0, "an available version of 0");
            found |= v == p.chosen_version;
        }
        FUZZ_CHECK(from_server || found, "a client's chosen version not among its available ones");
    }

    /* Written back (what was read is always writable by its sender) and read back to the same values. */
    uint8_t *out = fuzz_out(4096 + size);
    int64_t written = httpasm_quic_params_write(&p, from_server, out, 4096 + size);
    FUZZ_CHECK(written >= 0, "params written back: %lld", (long long)written);
    httpasm_quic_params q;
    FUZZ_CHECK(httpasm_quic_params_read(out, (size_t)written, from_server, &q) == 0 && same_params(&p, &q),
               "params read back differently");
}

/* The random source the reset builder draws from: a counter's octets (deterministic, so a crash reproduces). */
static int counter_random(void *context, uint8_t *out, size_t length)
{
    uint64_t *state = context;
    for (size_t i = 0; i < length; i++) {
        *state = *state * 6364136223846793005u + 1442695040888963407u;
        out[i] = (uint8_t)(*state >> 33);
    }
    return 0;
}

static void fuzz_headers(const uint8_t *in, size_t size, size_t cid_length)
{
    size_t at = 0;
    while (at < size) {
        httpasm_quic_header_view v;
        int result = httpasm_quic_header(in + at, size - at, cid_length, &v);
        FUZZ_CHECK(result == 0 || result == -1, "header %d", result);
        if (result != 0)
            return;
        FUZZ_CHECK(cid_length <= 20, "our ID length %zu accepted", cid_length);
        size_t left = size - at;
        FUZZ_CHECK(v.length >= 1 && v.length <= left, "packet of %llu octets with %zu left", (unsigned long long)v.length, left);
        FUZZ_CHECK(v.first == in[at], "first octet");
        FUZZ_CHECK(fuzz_within(v.dcid, v.dcid_length, in + at, (size_t)v.length) &&
                   fuzz_within(v.scid, v.scid_length, in + at, (size_t)v.length) &&
                   fuzz_within(v.token, (size_t)v.token_length, in + at, (size_t)v.length), "fields outside the packet");
        int is_long = (in[at] & 0x80) != 0;
        if (!is_long) {
            FUZZ_CHECK(v.type == HTTPASM_QUIC_PACKET_1RTT && v.dcid_length == cid_length && v.pn_offset == 1 + cid_length &&
                       v.length == left, "a short header's view");
        } else if (v.version == 0) {
            FUZZ_CHECK(v.type == HTTPASM_QUIC_PACKET_VERSION_NEGOTIATION && v.length == left, "a Version Negotiation's view");
        } else if (v.version != HTTPASM_QUIC_V1 && v.version != HTTPASM_QUIC_V2) {
            FUZZ_CHECK(v.type == HTTPASM_QUIC_PACKET_UNKNOWN && v.length == left, "an unknown version's view");
        } else {
            FUZZ_CHECK(v.dcid_length <= 20 && v.scid_length <= 20, "a version 1 or 2 ID past 20 octets");
            unsigned bits = (in[at] >> 4) & 3;
            unsigned kind = v.version == HTTPASM_QUIC_V1 ? bits : (bits + 3) & 3;
            if (kind == 3) {
                FUZZ_CHECK(v.type == HTTPASM_QUIC_PACKET_RETRY && v.length == left &&
                           v.token + v.token_length + 16 == in + size, "a Retry's view");
            } else {
                FUZZ_CHECK(v.type == kind && v.pn_offset < v.length + 1 && v.pn_offset > 6, "a long header's view");
                FUZZ_CHECK(kind == 0 || v.token_length == 0, "a token outside an Initial");
            }
        }

        if (at == 0) {
            /* The packets a server sends with no connection, built from this one. */
            uint8_t *out = fuzz_out(2048);
            /* Version Negotiation (4a-2's rule): answered for a datagram of 1,200 octets whose first packet starts a
             * connection - any long header of an unknown version, an Initial or 0-RTT packet of 1 or 2 - in a version
             * not offered; here an unknown version against both, and 1 or 2 against the other one alone. */
            uint32_t versions[2] = { HTTPASM_QUIC_V1, HTTPASM_QUIC_V2 };
            uint32_t other = v.version == HTTPASM_QUIC_V1 ? HTTPASM_QUIC_V2 : HTTPASM_QUIC_V1;
            int unknown = v.type == HTTPASM_QUIC_PACKET_UNKNOWN;
            int starts = unknown || v.type == HTTPASM_QUIC_PACKET_INITIAL || v.type == HTTPASM_QUIC_PACKET_0RTT;
            size_t count = unknown ? 2 : 1;
            int64_t n = httpasm_quic_version_negotiation(&v, size, unknown ? versions : &other, count,
                                                         (uint32_t)fuzz_hash(in, size), out, 2048);
            if (size < 1200 || !starts) {
                FUZZ_CHECK(n == -1, "a Version Negotiation for a %zu-octet datagram of kind %d", size, (int)v.type);
            } else {
                FUZZ_CHECK(n == (int64_t)(7 + v.dcid_length + v.scid_length + 4 * (count + 1)), "Version Negotiation of %lld",
                           (long long)n);
                httpasm_quic_header_view back;
                FUZZ_CHECK(httpasm_quic_header(out, (size_t)n, cid_length, &back) == 0 &&
                           back.type == HTTPASM_QUIC_PACKET_VERSION_NEGOTIATION && back.dcid_length == v.scid_length &&
                           back.scid_length == v.dcid_length && memcmp(back.dcid, v.scid, v.scid_length) == 0 &&
                           memcmp(back.scid, v.dcid, v.dcid_length) == 0, "Version Negotiation read back");
            }
            if (!unknown)
                FUZZ_CHECK(httpasm_quic_version_negotiation(&v, size, versions, 2, 0, out, 2048) == -1,
                           "a Version Negotiation for a version offered");
            if (v.type == HTTPASM_QUIC_PACKET_INITIAL || v.type == HTTPASM_QUIC_PACKET_0RTT) {
                uint8_t scid[8] = { 0x5c, 1, 2, 3, 4, 5, 6, 7 };
                if (v.dcid_length == 8 && memcmp(v.dcid, scid, 8) == 0)
                    scid[7] ^= 0xff;
                static const uint8_t token[] = "t";
                int64_t n = httpasm_quic_retry(&v, scid, 8, token, 1, out, 2048);
                FUZZ_CHECK(n == (int64_t)(7 + v.scid_length + 8 + 1 + 16), "Retry of %lld", (long long)n);
                FUZZ_CHECK(httpasm_quic_retry_verify(v.version, v.dcid, v.dcid_length, out, (size_t)n) == 0, "Retry's tag");
                httpasm_quic_header_view back;
                FUZZ_CHECK(httpasm_quic_header(out, (size_t)n, cid_length, &back) == 0 && back.type == HTTPASM_QUIC_PACKET_RETRY &&
                           back.version == v.version && back.token_length == 1, "Retry read back");
            }
            uint8_t reset_token[16];
            memset(reset_token, 0x6b, sizeof reset_token);
            uint64_t state = fuzz_hash(in, size);
            int64_t n = httpasm_quic_stateless_reset(reset_token, size, counter_random, &state, out, 2048);
            if (size <= 21) {
                FUZZ_CHECK(n == -1, "a reset for %zu octets", size);
            } else {
                FUZZ_CHECK(n >= 21 && (size_t)n < size && (out[0] & 0xc0) == 0x40 &&
                           memcmp(out + n - 16, reset_token, 16) == 0, "a reset of %lld for %zu", (long long)n, size);
            }
        }
        at += (size_t)v.length;
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2 || size > FUZZ_MAX)
        return 0;
    uint8_t *in = fuzz_place(data + 2, size - 2);
    switch (data[0] % 3) {
    case 0:
        fuzz_frames(in, size - 2, data[1] & 0x80 ? data[1] : data[1] & 3);
        break;
    case 1:
        fuzz_params(in, size - 2, data[1] & 1);
        break;
    default:
        fuzz_headers(in, size - 2, data[1] % 24);
        break;
    }
    return 0;
}
