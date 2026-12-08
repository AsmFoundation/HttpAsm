/*
 * qpack.c - fuzzes QPACK (RFC 9204; M4 step 7a), HTTP/3's field compression: one decoder
 * (httpasm_qpack_decoder_*) given the pieces of a connection in the order the input chooses - its
 * peer's encoder stream cut anywhere, field sections of several streams, stream cancellations,
 * drains of its decoder stream - and an encoder (httpasm_qpack_encode) using the dynamic table,
 * with a peer decoder, that every fully decoded section goes through again. A peer controls every
 * octet of the encoder stream and of the sections, and a QPACK decoder that slips desynchronizes
 * the whole connection.
 *
 * The input: a configuration octet, then chunks, each a control octet, a 16-bit little-endian
 * length (cut to what remains) and the chunk's octets.
 *   configuration bits 0-2: the decoder's SETTINGS_QPACK_MAX_TABLE_CAPACITY, one of CAPACITIES;
 *                 bits 3-4: its SETTINGS_QPACK_BLOCKED_STREAMS, one of BLOCKED;
 *                 bits 5-6: the output's room: plenty, two fields, 64 octets of space, or none;
 *                 bit 7:    the round trip's encoder Huffman-codes strings;
 *   control bits 0-1: 0 the chunk is encoder-stream octets (what the decoder does not take
 *                     waits, as a caller keeps it, in front of the next such chunk); 1 a field
 *                     section of stream (bits 2-5) * 4; 2 the stream (bits 2-5) * 4 is
 *                     cancelled (the chunk's octets unused); 3 the decoder stream is drained into
 *                     a room of the length's value (no octets follow).
 *
 * For every input, at every CPU tier (fuzz.h; the strings' Huffman decoder has tiers), it
 * requires:
 *   - feed answers the octets taken - never more than given, and only whole instructions: what it
 *     leaves, given again alone, is taken as nothing - or -HTTPASM_ERROR_QPACK_ENCODER_STREAM,
 *     after which every call refuses;
 *   - decode answers 0, 1, HTTPASM_QPACK_BLOCKED, -HTTPASM_ERROR_QPACK_DECOMPRESSION (every later
 *     call refuses), -HTTPASM_ERROR_QPACK_TOO_LARGE or -HTTPASM_ERROR_QPACK_LIMIT (the queue full:
 *     drained, the same section given again answers anything but LIMIT);
 *   - every record lies in the caller's space (within space_used) or is a static entry's own
 *     text, carries the id its name has and no flag but never-indexed; no more records than
 *     max_fields; list_size the records' sum when all fit, at least it when not;
 *   - the table's size within its capacity, the capacity within the maximum, every live entry
 *     readable and the sizes adding up;
 *   - drains: never more than the room, nothing for a room below HTTPASM_QPACK_DRAIN_MIN, and
 *     only well-formed decoder instructions (parsed here), never an increment of 0;
 *   - the same results, records and tables at every tier (one hash over everything);
 *   - the round trip: every section decoded whole (result 0), encoded again (a buffer one octet
 *     short of httpasm_qpack_encode_bound first: 0, nothing queued), its encoder stream drained
 *     and given to a peer decoder with the decoder's settings, then the section: the same fields
 *     come back (a known name may come back as the static table spells it), never-indexed ones
 *     stay so, the encoder's table and the peer's are the same entry for entry, and the peer's
 *     decoder stream, fed back, is taken whole.
 */
#include "fuzz.h"

enum {
    MAX_FIELDS = 256,
    SPACE = 64 * 1024,
    MAX_CAPACITY = 65536,
    MAX_BLOCKED = 16,
    STATIC_ENTRIES = 99,
    ENCODED_MAX = 512 * 1024,
    PENDING_MAX = 2 * FUZZ_MAX,
};

/* The capacities the input chooses from: none, below one entry, one entry exactly, a few, RFC
 * 9204 Appendix B's, HTTP/3's usual, and larger. */
static const uint32_t CAPACITIES[8] = { 0, 31, 32, 64, 220, 4096, 16384, MAX_CAPACITY };

/* The blocked streams the input chooses from. */
static const uint32_t BLOCKED[4] = { 0, 1, 2, MAX_BLOCKED };

/* A decoder's or an encoder's memory, sized for the largest settings; aligned like malloc's. */
typedef struct coder_memory {
    _Alignas(64) uint8_t bytes[5 * MAX_CAPACITY + 64 * 1024];
} coder_memory;

/* The static table's entries (0-98) as a decoder writes them: a record pointing at them is the
 * library's constant text, not the caller's space. */
static httpasm_field statics[STATIC_ENTRIES];

/* is_static: whether [p, p + n) is exactly a static entry's name (names) or value. */
static int is_static(const uint8_t *p, uint32_t n, int names)
{
    for (int i = 0; i < STATIC_ENTRIES; i++) {
        const httpasm_field *s = &statics[i];
        if (names ? (p == s->name && n == s->name_length) : (p == s->value && n == s->value_length))
            return 1;
    }
    return 0;
}

/* mix: one more piece of a run's transcript into its FNV-1a hash. */
static uint64_t mix(uint64_t h, const void *p, size_t n)
{
    const uint8_t *b = p;
    for (size_t i = 0; i < n; i++)
        h = (h ^ b[i]) * 0x100000001b3u;
    return h;
}

/* mix_string: a record's string into the hash, by where it lives (the static table's text, or an
 * offset in space) and by its octets. */
static uint64_t mix_string(uint64_t h, const uint8_t *p, uint32_t n, const uint8_t *space)
{
    uint64_t where = is_static(p, n, 1) || is_static(p, n, 0) ? UINT64_MAX : (uint64_t)(p - space);
    if (n == 0)
        where = 0;                           /* an empty string's pointer means nothing */
    h = mix(h, &where, sizeof where);
    h = mix(h, &n, sizeof n);
    return n ? mix(h, p, n) : h;
}

/* letters_fold_equal: whether a[0..n) equals the lower-case b[0..n) with only ASCII letters
 * folded (hpack.c's rule and its reason). */
static int letters_fold_equal(const uint8_t *a, const uint8_t *b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        uint8_t c = a[i];
        if (c >= 'A' && c <= 'Z')
            c = (uint8_t)(c + 32);
        if (c != b[i])
            return 0;
    }
    return 1;
}

/* known_id: the known-field id a record of this name must carry, found apart from the library's
 * lookup: through its list of names (httpasm_field_name), letters folded only; 0 for none. */
static uint32_t known_id(const uint8_t *name, size_t n)
{
    for (uint32_t id = 1; id <= HTTPASM_FIELD_COUNT; id++) {
        size_t length = 0;
        const uint8_t *k = httpasm_field_name(id, &length);
        if (k != NULL && length == n && letters_fold_equal(name, k, n))
            return id;
    }
    return 0;
}

/* same_name: whether a name the encoder was given (a) and the one its peer decoded (b) are the
 * same: exactly, or for a known field (which the encoder names by the static table's entry,
 * spelled as the static table spells it) with a's letters folded. */
static int same_name(const httpasm_field *a, const httpasm_field *b)
{
    if (a->name_length != b->name_length)
        return 0;
    if (memcmp(a->name, b->name, a->name_length) == 0)
        return 1;
    return known_id(a->name, a->name_length) != 0 && letters_fold_equal(a->name, b->name, a->name_length);
}

/* read_int: an integer with an N-bit prefix at p[0..n) (RFC 9204 4.1.1), of up to 62 bits. Returns
 * the octets it takes, 0 when p ends inside it; *v the value. Aborts past 62 bits: a drain never
 * writes one. */
static size_t read_int(const uint8_t *p, size_t n, int prefix, uint64_t *v)
{
    uint64_t max = (1u << prefix) - 1;
    if (n == 0)
        return 0;
    *v = p[0] & max;
    if (*v < max)
        return 1;
    for (size_t i = 1, shift = 0; i < n; i++, shift += 7) {
        FUZZ_CHECK(shift <= 56, "a drained integer past 62 bits");
        *v += (uint64_t)(p[i] & 0x7F) << shift;
        if ((p[i] & 0x80) == 0)
            return i + 1;
    }
    return 0;
}

/* check_drained: a drain's octets are whole decoder instructions (RFC 9204 4.4): acknowledgments,
 * cancellations, and increments never of 0. */
static void check_drained(const uint8_t *p, size_t n)
{
    while (n > 0) {
        uint64_t v = 0;
        int prefix = (p[0] & 0x80) ? 7 : 6;
        size_t used = read_int(p, n, prefix, &v);
        FUZZ_CHECK(used != 0, "a drain ended inside an instruction");
        if ((p[0] & 0xC0) == 0)
            FUZZ_CHECK(v != 0, "an Insert Count Increment of 0");
        p += used;
        n -= used;
    }
}

/* new_decoder, new_encoder: a coder in memory; aborts if the library refuses it (the memory is
 * sized for every setting the input can choose, so it never should). */
static httpasm_qpack_decoder *new_decoder(coder_memory *m, uint32_t capacity, uint32_t blocked)
{
    size_t need = httpasm_qpack_decoder_size(capacity, blocked);
    FUZZ_CHECK(need != 0 && need <= sizeof m->bytes, "httpasm_qpack_decoder_size(%u, %u) = %zu", capacity, blocked, need);
    FUZZ_CHECK(httpasm_qpack_decoder_init(m->bytes, need, capacity, blocked) == 0, "httpasm_qpack_decoder_init(%u)", capacity);
    return (httpasm_qpack_decoder *)m->bytes;
}

static httpasm_qpack_encoder *new_encoder(coder_memory *m, uint32_t capacity, uint32_t flags)
{
    size_t need = httpasm_qpack_encoder_size(capacity, 64);
    FUZZ_CHECK(need != 0 && need <= sizeof m->bytes, "httpasm_qpack_encoder_size(%u) = %zu", capacity, need);
    FUZZ_CHECK(httpasm_qpack_encoder_init(m->bytes, need, capacity, 64, flags) == 0, "httpasm_qpack_encoder_init(%u)", capacity);
    return (httpasm_qpack_encoder *)m->bytes;
}

/* check_table: a decoder's table within its capacity and maximum, every live entry readable, the
 * sizes adding up. Returns the hash with the table mixed in. */
static uint64_t check_table(const httpasm_qpack_decoder *d, uint32_t maximum, uint64_t h)
{
    uint32_t capacity = 0;
    uint64_t inserted = 0, first = 0, sum = 0;
    uint32_t size = httpasm_qpack_decoder_table(d, &capacity, &inserted, &first);
    FUZZ_CHECK(size <= capacity && capacity <= maximum, "size %u, capacity %u, maximum %u", size, capacity, maximum);
    FUZZ_CHECK(first <= inserted, "first %llu past the Insert Count %llu", (unsigned long long)first, (unsigned long long)inserted);
    for (uint64_t i = first; i < inserted; i++) {
        httpasm_field e;
        FUZZ_CHECK(httpasm_qpack_decoder_entry(d, i, &e) == 0, "live entry %llu unreadable", (unsigned long long)i);
        FUZZ_CHECK(e.id == known_id(e.name, e.name_length), "entry %llu's id %u", (unsigned long long)i, e.id);
        sum += (uint64_t)e.name_length + e.value_length + 32;
    }
    FUZZ_CHECK(sum == size, "the entries add up to %llu, the size is %u", (unsigned long long)sum, size);
    httpasm_field none;
    FUZZ_CHECK(httpasm_qpack_decoder_entry(d, inserted, &none) == -HTTPASM_ERROR_QPACK_DECOMPRESSION, "an entry past the Insert Count");
    h = mix(h, &size, sizeof size);
    h = mix(h, &capacity, sizeof capacity);
    h = mix(h, &inserted, sizeof inserted);
    return mix(h, &first, sizeof first);
}

/* The round trip's state: the encoder, its peer decoder, and the peer's settings. */
typedef struct trip {
    httpasm_qpack_encoder *encoder;
    httpasm_qpack_decoder *peer;
    uint32_t capacity;
} trip;

/* round_trip: encodes fields[0..count) on a stream, gives the encoder stream and then the section
 * to the peer, the peer's decoder stream back to the encoder, and checks this file's header's
 * round-trip rules. */
static void round_trip(trip *rt, uint64_t stream, const httpasm_field *fields, uint32_t count)
{
    static uint8_t encoded[ENCODED_MAX], instructions[ENCODED_MAX], answers[4096], space[SPACE];
    static httpasm_field out[MAX_FIELDS];
    size_t bound = httpasm_qpack_encode_bound(fields, count);
    if (bound > ENCODED_MAX)
        return;
    /* What the encoder queued before (its settings' Set Dynamic Table Capacity) goes to the peer first. */
    size_t before = httpasm_qpack_encoder_drain(rt->encoder, instructions, sizeof instructions);
    FUZZ_CHECK(httpasm_qpack_decoder_feed(rt->peer, instructions, before) == (int64_t)before, "the peer refused the encoder stream");
    FUZZ_CHECK(httpasm_qpack_encode(rt->encoder, stream, fields, count, encoded, bound - 1) == 0, "encoded below the bound");
    FUZZ_CHECK(httpasm_qpack_encoder_drain(rt->encoder, instructions, sizeof instructions) == 0, "a refused encode queued insertions");
    int64_t length = httpasm_qpack_encode(rt->encoder, stream, fields, count, encoded, bound);
    FUZZ_CHECK(length >= 2 && (size_t)length <= bound, "encoded %lld octets, bound %zu", (long long)length, bound);
    size_t queued = httpasm_qpack_encoder_drain(rt->encoder, instructions, sizeof instructions);
    FUZZ_CHECK(httpasm_qpack_decoder_feed(rt->peer, instructions, queued) == (int64_t)queued, "the peer refused the encoder stream");

    httpasm_hpack_output o = { .fields = out, .space = space, .space_size = sizeof space, .max_fields = MAX_FIELDS };
    int64_t r = httpasm_qpack_decode(rt->peer, stream, encoded, (size_t)length, &o);
    FUZZ_CHECK(r == 0, "the peer refused the encoder's section: %lld", (long long)r);
    FUZZ_CHECK(o.count == count, "%u fields came back of %u", o.count, count);
    for (uint32_t i = 0; i < count; i++) {
        FUZZ_CHECK(same_name(&fields[i], &out[i]), "field %u's name changed", i);
        FUZZ_CHECK(fields[i].value_length == out[i].value_length && memcmp(fields[i].value, out[i].value, out[i].value_length) == 0,
                   "field %u's value changed", i);
        if (fields[i].flags & HTTPASM_FIELD_FLAG_NEVER_INDEXED)
            FUZZ_CHECK(out[i].flags & HTTPASM_FIELD_FLAG_NEVER_INDEXED, "field %u lost never-indexed", i);
    }

    size_t told = httpasm_qpack_decoder_drain(rt->peer, answers, sizeof answers);
    FUZZ_CHECK(httpasm_qpack_encoder_feed(rt->encoder, answers, told) == (int64_t)told, "the encoder refused its peer's decoder stream");

    /* The two tables, entry for entry. */
    uint64_t einserted = 0, efirst = 0, dinserted = 0, dfirst = 0;
    uint32_t esize = httpasm_qpack_encoder_table(rt->encoder, NULL, &einserted, &efirst, NULL);
    uint32_t dsize = httpasm_qpack_decoder_table(rt->peer, NULL, &dinserted, &dfirst);
    FUZZ_CHECK(esize == dsize && einserted == dinserted && efirst == dfirst, "the encoder's table and its peer's differ");
    for (uint64_t i = efirst; i < einserted; i++) {
        httpasm_field a, b;
        FUZZ_CHECK(httpasm_qpack_encoder_entry(rt->encoder, i, &a) == 0 && httpasm_qpack_decoder_entry(rt->peer, i, &b) == 0, "entry %llu", (unsigned long long)i);
        FUZZ_CHECK(a.name_length == b.name_length && memcmp(a.name, b.name, a.name_length) == 0 && a.value_length == b.value_length
                       && memcmp(a.value, b.value, a.value_length) == 0,
                   "entry %llu differs", (unsigned long long)i);
    }
}

/* run: one pass over the input at the current tier. Returns the hash of everything a caller could
 * see, for the tiers to compare. */
static uint64_t run(const uint8_t *data, size_t size)
{
    static coder_memory decoder_memory, encoder_memory, peer_memory;
    static uint8_t space[SPACE], pending[PENDING_MAX], drained[FUZZ_MAX];
    static httpasm_field fields[MAX_FIELDS];
    static const size_t ROOM_SPACE[4] = { SPACE, SPACE, 64, 0 };
    static const uint32_t ROOM_FIELDS[4] = { MAX_FIELDS, 2, MAX_FIELDS, 0 };
    uint8_t config = data[0];
    uint32_t capacity = CAPACITIES[config & 7], blocked = BLOCKED[(config >> 3) & 3];
    size_t room = (config >> 5) & 3;
    httpasm_qpack_decoder *decoder = new_decoder(&decoder_memory, capacity, blocked);
    trip rt = { new_encoder(&encoder_memory, MAX_CAPACITY, HTTPASM_QPACK_DYNAMIC | ((config & 0x80) ? HTTPASM_QPACK_HUFFMAN : 0)),
                new_decoder(&peer_memory, capacity, blocked), capacity };
    FUZZ_CHECK(httpasm_qpack_encoder_settings(rt.encoder, capacity, blocked) == 0, "the encoder's settings");
    uint64_t trip_stream = 0;
    size_t held = 0;                         /* encoder-stream octets not taken yet, in pending */
    int broken = 0;                          /* the decoder answered a connection error */

    uint64_t h = 0xcbf29ce484222325u;
    size_t pos = 1;
    while (pos + 3 <= size && !broken) {
        uint8_t control = data[pos];
        size_t length = (size_t)data[pos + 1] | (size_t)data[pos + 2] << 8;
        pos += 3;
        uint64_t stream = (uint64_t)((control >> 2) & 15) * 4;
        if ((control & 3) == 3) {
            /* A drain: the length is its room, and no octets follow. */
            size_t n = httpasm_qpack_decoder_drain(decoder, drained, length);
            FUZZ_CHECK(n <= length, "drained %zu into %zu", n, length);
            FUZZ_CHECK(length >= HTTPASM_QPACK_DRAIN_MIN || n == 0, "drained %zu into %zu, below the minimum", n, length);
            check_drained(drained, n);
            h = mix(h, &n, sizeof n);
            h = mix(h, drained, n);
            continue;
        }
        if (length > size - pos)
            length = size - pos;
        const uint8_t *chunk = data + pos;
        pos += length;

        switch (control & 3) {
        case 0: {
            /* The encoder stream: what was held, then this chunk, against an inaccessible page. */
            memcpy(pending + held, chunk, length);
            held += length;
            const uint8_t *in = fuzz_place(pending, held);
            int64_t taken = httpasm_qpack_decoder_feed(decoder, in, held);
            h = mix(h, &taken, sizeof taken);
            if (taken < 0) {
                FUZZ_CHECK(taken == -HTTPASM_ERROR_QPACK_ENCODER_STREAM, "feed %lld", (long long)taken);
                FUZZ_CHECK(httpasm_qpack_decoder_feed(decoder, in, 0) == -HTTPASM_ERROR_QPACK_ENCODER_STREAM, "a broken decoder took more");
                broken = 1;
                break;
            }
            FUZZ_CHECK((size_t)taken <= held, "took %lld of %zu", (long long)taken, held);
            memmove(pending, pending + taken, held - (size_t)taken);
            held -= (size_t)taken;
            /* What is left is an instruction not yet whole: given again alone, nothing is taken. */
            if (held > 0) {
                const uint8_t *rest = fuzz_place(pending, held);
                FUZZ_CHECK(httpasm_qpack_decoder_feed(decoder, rest, held) == 0, "a partial instruction was taken");
            }
            h = check_table(decoder, capacity, h);
            break;
        }
        case 1: {
            const uint8_t *section = fuzz_place(chunk, length);
            httpasm_hpack_output o = { .fields = fields, .space = space, .space_size = ROOM_SPACE[room], .max_fields = ROOM_FIELDS[room] };
            int64_t r = httpasm_qpack_decode(decoder, stream, section, length, &o);
            if (r == -HTTPASM_ERROR_QPACK_LIMIT) {
                /* The queue full: nothing was done. Drained, the same section answers otherwise. */
                size_t n = httpasm_qpack_decoder_drain(decoder, drained, sizeof drained);
                check_drained(drained, n);
                r = httpasm_qpack_decode(decoder, stream, section, length, &o);
                FUZZ_CHECK(r != -HTTPASM_ERROR_QPACK_LIMIT, "LIMIT after a drain");
            }
            h = mix(h, &r, sizeof r);
            if (r < 0) {
                FUZZ_CHECK(r == -HTTPASM_ERROR_QPACK_DECOMPRESSION || r == -HTTPASM_ERROR_QPACK_TOO_LARGE, "result %lld", (long long)r);
                if (r == -HTTPASM_ERROR_QPACK_DECOMPRESSION) {
                    FUZZ_CHECK(httpasm_qpack_decode(decoder, stream, section, length, &o) == -HTTPASM_ERROR_QPACK_DECOMPRESSION,
                               "a broken decoder decoded");
                    broken = 1;
                }
                break;
            }
            FUZZ_CHECK(r == 0 || r == 1 || r == HTTPASM_QPACK_BLOCKED, "result %lld", (long long)r);
            if (r == HTTPASM_QPACK_BLOCKED)
                break;
            FUZZ_CHECK(o.count <= o.max_fields, "%u records for room for %u", o.count, o.max_fields);
            FUZZ_CHECK(o.space_used <= o.space_size, "space_used %zu of %zu", o.space_used, o.space_size);
            uint64_t listed = 0;
            for (uint32_t i = 0; i < o.count; i++) {
                const httpasm_field *f = &fields[i];
                FUZZ_CHECK(f->name_length == 0 || is_static(f->name, f->name_length, 1) || fuzz_within(f->name, f->name_length, space, o.space_used),
                           "field %u's name is neither static text nor in space", i);
                FUZZ_CHECK(f->value_length == 0 || is_static(f->value, f->value_length, 0) || fuzz_within(f->value, f->value_length, space, o.space_used),
                           "field %u's value is neither static text nor in space", i);
                FUZZ_CHECK((f->flags & ~HTTPASM_FIELD_FLAG_NEVER_INDEXED) == 0, "field %u's flags 0x%x", i, f->flags);
                FUZZ_CHECK(f->id == known_id(f->name, f->name_length), "field %u's id %u, its name's %u", i, f->id, known_id(f->name, f->name_length));
                listed += (uint64_t)f->name_length + f->value_length + 32;
                h = mix_string(h, f->name, f->name_length, space);
                h = mix_string(h, f->value, f->value_length, space);
                h = mix(h, &f->flags, sizeof f->flags);
            }
            if (r == 0)
                FUZZ_CHECK(o.list_size == listed, "list_size %llu, the records add up to %llu", (unsigned long long)o.list_size, (unsigned long long)listed);
            else
                FUZZ_CHECK(o.list_size >= listed, "list_size %llu below the records' %llu", (unsigned long long)o.list_size, (unsigned long long)listed);
            h = mix(h, &o.count, sizeof o.count);
            h = mix(h, &o.list_size, sizeof o.list_size);
            if (r == 0)
                round_trip(&rt, trip_stream++ * 4, fields, o.count);
            break;
        }
        default: {
            /* A cancellation (the chunk's octets unused). */
            int c = httpasm_qpack_decoder_cancel(decoder, stream);
            if (c == -HTTPASM_ERROR_QPACK_LIMIT) {
                size_t n = httpasm_qpack_decoder_drain(decoder, drained, sizeof drained);
                check_drained(drained, n);
                c = httpasm_qpack_decoder_cancel(decoder, stream);
            }
            FUZZ_CHECK(c == 0, "cancel %d", c);
            break;
        }
        }
    }
    return h;
}

/* LLVMFuzzerTestOneInput: libFuzzer's entry, once per input. Always returns 0. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1 || size > FUZZ_MAX)
        return 0;
    if (statics[0].name == NULL) {
        /* The static table's text as a decoder points at it: a section of its 99 entries, indexed. */
        static coder_memory m;
        static uint8_t section[2 + 2 * STATIC_ENTRIES], space[64];
        size_t n = 2;
        section[0] = section[1] = 0;
        for (int i = 0; i < STATIC_ENTRIES; i++) {
            if (i < 63) {
                section[n++] = (uint8_t)(0xC0 | i);
            } else {
                section[n++] = 0xFF;
                section[n++] = (uint8_t)(i - 63);
            }
        }
        httpasm_hpack_output o = { .fields = statics, .space = space, .space_size = sizeof space, .max_fields = STATIC_ENTRIES };
        FUZZ_CHECK(httpasm_qpack_decode(new_decoder(&m, 0, 0), 0, section, n, &o) == 0 && o.count == STATIC_ENTRIES, "the static table");
    }
    uint64_t first = 0;
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        uint64_t h = run(data, size);
        if (t == 0)
            first = h;
        else
            FUZZ_CHECK(h == first, "tier %zu's run differs from v1's", t + 1);
    }
    return 0;
}
