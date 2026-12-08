/*
 * qpack_nghttp3.c - differential fuzzing of HttpAsm's QPACK (M4 step 7a) against nghttp3's, the
 * HTTP/3 library curl and ngtcp2's applications run: each side's encoder against the other side's
 * decoder, on the same field lists. Two QPACK implementations that disagree on a section disagree
 * on a request, and an encoder the other side's decoder refuses closes the connection.
 *
 * nghttp3 1.19.0 is compiled in from its pinned release tarball (tests/tools.sh): only its QPACK
 * sources and what they need, never part of HttpAsm. A raw byte-for-byte comparison of the two
 * decoders on arbitrary input is not made, by design: RFC 9204 2.2.1 lets a decoder refuse a
 * Required Insert Count larger than a section needs (HttpAsm does; nghttp3 does not), so they
 * would differ on such inputs (tests/fuzz/qpack fuzzes HttpAsm's decoder on any input).
 *
 * The input: a configuration octet, then field lists, each a count octet (its low 5 bits) and
 * that many fields: a name length octet (at most NAME_MAX of it taken: nghttp3's limit, see
 * there), the name, a value length octet, the value, and a flags octet (bit 0: never indexed).
 * Everything is cut to what remains.
 *   configuration bits 0-2: the decoders' SETTINGS_QPACK_MAX_TABLE_CAPACITY, one of CAPACITIES;
 *                 bits 3-4: their SETTINGS_QPACK_BLOCKED_STREAMS, one of BLOCKED;
 *                 bit 5:    HttpAsm's encoder Huffman-codes strings;
 *                 bit 6:    HttpAsm's encoder inserts the fields that rarely repeat too;
 *                 bit 7:    each list's encoder stream reaches the decoders after its section
 *                           (which then blocks, or decodes from entries already there).
 *
 * For every list, in order, it requires:
 *   - nghttp3's encoder's section and encoder stream, given to HttpAsm's decoder and to an nghttp3
 *     decoder alike: both decode the section to the list's fields, octet for octet, never-indexed
 *     marks kept; HttpAsm's decoder stream, given to nghttp3's encoder, is taken whole;
 *   - HttpAsm's encoder's section and encoder stream, given to a second nghttp3 decoder: it
 *     decodes the list's fields (a known name may come back as the static table spells it: the
 *     encoder matches names through the static table without regard to the letters' case),
 *     never-indexed marks kept; that decoder's stream, given to HttpAsm's encoder, is taken whole.
 * HttpAsm runs at the best tier the CPU has; tests/fuzz/qpack proves every tier equal to it.
 */
#include "fuzz.h"

#include <nghttp3/nghttp3.h>

enum { MAX_FIELDS = 31, SPACE = 64 * 1024, MAX_CAPACITY = 65536, MAX_BLOCKED = 16, ENCODED_MAX = 256 * 1024 };

/* NAME_MAX: the longest name a list holds - nghttp3's local limit, not RFC 9204's. nghttp3's
 * decoder refuses (NGHTTP3_ERR_QPACK_HEADER_TOO_LARGE) a name whose encoded length L, or for a
 * Huffman-coded one its estimate of the decoded length L * 8 / 5, passes NGHTTP3_QPACK_MAX_NAMELEN
 * (256); its own encoder Huffman-codes any name the code shortens, so a name of 255 octets could
 * leave it 161 to 254 octets long, and nghttp3's decoder refused nghttp3's own encoder's section
 * (this fuzzer's first finding, 2026-12-08, an 886-octet input; HttpAsm's decoder had decoded the
 * section). A name of at most 160 octets stays at 160 however either encoder writes it: 160 * 8 / 5
 * is 256, which nghttp3 takes. Longer length octets are cut to it. */
enum { NAME_MAX = 160 };

/* The capacities and blocked streams the input chooses from (as tests/fuzz/qpack's). */
static const uint32_t CAPACITIES[8] = { 0, 31, 32, 64, 220, 4096, 16384, MAX_CAPACITY };
static const uint32_t BLOCKED[4] = { 0, 1, 2, MAX_BLOCKED };

/* A decoder's or an encoder's memory, sized for the largest settings. */
typedef struct coder_memory {
    _Alignas(64) uint8_t bytes[5 * MAX_CAPACITY + 64 * 1024];
} coder_memory;

/* letters_fold_equal, known_id: tests/fuzz/qpack.c's (a known name's letters folded only). */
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

/* A decoded field, kept for comparing: its octets copied out of either library's buffers. */
typedef struct decoded {
    uint32_t count;
    struct {
        uint8_t name[256], value[256];
        uint32_t name_length, value_length;
        int never;
    } field[MAX_FIELDS];
} decoded;

/* check_list: a decoder's fields against the list (the name exactly, or with fold set a known
 * name's letters folded; the value exactly; never-indexed kept). */
static void check_list(const char *who, const decoded *got, const nghttp3_nv *list, uint32_t count, int fold)
{
    FUZZ_CHECK(got->count == count, "%s decoded %u fields of %u", who, got->count, count);
    for (uint32_t i = 0; i < count; i++) {
        int same = got->field[i].name_length == list[i].namelen && memcmp(got->field[i].name, list[i].name, list[i].namelen) == 0;
        if (!same && fold)
            same = got->field[i].name_length == list[i].namelen && known_id(list[i].name, list[i].namelen) != 0
                   && letters_fold_equal(list[i].name, got->field[i].name, list[i].namelen);
        FUZZ_CHECK(same, "%s: field %u's name changed", who, i);
        FUZZ_CHECK(got->field[i].value_length == list[i].valuelen && memcmp(got->field[i].value, list[i].value, list[i].valuelen) == 0,
                   "%s: field %u's value changed", who, i);
        if (list[i].flags & NGHTTP3_NV_FLAG_NEVER_INDEX)
            FUZZ_CHECK(got->field[i].never, "%s: field %u lost never-indexed", who, i);
    }
}

/* ng_decode: a section given to an nghttp3 decoder, field by field (blocked: 0 returned, the
 * stream context kept for ng_resume). Returns 1 when the section was decoded whole. Aborts on any
 * error: a conformant encoder's section must decode. */
static int ng_decode(nghttp3_qpack_decoder *d, nghttp3_qpack_stream_context *sctx, const uint8_t **in, size_t *left, decoded *out)
{
    while (1) {
        nghttp3_qpack_nv nv;
        uint8_t flags = 0;
        nghttp3_ssize n = nghttp3_qpack_decoder_read_request(d, sctx, &nv, &flags, *in, *left, 1);
        FUZZ_CHECK(n >= 0, "nghttp3's decoder refused a section: %s", nghttp3_strerror((int)n));
        *in += n;
        *left -= (size_t)n;
        if (flags & NGHTTP3_QPACK_DECODE_FLAG_EMIT) {
            nghttp3_vec name = nghttp3_rcbuf_get_buf(nv.name), value = nghttp3_rcbuf_get_buf(nv.value);
            FUZZ_CHECK(out->count < MAX_FIELDS && name.len <= 255 && value.len <= 255, "nghttp3 emitted more than the list");
            memcpy(out->field[out->count].name, name.base, name.len);
            memcpy(out->field[out->count].value, value.base, value.len);
            out->field[out->count].name_length = (uint32_t)name.len;
            out->field[out->count].value_length = (uint32_t)value.len;
            out->field[out->count].never = (nv.flags & NGHTTP3_NV_FLAG_NEVER_INDEX) != 0;
            out->count++;
            nghttp3_rcbuf_decref(nv.name);
            nghttp3_rcbuf_decref(nv.value);
        }
        if (flags & NGHTTP3_QPACK_DECODE_FLAG_FINAL)
            return 1;
        if (flags & NGHTTP3_QPACK_DECODE_FLAG_BLOCKED)
            return 0;
        FUZZ_CHECK(n > 0 || *left > 0, "nghttp3's decoder stopped with nothing left and no end");
    }
}

/* ours_decode: a section given to HttpAsm's decoder. Returns 1 when decoded, 0 when blocked;
 * aborts on anything else (the encoder is conformant). */
static int ours_decode(httpasm_qpack_decoder *d, uint64_t stream, const uint8_t *section, size_t length, decoded *out)
{
    static httpasm_field fields[MAX_FIELDS + 1];
    static uint8_t space[SPACE];
    httpasm_hpack_output o = { .fields = fields, .space = space, .space_size = sizeof space, .max_fields = MAX_FIELDS + 1 };
    int64_t r = httpasm_qpack_decode(d, stream, fuzz_place(section, length), length, &o);
    if (r == HTTPASM_QPACK_BLOCKED)
        return 0;
    FUZZ_CHECK(r == 0, "HttpAsm's decoder refused nghttp3's section: %lld", (long long)r);
    out->count = o.count;
    for (uint32_t i = 0; i < o.count && i < MAX_FIELDS; i++) {
        FUZZ_CHECK(fields[i].name_length <= 255 && fields[i].value_length <= 255, "field %u longer than the list's", i);
        memcpy(out->field[i].name, fields[i].name, fields[i].name_length);
        memcpy(out->field[i].value, fields[i].value, fields[i].value_length);
        out->field[i].name_length = fields[i].name_length;
        out->field[i].value_length = fields[i].value_length;
        out->field[i].never = (fields[i].flags & HTTPASM_FIELD_FLAG_NEVER_INDEXED) != 0;
    }
    return 1;
}

/* drain_ours: HttpAsm's decoder stream, given to nghttp3's encoder: taken whole. */
static void drain_ours(httpasm_qpack_decoder *d, nghttp3_qpack_encoder *e)
{
    static uint8_t buffer[64 * 1024];
    size_t n = httpasm_qpack_decoder_drain(d, buffer, sizeof buffer);
    nghttp3_ssize taken = nghttp3_qpack_encoder_read_decoder(e, buffer, n);
    FUZZ_CHECK(taken == (nghttp3_ssize)n, "nghttp3's encoder refused HttpAsm's decoder stream: %s", taken < 0 ? nghttp3_strerror((int)taken) : "short");
}

/* drain_ng: an nghttp3 decoder's stream, given to HttpAsm's encoder (when there is one): taken whole. */
static void drain_ng(nghttp3_qpack_decoder *d, httpasm_qpack_encoder *e)
{
    static uint8_t buffer[64 * 1024];
    size_t need = nghttp3_qpack_decoder_get_decoder_streamlen2(d);
    FUZZ_CHECK(need <= sizeof buffer, "nghttp3's decoder stream of %zu octets", need);
    nghttp3_buf b;
    b.begin = b.pos = b.last = buffer;
    b.end = buffer + sizeof buffer;
    nghttp3_qpack_decoder_write_decoder(d, &b);
    size_t n = (size_t)(b.last - b.pos);
    if (e != NULL)
        FUZZ_CHECK(httpasm_qpack_encoder_feed(e, buffer, n) == (int64_t)n, "HttpAsm's encoder refused nghttp3's decoder stream");
}

/* LLVMFuzzerTestOneInput: libFuzzer's entry, once per input. Always returns 0. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static coder_memory decoder_memory, encoder_memory;
    static uint8_t encoded[ENCODED_MAX], stream[ENCODED_MAX], section[ENCODED_MAX];
    if (size < 1 || size > FUZZ_MAX)
        return 0;
    uint8_t config = data[0];
    uint32_t capacity = CAPACITIES[config & 7], blocked = BLOCKED[(config >> 3) & 3];
    int late = (config & 0x80) != 0;
    const nghttp3_mem *mem = nghttp3_mem_default();

    /* nghttp3 encodes, both decode: HttpAsm's decoder and nghttp3's own. Its encoder's hard
     * maximum is the decoders' SETTINGS_QPACK_MAX_TABLE_CAPACITY, not a larger bound of its own:
     * nghttp3 1.19.0 takes MaxEntries for a section's Required Insert Count from that hard maximum
     * (nghttp3_qpack_encoder_write_field_section_prefix), where RFC 9204 4.5.1.1 takes it from the
     * maximum "as specified by the decoder". With 65,536 there against a decoder's 220 it wrapped
     * the count at 4,096 instead of 12 and wrote an Encoded Required Insert Count of 13 past
     * FullRange 12, which HttpAsm's decoder and nghttp3's own both refused (QPACK_DECOMPRESSION_FAILED,
     * the RFC's MUST): this fuzzer's second finding, 2026-12-08, an 835-octet input. */
    nghttp3_qpack_encoder *their_encoder;
    nghttp3_qpack_decoder *their_decoder, *their_peer;
    FUZZ_CHECK(nghttp3_qpack_encoder_new(&their_encoder, capacity, mem) == 0, "nghttp3_qpack_encoder_new");
    nghttp3_qpack_encoder_set_max_dtable_capacity(their_encoder, capacity);
    nghttp3_qpack_encoder_set_max_blocked_streams(their_encoder, blocked);
    FUZZ_CHECK(nghttp3_qpack_decoder_new(&their_decoder, capacity, blocked, mem) == 0, "nghttp3_qpack_decoder_new");
    size_t need = httpasm_qpack_decoder_size(capacity, blocked);
    FUZZ_CHECK(need <= sizeof decoder_memory.bytes && httpasm_qpack_decoder_init(decoder_memory.bytes, need, capacity, blocked) == 0, "decoder");
    httpasm_qpack_decoder *ours = (httpasm_qpack_decoder *)decoder_memory.bytes;

    /* HttpAsm encodes, a second nghttp3 decoder decodes. */
    uint32_t flags = HTTPASM_QPACK_DYNAMIC | ((config & 0x20) ? HTTPASM_QPACK_HUFFMAN : 0) | ((config & 0x40) ? HTTPASM_QPACK_INDEX_ALL : 0);
    need = httpasm_qpack_encoder_size(MAX_CAPACITY, 64);
    FUZZ_CHECK(need <= sizeof encoder_memory.bytes && httpasm_qpack_encoder_init(encoder_memory.bytes, need, MAX_CAPACITY, 64, flags) == 0, "encoder");
    httpasm_qpack_encoder *our_encoder = (httpasm_qpack_encoder *)encoder_memory.bytes;
    FUZZ_CHECK(httpasm_qpack_encoder_settings(our_encoder, capacity, blocked) == 0, "settings");
    FUZZ_CHECK(nghttp3_qpack_decoder_new(&their_peer, capacity, blocked, mem) == 0, "nghttp3_qpack_decoder_new");

    size_t pos = 1;
    int64_t id = 0;
    while (pos < size) {
        nghttp3_nv list[MAX_FIELDS];
        uint32_t count = data[pos++] & 31, n = 0;
        while (n < count && pos < size) {
            size_t nl = data[pos++];
            if (nl > NAME_MAX)
                nl = NAME_MAX;              /* nghttp3's limit (NAME_MAX) */
            if (nl > size - pos)
                nl = size - pos;
            list[n].name = data + pos;
            list[n].namelen = nl;
            pos += nl;
            size_t vl = pos < size ? data[pos++] : 0;
            if (vl > size - pos)
                vl = size - pos;
            list[n].value = data + pos;
            list[n].valuelen = vl;
            pos += vl;
            list[n].flags = (pos < size && (data[pos++] & 1)) ? NGHTTP3_NV_FLAG_NEVER_INDEX : NGHTTP3_NV_FLAG_NONE;
            n++;
        }

        /* nghttp3's encoder: its encoder stream (whole instructions) to both decoders, then the section. */
        nghttp3_buf pbuf, rbuf, ebuf;
        nghttp3_buf_init(&pbuf);
        nghttp3_buf_init(&rbuf);
        nghttp3_buf_init(&ebuf);
        FUZZ_CHECK(nghttp3_qpack_encoder_encode(their_encoder, &pbuf, &rbuf, &ebuf, id, list, n) == 0, "nghttp3_qpack_encoder_encode");
        size_t plen = nghttp3_buf_len(&pbuf), rlen = nghttp3_buf_len(&rbuf), elen = nghttp3_buf_len(&ebuf);
        FUZZ_CHECK(plen + rlen <= sizeof section && elen <= sizeof stream, "nghttp3's output too large");
        memcpy(section, pbuf.pos, plen);
        memcpy(section + plen, rbuf.pos, rlen);
        memcpy(stream, ebuf.pos, elen);
        nghttp3_buf_free(&pbuf, mem);
        nghttp3_buf_free(&rbuf, mem);
        nghttp3_buf_free(&ebuf, mem);

        decoded mine = { 0 }, theirs = { 0 };
        nghttp3_qpack_stream_context *sctx;
        FUZZ_CHECK(nghttp3_qpack_stream_context_new(&sctx, id, mem) == 0, "stream context");
        const uint8_t *in = section;
        size_t left = plen + rlen;
        int ours_done = 0, theirs_done = 0;
        if (late) {
            /* The section first: it blocks, or decodes from entries already there. */
            ours_done = ours_decode(ours, (uint64_t)id, section, plen + rlen, &mine);
            theirs_done = ng_decode(their_decoder, sctx, &in, &left, &theirs);
        }
        FUZZ_CHECK(httpasm_qpack_decoder_feed(ours, fuzz_place(stream, elen), elen) == (int64_t)elen, "HttpAsm's decoder refused nghttp3's encoder stream");
        FUZZ_CHECK(nghttp3_qpack_decoder_read_encoder(their_decoder, stream, elen) == (nghttp3_ssize)elen, "nghttp3's decoder refused its encoder's stream");
        if (!ours_done)
            FUZZ_CHECK(ours_decode(ours, (uint64_t)id, section, plen + rlen, &mine) == 1, "HttpAsm's decoder still blocked");
        if (!theirs_done)
            FUZZ_CHECK(ng_decode(their_decoder, sctx, &in, &left, &theirs) == 1, "nghttp3's decoder still blocked");
        nghttp3_qpack_stream_context_del(sctx);
        check_list("HttpAsm's decoder", &mine, list, n, 0);
        check_list("nghttp3's decoder", &theirs, list, n, 0);
        drain_ours(ours, their_encoder);
        drain_ng(their_decoder, NULL);

        /* HttpAsm's encoder, to the second nghttp3 decoder. */
        nghttp3_qpack_stream_context *peer_sctx;
        FUZZ_CHECK(nghttp3_qpack_stream_context_new(&peer_sctx, id, mem) == 0, "stream context");
        static httpasm_field fields[MAX_FIELDS];
        for (uint32_t i = 0; i < n; i++)
            fields[i] = (httpasm_field){ .name = list[i].name, .value = list[i].value, .name_length = (uint32_t)list[i].namelen,
                                         .value_length = (uint32_t)list[i].valuelen,
                                         .flags = (list[i].flags & NGHTTP3_NV_FLAG_NEVER_INDEX) ? HTTPASM_FIELD_FLAG_NEVER_INDEXED : 0 };
        int64_t length = httpasm_qpack_encode(our_encoder, (uint64_t)id, fields, n, encoded, sizeof encoded);
        FUZZ_CHECK(length >= 2, "httpasm_qpack_encode: %lld", (long long)length);
        size_t queued = httpasm_qpack_encoder_drain(our_encoder, stream, sizeof stream);
        decoded back = { 0 };
        in = encoded;
        left = (size_t)length;
        int back_done = late ? ng_decode(their_peer, peer_sctx, &in, &left, &back) : 0;
        FUZZ_CHECK(nghttp3_qpack_decoder_read_encoder(their_peer, stream, queued) == (nghttp3_ssize)queued, "nghttp3's decoder refused HttpAsm's encoder stream");
        if (!back_done)
            FUZZ_CHECK(ng_decode(their_peer, peer_sctx, &in, &left, &back) == 1, "nghttp3's decoder still blocked on HttpAsm's section");
        nghttp3_qpack_stream_context_del(peer_sctx);
        check_list("nghttp3's decoder of HttpAsm's encoding", &back, list, n, 1);
        drain_ng(their_peer, our_encoder);
        id += 4;
    }

    nghttp3_qpack_encoder_del(their_encoder);
    nghttp3_qpack_decoder_del(their_decoder);
    nghttp3_qpack_decoder_del(their_peer);
    return 0;
}
