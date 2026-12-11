/*
 * h3_frame.c - fuzzes HTTP/3's stream reader and frame writers (RFC 9114 6.2, 7; M4 step 7b; src/HttpAsm.Core/h3/
 * h3_frame.asm): httpasm_h3_read given a stream of the input's choosing, whole and cut into pieces, held to a reference
 * written here from the RFC's text; and httpasm_h3_write_* held to the same reference and read back. Every octet of a
 * peer's streams reaches this reader before anything else of HTTP/3 does.
 *
 * The input: a configuration octet, then the stream's octets.
 *   configuration bits 0-1: the stream - 0 a request stream from a client (this side the server), 1 a request stream
 *                           from a server, 2 a unidirectional stream from a client, 3 one from a server;
 *                 bits 2-7: the seed of the cut patterns.
 *
 * For every input, at every CPU tier (fuzz.h), it requires:
 *   - the reference's verdict: the events (a run of PAYLOAD events merged into one), the connection error (or none)
 *     and what httpasm_h3_reader_end says after the last octet, exactly as ref_read derives them from RFC 9114 - its
 *     placement of each frame type by stream and side (7.2, Table 1), SETTINGS first on a control stream and once,
 *     HTTP/2's reserved frame types and settings refused, a one-value frame exactly its varint (one whose Length passes
 *     8 refused at its header, M4 step 12b), a server's GOAWAY a
 *     client-initiated bidirectional stream, a push stream only from a server, a QPACK stream's octets handed over, an
 *     unknown stream type dropped, and each stream's end;
 *   - every call keeps the API's promises: it takes no more than it is given; NONE only once every octet was taken; a
 *     PAYLOAD's octets start at the cursor and are what it took, never none; an event's unnamed fields are 0; an
 *     error reports nothing else, and every later call (and the end) reports it again;
 *   - the stream fed in pieces - three patterns from the seed, pieces of 0 to 16 octets, each piece against an
 *     inaccessible page and overwritten by the next (as a QUIC STREAM frame's octets are gone after the call) - gives
 *     the whole feed's events, error and end;
 *   - the same at every tier;
 *   - the writers: every frame the reference read whole is written again (httpasm_h3_write_head, _value, _promise,
 *     _settings with the settings this side knows), each writer's output the reference's shortest encoding to the
 *     octet, a cap one octet short refused, and the stream so written read back to the same events (SETTINGS' length
 *     aside: the settings this side ignores are not written again).
 */
#include "fuzz.h"

enum {
    MAX_EVENTS = 4096,
    PIECE_MAX = 16,
};

/* One event, as the harness compares them: a PAYLOAD as its offset in the stream and its size. */
typedef struct {
    uint32_t event;
    uint64_t type, value, id;
    size_t at, size;
} ev_t;

/* What a feed or the reference gave. */
typedef struct {
    ev_t ev[MAX_EVENTS];
    size_t count;
    int error;   /* the connection error's code, positive; 0 none */
    int end;     /* httpasm_h3_reader_end's answer after the stream */
    int full;    /* more events than MAX_EVENTS: the comparison is skipped (none of the checks then) */
} outcome_t;

/* add: appends an event, merging a PAYLOAD into the one before it when that is a PAYLOAD of the same type right
 * before it in the stream (the reader may cut a payload anywhere; the comparison may not care where). */
static void add(outcome_t *o, uint32_t event, uint64_t type, uint64_t value, uint64_t id, size_t at, size_t size)
{
    if (event == HTTPASM_H3_EVENT_PAYLOAD && o->count > 0) {
        ev_t *last = &o->ev[o->count - 1];
        if (last->event == HTTPASM_H3_EVENT_PAYLOAD && last->type == type && last->at + last->size == at) {
            last->size += size;
            return;
        }
    }
    if (o->count == MAX_EVENTS) {
        o->full = 1;
        return;
    }
    o->ev[o->count++] = (ev_t){ event, type, value, id, at, size };
}

/* ---------------------------------------------------------------------------------------------------------------
 * The reference: RFC 9114's rules, read from its text and written apart from the library, over the whole stream at
 * once (no pieces, no state across calls).
 * --------------------------------------------------------------------------------------------------------------- */

/* ref_len: a varint's length from its first octet (RFC 9000 16). */
static size_t ref_len(uint8_t first) { return (size_t)1 << (first >> 6); }

/* ref_value: the varint at p (its octets all there). */
static uint64_t ref_value(const uint8_t *p)
{
    size_t n = ref_len(p[0]);
    uint64_t v = p[0] & 0x3F;
    for (size_t i = 1; i < n; i++)
        v = v << 8 | p[i];
    return v;
}

/* ref_run: whether k varints (1 or 2) lie whole in s[at..limit); their values into v[]. */
static int ref_run(const uint8_t *s, size_t at, size_t limit, int k, uint64_t *v)
{
    for (int i = 0; i < k; i++) {
        if (at >= limit || ref_len(s[at]) > limit - at)
            return 0;
        v[i] = ref_value(s + at);
        at += ref_len(s[at]);
    }
    return 1;
}

/* ref_run_size: the octets of k whole varints at s[at] (ref_run said they are whole). */
static size_t ref_run_size(const uint8_t *s, size_t at, int k)
{
    size_t n = 0;
    for (int i = 0; i < k; i++)
        n += ref_len(s[at + n]);
    return n;
}

enum { A_SKIP, A_PASS, A_VALUE, A_PROMISE, A_UNEXPECTED };

/* ref_place: what RFC 9114 7.2 says of a frame of the type on this stream from this side - Table 1, each frame's own
 * section and 7.2.8's reserved types - stream 0 a request stream, 1 the control stream (after its SETTINGS), 2 a push
 * stream. */
static int ref_place(int stream, int from_server, uint64_t type)
{
    switch (type) {
    case 0x00: case 0x01:                       /* DATA, HEADERS: a request's or a push's (7.2.1, 7.2.2) */
        return stream == 1 ? A_UNEXPECTED : A_PASS;
    case 0x03: case 0x07:                       /* CANCEL_PUSH, GOAWAY: the control stream's (7.2.3, 7.2.6) */
        return stream == 1 ? A_VALUE : A_UNEXPECTED;
    case 0x04:                                  /* SETTINGS: the control stream's first frame alone (7.2.4) */
        return A_UNEXPECTED;
    case 0x05:                                  /* PUSH_PROMISE: a server's, on a request stream (7.2.5) */
        return stream == 0 && from_server ? A_PROMISE : A_UNEXPECTED;
    case 0x0d:                                  /* MAX_PUSH_ID: a client's, on the control stream (7.2.7) */
        return stream == 1 && !from_server ? A_VALUE : A_UNEXPECTED;
    case 0x02: case 0x06: case 0x08: case 0x09: /* HTTP/2's, reserved (7.2.8) */
        return A_UNEXPECTED;
    default:                                    /* unknown, reserved (0x1f * N + 0x21) among them: ignored (9) */
        return A_SKIP;
    }
}

/* ref_read: the reference's outcome for the whole stream s[0..n) on a stream of the configuration's kind. */
static void ref_read(const uint8_t *s, size_t n, int kind, outcome_t *o)
{
    o->count = 0, o->error = 0, o->end = 0, o->full = 0;
    int from_server = kind & 1, stream = 0;      /* 0 request, 1 control, 2 push */
    size_t pos = 0;
    uint64_t v[2];
#define REF_FAIL(code) do { o->error = (code); o->end = -(code); return; } while (0)
#define REF_CUT(code) do { o->end = -(code); return; } while (0)
    if (kind >= 2) {
        /* A unidirectional stream: its type first (6.2); closed before its header, no error (6.2-10). */
        if (!ref_run(s, pos, n, 1, v))
            return;
        uint64_t type = v[0];
        pos += ref_len(s[pos]);
        if (type == 0x01) {
            if (!from_server)
                REF_FAIL(HTTPASM_H3_STREAM_CREATION_ERROR);
            if (!ref_run(s, pos, n, 1, v))
                return;
            pos += ref_len(s[pos]);
            add(o, HTTPASM_H3_EVENT_STREAM, 1, 0, v[0], 0, 0);
            stream = 2;
        } else {
            add(o, HTTPASM_H3_EVENT_STREAM, type, 0, 0, 0, 0);
            if (type == 0x02 || type == 0x03) {
                if (pos < n)
                    add(o, HTTPASM_H3_EVENT_PAYLOAD, type, 0, 0, pos, n - pos);
                REF_CUT(HTTPASM_H3_CLOSED_CRITICAL_STREAM);
            }
            if (type != 0x00)
                return;                          /* dropped: no error, nothing reported */
            stream = 1;
        }
    }
    int critical = stream == 1, settings_seen = 0;
    int truncated = critical ? HTTPASM_H3_CLOSED_CRITICAL_STREAM : HTTPASM_H3_FRAME_ERROR;
    for (;;) {
        if (pos == n) {
            if (critical)
                o->end = -HTTPASM_H3_CLOSED_CRITICAL_STREAM;
            return;
        }
        if (!ref_run(s, pos, n, 2, v))
            REF_CUT(truncated);
        uint64_t type = v[0], length = v[1];
        pos += ref_run_size(s, pos, 2);
        size_t avail = n - pos;
        size_t payload_end = length <= avail ? pos + (size_t)length : n + 1;   /* n + 1: past the stream */
        size_t limit = length <= avail ? payload_end : n;
        int action;
        if (stream == 1 && !settings_seen) {
            if (type != 0x04)
                REF_FAIL(HTTPASM_H3_MISSING_SETTINGS);
            settings_seen = 1;
            add(o, HTTPASM_H3_EVENT_FRAME, type, length, 0, 0, 0);
            int seen[8] = { 0 };
            for (;;) {
                if (pos == payload_end) {
                    add(o, HTTPASM_H3_EVENT_END, type, 0, 0, 0, 0);
                    break;
                }
                if (!ref_run(s, pos, limit, 2, v)) {
                    if (limit == payload_end)
                        REF_FAIL(HTTPASM_H3_FRAME_ERROR);
                    REF_CUT(truncated);
                }
                pos += ref_run_size(s, pos, 2);
                if (v[0] <= 7) {
                    if (v[0] != 1 && v[0] != 6 && v[0] != 7)
                        REF_FAIL(HTTPASM_H3_SETTINGS_ERROR);   /* HTTP/2's (7.2.4.1) */
                    if (seen[v[0]]++)
                        REF_FAIL(HTTPASM_H3_SETTINGS_ERROR);   /* twice (7.2.4-6) */
                    add(o, HTTPASM_H3_EVENT_SETTING, 0x04, v[1], v[0], 0, 0);
                }
            }
            continue;
        }
        action = ref_place(stream, from_server, type);
        if (action == A_UNEXPECTED)
            REF_FAIL(HTTPASM_H3_FRAME_UNEXPECTED);
        if (action == A_SKIP) {
            if (length > avail)
                REF_CUT(truncated);
            pos += (size_t)length;
            continue;
        }
        if (action == A_VALUE || action == A_PROMISE) {
            /* (M4 step 12e) A one-value frame's Length past 8 - the longest varint - can only carry octets after its
             * value (7.1-5#2's FRAME_ERROR): refused at its header, whether or not its payload has come, as the reader
             * does since M4 step 12b (h3_frame.asm's .value_frame, which no longer waits for the varint a 2^30-octet
             * GOAWAY claims). This model went on reading the varint first - so the payload's absence ended the stream
             * as cut - until step 12's fuzzing campaign found the two apart in its first minute (CI's fuzzing step had
             * not run since 12b: its coverage gate failed before it). */
            if (action == A_VALUE && length > 8)
                REF_FAIL(HTTPASM_H3_FRAME_ERROR);
            /* One varint at the payload's start: the whole payload for a one-value frame (7.1-5), the push ID before
             * PUSH_PROMISE's field section; a payload ending inside it is a FRAME_ERROR once it has ended. */
            if (!ref_run(s, pos, limit, 1, v)) {
                if (limit == payload_end)
                    REF_FAIL(HTTPASM_H3_FRAME_ERROR);
                REF_CUT(truncated);
            }
            size_t vlen = ref_len(s[pos]);
            pos += vlen;
            if (action == A_VALUE) {
                if (length != vlen)
                    REF_FAIL(HTTPASM_H3_FRAME_ERROR);
                if (type == 0x07 && from_server && (v[0] & 3) != 0)
                    REF_FAIL(HTTPASM_H3_ID_ERROR);            /* 7.2.6 */
                add(o, HTTPASM_H3_EVENT_FRAME, type, v[0], 0, 0, 0);
                continue;
            }
            add(o, HTTPASM_H3_EVENT_FRAME, type, length - vlen, v[0], 0, 0);
            length -= vlen;
            avail = n - pos;
        } else {
            add(o, HTTPASM_H3_EVENT_FRAME, type, length, 0, 0, 0);
        }
        /* DATA's, HEADERS' or PUSH_PROMISE's section: in place. */
        size_t take = length <= avail ? (size_t)length : avail;
        if (take > 0)
            add(o, HTTPASM_H3_EVENT_PAYLOAD, type, 0, 0, pos, take);
        pos += take;
        if (take < length)
            REF_CUT(truncated);
        add(o, HTTPASM_H3_EVENT_END, type, 0, 0, 0, 0);
    }
#undef REF_FAIL
#undef REF_CUT
}

/* ---------------------------------------------------------------------------------------------------------------
 * The library's reader, fed.
 * --------------------------------------------------------------------------------------------------------------- */

/* feed: feeds s[0..n) to a fresh reader of the kind in the pieces given (lengths adding up to n; NULL: whole), each
 * piece placed against an inaccessible page (fuzz_place: the next piece overwrites it), checking every call's
 * promises; the outcome into o, PAYLOADs as offsets in s. */
static void feed(const uint8_t *s, size_t n, int kind, const size_t *pieces, size_t piece_count, outcome_t *o)
{
    uint8_t reader[HTTPASM_H3_READER_SIZE];
    uint32_t kinds[] = { HTTPASM_H3_READ_REQUEST, HTTPASM_H3_READ_REQUEST | HTTPASM_H3_READ_FROM_SERVER,
                         HTTPASM_H3_READ_UNI, HTTPASM_H3_READ_UNI | HTTPASM_H3_READ_FROM_SERVER };
    memset(reader, 0xA5, sizeof reader);
    FUZZ_CHECK(httpasm_h3_reader_init((httpasm_h3_reader *)reader, kinds[kind]) == 0, "init refused kind %d", kind);
    o->count = 0, o->error = 0, o->full = 0;
    size_t at = 0, whole = n;
    for (size_t p = 0; p < (pieces != NULL ? piece_count : 1) && o->error == 0; p++) {
        size_t len = pieces != NULL ? pieces[p] : whole;
        const uint8_t *in = fuzz_place(s + at, len);
        size_t off = 0;
        for (size_t calls = 0;; calls++) {
            FUZZ_CHECK(calls <= (len + 8) * 4, "no progress");
            httpasm_h3_event e;
            memset(&e, 0x5C, sizeof e);
            int64_t taken = httpasm_h3_read((httpasm_h3_reader *)reader, in + off, len - off, &e);
            if (taken < 0) {
                FUZZ_CHECK(e.event == HTTPASM_H3_EVENT_NONE && e.type == 0 && e.data == NULL, "an error reported more");
                o->error = (int)-taken;
                FUZZ_CHECK(httpasm_h3_read((httpasm_h3_reader *)reader, in, len, &e) == taken, "the error not reported again");
                break;
            }
            FUZZ_CHECK((size_t)taken <= len - off, "took %lld of %zu", (long long)taken, len - off);
            FUZZ_CHECK(e.reserved == 0, "reserved %u", e.reserved);
            size_t before = off;
            off += (size_t)taken;
            if (e.event == HTTPASM_H3_EVENT_NONE) {
                FUZZ_CHECK(off == len, "NONE with %zu octets untaken", len - off);
                FUZZ_CHECK(e.type == 0 && e.value == 0 && e.id == 0 && e.data == NULL && e.size == 0, "NONE with fields");
                break;
            }
            if (e.event == HTTPASM_H3_EVENT_PAYLOAD) {
                FUZZ_CHECK(e.data == in + before && e.size == (size_t)taken && e.size > 0 && e.value == 0 && e.id == 0,
                           "PAYLOAD at %p of %zu, took %lld", (const void *)e.data, e.size, (long long)taken);
                add(o, e.event, e.type, 0, 0, at + before, e.size);
            } else {
                FUZZ_CHECK(e.event >= HTTPASM_H3_EVENT_FRAME && e.event <= HTTPASM_H3_EVENT_STREAM, "event %u", e.event);
                FUZZ_CHECK(e.data == NULL && e.size == 0, "event %u with octets", e.event);
                FUZZ_CHECK(e.event == HTTPASM_H3_EVENT_FRAME || e.event == HTTPASM_H3_EVENT_SETTING || e.event == HTTPASM_H3_EVENT_STREAM
                               || e.value == 0, "END with a value");
                add(o, e.event, e.type, e.value, e.id, 0, 0);
            }
        }
        at += len;
    }
    o->end = httpasm_h3_reader_end((const httpasm_h3_reader *)reader);
    if (o->error != 0)
        FUZZ_CHECK(o->end == -o->error, "end %d after error %d", o->end, o->error);
}

/* same: whether two outcomes agree (PAYLOAD offsets compared: both are offsets into the same stream). */
static int same(const outcome_t *a, const outcome_t *b)
{
    if (a->error != b->error || a->end != b->end || a->count != b->count)
        return 0;
    for (size_t i = 0; i < a->count; i++) {
        const ev_t *x = &a->ev[i], *y = &b->ev[i];
        if (x->event != y->event || x->type != y->type || x->value != y->value || x->id != y->id || x->at != y->at || x->size != y->size)
            return 0;
    }
    return 1;
}

/* describe: the first difference between two outcomes, to stderr. */
static void describe(const char *what, const outcome_t *a, const outcome_t *b)
{
    fprintf(stderr, "%s: error %d/%d end %d/%d events %zu/%zu\n", what, a->error, b->error, a->end, b->end, a->count, b->count);
    for (size_t i = 0; i < a->count || i < b->count; i++) {
        const ev_t *x = i < a->count ? &a->ev[i] : NULL, *y = i < b->count ? &b->ev[i] : NULL;
        fprintf(stderr, "  %zu: %u %llx %llx %llx @%zu+%zu | %u %llx %llx %llx @%zu+%zu\n", i, x ? x->event : 0,
                x ? (unsigned long long)x->type : 0, x ? (unsigned long long)x->value : 0, x ? (unsigned long long)x->id : 0,
                x ? x->at : 0, x ? x->size : 0, y ? y->event : 0, y ? (unsigned long long)y->type : 0,
                y ? (unsigned long long)y->value : 0, y ? (unsigned long long)y->id : 0, y ? y->at : 0, y ? y->size : 0);
    }
}

/* ---------------------------------------------------------------------------------------------------------------
 * The writers, held to the reference's shortest encodings and read back.
 * --------------------------------------------------------------------------------------------------------------- */

/* ref_put: value's shortest varint at p; its octets. */
static size_t ref_put(uint8_t *p, uint64_t value)
{
    size_t n = value <= 63 ? 1 : value <= 16383 ? 2 : value <= 0x3FFFFFFF ? 4 : 8;
    for (size_t i = 0; i < n; i++)
        p[i] = (uint8_t)(value >> (8 * (n - 1 - i)));
    p[0] |= (uint8_t)((n == 1 ? 0 : n == 2 ? 1 : n == 4 ? 2 : 3) << 6);
    return n;
}

/* written: checks a writer's answer against the reference's octets: the same length and octets, and the same call
 * with a cap one octet short refused (0) - made into a buffer of its own, after the full one (a refused head may
 * leave octets where it wrote: they must not be the ones compared). */
static void written(size_t answer, const uint8_t *out, const uint8_t *expected, size_t n, size_t short_answer, const char *what)
{
    FUZZ_CHECK(answer == n && memcmp(out, expected, n) == 0, "%s: wrote %zu octets, the reference %zu", what, answer, n);
    FUZZ_CHECK(short_answer == 0, "%s: a cap one octet short answered %zu", what, short_answer);
}

/* round_trip: writes again every frame the outcome holds whole, through the writers, each checked against the
 * reference's encoding; then reads the stream so written and requires the same events, SETTINGS' length aside. */
static void round_trip(const uint8_t *s, const outcome_t *o, int kind)
{
    static uint8_t out[3 * FUZZ_MAX + 64];
    static outcome_t again, expected;
    uint8_t mine[80], ref[80], scratch[80];
    size_t n = 0;
    expected.count = 0, expected.error = 0, expected.full = 0;
    httpasm_h3_setting settings[3];
    uint32_t setting_count = 0;
    size_t i = 0;
    if (kind >= 2) {
        if (o->count == 0 || o->ev[0].event != HTTPASM_H3_EVENT_STREAM)
            return;
        n += ref_put(out + n, o->ev[0].type);
        if (o->ev[0].type == 1)
            n += ref_put(out + n, o->ev[0].id);
        add(&expected, o->ev[0].event, o->ev[0].type, 0, o->ev[0].id, 0, 0);
        i = 1;
        if (o->ev[0].type > 1)
            goto read;                          /* a QPACK or unknown stream: no frames */
    }
    for (; i < o->count; i++) {
        const ev_t *e = &o->ev[i];
        if (e->event != HTTPASM_H3_EVENT_FRAME)
            continue;
        size_t r = 0;
        if (e->type == 0x04) {
            /* SETTINGS: the known settings reported, written in order; complete only with its END. */
            size_t j = i + 1;
            setting_count = 0;
            while (j < o->count && o->ev[j].event == HTTPASM_H3_EVENT_SETTING) {
                settings[setting_count++] = (httpasm_h3_setting){ o->ev[j].id, o->ev[j].value };
                j++;
            }
            if (j == o->count || o->ev[j].event != HTTPASM_H3_EVENT_END)
                break;
            uint8_t payload[64];
            size_t plen = 0;
            for (uint32_t k = 0; k < setting_count; k++) {
                plen += ref_put(payload + plen, settings[k].id);
                plen += ref_put(payload + plen, settings[k].value);
            }
            r = ref_put(ref, 0x04);
            r += ref_put(ref + r, plen);
            memcpy(ref + r, payload, plen), r += plen;
            size_t w = httpasm_h3_write_settings(mine, sizeof mine, settings, setting_count);
            written(w, mine, ref, r, httpasm_h3_write_settings(scratch, r - 1, settings, setting_count), "write_settings");
            memcpy(out + n, ref, r), n += r;
            add(&expected, HTTPASM_H3_EVENT_FRAME, 0x04, plen, 0, 0, 0);
            for (uint32_t k = 0; k < setting_count; k++)
                add(&expected, HTTPASM_H3_EVENT_SETTING, 0x04, settings[k].value, settings[k].id, 0, 0);
            add(&expected, HTTPASM_H3_EVENT_END, 0x04, 0, 0, 0, 0);
            i = j;
            continue;
        }
        if (e->type == 0x03 || e->type == 0x07 || e->type == 0x0d) {
            r = ref_put(ref, e->type);
            uint8_t v[8];
            size_t vn = ref_put(v, e->value);
            r += ref_put(ref + r, vn);
            memcpy(ref + r, v, vn), r += vn;
            size_t w = httpasm_h3_write_value(mine, sizeof mine, e->type, e->value);
            written(w, mine, ref, r, httpasm_h3_write_value(scratch, r - 1, e->type, e->value), "write_value");
            memcpy(out + n, ref, r), n += r;
            add(&expected, e->event, e->type, e->value, 0, 0, 0);
            continue;
        }
        /* DATA, HEADERS, PUSH_PROMISE: whole only with their END; the payload copied after the head. */
        size_t j = i + 1;
        const ev_t *payload = NULL;
        if (j < o->count && o->ev[j].event == HTTPASM_H3_EVENT_PAYLOAD)
            payload = &o->ev[j++];
        if (j == o->count || o->ev[j].event != HTTPASM_H3_EVENT_END)
            break;
        size_t plen = payload != NULL ? payload->size : 0;
        if (e->type == 0x05) {
            r = ref_put(ref, 0x05);
            uint8_t v[8];
            size_t vn = ref_put(v, e->id);
            r += ref_put(ref + r, vn + plen);
            memcpy(ref + r, v, vn), r += vn;
            size_t w = httpasm_h3_write_promise(mine, sizeof mine, e->id, plen);
            written(w, mine, ref, r, httpasm_h3_write_promise(scratch, r - 1, e->id, plen), "write_promise");
        } else {
            r = ref_put(ref, e->type);
            r += ref_put(ref + r, plen);
            size_t w = httpasm_h3_write_head(mine, sizeof mine, e->type, plen);
            written(w, mine, ref, r, httpasm_h3_write_head(scratch, r - 1, e->type, plen), "write_head");
        }
        memcpy(out + n, ref, r), n += r;
        add(&expected, e->event, e->type, plen, e->id, 0, 0);
        if (plen > 0) {
            memcpy(out + n, s + payload->at, plen);
            add(&expected, HTTPASM_H3_EVENT_PAYLOAD, e->type, 0, 0, n, plen);
            n += plen;
        }
        add(&expected, HTTPASM_H3_EVENT_END, e->type, 0, 0, 0, 0);
        i = j;
    }
read:
    feed(out, n, kind, NULL, 0, &again);
    FUZZ_CHECK(again.error == 0, "the stream written again fails %d", again.error);
    again.end = expected.end = 0;
    if (!same(&again, &expected)) {
        describe("round trip (read / written)", &again, &expected);
        FUZZ_CHECK(0, "the stream written again reads differently");
    }
}

/* LLVMFuzzerTestOneInput: libFuzzer's entry, once per input. Always returns 0. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static uint8_t stream[FUZZ_MAX];
    static outcome_t reference, whole, cut, first;
    if (size < 1 || size > FUZZ_MAX)
        return 0;
    int kind = data[0] & 3;
    uint32_t seed = data[0] >> 2;
    size_t n = size - 1;
    memcpy(stream, data + 1, n);
    ref_read(stream, n, kind, &reference);
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        feed(stream, n, kind, NULL, 0, &whole);
        if (!reference.full && !whole.full && !same(&whole, &reference)) {
            describe("whole (library / reference)", &whole, &reference);
            FUZZ_CHECK(0, "the reader disagrees with the reference");
        }
        /* Three cut patterns from the seed: pieces of 0 to 16 octets (a 0 is a call given nothing). */
        for (int pattern = 0; pattern < 3; pattern++) {
            static size_t pieces[2 * FUZZ_MAX + 2];
            size_t count = 0, left = n;
            uint32_t x = seed * 2654435761u + (uint32_t)pattern * 40503u + 1;
            if (x == 0)
                x = 1;                          /* xorshift never leaves 0 */
            while (left > 0) {
                x ^= x << 13, x ^= x >> 17, x ^= x << 5;
                size_t piece = x % (PIECE_MAX + 1);
                if (piece > left)
                    piece = left;
                pieces[count++] = piece;
                left -= piece;
            }
            pieces[count++] = 0;
            feed(stream, n, kind, pieces, count, &cut);
            if (!whole.full && !cut.full && !same(&cut, &whole)) {
                describe("cut (pieces / whole)", &cut, &whole);
                FUZZ_CHECK(0, "the reader gives another outcome in pieces (pattern %d)", pattern);
            }
        }
        if (t == 0)
            first = whole;
        else
            FUZZ_CHECK(same(&whole, &first), "tier %zu's outcome differs from v1's", t + 1);
    }
    if (!reference.full)
        round_trip(stream, &reference, kind);
    return 0;
}
