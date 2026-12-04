/*
 * transparency.c - fuzzes asn1/ct.asm (M3 step 8a: Certificate Transparency) against a model of its own: every SCT
 * list walked, every SCT judged and every verdict reckoned again here, independently of the assembly, and compared.
 *
 * The harness is a CT log four times over: H1 and H2 (P-256, version 1), H3 (Ed25519, version 2) and H4 (P-256,
 * version 2) sign SCTs over the entries this file builds itself - so a valid SCT exists for any certificate the
 * library reads, and the library's entry, rebuilt from the certificate as parts (the precertificate's TBSCertificate
 * re-encoded around the extension it leaves out), must equal this file's octet for octet, or the signature fails.
 * Beside them, tests/native/transparency.h's logs: the two P-256 logs whose SCTs its end entity embeds, and an RSA log
 * with one SCT over that end entity.
 *
 * The input:
 *   octet 0: bits 0-1 the certificate (0 transparency.h's end entity, 1 item 2 as a raw certificate, 2 and 3 one
 *            constructed from item 2: below); bit 2 its issuer's key given (transparency.h's); bits 3-4 the time (0
 *            the fixture's, 1 thirty days before it, 2 octets 25-32 as an int64, 3 the last second whose milliseconds
 *            fit an int64); bits 5-7 how many SCTs the harness makes (0-7: octets 18-24 say which)
 *   octet 1: bits 0-1 the TLS list (0 none, 1 item 0 as it is, 2 built: the made SCTs routed to it then item 0's
 *            octets, 3 the fixture's: one SCT of its RSA log); bits 2-3 the staple's list, the same with item 1; bit 4
 *            no policy (NULL); bit 5 HTTPASM_CT_ANY_LOG; bits 6-7 short_days (0 the default, 90, 365, 1)
 *   octet 2: the policy's counts, 2 bits each (0 the default): short_count, long_count, delivered_count, operators
 *   octet 3: unused
 *   octets 4-17: the seven logs (transparency.h's A, B, RSA; H1, H2, H3, H4), two octets each. A: bits 0-2 the
 *            state (0-5; 6 USABLE; 7 past REJECTED, which init refuses), bits 3-4 the operator, bits 5-7 state_since
 *            (0; a year before the fixture's time; twenty days before; that time; a year after; the second of the end
 *            entity's first SCT; -1 and one past the range: both refused). B: bits 0-2 the notAfter interval around
 *            the certificate's na (none; [na, na+1); [na-1, na); [na+1, na+100); [na-100, na+100); [5, 5), refused;
 *            [0, na); [0, na+1)), bit 3 left out of the list, bit 4 listed twice (the second, later and in another
 *            state, never found: the first log of an id is the SCT's)
 *   octets 18-24: the made SCTs, one octet each: bits 0-2 the kind (0, 1: v1 precert entries by H1, H2; 2, 3: v1
 *            x509 entries by H1, H2; 4: a v2 precert entry by H3; 5: a v2 x509 entry by H3; 6: a v2 precert entry by
 *            H4; 7: a v1 x509 entry by H1 whose algorithm claims RSA), bits 3-4 the timestamp (an hour before the
 *            time, the time itself, a millisecond after, octets 25-32), bits 5-6 its extensions' octets (0, 1, 2,
 *            300), bit 7 its signature's last octet flipped
 *   octets 25-32: an int64, big-endian (the time, or a timestamp, where chosen above)
 *   then the items, each [2 octets: length, big-endian][octets] (clamped to what is left): item 0 the TLS list's
 *   octets, item 1 the staple's, item 2 a raw certificate or the construction's spec:
 *     c0: bits 0-1 private extensions (padding) before the SCT list, bits 2-3 after it; bit 4 the SCT list
 *         extension present; bit 5 RFC 9162's Transparency Information present, bit 6 before the SCT list (else
 *         after); bit 7 the SCT list marked critical
 *     c1: bits 0-2 the lifetime (89, 90, 180 days, 180 days and a second, 181, 365, 398 days, minus a day)
 *     c2-c4, c5-c7: the first padding's octets before and after the SCT list (24 bits each, modulo 70,000: lengths
 *         across every DER length size, so the SCT list's removal moves the TBSCertificate's own across them)
 *     the rest: more items of the certificate's own list, each [1 octet: n][n octets] (n 0 taken as 1)
 *
 * For every input it requires:
 *   - each log's init 0 or -1 as the model says (a state past REJECTED, a state_since out of [0, (2^63 - 1) / 1000],
 *     an interval ending at or before its start: refused), its id SHA-256 of its key, its key read as this file
 *     reads it;
 *   - every list (the certificate's own, the TLS one, the staple's, each made SCT's) walked by httpasm_sct_list_init
 *     and httpasm_sct_next as this file's reader walks it: the same answers, the same fields, -1 sticky, the cursor
 *     untouched by a -1 and the SCT untouched unless 1; the certificate's own list where httpasm_certificate_extensions
 *     finds it;
 *   - every SCT judged by httpasm_sct_verify as this file's judge does - its log by id (v1) or OID (v2), the
 *     algorithm, the timestamp (RFC 6962 5.2), the log's state and interval, then the signature checked by
 *     httpasm_signature_verify (the X.509 route: another path than ct.asm's TLS parts) over the entry built here -
 *     and the log it found the same;
 *   - each made SCT valid for a source exactly when the harness made it so (its entry kind the source's, an issuer key
 *     when its entry needs one, its signature not flipped, its algorithm the log's), once its cheap checks pass;
 *   - a constructed certificate read, and the precertificate TBSCertificates this file rebuilds from it (ref_tbs)
 *     the ones the harness assembled without the extension;
 *   - httpasm_ct_check at every CPU tier: -2 exactly when the time is out of range or the certificate or its
 *     extensions do not read (the result then untouched); else the model's answer and result - each record's
 *     source and verdict, nothing past HTTPASM_CT_MAX read, each rule's distinct logs and operators, the count the
 *     lifetime asks, the verdict - the same at every tier;
 *   - no read past the certificate, a list or the issuer's key: each ends against an inaccessible page of its own.
 */
#include "fuzz.h"

#include "../native/transparency.h"

#define CT_TIME_MAX 9223372036854775ll          /* (2^63 - 1) / 1000: the last second whose milliseconds fit */
#define DAY 86400ll
#define NOT_BEFORE 1793491200ll                 /* a constructed certificate's notBefore: 2026-11-01T00:00:00Z */

enum {
    HEADER = 33,
    CERT_MAX = 256 * 1024,                      /* a constructed certificate's octets, at most (two paddings of
                                                   70,000, the own list's 65,537 and the rest: about 206,000) */
    ENTRY_MAX = CERT_MAX + 65536 + 64,          /* an entry: a certificate or TBSCertificate, an SCT's extensions */
    LIST_ROOM = 65537,                          /* a list: its 2-octet length and 65,535 octets */
    LOGS = 7,
    LISTED_MAX = 2 * LOGS,
    MADE_MAX = 7,
    PAD_MOD = 70000,
    ITEM_ROOM = 2 + 512,                        /* a made SCT's item: its length and an SCT of 410 octets at most */
};

enum { LOG_A, LOG_B, LOG_RSA, LOG_H1, LOG_H2, LOG_H3, LOG_H4 };
enum { PART_CERT, PART_TLS, PART_OCSP, PART_ISSUER, PARTS };
enum { ROUTE_NONE, ROUTE_OWN, ROUTE_TLS, ROUTE_OCSP };
enum { EXT_PADDING, EXT_SCT, EXT_TRANSPARENCY, EXT_NONE = -1 };

static const uint8_t p256_prefix[26] = { 0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
                                         0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00 };
static const uint8_t ed25519_prefix[12] = { 0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x03, 0x21, 0x00 };
/* The AlgorithmIdentifiers httpasm_signature_verify takes for a log's three schemes. */
static const uint8_t alg_ecdsa[] = { 0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
static const uint8_t alg_rsa[] = { 0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00 };
static const uint8_t alg_ed25519[] = { 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70 };
/* The extnIDs a precertificate's TBSCertificate leaves out (tag, length, contents): RFC 6962 3.3's SCT list and RFC
 * 9162 7.1.2's Transparency Information. */
static const uint8_t oid_sct_list[] = { 0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x02, 0x04, 0x02 };
static const uint8_t oid_transparency[] = { 0x06, 0x03, 0x2B, 0x65, 0x4B };
/* H3's and H4's LogIDs (their OIDs' contents: any arc does). */
static const uint8_t h3_oid[] = { 0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x63, 0x03 };
static const uint8_t h4_oid[] = { 0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x63, 0x04 };

/* ---- the logs ------------------------------------------------------------------------------------------------- */

/* A log this harness knows: its key, its version 2 OID (NULL for version 1), its id and its key as read here. */
typedef struct {
    const uint8_t *key;
    size_t key_length;
    const uint8_t *oid;
    size_t oid_length;
    uint8_t id[32];
    httpasm_public_key public_key;
} log_spec;

/* What an input makes of a log: the "in" fields of its httpasm_ct_log. */
typedef struct {
    uint32_t state, operator_id;
    int64_t since, from, until;
} log_config;

static log_spec specs[LOGS];
static uint8_t h_private[LOGS][32];             /* H1's, H2's and H4's P-256 private keys, by log */
static uint8_t h_spki[LOGS][91];                /* H1, H2, H4: P-256 (91 octets); H3: Ed25519 (44) */
static httpasm_ed25519_private_key h3_key;
static uint8_t signing_hash[32];                /* SHA-256 of transparency.h's issuer key: every made precert's */
static uint64_t fixture_stamp;                  /* the end entity's first embedded SCT's timestamp */

/* ---- the reference reader of SCT lists (RFC 6962 3.3, RFC 9162 6.3) ------------------------------------------- */

typedef struct {
    const uint8_t *next, *end;
} ref_cursor;

static uint64_t get64(const uint8_t *p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v = v << 8 | p[i];
    return v;
}

static void put64(uint8_t *p, uint64_t v)
{
    for (int i = 7; i >= 0; i--, v >>= 8)
        p[i] = (uint8_t)v;
}

/* ref_init: a list's 2-octet length must be the octets after it, one at least. Returns 0, or -1. */
static int ref_init(ref_cursor *c, const uint8_t *list, size_t n)
{
    if (n < 3 || ((size_t)list[0] << 8 | list[1]) + 2 != n)
        return -1;
    c->next = list + 2;
    c->end = list + n;
    return 0;
}

/* ref_next: the next item as httpasm_sct_next must read it - 1 with s filled (every field, reserved zero), 0 at the
 * end, 2 for an item of another kind (passed over), -1 malformed (the cursor stays: every later call -1). */
static int ref_next(ref_cursor *c, httpasm_sct *s)
{
    if (c->next >= c->end)
        return 0;
    size_t left = (size_t)(c->end - c->next);
    if (left < 2)
        return -1;
    size_t n = (size_t)c->next[0] << 8 | c->next[1];
    if (n == 0 || n > left - 2)
        return -1;
    const uint8_t *p = c->next + 2;
    if (p[0] == 0) {
        /* v1: version, log_id[32], timestamp, extensions<0..2^16-1>, algorithm (2), signature<0..2^16-1> */
        if (n < 47)
            return -1;
        size_t x = (size_t)p[41] << 8 | p[42];
        if (43 + x + 4 > n)
            return -1;
        size_t g = (size_t)p[45 + x] << 8 | p[46 + x];
        if (47 + x + g != n)
            return -1;
        memset(s, 0, sizeof *s);
        s->log_id = p + 1;
        s->log_id_length = 32;
        s->timestamp = get64(p + 33);
        s->extensions = p + 43;
        s->extensions_length = (uint16_t)x;
        s->algorithm = (uint16_t)(p[43 + x] << 8 | p[44 + x]);
        s->signature = p + 47 + x;
        s->signature_length = (uint16_t)g;
        s->version = HTTPASM_SCT_V1;
        c->next = p + n;
        return 1;
    }
    if (p[0] == 1 && n >= 2 && (p[1] == 2 || p[1] == 3)) {
        /* v2: type (2), LogID<2..127>, timestamp, sct_extensions<0..2^16-1>, signature<1..2^16-1> */
        if (n < 3)
            return -1;
        size_t l = p[2];
        if (l < 2 || l > 127)
            return -1;
        size_t at = 3 + l;                      /* the timestamp */
        if (at + 10 > n)
            return -1;
        size_t x = (size_t)p[at + 8] << 8 | p[at + 9];
        if (at + 12 + x > n)
            return -1;
        size_t g = (size_t)p[at + 10 + x] << 8 | p[at + 11 + x];
        if (g == 0 || at + 12 + x + g != n)
            return -1;
        memset(s, 0, sizeof *s);
        s->log_id = p + 3;
        s->log_id_length = (uint16_t)l;
        s->timestamp = get64(p + at);
        s->extensions = p + at + 10;
        s->extensions_length = (uint16_t)x;
        s->signature = p + at + 12 + x;
        s->signature_length = (uint16_t)g;
        s->version = HTTPASM_SCT_V2;
        s->precert = p[1] == 3;
        c->next = p + n;
        return 1;
    }
    c->next = p + n;                            /* another kind of item: passed over */
    return 2;
}

/* untouched: whether n octets at p are all fill (what a call must not have written). */
static int untouched(const void *p, size_t n, uint8_t fill)
{
    const uint8_t *b = p;
    for (size_t i = 0; i < n; i++)
        if (b[i] != fill)
            return 0;
    return 1;
}

/* walk_compare: list[0..n) walked by the library and by ref_next in step: the same answers and fields, -1 sticky,
 * nothing written but for a 1 (and the cursor not by a refused init). Returns how many SCTs (1s) it held. */
static size_t walk_compare(const uint8_t *list, size_t n, const char *what)
{
    httpasm_sct_cursor cursor;
    ref_cursor ref;
    memset(&cursor, 0x5A, sizeof cursor);
    int want = ref_init(&ref, list, n), got = httpasm_sct_list_init(&cursor, list, n);
    FUZZ_CHECK(got == want, "%s: list_init %d, the model %d", what, got, want);
    if (got != 0) {
        FUZZ_CHECK(untouched(&cursor, sizeof cursor, 0x5A), "%s: a refused list_init wrote the cursor", what);
        return 0;
    }
    size_t scts = 0;
    for (size_t i = 0;; i++) {
        httpasm_sct a, b;
        memset(&a, 0x5A, sizeof a);
        int r = ref_next(&ref, &b), l = httpasm_sct_next(&cursor, &a);
        FUZZ_CHECK(l == r, "%s: item %zu: sct_next %d, the model %d", what, i, l, r);
        if (l == 1) {
            FUZZ_CHECK(memcmp(&a, &b, sizeof a) == 0, "%s: item %zu read otherwise", what, i);
            scts++;
        } else {
            FUZZ_CHECK(untouched(&a, sizeof a, 0x5A), "%s: item %zu (answer %d) wrote the SCT", what, i, l);
        }
        if (l == 0)
            return scts;
        if (l < 0) {
            FUZZ_CHECK(httpasm_sct_next(&cursor, &a) == -1, "%s: a malformed item's walk went on", what);
            return scts;
        }
    }
}

/* ---- the reference DER walk and the precertificate's TBSCertificate (RFC 6962 3.2, RFC 9162 4.7) -------------- */

/* der_element: the element at p, before end: its tag (one octet), its header's and contents' octets (a definite
 * length, short or of 1 to 3 octets). Returns 0, or -1 when it does not fit. Lenient about minimal lengths: it walks
 * only what httpasm_certificate_read took (DER), or what this file wrote. */
static int der_element(const uint8_t *p, const uint8_t *end, unsigned *tag, size_t *header, size_t *length)
{
    if (end - p < 2)
        return -1;
    size_t left = (size_t)(end - p), n = p[1], h = 2;
    if (n & 0x80) {
        size_t k = n & 0x7F;
        if (k == 0 || k > 3 || left < 2 + k)
            return -1;
        n = 0;
        for (size_t i = 0; i < k; i++)
            n = n << 8 | p[2 + i];
        h = 2 + k;
    }
    if (n > left - h)
        return -1;
    *tag = p[0];
    *header = h;
    *length = n;
    return 0;
}

static size_t der_length_size(size_t n)
{
    return n < 0x80 ? 1 : n < 0x100 ? 2 : n < 0x10000 ? 3 : 4;
}

/* der_length: n's minimal DER length octets at out; returns their count. */
static size_t der_length(uint8_t *out, size_t n)
{
    size_t k = der_length_size(n);
    if (k == 1) {
        out[0] = (uint8_t)n;
        return 1;
    }
    out[0] = (uint8_t)(0x80 | (k - 1));
    for (size_t i = k - 1; i >= 1; i--, n >>= 8)
        out[i] = (uint8_t)n;
    return k;
}

/* der_header: a tag and a length at out; returns their octets. */
static size_t der_header(uint8_t *out, uint8_t tag, size_t length)
{
    out[0] = tag;
    return 1 + der_length(out + 1, length);
}

/* cert_tbs: a certificate's TBSCertificate, its whole element. Returns 0, or -1 when it does not walk. */
static int cert_tbs(const uint8_t *cert, size_t n, const uint8_t **tbs, size_t *length)
{
    unsigned tag;
    size_t h, len;
    if (der_element(cert, cert + n, &tag, &h, &len) != 0 || tag != 0x30)
        return -1;
    const uint8_t *t = cert + h, *end = t + len;
    if (der_element(t, end, &tag, &h, &len) != 0 || tag != 0x30)
        return -1;
    *tbs = t;
    *length = h + len;
    return 0;
}

/* cert_extensions: a certificate's Extensions SEQUENCE's contents in [*first, *end), and its TBSCertificate's
 * contents and [3] (*fields, *a3). Returns 1 found, 0 when the certificate has no [3], -1 when it does not walk. */
static int cert_extensions(const uint8_t *cert, size_t n, const uint8_t **fields, const uint8_t **a3, const uint8_t **first,
                           const uint8_t **end)
{
    const uint8_t *tbs;
    size_t tbs_length, h, len;
    unsigned tag;
    if (cert_tbs(cert, n, &tbs, &tbs_length) != 0 || der_element(tbs, tbs + tbs_length, &tag, &h, &len) != 0)
        return -1;
    const uint8_t *field = tbs + h, *tbs_end = tbs + tbs_length;
    *fields = field;
    while (field < tbs_end) {
        if (der_element(field, tbs_end, &tag, &h, &len) != 0)
            return -1;
        if (tag == 0xA3) {
            /* the [3]: one SEQUENCE OF Extension */
            const uint8_t *seq = field + h;
            size_t sh, sn;
            if (der_element(seq, seq + len, &tag, &sh, &sn) != 0 || tag != 0x30)
                return -1;
            *a3 = field;
            *first = seq + sh;
            *end = seq + sh + sn;
            return 1;
        }
        field += h + len;
    }
    return 0;
}

/* find_extension: the first Extension in [first, end) whose extnID is oid (its DER), its element in [*at, *after).
 * Returns 1 found, 0 not, -1 when the Extensions do not walk. */
static int find_extension(const uint8_t *first, const uint8_t *end, const uint8_t *oid, size_t oid_length, const uint8_t **at,
                          const uint8_t **after)
{
    unsigned tag;
    size_t h, len;
    for (const uint8_t *e = first; e < end; e += h + len) {
        if (der_element(e, end, &tag, &h, &len) != 0)
            return -1;
        if (len >= oid_length && memcmp(e + h, oid, oid_length) == 0) {
            *at = e;
            *after = e + h + len;
            return 1;
        }
    }
    return 0;
}

/* ref_tbs: cert's TBSCertificate without the first extension whose extnID is oid - the precertificate's, as RFC 6962
 * 3.2 and RFC 9162 4.7 have the log sign it: the Extensions, the [3] and the TBSCertificate re-encoded around the gap,
 * the [3] dropped when that extension was its only one - written into out (CERT_MAX octets); the TBSCertificate as
 * it is when no extension has that extnID. Returns its octets, or 0 when cert does not walk (never for a
 * certificate httpasm_certificate_read took). */
static size_t ref_tbs(const uint8_t *cert, size_t n, const uint8_t *oid, size_t oid_length, uint8_t *out)
{
    const uint8_t *tbs, *fields, *a3, *first, *end, *cut = NULL, *cut_end = NULL;
    size_t tbs_length;
    if (cert_tbs(cert, n, &tbs, &tbs_length) != 0)
        return 0;
    int has = cert_extensions(cert, n, &fields, &a3, &first, &end);
    if (has < 0)
        return 0;
    if (has == 0 || find_extension(first, end, oid, oid_length, &cut, &cut_end) != 1) {
        memcpy(out, tbs, tbs_length);
        return tbs_length;
    }
    size_t before = (size_t)(a3 - fields), rest = (size_t)(cut - first) + (size_t)(end - cut_end), content = before;
    size_t seq_whole = 1 + der_length_size(rest) + rest;
    if (rest != 0)
        content += 1 + der_length_size(seq_whole) + seq_whole;
    size_t k = der_header(out, 0x30, content);
    memcpy(out + k, fields, before);
    k += before;
    if (rest != 0) {
        k += der_header(out + k, 0xA3, seq_whole);
        k += der_header(out + k, 0x30, rest);
        memcpy(out + k, first, (size_t)(cut - first));
        k += (size_t)(cut - first);
        memcpy(out + k, cut_end, (size_t)(end - cut_end));
        k += (size_t)(end - cut_end);
    }
    return k;
}

/* ref_own_list: the certificate's own SCT list - the SCT list extension's extnValue, an OCTET STRING whose contents
 * are an OCTET STRING whose contents are the list. Returns 1 found (*list, *length), 0 none, -1 when it does not walk
 * (an extnValue of another shape: httpasm_certificate_extensions refuses it). */
static int ref_own_list(const uint8_t *cert, size_t n, const uint8_t **list, size_t *length)
{
    const uint8_t *fields, *a3, *first, *end, *at, *after;
    int has = cert_extensions(cert, n, &fields, &a3, &first, &end);
    if (has <= 0)
        return has;
    int found = find_extension(first, end, oid_sct_list, sizeof oid_sct_list, &at, &after);
    if (found != 1)
        return found;
    unsigned tag;
    size_t h, len;
    der_element(at, after, &tag, &h, &len);
    const uint8_t *p = at + h + sizeof oid_sct_list, *e = at + h + len;
    if (der_element(p, e, &tag, &h, &len) == 0 && tag == 0x01)
        p += h + len;                           /* critical TRUE */
    if (der_element(p, e, &tag, &h, &len) != 0 || tag != 0x04)
        return -1;
    const uint8_t *value = p + h, *value_end = value + len;
    if (der_element(value, value_end, &tag, &h, &len) != 0 || tag != 0x04 || value + h + len != value_end)
        return -1;
    *list = value + h;
    *length = len;
    return 1;
}

/* ---- the model: one certificate's context, the reference judge, the policy ---------------------------------- */

typedef struct {
    const uint8_t *cert;
    size_t cert_length;
    const uint8_t *tbs;                         /* the TBSCertificate whole */
    size_t tbs_length;
    size_t pre1_length, pre2_length;            /* pre1_room: without the SCT list; pre2_room: without 9162's */
    int64_t not_before, not_after;
    int issued;                                 /* the issuer's key given */
    uint8_t issuer_hash[32];
    uint64_t time_ms;
    size_t listed;                              /* the logs in the list */
    int spec[LISTED_MAX];                       /* each listed log's spec */
    log_config config[LISTED_MAX];
} model;

static model m;
static uint8_t pre1_room[CERT_MAX], pre2_room[CERT_MAX], entry[ENTRY_MAX];

/* ref_entry: the octets an SCT's log signs (RFC 6962 3.2's digitally-signed struct, RFC 9162 4.7's TransItem of
 * TimestampedCertificateEntryDataV2) for m's certificate, with issuer_hash as the issuer key's hash; written into out
 * (ENTRY_MAX). Returns their octets. */
static size_t ref_entry(uint8_t *out, int version, int precert, uint64_t timestamp, const uint8_t *extensions, size_t extensions_length,
                        const uint8_t issuer_hash[32])
{
    size_t k = 0, body_length;
    const uint8_t *body;
    if (version == HTTPASM_SCT_V1) {
        out[k++] = 0;                           /* sct_version v1 */
        out[k++] = 0;                           /* signature_type certificate_timestamp */
        put64(out + k, timestamp);
        k += 8;
        out[k++] = 0;
        out[k++] = (uint8_t)precert;            /* x509_entry 0, precert_entry 1 */
        if (precert) {
            memcpy(out + k, issuer_hash, 32);
            k += 32;
            body = pre1_room;
            body_length = m.pre1_length;
        } else {
            body = m.cert;
            body_length = m.cert_length;
        }
    } else {
        out[k++] = 1;
        out[k++] = (uint8_t)precert;            /* x509_entry_v2 0x0100, precert_entry_v2 0x0101 */
        put64(out + k, timestamp);
        k += 8;
        out[k++] = 32;                          /* issuer_key_hash<32..2^8-1> */
        memcpy(out + k, issuer_hash, 32);
        k += 32;
        body = precert ? pre2_room : m.tbs;
        body_length = precert ? m.pre2_length : m.tbs_length;
    }
    out[k++] = (uint8_t)(body_length >> 16);
    out[k++] = (uint8_t)(body_length >> 8);
    out[k++] = (uint8_t)body_length;
    memcpy(out + k, body, body_length);
    k += body_length;
    out[k++] = (uint8_t)(extensions_length >> 8);
    out[k++] = (uint8_t)extensions_length;
    if (extensions_length != 0)
        memcpy(out + k, extensions, extensions_length);
    return k + extensions_length;
}

/* ref_find: the listed log an SCT names - the first version 1 log of its id, or version 2 log of its OID - or -1. */
static int ref_find(const httpasm_sct *s)
{
    for (size_t i = 0; i < m.listed; i++) {
        const log_spec *l = &specs[m.spec[i]];
        if (s->version == HTTPASM_SCT_V1) {
            if (l->oid == NULL && memcmp(l->id, s->log_id, 32) == 0)
                return (int)i;
        } else if (l->oid != NULL && l->oid_length == s->log_id_length && memcmp(l->oid, s->log_id, l->oid_length) == 0) {
            return (int)i;
        }
    }
    return -1;
}

/* ref_judge: one SCT's verdict from source, as httpasm_sct_verify must give it (*found: the listed log, or -1): its
 * log; the algorithm; the timestamp against the time; the log's state; its interval; then the signature over the
 * entry built here, verified by httpasm_signature_verify. */
static int ref_judge(const httpasm_sct *s, int source, int *found)
{
    int i = *found = ref_find(s);
    if (i < 0)
        return HTTPASM_SCT_UNKNOWN_LOG;
    const log_spec *l = &specs[m.spec[i]];
    const log_config *c = &m.config[i];
    const uint8_t *alg;
    size_t alg_length;
    if (s->version == HTTPASM_SCT_V1) {
        if (s->algorithm == 0x0403) {
            alg = alg_ecdsa;
            alg_length = sizeof alg_ecdsa;
        } else if (s->algorithm == 0x0401) {
            alg = alg_rsa;
            alg_length = sizeof alg_rsa;
        } else {
            return HTTPASM_SCT_UNSUPPORTED;
        }
    } else if (l->public_key.kind == HTTPASM_KEY_P256) {
        alg = alg_ecdsa;
        alg_length = sizeof alg_ecdsa;
    } else {
        alg = alg_ed25519;
        alg_length = sizeof alg_ed25519;
    }
    if (s->timestamp > m.time_ms)
        return HTTPASM_SCT_FUTURE;
    if (c->state == HTTPASM_CT_LOG_PENDING || c->state == HTTPASM_CT_LOG_REJECTED)
        return HTTPASM_SCT_LOG_STATE;
    if (c->state == HTTPASM_CT_LOG_RETIRED && s->timestamp >= (uint64_t)c->since * 1000u)
        return HTTPASM_SCT_LOG_STATE;
    if ((c->from | c->until) != 0 && (m.not_after < c->from || m.not_after >= c->until))
        return HTTPASM_SCT_INTERVAL;
    int precert = s->version == HTTPASM_SCT_V1 ? source == HTTPASM_SCT_EMBEDDED : s->precert;
    if ((s->version == HTTPASM_SCT_V2 || precert) && !m.issued)
        return HTTPASM_SCT_SIGNATURE;
    size_t n = ref_entry(entry, s->version, precert, s->timestamp, s->extensions, s->extensions_length, m.issuer_hash);
    return httpasm_signature_verify(&l->public_key, alg, alg_length, entry, n, s->signature, s->signature_length) == 0
               ? HTTPASM_SCT_VALID
               : HTTPASM_SCT_SIGNATURE;
}

/* check_verify: httpasm_sct_verify on s from source answers why and finds the found-th listed log (none for -1). */
static void check_verify(const httpasm_sct *s, int source, const httpasm_ct_input *input, const httpasm_ct_log *logs, int why, int found)
{
    const httpasm_ct_log *log = (const httpasm_ct_log *)1;
    int got = httpasm_sct_verify(s, source, input, m.listed ? logs : NULL, m.listed, &log);
    FUZZ_CHECK(got == why, "sct_verify from source %d answered %d, the model %d", source, got, why);
    FUZZ_CHECK(found < 0 ? log == NULL : log == &logs[found], "sct_verify found another log than the model's %d", found);
}

/* What httpasm_ct_check must record and count: the result, and each rule's distinct logs (listed indices). */
typedef struct {
    httpasm_ct_result r;
    int own[HTTPASM_CT_MAX], delivered[HTTPASM_CT_MAX];
    uint32_t own_count, delivered_count;
} tally;

static void record(tally *t, int source, int why)
{
    if (t->r.count < HTTPASM_CT_MAX) {
        t->r.source[t->r.count] = (uint8_t)source;
        t->r.why[t->r.count] = (uint8_t)why;
        t->r.count++;
    }
}

/* model_source: a source's list walked as ct.asm's ct_source must walk it - a list that does not init recorded
 * MALFORMED; each SCT judged and recorded (a valid one's log joining its rule's set once); an item of another kind
 * UNSUPPORTED; a malformed item MALFORMED, ending the walk; nothing read once HTTPASM_CT_MAX are recorded. Each SCT
 * judged is also put to httpasm_sct_verify. */
static void model_source(tally *t, int source, const uint8_t *list, size_t n, const httpasm_ct_input *input, const httpasm_ct_log *logs)
{
    ref_cursor c;
    if (ref_init(&c, list, n) != 0) {
        record(t, source, HTTPASM_SCT_MALFORMED);
        return;
    }
    for (;;) {
        if (t->r.count >= HTTPASM_CT_MAX)
            return;
        httpasm_sct s;
        int got = ref_next(&c, &s);
        if (got == 0)
            return;
        if (got < 0) {
            record(t, source, HTTPASM_SCT_MALFORMED);
            return;
        }
        if (got == 2) {
            record(t, source, HTTPASM_SCT_UNSUPPORTED);
            continue;
        }
        int found, why = ref_judge(&s, source, &found);
        check_verify(&s, source, input, logs, why, found);
        record(t, source, why);
        if (why != HTTPASM_SCT_VALID)
            continue;
        int *set = source == HTTPASM_SCT_EMBEDDED ? t->own : t->delivered;
        uint32_t *count = source == HTTPASM_SCT_EMBEDDED ? &t->own_count : &t->delivered_count, k = 0;
        while (k < *count && set[k] != found)
            k++;
        if (k == *count)
            set[(*count)++] = found;
    }
}

/* rule: a rule's distinct operators, and whether one of its logs is qualified, usable or read-only. */
static uint32_t rule(const int *set, uint32_t n, int *current)
{
    uint32_t operators = 0;
    *current = 0;
    for (uint32_t i = 0; i < n; i++) {
        const log_config *c = &m.config[set[i]];
        if (c->state >= HTTPASM_CT_LOG_QUALIFIED && c->state <= HTTPASM_CT_LOG_READONLY)
            *current = 1;
        uint32_t j = 0;
        while (j < i && m.config[set[j]].operator_id != c->operator_id)
            j++;
        operators += j == i;
    }
    return operators;
}

static uint32_t verdict_of(uint32_t logs, uint32_t asked, uint32_t operators, int current, uint32_t operators_asked, uint32_t flags)
{
    if (logs < asked)
        return HTTPASM_CT_TOO_FEW;
    if (operators < operators_asked)
        return HTTPASM_CT_OPERATORS;
    if (!(flags & HTTPASM_CT_ANY_LOG) && !current)
        return HTTPASM_CT_NOT_CURRENT;
    return HTTPASM_CT_COMPLIANT;
}

/* ---- the harness's logs at work: made SCTs ----------------------------------------------------------------------- */

/* der_integer: a 32-octet unsigned big-endian value as a minimal DER INTEGER; returns its octets. */
static size_t der_integer(uint8_t *out, const uint8_t *v)
{
    size_t i = 0;
    while (i < 31 && v[i] == 0)
        i++;
    size_t n = 32 - i, pad = v[i] >> 7;
    out[0] = 0x02;
    out[1] = (uint8_t)(n + pad);
    out[2] = 0;
    memcpy(out + 2 + pad, v + i, n);
    return 2 + pad + n;
}

/* sign: a log's signature over data - ECDSA P-256 over SHA-256 as an Ecdsa-Sig-Value's DER (H1, H2, H4: RFC 6979's
 * nonce, so the same input signs the same), or pure Ed25519 (H3). Returns its octets (72 at most). */
static size_t sign(int log, const uint8_t *data, size_t n, uint8_t *out)
{
    if (log == LOG_H3) {
        httpasm_ed25519_sign(out, &h3_key, data, n);
        return 64;
    }
    uint8_t digest[32], rs[64], body[72];
    httpasm_sha256(data, n, digest);
    if (httpasm_p256_sign(rs, h_private[log], digest, 32, NULL) != 0)
        abort();
    size_t k = der_integer(body, rs);
    k += der_integer(body + k, rs + 32);
    out[0] = 0x30;
    out[1] = (uint8_t)k;
    memcpy(out + 2, body, k);
    return 2 + k;
}

/* A made SCT: its item (2-octet length, then the SCT) and how it was made. */
typedef struct {
    uint8_t item[ITEM_ROOM];
    size_t length;
    int kind, corrupt, route;
} made_sct;

static made_sct made[MADE_MAX];
static size_t made_count;

/* make: an SCT of a kind (the input's octet), over m's certificate as it stands: its entry built here, signed by its
 * log, serialized. */
static void make(made_sct *out, uint8_t spec, uint64_t base_ms, uint64_t raw)
{
    static const size_t extension_lengths[4] = { 0, 1, 2, 300 };
    int kind = spec & 7, log = kind <= 3 ? LOG_H1 + (kind & 1) : kind <= 5 ? LOG_H3 : kind == 6 ? LOG_H4 : LOG_H1;
    int version = kind >= 4 && kind <= 6 ? HTTPASM_SCT_V2 : HTTPASM_SCT_V1, precert = kind <= 1 || kind == 4 || kind == 6;
    uint64_t stamps[4] = { base_ms - 3600000u, base_ms, base_ms + 1, raw };
    uint64_t timestamp = stamps[(spec >> 3) & 3];
    size_t extensions_length = extension_lengths[(spec >> 5) & 3];
    uint8_t extensions[300], signature[72];
    for (size_t i = 0; i < extensions_length; i++)
        extensions[i] = (uint8_t)(0xE0 ^ i);
    size_t n = ref_entry(entry, version, precert, timestamp, extensions, extensions_length, signing_hash);
    size_t signature_length = sign(log, entry, n, signature);
    out->kind = kind;
    out->corrupt = spec >> 7;
    if (out->corrupt)
        signature[signature_length - 1] ^= 0x01;
    uint8_t *p = out->item + 2;
    size_t k = 0;
    if (version == HTTPASM_SCT_V1) {
        p[k++] = 0;
        memcpy(p + k, specs[log].id, 32);
        k += 32;
    } else {
        p[k++] = 1;
        p[k++] = precert ? 3 : 2;
        p[k++] = (uint8_t)specs[log].oid_length;
        memcpy(p + k, specs[log].oid, specs[log].oid_length);
        k += specs[log].oid_length;
    }
    put64(p + k, timestamp);
    k += 8;
    p[k++] = (uint8_t)(extensions_length >> 8);
    p[k++] = (uint8_t)extensions_length;
    memcpy(p + k, extensions, extensions_length);
    k += extensions_length;
    if (version == HTTPASM_SCT_V1) {
        uint16_t algorithm = kind == 7 ? 0x0401 : 0x0403;
        p[k++] = (uint8_t)(algorithm >> 8);
        p[k++] = (uint8_t)algorithm;
    }
    p[k++] = (uint8_t)(signature_length >> 8);
    p[k++] = (uint8_t)signature_length;
    memcpy(p + k, signature, signature_length);
    k += signature_length;
    out->item[0] = (uint8_t)(k >> 8);
    out->item[1] = (uint8_t)k;
    out->length = 2 + k;
}

/* made_valid: whether a made SCT, its cheap checks passed, must verify from source: its entry kind the one the
 * source stands for (v1: a precert entry embedded, an x509 entry delivered; v2: its TransItem's, from any source),
 * the issuer's key given when its entry carries the key's hash, its signature not flipped, its algorithm its log's. */
static int made_valid(const made_sct *s, int source)
{
    if (s->corrupt || s->kind == 7)
        return 0;
    if (s->kind <= 1)
        return source == HTTPASM_SCT_EMBEDDED && m.issued;
    if (s->kind <= 3)
        return source != HTTPASM_SCT_EMBEDDED;
    return m.issued;
}

/* ---- a constructed certificate --------------------------------------------------------------------------------- */

typedef struct {
    int kind;                                   /* EXT_PADDING, EXT_SCT, EXT_TRANSPARENCY */
    size_t pad;                                 /* a padding's octets */
    uint8_t arc;                                /* a padding's OID's last arc: each one its own */
} ext_spec;

static uint8_t ext_room[CERT_MAX], tbs_room[CERT_MAX], cert_room[CERT_MAX], skip_room[CERT_MAX];

/* write_extension: one Extension at out - a padding (a private OID, its pad octets), the SCT list (critical when
 * asked, its extnValue an OCTET STRING of the list's OCTET STRING), or the Transparency Information (an OCTET STRING
 * of an OCTET STRING) - returning its octets. */
static size_t write_extension(uint8_t *out, const ext_spec *e, const uint8_t *list, size_t list_length, int critical)
{
    uint8_t head[24];
    size_t h = 0, value;
    if (e->kind == EXT_PADDING) {
        static const uint8_t oid[] = { 0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0xB6, 0x4B, 0x01 };
        memcpy(head, oid, sizeof oid);
        h = sizeof oid;
        head[h++] = e->arc;
        value = e->pad;
        size_t k = der_header(out, 0x30, h + 1 + der_length_size(value) + value);
        memcpy(out + k, head, h);
        k += h;
        k += der_header(out + k, 0x04, value);
        for (size_t i = 0; i < value; i++)
            out[k + i] = (uint8_t)(i * 31 + e->arc);
        return k + value;
    }
    if (e->kind == EXT_TRANSPARENCY) {
        static const uint8_t whole[] = { 0x30, 0x0A, 0x06, 0x03, 0x2B, 0x65, 0x4B, 0x04, 0x03, 0x04, 0x01, 0xAB };
        memcpy(out, whole, sizeof whole);
        return sizeof whole;
    }
    memcpy(head, oid_sct_list, sizeof oid_sct_list);
    h = sizeof oid_sct_list;
    if (critical) {
        head[h++] = 0x01;
        head[h++] = 0x01;
        head[h++] = 0xFF;
    }
    size_t inner = 1 + der_length_size(list_length) + list_length;
    value = 1 + der_length_size(inner) + inner;
    size_t k = der_header(out, 0x30, h + value);
    memcpy(out + k, head, h);
    k += h;
    k += der_header(out + k, 0x04, inner);
    k += der_header(out + k, 0x04, list_length);
    memcpy(out + k, list, list_length);
    return k + list_length;
}

/* utc_time: a UTCTime element (17 0D YYMMDDHHMMSSZ) for t (1950-2049) at out (Howard Hinnant's civil_from_days). */
static void utc_time(uint8_t *out, int64_t t)
{
    int64_t days = t / DAY, s = t % DAY;
    if (s < 0) {
        s += DAY;
        days--;
    }
    days += 719468;
    int64_t era = (days >= 0 ? days : days - 146096) / 146097, doe = days - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365, doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    int64_t mp = (5 * doy + 2) / 153, d = doy - (153 * mp + 2) / 5 + 1, mo = mp < 10 ? mp + 3 : mp - 9;
    int64_t y = yoe + era * 400 + (mo <= 2);
    int64_t parts[6] = { y % 100, mo, d, s / 3600, s / 60 % 60, s % 60 };
    out[0] = 0x17;
    out[1] = 0x0D;
    for (int i = 0; i < 6; i++) {
        out[2 + 2 * i] = (uint8_t)('0' + parts[i] / 10);
        out[3 + 2 * i] = (uint8_t)('0' + parts[i] % 10);
    }
    out[14] = 'Z';
}

/* assemble: a TBSCertificate - version 3, a serial, ecdsa-with-SHA256, "CT Fuzz CA", the validity, "CT Fuzz EE", H1's
 * key - with the extensions of exts[0..n) but the one of kind skip (EXT_NONE: none left out), the SCT list carrying
 * list[0..list_length); written into out. Returns its octets. */
static size_t assemble(uint8_t *out, const ext_spec *exts, size_t n, int skip, const uint8_t *list, size_t list_length, int critical,
                       int64_t not_after)
{
    static const uint8_t version_serial[] = { 0xA0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x01, 0x23 };
    static const uint8_t issuer[] = { 0x30, 0x15, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x0A,
                                      'C', 'T', ' ', 'F', 'u', 'z', 'z', ' ', 'C', 'A' };
    static const uint8_t subject[] = { 0x30, 0x15, 0x31, 0x13, 0x30, 0x11, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0C, 0x0A,
                                       'C', 'T', ' ', 'F', 'u', 'z', 'z', ' ', 'E', 'E' };
    size_t e = 0;
    for (size_t i = 0; i < n; i++)
        if (exts[i].kind != skip)
            e += write_extension(ext_room + e, &exts[i], list, list_length, critical);
    uint8_t head[256];
    size_t h = 0;
    memcpy(head + h, version_serial, sizeof version_serial);
    h += sizeof version_serial;
    memcpy(head + h, alg_ecdsa, sizeof alg_ecdsa);
    h += sizeof alg_ecdsa;
    memcpy(head + h, issuer, sizeof issuer);
    h += sizeof issuer;
    head[h++] = 0x30;
    head[h++] = 0x1E;
    utc_time(head + h, NOT_BEFORE);
    utc_time(head + h + 15, not_after);
    h += 30;
    memcpy(head + h, subject, sizeof subject);
    h += sizeof subject;
    memcpy(head + h, h_spki[LOG_H1], 91);
    h += 91;
    size_t seq_whole = 1 + der_length_size(e) + e, content = h + (e != 0 ? 1 + der_length_size(seq_whole) + seq_whole : 0);
    size_t k = der_header(out, 0x30, content);
    memcpy(out + k, head, h);
    k += h;
    if (e != 0) {
        k += der_header(out + k, 0xA3, seq_whole);
        k += der_header(out + k, 0x30, e);
        memcpy(out + k, ext_room, e);
        k += e;
    }
    return k;
}

/* construct: a certificate from item 2's spec (the file's header says how), its own list holding the made SCTs routed
 * there (signed over the TBSCertificate assembled without the SCT list: the precertificate's) and the spec's own
 * items; written into cert_room. Returns its octets; *ext_layout etc. for the checks. */
static size_t construct(const uint8_t *spec, size_t spec_length, uint64_t base_ms, uint64_t raw, const uint8_t *made_specs,
                        size_t made_wanted, ext_spec *exts, size_t *ext_count, int *critical, int64_t *not_after)
{
    static const int64_t lifetimes[8] = { 89 * DAY, 90 * DAY, 180 * DAY, 180 * DAY + 1, 181 * DAY, 365 * DAY, 398 * DAY, -DAY };
    uint8_t c[8] = { 0 };
    for (size_t i = 0; i < 8 && i < spec_length; i++)
        c[i] = spec[i];
    size_t pad_before = ((size_t)c[2] << 16 | (size_t)c[3] << 8 | c[4]) % PAD_MOD;
    size_t pad_after = ((size_t)c[5] << 16 | (size_t)c[6] << 8 | c[7]) % PAD_MOD;
    int sct = (c[0] >> 4) & 1, transparency = (c[0] >> 5) & 1, transparency_first = (c[0] >> 6) & 1;
    *critical = c[0] >> 7;
    *not_after = NOT_BEFORE + lifetimes[c[1] & 7];
    size_t n = 0;
    uint8_t arc = 1;
    for (int i = 0; i < (c[0] & 3); i++, arc++)
        exts[n++] = (ext_spec){ EXT_PADDING, i == 0 ? pad_before : (size_t)arc * 3, arc };
    if (transparency && transparency_first)
        exts[n++] = (ext_spec){ EXT_TRANSPARENCY, 0, 0 };
    if (sct)
        exts[n++] = (ext_spec){ EXT_SCT, 0, 0 };
    if (transparency && !transparency_first)
        exts[n++] = (ext_spec){ EXT_TRANSPARENCY, 0, 0 };
    for (int i = 0; i < ((c[0] >> 2) & 3); i++, arc++)
        exts[n++] = (ext_spec){ EXT_PADDING, i == 0 ? pad_after : (size_t)arc * 3, arc };
    *ext_count = n;
    /* the precertificate's TBSCertificate: without the SCT list - what its own SCTs are signed over */
    m.pre1_length = assemble(pre1_room, exts, n, EXT_SCT, NULL, 0, *critical, *not_after);
    /* the own list: the made v1 precert SCTs routed there, then the spec's items, 65,535 octets at most */
    static uint8_t list[LIST_ROOM];
    size_t k = 2;
    for (size_t i = 0; i < made_wanted; i++) {
        if (sct && (made_specs[i] & 7) <= 1) {
            make(&made[i], made_specs[i], base_ms, raw);
            made[i].route = ROUTE_OWN;
            memcpy(list + k, made[i].item, made[i].length);
            k += made[i].length;
        }
    }
    for (size_t at = 8; at < spec_length;) {
        size_t take = spec[at] != 0 ? spec[at] : 1;
        at++;
        if (take > spec_length - at)
            take = spec_length - at;
        if (take == 0 || k + 2 + take > LIST_ROOM)
            break;
        list[k++] = (uint8_t)(take >> 8);
        list[k++] = (uint8_t)take;
        memcpy(list + k, spec + at, take);
        k += take;
        at += take;
    }
    if (k == 2) {
        /* never empty (SignedCertificateTimestampList<1..2^16-1>: httpasm_certificate_extensions refuses an empty
         * one): a lone item of another kind, which ct_check records UNSUPPORTED */
        list[k++] = 0;
        list[k++] = 1;
        list[k++] = 0xFF;
    }
    list[0] = (uint8_t)((k - 2) >> 8);
    list[1] = (uint8_t)(k - 2);
    size_t tbs_length = assemble(tbs_room, exts, n, EXT_NONE, list, k, *critical, *not_after);
    static const uint8_t tail[] = { 0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02, 0x03, 0x41, 0x00 };
    size_t content = tbs_length + sizeof tail + 64;
    size_t at = der_header(cert_room, 0x30, content);
    memcpy(cert_room + at, tbs_room, tbs_length);
    at += tbs_length;
    memcpy(cert_room + at, tail, sizeof tail);
    at += sizeof tail;
    for (int i = 0; i < 64; i++)
        cert_room[at + i] = (uint8_t)(0x5C + i);  /* a signature nobody checks here */
    return at + 64;
}

/* ---- the parts' places --------------------------------------------------------------------------------------- */

/* place: a part copied so that its last octet is the last readable one before an inaccessible page (fuzz_place's
 * scheme, one mapping of CERT_MAX per part, made once and reused). Aborts when the pages cannot be mapped. */
static const uint8_t *place(int part, const uint8_t *data, size_t n)
{
    static uint8_t *ends[PARTS];
    if (ends[part] == NULL) {
        size_t pages = CERT_MAX / FUZZ_PAGE + 1;
        uint8_t *map = mmap(NULL, (pages + 1) * FUZZ_PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (map == MAP_FAILED || mprotect(map + pages * FUZZ_PAGE, FUZZ_PAGE, PROT_NONE) != 0)
            abort();
        ends[part] = map + pages * FUZZ_PAGE;
    }
    uint8_t *p = ends[part] - n;
    if (n != 0)
        memmove(p, data, n);
    return p;
}

/* take: the next length-prefixed item of the input (two octets of length, clamped to what is left). */
static const uint8_t *take(const uint8_t *data, size_t size, size_t *at, size_t *length)
{
    size_t n = 0;
    if (*at + 2 <= size) {
        n = (size_t)data[*at] << 8 | data[*at + 1];
        *at += 2;
    } else {
        *at = size;
    }
    if (n > size - *at)
        n = size - *at;
    const uint8_t *p = data + *at;
    *at += n;
    *length = n;
    return p;
}

/* build_list: a list of the made SCTs routed to route, then raw's octets as they are (cut to fit 65,535); written
 * into out. Returns its octets. */
static size_t build_list(uint8_t *out, int route, const uint8_t *raw, size_t raw_length)
{
    size_t k = 2;
    for (size_t i = 0; i < made_count; i++) {
        if (made[i].route == route) {
            memcpy(out + k, made[i].item, made[i].length);
            k += made[i].length;
        }
    }
    if (raw_length > LIST_ROOM - k)
        raw_length = LIST_ROOM - k;
    memcpy(out + k, raw, raw_length);
    k += raw_length;
    out[0] = (uint8_t)((k - 2) >> 8);
    out[1] = (uint8_t)(k - 2);
    return k;
}

/* ---- setup and the input ------------------------------------------------------------------------------------- */

static void setup(void)
{
    specs[LOG_A] = (log_spec){ .key = tr_log_a, .key_length = sizeof tr_log_a };
    specs[LOG_B] = (log_spec){ .key = tr_log_b, .key_length = sizeof tr_log_b };
    specs[LOG_RSA] = (log_spec){ .key = tr_rsa_log, .key_length = sizeof tr_rsa_log };
    for (int i = LOG_H1; i <= LOG_H4; i++) {
        if (i == LOG_H3) {
            uint8_t seed[32], point[32];
            memset(seed, 0x33, sizeof seed);
            httpasm_ed25519_private_key_init(&h3_key, seed);
            httpasm_ed25519_public_key(point, seed);
            memcpy(h_spki[i], ed25519_prefix, sizeof ed25519_prefix);
            memcpy(h_spki[i] + sizeof ed25519_prefix, point, 32);
            specs[i] = (log_spec){ .key = h_spki[i], .key_length = 44, .oid = h3_oid, .oid_length = sizeof h3_oid };
            continue;
        }
        uint8_t point[65];
        memset(h_private[i], i == LOG_H1 ? 0x11 : i == LOG_H2 ? 0x22 : 0x44, 32);
        if (httpasm_p256_public_key(point, h_private[i]) != 0)
            abort();
        memcpy(h_spki[i], p256_prefix, sizeof p256_prefix);
        memcpy(h_spki[i] + sizeof p256_prefix, point, 65);
        specs[i] = (log_spec){ .key = h_spki[i], .key_length = 91 };
        if (i == LOG_H4) {
            specs[i].oid = h4_oid;
            specs[i].oid_length = sizeof h4_oid;
        }
    }
    for (int i = 0; i < LOGS; i++) {
        httpasm_sha256(specs[i].key, specs[i].key_length, specs[i].id);
        if (httpasm_public_key_read(&specs[i].public_key, specs[i].key, specs[i].key_length) < 0)
            abort();
    }
    httpasm_sha256(tr_issuer, sizeof tr_issuer, signing_hash);
    /* the fixture's own list is the end entity's (the model's reader finds it there), and its first SCT's stamp */
    const uint8_t *own;
    size_t own_length;
    ref_cursor c;
    httpasm_sct s;
    if (ref_own_list(tr_leaf, sizeof tr_leaf, &own, &own_length) != 1 || own_length != sizeof tr_own
        || memcmp(own, tr_own, own_length) != 0 || ref_init(&c, tr_own, sizeof tr_own) != 0 || ref_next(&c, &s) != 1)
        abort();
    fixture_stamp = s.timestamp;
}

static httpasm_ct_log logs[LISTED_MAX];
static uint8_t tls_room[LIST_ROOM], ocsp_room[LIST_ROOM];

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int ready;
    if (size < HEADER || size > FUZZ_MAX)
        return 0;
    if (!ready) {
        setup();
        ready = 1;
    }
    httpasm_cpu_limit(HTTPASM_CPU_CAP_V4);
    const uint8_t control = data[0], lists = data[1], counts = data[2];
    const int64_t raw = (int64_t)get64(data + 25);
    size_t at = HEADER, item_length[3];
    const uint8_t *item[3];
    for (int i = 0; i < 3; i++)
        item[i] = take(data, size, &at, &item_length[i]);

    /* the time, and the base the made SCTs' stamps start from (the fixture's when the time is out of range) */
    const int64_t times[4] = { TR_TIME, TR_TIME - 30 * DAY, raw, CT_TIME_MAX };
    const int64_t time = times[(control >> 3) & 3];
    const int time_ok = time >= 0 && time <= CT_TIME_MAX;
    m.time_ms = (uint64_t)(time_ok ? time : TR_TIME) * 1000u;
    m.issued = (control >> 2) & 1;
    if (m.issued)
        memcpy(m.issuer_hash, signing_hash, 32);
    made_count = (size_t)(control >> 5);
    for (size_t i = 0; i < MADE_MAX; i++)
        made[i].route = ROUTE_NONE;

    /* the certificate */
    const uint8_t *cert;
    size_t cert_length;
    int constructed = (control & 3) >= 2, critical = 0;
    ext_spec exts[9];
    size_t ext_count = 0;
    int64_t built_not_after = 0;
    if ((control & 3) == 0) {
        cert = place(PART_CERT, tr_leaf, sizeof tr_leaf);
        cert_length = sizeof tr_leaf;
    } else if (!constructed) {
        cert = place(PART_CERT, item[2], item_length[2]);
        cert_length = item_length[2];
    } else {
        cert_length = construct(item[2], item_length[2], m.time_ms, (uint64_t)raw, data + 18, made_count, exts, &ext_count, &critical,
                                &built_not_after);
        cert = place(PART_CERT, cert_room, cert_length);
    }
    m.cert = cert;
    m.cert_length = cert_length;
    httpasm_certificate c;
    httpasm_x509_extensions x;
    int reads = httpasm_certificate_read(&c, cert, cert_length) == 0;
    int extensions_read = reads && httpasm_certificate_extensions(&x, &c) == 0;
    FUZZ_CHECK(!constructed || extensions_read, "a constructed certificate did not read");
    m.not_before = reads ? c.not_before : 0;
    m.not_after = reads ? c.not_after : 0;
    const uint8_t *own = NULL;
    size_t own_length = 0;
    int has_own = 0;
    if (reads) {
        FUZZ_CHECK(cert_tbs(cert, cert_length, &m.tbs, &m.tbs_length) == 0 && m.tbs == c.tbs && m.tbs_length == c.tbs_length,
                   "the TBSCertificate walked otherwise");
        /* the precertificates' TBSCertificates; a constructed one's as the harness assembled them */
        size_t pre1 = ref_tbs(cert, cert_length, oid_sct_list, sizeof oid_sct_list, skip_room);
        FUZZ_CHECK(pre1 != 0, "ref_tbs could not walk a certificate the library read");
        if (constructed)
            FUZZ_CHECK(pre1 == m.pre1_length && memcmp(skip_room, pre1_room, pre1) == 0,
                       "ref_tbs' precertificate is not the one assembled without the SCT list");
        memcpy(pre1_room, skip_room, pre1);
        m.pre1_length = pre1;
        m.pre2_length = ref_tbs(cert, cert_length, oid_transparency, sizeof oid_transparency, pre2_room);
        if (constructed) {
            static uint8_t list_copy[LIST_ROOM];
            const uint8_t *l = NULL;
            size_t ll = 0;
            if (ref_own_list(cert, cert_length, &l, &ll) == 1)
                memcpy(list_copy, l, ll);
            size_t without = assemble(skip_room, exts, ext_count, EXT_TRANSPARENCY, list_copy, ll, critical, built_not_after);
            FUZZ_CHECK(without == m.pre2_length && memcmp(skip_room, pre2_room, without) == 0,
                       "ref_tbs' version 2 precertificate is not the one assembled without the Transparency Information");
        }
        has_own = ref_own_list(cert, cert_length, &own, &own_length);
        if (extensions_read) {
            int found = (x.present & HTTPASM_EXT_SCT_LIST) != 0;
            FUZZ_CHECK(found == (has_own == 1), "the own list found %d, the model %d", found, has_own);
            FUZZ_CHECK(!found || (x.sct_list == own && x.sct_list_length == own_length), "the own list is elsewhere");
        }
    }

    /* the logs: each one's init as the model says, the listed ones in order, then those listed twice */
    const int64_t sinces[8] = { 0, TR_TIME - 365 * DAY, TR_TIME - 20 * DAY, TR_TIME, TR_TIME + 365 * DAY, (int64_t)(fixture_stamp / 1000),
                                -1, CT_TIME_MAX + 1 };
    const int64_t na = m.not_after;
    const int64_t intervals[8][2] = { { 0, 0 }, { na, na + 1 }, { na - 1, na }, { na + 1, na + 100 }, { na - 100, na + 100 }, { 5, 5 },
                                      { 0, na }, { 0, na + 1 } };
    int twice[LOGS] = { 0 };
    m.listed = 0;
    for (int pass = 0; pass < 2; pass++) {
        for (int i = 0; i < LOGS; i++) {
            uint8_t a = data[4 + 2 * i], b = data[5 + 2 * i];
            if (pass == 1 && !twice[i])
                continue;
            log_config config = { .state = (a & 7) == 6 ? HTTPASM_CT_LOG_USABLE : (a & 7) == 7 ? 6u : (uint32_t)(a & 7),
                                  .operator_id = (a >> 3) & 3,
                                  .since = sinces[a >> 5],
                                  .from = intervals[b & 7][0],
                                  .until = intervals[b & 7][1] };
            if (pass == 1) {
                /* the second listing: another state, no retirement, no interval - never the one found */
                config = (log_config){ .state = config.state == HTTPASM_CT_LOG_USABLE ? HTTPASM_CT_LOG_REJECTED : HTTPASM_CT_LOG_USABLE,
                                       .operator_id = 3 - config.operator_id };
            } else if (b & 8) {
                continue;                       /* left out of the list */
            }
            int want = config.state > HTTPASM_CT_LOG_REJECTED || config.since < 0 || config.since > CT_TIME_MAX
                               || ((config.from | config.until) != 0 && config.until <= config.from)
                           ? -1
                           : 0;
            httpasm_ct_log *log = &logs[m.listed];
            memset(log, 0, sizeof *log);
            log->key = specs[i].key;
            log->key_length = specs[i].key_length;
            log->oid = specs[i].oid;
            log->oid_length = specs[i].oid_length;
            log->operator_id = config.operator_id;
            log->state = config.state;
            log->state_since = config.since;
            log->accepts_from = config.from;
            log->accepts_until = config.until;
            int got = httpasm_ct_log_init(log);
            FUZZ_CHECK(got == want, "log %d: init %d, the model %d", i, got, want);
            if (got != 0)
                continue;
            FUZZ_CHECK(memcmp(log->id, specs[i].id, 32) == 0, "log %d: its id", i);
            FUZZ_CHECK(memcmp(&log->public_key, &specs[i].public_key, sizeof log->public_key) == 0, "log %d: its key read otherwise", i);
            m.spec[m.listed] = i;
            m.config[m.listed] = config;
            m.listed++;
            if (pass == 0)
                twice[i] = (b >> 4) & 1;
        }
    }

    /* the made SCTs (those not made into a constructed certificate's own list), over the certificate as read */
    if (reads) {
        for (size_t i = 0; i < made_count; i++) {
            if (made[i].route == ROUTE_OWN)
                continue;
            make(&made[i], data[18 + i], m.time_ms, (uint64_t)raw);
            made[i].route = i % 2 == 0 ? ROUTE_TLS : ROUTE_OCSP;
        }
    } else {
        made_count = 0;
    }

    /* the delivered lists */
    const uint8_t *tls = NULL, *ocsp = NULL;
    size_t tls_length = 0, ocsp_length = 0;
    switch (lists & 3) {
    case 1:
        tls = place(PART_TLS, item[0], tls_length = item_length[0]);
        break;
    case 2:
        tls_length = build_list(tls_room, ROUTE_TLS, item[0], item_length[0]);
        tls = place(PART_TLS, tls_room, tls_length);
        break;
    case 3:
        tls = place(PART_TLS, tr_rsa_tls, tls_length = sizeof tr_rsa_tls);
        break;
    }
    switch ((lists >> 2) & 3) {
    case 1:
        ocsp = place(PART_OCSP, item[1], ocsp_length = item_length[1]);
        break;
    case 2:
        ocsp_length = build_list(ocsp_room, ROUTE_OCSP, item[1], item_length[1]);
        ocsp = place(PART_OCSP, ocsp_room, ocsp_length);
        break;
    case 3:
        ocsp = place(PART_OCSP, tr_rsa_tls, ocsp_length = sizeof tr_rsa_tls);
        break;
    }
    httpasm_ct_input input = { .certificate = cert,
                               .certificate_length = cert_length,
                               .tls = tls,
                               .tls_length = tls_length,
                               .ocsp = ocsp,
                               .ocsp_length = ocsp_length,
                               .time = time };
    if (m.issued) {
        input.issuer_key = place(PART_ISSUER, tr_issuer, sizeof tr_issuer);
        input.issuer_key_length = sizeof tr_issuer;
    }

    /* every list walked as the model walks it */
    if (has_own == 1)
        walk_compare(own, own_length, "the own list");
    if (tls != NULL)
        walk_compare(tls, tls_length, "the TLS list");
    if (ocsp != NULL)
        walk_compare(ocsp, ocsp_length, "the staple's list");
    for (size_t i = 0; i < made_count; i++) {
        uint8_t one[2 + ITEM_ROOM];
        one[0] = (uint8_t)(made[i].length >> 8);
        one[1] = (uint8_t)made[i].length;
        memcpy(one + 2, made[i].item, made[i].length);
        FUZZ_CHECK(walk_compare(one, 2 + made[i].length, "a made SCT") == 1, "made SCT %zu did not read", i);
    }

    /* each made SCT from each source: the library as the model, the model as the harness made it */
    if (reads && time_ok) {
        for (size_t i = 0; i < made_count; i++) {
            ref_cursor rc;
            httpasm_sct s;
            uint8_t one[2 + ITEM_ROOM];
            one[0] = (uint8_t)(made[i].length >> 8);
            one[1] = (uint8_t)made[i].length;
            memcpy(one + 2, made[i].item, made[i].length);
            ref_init(&rc, one, 2 + made[i].length);
            ref_next(&rc, &s);
            for (int source = HTTPASM_SCT_EMBEDDED; source <= HTTPASM_SCT_OCSP; source++) {
                int found, why = ref_judge(&s, source, &found);
                check_verify(&s, source, &input, logs, why, found);
                if (why == HTTPASM_SCT_VALID || why == HTTPASM_SCT_SIGNATURE)
                    FUZZ_CHECK((why == HTTPASM_SCT_VALID) == made_valid(&made[i], source),
                               "made SCT %zu (kind %d, flipped %d) from source %d: %d", i, made[i].kind, made[i].corrupt, source, why);
            }
        }
    } else if (made_count != 0) {
        /* refused: an out-of-range time (the certificate reads: made SCTs exist only then) */
        ref_cursor rc;
        httpasm_sct s;
        uint8_t one[2 + ITEM_ROOM];
        one[0] = (uint8_t)(made[0].length >> 8);
        one[1] = (uint8_t)made[0].length;
        memcpy(one + 2, made[0].item, made[0].length);
        ref_init(&rc, one, 2 + made[0].length);
        ref_next(&rc, &s);
        const httpasm_ct_log *log = (const httpasm_ct_log *)1;
        FUZZ_CHECK(httpasm_sct_verify(&s, HTTPASM_SCT_TLS, &input, m.listed ? logs : NULL, m.listed, &log) == -1 && log == (const httpasm_ct_log *)1,
                   "sct_verify judged at a time out of range");
    }

    /* the policy, and httpasm_ct_check's expected answer and result */
    static const uint32_t short_days[4] = { 0, 90, 365, 1 };
    httpasm_ct_policy policy = { .short_days = short_days[lists >> 6],
                                 .short_count = (uint8_t)(counts & 3),
                                 .long_count = (uint8_t)((counts >> 2) & 3),
                                 .delivered_count = (uint8_t)((counts >> 4) & 3),
                                 .operators = (uint8_t)(counts >> 6),
                                 .flags = (lists >> 5) & 1 ? HTTPASM_CT_ANY_LOG : 0 };
    const httpasm_ct_policy *use = (lists >> 4) & 1 ? NULL : &policy;
    int expected = -2;
    tally t;
    memset(&t, 0, sizeof t);
    if (time_ok && extensions_read) {
        uint32_t days = use && use->short_days ? use->short_days : 180, shorter = use && use->short_count ? use->short_count : 2;
        uint32_t longer = use && use->long_count ? use->long_count : 3, delivered = use && use->delivered_count ? use->delivered_count : 2;
        uint32_t operators = use && use->operators ? use->operators : 2, flags = use ? use->flags : 0;
        t.r.needed = m.not_after - m.not_before > (int64_t)days * DAY ? longer : shorter;
        if (has_own == 1)
            model_source(&t, HTTPASM_SCT_EMBEDDED, own, own_length, &input, logs);
        if (tls != NULL)
            model_source(&t, HTTPASM_SCT_TLS, tls, tls_length, &input, logs);
        if (ocsp != NULL)
            model_source(&t, HTTPASM_SCT_OCSP, ocsp, ocsp_length, &input, logs);
        t.r.embedded = t.own_count;
        t.r.delivered = t.delivered_count;
        int own_current, delivered_current;
        uint32_t own_operators = rule(t.own, t.own_count, &own_current);
        uint32_t delivered_operators = rule(t.delivered, t.delivered_count, &delivered_current);
        uint32_t own_verdict = verdict_of(t.own_count, t.r.needed, own_operators, own_current, operators, flags);
        uint32_t delivered_verdict = verdict_of(t.delivered_count, delivered, delivered_operators, delivered_current, operators, flags);
        expected = -1;
        if (own_verdict == HTTPASM_CT_COMPLIANT) {
            t.r.operators = own_operators;
            expected = 0;
        } else if (delivered_verdict == HTTPASM_CT_COMPLIANT) {
            t.r.operators = delivered_operators;
            expected = 0;
        } else if (t.own_count != 0) {
            t.r.verdict = own_verdict;
            t.r.operators = own_operators;
        } else {
            t.r.verdict = t.delivered_count != 0 ? delivered_verdict : HTTPASM_CT_NO_SCTS;
            t.r.operators = delivered_operators;
        }
    }

    /* httpasm_ct_check at every tier: the model's answer and result */
    for (size_t tier = 0; tier < FUZZ_TIERS; tier++) {
        httpasm_cpu_limit(fuzz_caps[tier]);
        httpasm_ct_result r;
        memset(&r, 0xA5, sizeof r);
        int got = httpasm_ct_check(&r, &input, m.listed ? logs : NULL, m.listed, use);
        FUZZ_CHECK(got == expected, "tier %zu: ct_check %d, the model %d", tier, got, expected);
        if (got == -2) {
            FUZZ_CHECK(untouched(&r, sizeof r, 0xA5), "tier %zu: a refusal wrote the result", tier);
            continue;
        }
        FUZZ_CHECK(r.count == t.r.count, "tier %zu: %u records, the model %u", tier, r.count, t.r.count);
        for (uint32_t i = 0; i < r.count; i++)
            FUZZ_CHECK(r.source[i] == t.r.source[i] && r.why[i] == t.r.why[i], "tier %zu: record %u (source %u, why %u), the model (%u, %u)",
                       tier, i, r.source[i], r.why[i], t.r.source[i], t.r.why[i]);
        FUZZ_CHECK(r.verdict == t.r.verdict && r.embedded == t.r.embedded && r.delivered == t.r.delivered && r.needed == t.r.needed
                       && r.operators == t.r.operators,
                   "tier %zu: verdict %u embedded %u delivered %u needed %u operators %u; the model %u %u %u %u %u", tier, r.verdict,
                   r.embedded, r.delivered, r.needed, r.operators, t.r.verdict, t.r.embedded, t.r.delivered, t.r.needed, t.r.operators);
        FUZZ_CHECK(memcmp(&r, &t.r, sizeof r) == 0, "tier %zu: the result's other octets (past its records: zero)", tier);
    }
    httpasm_cpu_limit(HTTPASM_CPU_CAP_V4);
    return 0;
}
