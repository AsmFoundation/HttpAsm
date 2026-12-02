/*
 * crl.c - fuzzes asn1/crl.asm and the CRL extensions of asn1/x509ext.asm (M3 step 4c):
 * httpasm_crl_read on the input, then httpasm_crl_extensions and a full walk of the entries with
 * httpasm_crl_cursor_init/httpasm_crl_next; and a cursor over the raw input, as over octets no
 * CRL read. For every input, at every CPU tier (fuzz.h), it requires:
 *   - the read's answer 0 or -1, the same at every tier with the same struct; on 0: every pointer
 *     inside the input, version 1 or 2, the flags known, the entries' counts coherent;
 *   - the extensions' answer 0 or -1, the same at every tier; on 0: every pointer inside the
 *     input, no bit past the known extensions, the critical among the present, the unknown
 *     critical among the unknown, at most one of the IDP's three scopes, the reasons within nine
 *     bits, a delta CRL without freshestCRL, entries naming an issuer only in an indirect CRL;
 *   - the walk: exactly the entries the read counted, each 1 until the end's 0 (never -1 on a CRL
 *     that read), every pointer inside the input, a reason within CRLReason (0-10 but 7), the bits
 *     known, the certificate issuer carried (an entry without its own has the one before it);
 *   - a cursor over the raw input: 1, 0 or -1, pointers inside the input, stopping at -1 or 0;
 *   - no read past the input: it sits against an inaccessible page;
 *   - (M3 step 7a: asn1/crlstore.asm) the CRL added to a CRL store of its own (a room of
 *     httpasm_crl_store_room's size for it): -1 when its read or its extensions refused it, else 1
 *     or -3, or -1 only for an issuer whose canonical form cannot be made - -3 exactly when one of
 *     RFC 5280's refusals holds, judged here apart (an unknown critical CRL or entry extension, a
 *     v2 CRL without cRLNumber or with a critical one, no nextUpdate, onlyContainsAttributeCerts, a
 *     serial twice for one certificate issuer's octets, a serial for more than 64 issuers: sorted
 *     here); on 1 every entry the walk met found again by httpasm_crl_record_find under its own
 *     certificate issuer (the CRL's when none was named, else the first directoryName named - an
 *     entry naming none is found by no Name), the entry found of that serial; a serial one octet
 *     longer found only when the CRL lists it; the same answers at every tier.
 */
#include "fuzz.h"

/* (7a) the entries' serials and certificate issuers as the walk met them, sorted here to find
 * twins apart from the store's own index */
typedef struct {
    const uint8_t *serial, *issuer;
    size_t serial_length, issuer_length;
} listing;
static listing listings[FUZZ_MAX / 8];
static int stores[FUZZ_TIERS];
static uint8_t canonical[8192];

static httpasm_crl crls[FUZZ_TIERS];
static httpasm_x509_crl_extensions extensions[FUZZ_TIERS];
static int reads[FUZZ_TIERS], answers[FUZZ_TIERS];
static uint64_t walks[FUZZ_TIERS];

/* walk: every entry of a CRL that read, checked; returns their count. */
static uint64_t walk(const httpasm_crl *crl, const uint8_t *in, size_t len)
{
    httpasm_crl_cursor cursor;
    httpasm_crl_entry entry;
    const uint8_t *issuer = NULL;
    size_t issuer_length = 0;
    uint64_t n = 0;
    httpasm_crl_cursor_init(&cursor, crl);
    for (;;) {
        int r = httpasm_crl_next(&cursor, &entry);
        if (r == 0)
            break;
        FUZZ_CHECK(r == 1, "a CRL that read walks to %d at entry %llu", r, (unsigned long long)n);
        FUZZ_CHECK(fuzz_within(entry.serial, entry.serial_length, in, len) && entry.serial_length > 0, "a serial outside");
        FUZZ_CHECK(fuzz_within(entry.certificate_issuer, entry.certificate_issuer_length, in, len), "an issuer outside");
        FUZZ_CHECK(entry.reason <= 10 && entry.reason != 7, "reason %u", entry.reason);
        FUZZ_CHECK((entry.present & ~7u) == 0 && (entry.critical & ~entry.present) == 0, "entry bits %x %x", entry.present, entry.critical);
        FUZZ_CHECK(entry.unknown_critical <= entry.unknown && entry.unknown <= HTTPASM_CRL_ENTRY_UNKNOWN_MAX, "entry unknown counts");
        FUZZ_CHECK((entry.present & HTTPASM_CRL_ENTRY_REASON) || entry.reason == 0, "a reason without its extension");
        FUZZ_CHECK((entry.present & HTTPASM_CRL_ENTRY_INVALIDITY_DATE) || entry.invalidity_date == 0, "a date without its extension");
        if (!(entry.present & HTTPASM_CRL_ENTRY_CERTIFICATE_ISSUER))
            FUZZ_CHECK(entry.certificate_issuer == issuer && entry.certificate_issuer_length == issuer_length, "the issuer not carried");
        else
            FUZZ_CHECK(entry.certificate_issuer != NULL, "an entry's own issuer missing");
        issuer = entry.certificate_issuer;
        issuer_length = entry.certificate_issuer_length;
        n++;
    }
    return n;
}

/* check: the invariants of a CRL that read, and of its extensions when they read. */
static void check(const httpasm_crl *crl, const httpasm_x509_crl_extensions *x, int answer, const uint8_t *in, size_t len)
{
    FUZZ_CHECK(crl->version == 1 || crl->version == 2, "version %u", crl->version);
    FUZZ_CHECK((crl->flags & ~HTTPASM_CRL_NEXT_UPDATE) == 0, "flags %x", crl->flags);
    FUZZ_CHECK((crl->flags & HTTPASM_CRL_NEXT_UPDATE) || crl->next_update == 0, "nextUpdate without its flag");
    FUZZ_CHECK(fuzz_within(crl->tbs, crl->tbs_length, in, len) && fuzz_within(crl->issuer, crl->issuer_length, in, len)
               && fuzz_within(crl->revoked, crl->revoked_length, in, len) && fuzz_within(crl->extensions, crl->extensions_length, in, len)
               && fuzz_within(crl->signature_algorithm, crl->signature_algorithm_length, in, len)
               && fuzz_within(crl->signature, crl->signature_length, in, len), "a CRL field outside the input");
    FUZZ_CHECK((crl->revoked == NULL) == (crl->entries == 0), "entries %llu, revoked %p", (unsigned long long)crl->entries, (const void *)crl->revoked);
    FUZZ_CHECK(crl->entry_issuers <= crl->entries && crl->entry_unknown_critical <= crl->entry_unknown, "entry counts");
    FUZZ_CHECK(crl->version == 2 || (crl->extensions == NULL && crl->entry_unknown == 0 && crl->entry_issuers == 0), "v1 with extensions");
    if (answer != 0)
        return;
    FUZZ_CHECK(x->present < (1u << 7) && (x->critical & ~x->present) == 0 && x->unknown_critical <= x->unknown, "CRL extension bits");
    FUZZ_CHECK((x->idp_flags & ~15u) == 0 && x->idp_reasons <= 0x1FF && x->idp_name_kind <= HTTPASM_DP_RELATIVE, "the IDP's fields");
    uint32_t scopes = x->idp_flags & (HTTPASM_IDP_USER_CERTS | HTTPASM_IDP_CA_CERTS | HTTPASM_IDP_ATTRIBUTE_CERTS);
    FUZZ_CHECK((scopes & (scopes - 1)) == 0, "two scopes");
    FUZZ_CHECK((x->present & (HTTPASM_CRL_EXT_DELTA_CRL_INDICATOR | HTTPASM_CRL_EXT_FRESHEST_CRL))
               != (HTTPASM_CRL_EXT_DELTA_CRL_INDICATOR | HTTPASM_CRL_EXT_FRESHEST_CRL), "freshestCRL in a delta CRL");
    FUZZ_CHECK(crl->entry_issuers == 0 || (x->idp_flags & HTTPASM_IDP_INDIRECT), "entry issuers in a CRL not indirect");
    const uint8_t *const *pointers = (const uint8_t *const *)&x->authority_key_id;
    for (size_t i = 0; i < 9; i++)
        FUZZ_CHECK(fuzz_within(pointers[2 * i], (size_t)pointers[2 * i + 1], in, len), "extension field %zu outside", i);
    FUZZ_CHECK((x->present & HTTPASM_CRL_EXT_CRL_NUMBER) ? x->crl_number_length > 0 && !(x->crl_number[0] & 0x80) : x->crl_number == NULL, "the number");
}

/* raw: a cursor over the input itself, as over octets no CRL read; stops at -1 or the end. */
static void raw(const uint8_t *in, size_t len)
{
    httpasm_crl crl;
    memset(&crl, 0, sizeof crl);
    crl.revoked = in;
    crl.revoked_length = len;
    httpasm_crl_cursor cursor;
    httpasm_crl_entry entry;
    httpasm_crl_cursor_init(&cursor, &crl);
    for (int i = 0; i < 4096; i++) {
        int r = httpasm_crl_next(&cursor, &entry);
        FUZZ_CHECK(r >= -1 && r <= 1, "raw cursor answer %d", r);
        if (r != 1)
            return;
        FUZZ_CHECK(fuzz_within(entry.serial, entry.serial_length, in, len)
                   && fuzz_within(entry.certificate_issuer, entry.certificate_issuer_length, in, len), "a raw entry outside");
    }
}

/* listing_compare: qsort's order of listings - by serial (its length, then its octets), then by
 * certificate issuer (none first, then its length, then its octets): crlstore.asm's own order. */
static int listing_compare(const void *a, const void *b)
{
    const listing *x = a, *y = b;
    if (x->serial_length != y->serial_length)
        return x->serial_length < y->serial_length ? -1 : 1;
    int c = memcmp(x->serial, y->serial, x->serial_length);
    if (c != 0)
        return c;
    if (x->issuer_length != y->issuer_length)
        return x->issuer_length < y->issuer_length ? -1 : 1;
    return x->issuer_length == 0 ? 0 : memcmp(x->issuer, y->issuer, x->issuer_length);
}

/* first_directory: the first directoryName of GeneralNames' contents [p, p + n) into *name, *length;
 * 0 when there is none (or a name does not read). */
static int first_directory(const uint8_t *p, size_t n, const uint8_t **name, size_t *length)
{
    httpasm_general_name gn;
    size_t at = 0;
    while (at < n) {
        int64_t l = httpasm_general_name_read(&gn, p + at, n - at, 0);
        if (l < 0)
            return 0;
        if (gn.kind == HTTPASM_GN_DIRECTORY) {
            *name = gn.value;
            *length = gn.value_length;
            return 1;
        }
        at += (size_t)l;
    }
    return 0;
}

/* stored: (7a) the CRL added to a store of its own, every invariant of this file's header checked;
 * returns the add's answer. */
static int stored(const uint8_t *in, size_t len, const httpasm_crl *crl, const httpasm_x509_crl_extensions *x, int read, int answer)
{
    size_t room = httpasm_crl_store_room(1, read == 0 ? crl->entries : 0, len);
    uint8_t *memory = malloc(room);
    if (memory == NULL)
        abort();
    httpasm_crl_store store;
    FUZZ_CHECK(httpasm_crl_store_init(&store, memory, room) == 0, "the store refused its room");
    int added = httpasm_crl_store_add(&store, in, len);
    if (read != 0 || answer != 0) {
        FUZZ_CHECK(added == -1, "a CRL that does not read added %d", added);
        free(memory);
        return added;
    }
    FUZZ_CHECK(added == 1 || added == -3 || added == -1, "added %d", added);
    if (added == -1) {
        /* only an issuer whose canonical form cannot be made */
        FUZZ_CHECK(httpasm_name_canonical(canonical, sizeof canonical, crl->issuer, crl->issuer_length) < 0, "refused, -1, an issuer of a form");
        free(memory);
        return added;
    }
    /* RFC 5280's refusals, judged apart */
    int refused = x->unknown_critical != 0 || crl->entry_unknown_critical != 0
                  || (crl->version == 2 && !(x->present & HTTPASM_CRL_EXT_CRL_NUMBER)) || (x->critical & HTTPASM_CRL_EXT_CRL_NUMBER)
                  || !(crl->flags & HTTPASM_CRL_NEXT_UPDATE) || (x->idp_flags & HTTPASM_IDP_ATTRIBUTE_CERTS);
    size_t n = 0;
    httpasm_crl_cursor cursor;
    httpasm_crl_entry entry;
    httpasm_crl_cursor_init(&cursor, crl);
    while (httpasm_crl_next(&cursor, &entry) == 1 && n < sizeof listings / sizeof listings[0]) {
        listings[n].serial = entry.serial;
        listings[n].serial_length = entry.serial_length;
        listings[n].issuer = entry.certificate_issuer;
        listings[n].issuer_length = entry.certificate_issuer_length;
        n++;
    }
    qsort(listings, n, sizeof listings[0], listing_compare);
    size_t run = 1;
    for (size_t i = 1; i < n && !refused; i++) {
        const listing *a = &listings[i - 1], *b = &listings[i];
        if (a->serial_length == b->serial_length && memcmp(a->serial, b->serial, a->serial_length) == 0) {
            if (++run > 64 || listing_compare(a, b) == 0)
                refused = 1;                        /* for too many issuers, or twice for one */
        } else {
            run = 1;
        }
    }
    FUZZ_CHECK(refused == (added == -3), "added %d where RFC 5280's refusals say %d", added, refused);
    if (added == 1) {
        const httpasm_crl_record *record = httpasm_crl_store_record(&store, 0);
        httpasm_crl_cursor_init(&cursor, crl);
        static uint8_t longer[64];
        while (httpasm_crl_next(&cursor, &entry) == 1) {
            const uint8_t *name = crl->issuer;
            size_t name_length = crl->issuer_length;
            if (entry.certificate_issuer != NULL && !first_directory(entry.certificate_issuer, entry.certificate_issuer_length, &name, &name_length))
                continue;                           /* a certificate issuer of no Name: no certificate's */
            httpasm_crl_entry found;
            FUZZ_CHECK(httpasm_crl_record_find(record, &found, entry.serial, entry.serial_length, name, name_length) == 1,
                       "a listed serial not found");
            FUZZ_CHECK(found.serial_length == entry.serial_length && memcmp(found.serial, entry.serial, entry.serial_length) == 0,
                       "found another serial");
            if (entry.serial_length < sizeof longer) {
                memcpy(longer, entry.serial, entry.serial_length);
                longer[entry.serial_length] = 0x5A;
                listing key = { longer, NULL, entry.serial_length + 1, 0 };
                int listed = 0;
                for (size_t i = 0; i < n && !listed; i++)
                    listed = listings[i].serial_length == key.serial_length && memcmp(listings[i].serial, longer, key.serial_length) == 0;
                int got = httpasm_crl_record_find(record, &found, longer, entry.serial_length + 1, name, name_length);
                FUZZ_CHECK(got == 0 || listed, "a serial no entry lists found");
            }
        }
    }
    free(memory);
    return added;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > FUZZ_MAX)
        return 0;
    const uint8_t *in = fuzz_place(data, size);
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        memset(&crls[t], 0, sizeof crls[t]);
        memset(&extensions[t], 0, sizeof extensions[t]);
        reads[t] = httpasm_crl_read(&crls[t], in, size);
        FUZZ_CHECK(reads[t] == 0 || reads[t] == -1, "read %d", reads[t]);
        answers[t] = -1;
        walks[t] = 0;
        if (reads[t] == 0) {
            answers[t] = httpasm_crl_extensions(&extensions[t], &crls[t]);
            FUZZ_CHECK(answers[t] == 0 || answers[t] == -1, "extensions %d", answers[t]);
            check(&crls[t], &extensions[t], answers[t], in, size);
            walks[t] = walk(&crls[t], in, size);
            FUZZ_CHECK(walks[t] == crls[t].entries, "walked %llu of %llu", (unsigned long long)walks[t], (unsigned long long)crls[t].entries);
        }
        stores[t] = stored(in, size, &crls[t], &extensions[t], reads[t], answers[t]);
        raw(in, size);
    }
    for (size_t t = 1; t < FUZZ_TIERS; t++) {
        FUZZ_CHECK(reads[t] == reads[0] && answers[t] == answers[0] && walks[t] == walks[0] && stores[t] == stores[0],
                   "tier %zu answers otherwise", t);
        FUZZ_CHECK(reads[t] != 0 || memcmp(&crls[t], &crls[0], sizeof crls[0]) == 0, "tier %zu reads otherwise", t);
        FUZZ_CHECK(answers[t] != 0 || memcmp(&extensions[t], &extensions[0], sizeof extensions[0]) == 0, "tier %zu's extensions differ", t);
    }
    httpasm_cpu_limit(HTTPASM_CPU_CAP_V4);
    return 0;
}
