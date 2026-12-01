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
 *   - no read past the input: it sits against an inaccessible page.
 */
#include "fuzz.h"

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
        raw(in, size);
    }
    for (size_t t = 1; t < FUZZ_TIERS; t++) {
        FUZZ_CHECK(reads[t] == reads[0] && answers[t] == answers[0] && walks[t] == walks[0], "tier %zu answers otherwise", t);
        FUZZ_CHECK(reads[t] != 0 || memcmp(&crls[t], &crls[0], sizeof crls[0]) == 0, "tier %zu reads otherwise", t);
        FUZZ_CHECK(answers[t] != 0 || memcmp(&extensions[t], &extensions[0], sizeof extensions[0]) == 0, "tier %zu's extensions differ", t);
    }
    httpasm_cpu_limit(HTTPASM_CPU_CAP_V4);
    return 0;
}
