/*
 * x509ext.c - fuzzes asn1/x509ext.asm (M3 step 4b): httpasm_certificate_extensions on every
 * certificate httpasm_certificate_read takes, and the readers of the structures inside extensions
 * - httpasm_general_name_read (both forms), httpasm_general_subtree_read, httpasm_policy_read,
 * httpasm_policy_mapping_read, httpasm_distribution_point_read, httpasm_access_description_read -
 * on what the extensions recorded and on the raw input itself.
 *
 * The input is a certificate's DER (and, for the readers, any octets). For every input, at every
 * CPU tier (fuzz.h), it requires:
 *   - the extensions' answer 0 or -1, the same at every tier, with the same struct;
 *   - on 0: every pointer the struct holds inside the input (or NULL with length 0); the critical
 *     bits among the present ones, no bit past the known extensions; the unknown critical ones
 *     among the unknown; cA 0 or 1; the counts -1 or non-negative, set only with their
 *     extension; keyUsage within its nine bits, set only with keyUsage present, never empty
 *     then; every structure recorded walking whole with its reader (each element read, the
 *     lengths tiling the contents exactly, every reader's own pointers inside the input), the
 *     AIA's OCSP responder and noRevAvail never together (RFC 9608);
 *   - every reader on the raw input: -1, or a length within it, its struct's pointers inside it;
 *   - no read past the input: it sits against an inaccessible page.
 */
#include "fuzz.h"

static httpasm_certificate cert;
static httpasm_x509_extensions tiers[FUZZ_TIERS];
static int answers[FUZZ_TIERS];
static int64_t raw[FUZZ_TIERS][7];

/* name_inside: a GeneralName's pointers inside the input. */
static int name_inside(const httpasm_general_name *n, const uint8_t *in, size_t len)
{
    return n->kind <= HTTPASM_GN_REGISTERED_ID && fuzz_within(n->value, n->value_length, in, len)
        && fuzz_within(n->other_type, n->other_type_length, in, len);
}

/* walk: reads contents [p, p + n) element by element with one reader (kind 0 names, 1 subtrees,
 * 2 policies, 3 mappings, 4 points, 5 descriptions); requires each element read and the lengths
 * to tile the contents exactly. Returns how many elements, and in *ocsp whether a description's
 * method is id-ad-ocsp. */
static size_t walk(int kind, const uint8_t *p, size_t n, const uint8_t *in, size_t len, int *ocsp)
{
    static const uint8_t id_ad_ocsp[8] = { 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01 };
    size_t at = 0, count = 0;
    while (at < n) {
        int64_t r = -1;
        httpasm_general_name name;
        httpasm_policy_information policy;
        httpasm_policy_mapping mapping;
        httpasm_distribution_point point;
        httpasm_access_description description;
        switch (kind) {
        case 0:
            r = httpasm_general_name_read(&name, p + at, n - at, 0);
            FUZZ_CHECK(r < 0 || name_inside(&name, in, len), "a name outside the input");
            break;
        case 1:
            r = httpasm_general_subtree_read(&name, p + at, n - at);
            FUZZ_CHECK(r < 0 || name_inside(&name, in, len), "a subtree outside the input");
            break;
        case 2:
            r = httpasm_policy_read(&policy, p + at, n - at);
            FUZZ_CHECK(r < 0 || (fuzz_within(policy.id, policy.id_length, in, len)
                                 && fuzz_within(policy.qualifiers, policy.qualifiers_length, in, len)), "a policy outside");
            break;
        case 3:
            r = httpasm_policy_mapping_read(&mapping, p + at, n - at);
            FUZZ_CHECK(r < 0 || (fuzz_within(mapping.issuer_domain, mapping.issuer_domain_length, in, len)
                                 && fuzz_within(mapping.subject_domain, mapping.subject_domain_length, in, len)), "a mapping outside");
            break;
        case 4:
            r = httpasm_distribution_point_read(&point, p + at, n - at);
            FUZZ_CHECK(r < 0 || (point.name_kind <= HTTPASM_DP_RELATIVE && fuzz_within(point.name, point.name_length, in, len)
                                 && fuzz_within(point.crl_issuer, point.crl_issuer_length, in, len)
                                 && (point.name_kind != HTTPASM_DP_NONE || point.crl_issuer != NULL)), "a point outside, or of reasons alone");
            break;
        default:
            r = httpasm_access_description_read(&description, p + at, n - at);
            FUZZ_CHECK(r < 0 || (fuzz_within(description.method, description.method_length, in, len)
                                 && name_inside(&description.location, in, len)), "a description outside");
            if (r > 0 && description.method_length == 8 && memcmp(description.method, id_ad_ocsp, 8) == 0)
                *ocsp = 1;
            break;
        }
        FUZZ_CHECK(r > 0 && (size_t)r <= n - at, "reader %d: %lld at %zu of %zu", kind, (long long)r, at, n);
        at += (size_t)r;
        count++;
    }
    return count;
}

/* check: the invariants of a struct the extensions answered 0 for. */
static void check(const httpasm_x509_extensions *x, const uint8_t *in, size_t len)
{
    FUZZ_CHECK((x->critical & ~x->present) == 0 && x->present < (1u << 21), "bits: present %x, critical %x", x->present, x->critical);
    FUZZ_CHECK(x->unknown_critical <= x->unknown, "unknown counts");
    FUZZ_CHECK(x->ca <= 1 && x->path_length >= -1 && x->require_explicit_policy >= -1 && x->inhibit_policy_mapping >= -1
               && x->inhibit_any_policy >= -1, "values");
    FUZZ_CHECK((x->present & HTTPASM_EXT_KEY_USAGE) ? x->key_usage != 0 && x->key_usage < 512 : x->key_usage == 0, "keyUsage");
    FUZZ_CHECK((x->present & HTTPASM_EXT_BASIC_CONSTRAINTS) || (x->ca == 0 && x->path_length == -1), "basicConstraints");
    FUZZ_CHECK((x->present & HTTPASM_EXT_INHIBIT_ANY_POLICY) || x->inhibit_any_policy == -1, "inhibitAnyPolicy");
    FUZZ_CHECK((x->present & HTTPASM_EXT_POLICY_CONSTRAINTS) || (x->require_explicit_policy == -1 && x->inhibit_policy_mapping == -1), "policyConstraints");
    FUZZ_CHECK((x->present & HTTPASM_EXT_EXT_KEY_USAGE) || x->ext_key_usage == 0, "extKeyUsage");
    const uint8_t *const *pointers = (const uint8_t *const *)&x->subject_key_id;
    for (size_t i = 0; i < 17; i++)
        FUZZ_CHECK(fuzz_within(pointers[2 * i], (size_t)pointers[2 * i + 1], in, len), "field %zu outside the input", i);
    int ocsp = 0, none = 0;
    walk(0, x->subject_alt_names, x->subject_alt_names_length, in, len, &none);
    walk(0, x->issuer_alt_names, x->issuer_alt_names_length, in, len, &none);
    walk(0, x->authority_cert_issuer, x->authority_cert_issuer_length, in, len, &none);
    walk(1, x->permitted_subtrees, x->permitted_subtrees_length, in, len, &none);
    walk(1, x->excluded_subtrees, x->excluded_subtrees_length, in, len, &none);
    walk(2, x->policies, x->policies_length, in, len, &none);
    walk(3, x->policy_mappings, x->policy_mappings_length, in, len, &none);
    walk(4, x->crl_distribution_points, x->crl_distribution_points_length, in, len, &none);
    walk(4, x->freshest_crl, x->freshest_crl_length, in, len, &none);
    walk(5, x->authority_info_access, x->authority_info_access_length, in, len, &ocsp);
    walk(5, x->subject_info_access, x->subject_info_access_length, in, len, &none);
    FUZZ_CHECK(!(ocsp && (x->present & HTTPASM_EXT_NO_REV_AVAIL)), "noRevAvail beside an OCSP responder (RFC 9608)");
    FUZZ_CHECK(!((x->present & HTTPASM_EXT_NO_REV_AVAIL) && (x->ca || (x->present & (HTTPASM_EXT_CRL_DISTRIBUTION_POINTS | HTTPASM_EXT_FRESHEST_CRL)))),
               "noRevAvail beside cA or a CRL (RFC 9608)");
}

/* readers: each reader on the raw input; their answers into out[0..7). */
static void readers(const uint8_t *in, size_t len, int64_t *out)
{
    httpasm_general_name name;
    httpasm_policy_information policy;
    httpasm_policy_mapping mapping;
    httpasm_distribution_point point;
    httpasm_access_description description;
    out[0] = httpasm_general_name_read(&name, in, len, 0);
    FUZZ_CHECK(out[0] < 0 || ((size_t)out[0] <= len && name_inside(&name, in, len)), "name");
    out[1] = httpasm_general_name_read(&name, in, len, HTTPASM_GENERAL_NAME_SUBTREE);
    FUZZ_CHECK(out[1] < 0 || ((size_t)out[1] <= len && name_inside(&name, in, len)), "subtree name");
    out[2] = httpasm_general_subtree_read(&name, in, len);
    FUZZ_CHECK(out[2] < 0 || ((size_t)out[2] <= len && name_inside(&name, in, len)), "subtree");
    out[3] = httpasm_policy_read(&policy, in, len);
    FUZZ_CHECK(out[3] < 0 || ((size_t)out[3] <= len && fuzz_within(policy.id, policy.id_length, in, len)), "policy");
    out[4] = httpasm_policy_mapping_read(&mapping, in, len);
    FUZZ_CHECK(out[4] < 0 || (size_t)out[4] <= len, "mapping");
    out[5] = httpasm_distribution_point_read(&point, in, len);
    FUZZ_CHECK(out[5] < 0 || ((size_t)out[5] <= len && fuzz_within(point.name, point.name_length, in, len)), "point");
    out[6] = httpasm_access_description_read(&description, in, len);
    FUZZ_CHECK(out[6] < 0 || ((size_t)out[6] <= len && name_inside(&description.location, in, len)), "description");
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > FUZZ_MAX)
        return 0;
    const uint8_t *in = fuzz_place(data, size);
    int read = httpasm_certificate_read(&cert, in, size);
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        answers[t] = 0;
        memset(&tiers[t], 0, sizeof tiers[t]);
        if (read == 0) {
            answers[t] = httpasm_certificate_extensions(&tiers[t], &cert);
            FUZZ_CHECK(answers[t] == 0 || answers[t] == -1, "answer %d", answers[t]);
            if (answers[t] == 0)
                check(&tiers[t], in, size);
        }
        readers(in, size, raw[t]);
    }
    for (size_t t = 1; t < FUZZ_TIERS; t++) {
        FUZZ_CHECK(answers[t] == answers[0], "tier %zu answers otherwise", t);
        FUZZ_CHECK(answers[t] != 0 || memcmp(&tiers[t], &tiers[0], sizeof tiers[0]) == 0, "tier %zu reads otherwise", t);
        FUZZ_CHECK(memcmp(raw[t], raw[0], sizeof raw[0]) == 0, "tier %zu's readers answer otherwise", t);
    }
    httpasm_cpu_limit(HTTPASM_CPU_CAP_V4);
    return 0;
}
