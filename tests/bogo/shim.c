/*
 * shim.c - HttpAsm's shim for BoGo, BoringSSL's TLS test runner (ssl/test/runner; docs/DESIGN.md
 * M2 step 6c). The runner is a TLS implementation in Go, fault injection built in (its "Bugs"),
 * with thousands of test cases; for each it starts this program with flags that say what the
 * stack under test must do, and plays the other side itself. The protocol (ssl/test/PORTING.md):
 *
 *   - this program connects to the runner over TCP (127.0.0.1, or ::1 with -ipv6) on -port, writes
 *     -shim-id as 8 octets little-endian, then runs one TLS connection over the socket as a client
 *     or (-server) a server, through HttpAsm's sans-I/O engine (httpasm_tls13_*);
 *   - after the handshake it checks what the flags expect (-expect-version, -expect-curve-id,
 *     -expect-alpn, ...), exports keying material when asked, writes -shim-initial-write ("hello")
 *     when -shim-writes-first, then echoes: each read of up to 512 octets (-read-size) written back
 *     with every octet inverted (xor 0xff), until the peer's close_notify or its FIN;
 *   - with -resume-count N it makes N more connections, each resuming the session of the one
 *     before (a client offers the ticket it saved; a server keeps its ticket keys in-process);
 *   - it exits 0 on success, 1 on failure with the reason on stderr (the runner matches it loosely:
 *     run.sh passes -loose-errors), and 89 - "unimplemented" - for any flag it does not know or a
 *     feature the engine does not have (TLS 1.1 and older - RFC 8996 -, a client held to TLS 1.2,
 *     DTLS and QUIC, GREASE of RFC 8701, BoringSSL's cipher rules, ...): the runner skips such a
 *     test (-allow-unimplemented) instead of failing it. tests/bogo/config.json disables the tests
 *     a flag cannot tell apart (those whose runner side alone asks for TLS 1.1, say), and those
 *     whose expectations are BoringSSL's choices where ours differ, each with its reason.
 *
 * TLS 1.2 (M3 step 9d): the engine speaks it beside TLS 1.3 unless a flag holds it to one -
 * -min-version 0x0304 and -no-tls12 make HTTPASM_TLS_TLS13_ONLY, a server's -max-version 0x0303
 * and -no-tls13 HTTPASM_TLS_TLS12_ONLY; -expect-version checks httpasm_tls13_version. A TLS 1.2
 * client's session comes with CONNECTED (HTTPASM_TLS_EVENT_SESSION: its ticket came inside the
 * handshake); a renegotiation the engine refused (HTTPASM_TLS_EVENT_RENEGOTIATION, its warning
 * sent) fails the connection, as BoringSSL's default (renegotiation never) does.
 *
 * Flags take the -on-initial-, -on-resume- and -on-retry- prefixes (the first connection, the
 * resumptions, a client's 1-RTT retry after its 0-RTT was rejected); an unprefixed flag applies to
 * all three. -on-shim- applies a flag, -on-handshaker- skips it (no split handshakes here).
 *
 * The engine is driven as an application would drive it: records read from the socket into one
 * buffer and handed to httpasm_tls13_receive a whole record at a time, the output written back
 * whole after every call, application data copied out of the event before the next call (it lives
 * in the input). What the engine does not report directly is read off the wire: whether a
 * HelloRetryRequest went (-expect-hrr): the first ServerHello's random against RFC 9846 4.1.3's;
 * which versions a peer's ClientHello offers (one of TLS 1.1 or older alone: unimplemented).
 *
 * Usage: started by the runner (tests/bogo/run.sh), never by hand; built by run.sh against the
 * Release library (RPATH to it, as tests/native/build.sh's programs).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "httpasm.h"

/* EXIT_UNIMPLEMENTED: the runner's "this shim cannot run this test" (it skips the test). */
#define EXIT_UNIMPLEMENTED 89

/* ---- Small helpers. */

/* fail: prints the reason a connection failed (the runner shows stderr when a test fails) and
 * returns -1 for the caller to pass up.
 *   format, ...  printf's. */
static int fail(const char *format, ...)
{
    va_list args;
    va_start(args, format);
    fputs("httpasm shim: ", stderr);
    vfprintf(stderr, format, args);
    fputc('\n', stderr);
    va_end(args);
    return -1;
}

/* unimplemented: ends the program with the runner's "unimplemented" code, the reason on stderr
 * (which the runner shows with -allow-unimplemented's count).
 *   format, ...  printf's. */
static void unimplemented(const char *format, ...)
{
    va_list args;
    va_start(args, format);
    fputs("httpasm shim: unimplemented: ", stderr);
    vfprintf(stderr, format, args);
    fputc('\n', stderr);
    va_end(args);
    exit(EXIT_UNIMPLEMENTED);
}

/* blob: octets the shim owns (a base64 flag's value, a file's contents); NULL and 0 when unset. */
struct blob {
    uint8_t *data;
    size_t length;
};

/* base64_decode: a flag's base64 value (RFC 4648, padding optional) into a new blob. Returns 0,
 * or -1 for a character outside the alphabet.
 *   text  NUL-terminated; out  filled (malloc'd, freed never: the process is short-lived). */
static int base64_decode(const char *text, struct blob *out)
{
    size_t n = strlen(text);
    out->data = malloc(n / 4 * 3 + 3);
    out->length = 0;
    if (out->data == NULL)
        return -1;
    uint32_t bits = 0;
    int have = 0;
    for (size_t i = 0; i < n; i++) {
        char c = text[i];
        int v;
        if (c >= 'A' && c <= 'Z')
            v = c - 'A';
        else if (c >= 'a' && c <= 'z')
            v = c - 'a' + 26;
        else if (c >= '0' && c <= '9')
            v = c - '0' + 52;
        else if (c == '+')
            v = 62;
        else if (c == '/')
            v = 63;
        else if (c == '=')
            break;
        else
            return -1;
        bits = bits << 6 | (uint32_t)v;
        have += 6;
        if (have >= 8) {
            have -= 8;
            out->data[out->length++] = (uint8_t)(bits >> have);
        }
    }
    return 0;
}

/* read_file: a whole file into a new blob. Returns 0, or -1 (the reason printed).
 *   path  the file; out  filled. */
static int read_file(const char *path, struct blob *out)
{
    FILE *f = fopen(path, "rb");
    if (f == NULL)
        return fail("cannot open %s: %s", path, strerror(errno));
    size_t capacity = 4096;
    out->data = malloc(capacity);
    out->length = 0;
    for (;;) {
        if (out->data == NULL) {
            fclose(f);
            return fail("out of memory reading %s", path);
        }
        size_t got = fread(out->data + out->length, 1, capacity - out->length, f);
        out->length += got;
        if (out->length < capacity)
            break;
        capacity *= 2;
        out->data = realloc(out->data, capacity);
    }
    fclose(f);
    return 0;
}

/* ---- The flags. */

#define VECTOR_MAX 64       /* an int vector flag's entries at most (-curves takes 16 at most) */
#define ECH_SERVER_KEYS 8   /* -ech-server-config/-ech-server-key pairs at most */

/* ints: an int vector flag (each occurrence appends one value), set when it appeared at all. */
struct ints {
    int count;
    int set;
    int values[VECTOR_MAX];
};

/* blobs: a base64 vector flag (each occurrence appends one value). */
struct blobs {
    int count;
    struct blob values[ECH_SERVER_KEYS];
};

/* config: one connection's flags (the runner's TestConfig, the part this shim implements). Three
 * of them: the initial connection's, the resumptions', and a client's retry after a 0-RTT
 * rejection. Strings point into argv. */
struct config {
    /* the connection */
    int port, ipv6, server, resume_count;
    long long shim_id;
    int min_version, max_version, expect_version;
    /* (M3 step 9d) TLS 1.2: -no-tls13 / -no-tls12 (see version_flags), -cipher (TLS 1.2's suites:
     * our names alone, see cipher_twins), -expect-cipher (the suite's code, either version's) */
    int no_tls13, no_tls12, expect_cipher;
    const char *cipher;
    /* credentials (PEM files) */
    const char *cert_file, *key_file, *trust_cert, *expect_peer_cert_file;
    int require_any_client_certificate, verify_peer;
    /* negotiation */
    struct ints curves, ciphers, key_shares, signing_prefs, verify_prefs;
    int expect_curve_id, expect_peer_signature_algorithm;
    /* names and protocols */
    const char *host_name, *expect_server_name;
    int expect_no_server_name;
    const char *advertise_alpn, *select_alpn, *expect_alpn;
    int decline_alpn, expect_no_alpn_set;
    /* sessions and 0-RTT */
    int no_ticket, expect_session_miss, expect_no_session, resumption_delay;
    int enable_early_data, expect_accept_early_data, expect_reject_early_data, expect_no_offer_early_data,
        expect_ticket_supports_early_data;
    const char *expect_early_data_reason;
    int expect_hrr, expect_no_hrr;
    /* ECH */
    struct blob ech_config_list, expect_ech_retry_configs;
    int enable_ech_grease, expect_ech_accept, expect_no_ech_retry_configs;
    struct blobs ech_server_configs, ech_server_keys;
    struct ints ech_is_retry_config;
    /* the exchange */
    int shim_writes_first, shim_shuts_down, check_close_notify, read_size, key_update, key_update_before_read,
        write_different_record_sizes, max_send_fragment, repeat_shim_initial_write;
    const char *shim_initial_write;
    int export_keying_material, use_export_context;
    const char *export_label, *export_context;
    /* the largest certificate list taken (0: MESSAGE_DEFAULT, BoringSSL's default bound) */
    int max_cert_list;
    /* the runner's question at its start: can this shim split handshakes? (no) */
    int is_handshaker_supported;
};

/* Flag kinds: what a flag's value is and where it goes. NOOP flags are accepted and change
 * nothing here (an asynchronous I/O mode, an implicit handshake: the wire is the same); UNIMPL
 * ones end the program with 89 when they appear. */
enum kind { BOOL, INT, STRING, BASE64, INTS, BASE64S, NOOP, NOOP_PARAM, UNIMPL, UNIMPL_PARAM };

/* flag: one flag's name, kind and field (offsetof into struct config; unused by the last four
 * kinds). */
struct flag {
    const char *name;
    enum kind kind;
    size_t offset;
};

#define F(field) offsetof(struct config, field)

/* The flags this shim knows. A flag the runner passes and this list lacks is unimplemented
 * (89): the safe answer, since a flag ignored silently could turn a test's meaning around. */
static const struct flag flags[] = {
    { "-port", INT, F(port) },
    { "-ipv6", BOOL, F(ipv6) },
    { "-shim-id", INT, F(shim_id) },
    { "-server", BOOL, F(server) },
    { "-resume-count", INT, F(resume_count) },
    { "-min-version", INT, F(min_version) },
    { "-max-version", INT, F(max_version) },
    { "-expect-version", INT, F(expect_version) },
    { "-cert-file", STRING, F(cert_file) },
    { "-key-file", STRING, F(key_file) },
    { "-trust-cert", STRING, F(trust_cert) },
    { "-expect-peer-cert-file", STRING, F(expect_peer_cert_file) },
    { "-require-any-client-certificate", BOOL, F(require_any_client_certificate) },
    { "-verify-peer", BOOL, F(verify_peer) },
    { "-curves", INTS, F(curves) },
    { "-tls13-ciphers", INTS, F(ciphers) },
    { "-key-shares", INTS, F(key_shares) },
    { "-signing-prefs", INTS, F(signing_prefs) },
    { "-verify-prefs", INTS, F(verify_prefs) },
    { "-expect-curve-id", INT, F(expect_curve_id) },
    { "-expect-peer-signature-algorithm", INT, F(expect_peer_signature_algorithm) },
    { "-host-name", STRING, F(host_name) },
    { "-expect-server-name", STRING, F(expect_server_name) },
    { "-expect-no-server-name", BOOL, F(expect_no_server_name) },
    { "-advertise-alpn", STRING, F(advertise_alpn) },
    { "-select-alpn", STRING, F(select_alpn) },
    { "-expect-alpn", STRING, F(expect_alpn) },
    { "-decline-alpn", BOOL, F(decline_alpn) },
    { "-no-ticket", BOOL, F(no_ticket) },
    { "-expect-session-miss", BOOL, F(expect_session_miss) },
    { "-expect-no-session", BOOL, F(expect_no_session) },
    { "-resumption-delay", INT, F(resumption_delay) },
    { "-enable-early-data", BOOL, F(enable_early_data) },
    { "-expect-accept-early-data", BOOL, F(expect_accept_early_data) },
    { "-expect-reject-early-data", BOOL, F(expect_reject_early_data) },
    { "-expect-no-offer-early-data", BOOL, F(expect_no_offer_early_data) },
    { "-expect-ticket-supports-early-data", BOOL, F(expect_ticket_supports_early_data) },
    { "-expect-early-data-reason", STRING, F(expect_early_data_reason) },
    { "-expect-hrr", BOOL, F(expect_hrr) },
    { "-expect-no-hrr", BOOL, F(expect_no_hrr) },
    { "-ech-config-list", BASE64, F(ech_config_list) },
    { "-expect-ech-retry-configs", BASE64, F(expect_ech_retry_configs) },
    { "-expect-no-ech-retry-configs", BOOL, F(expect_no_ech_retry_configs) },
    { "-enable-ech-grease", BOOL, F(enable_ech_grease) },
    { "-expect-ech-accept", BOOL, F(expect_ech_accept) },
    { "-ech-server-config", BASE64S, F(ech_server_configs) },
    { "-ech-server-key", BASE64S, F(ech_server_keys) },
    { "-ech-is-retry-config", INTS, F(ech_is_retry_config) },
    { "-shim-writes-first", BOOL, F(shim_writes_first) },
    { "-shim-initial-write", STRING, F(shim_initial_write) },
    { "-repeat-shim-initial-write", INT, F(repeat_shim_initial_write) },
    { "-shim-shuts-down", BOOL, F(shim_shuts_down) },
    { "-check-close-notify", BOOL, F(check_close_notify) },
    { "-read-size", INT, F(read_size) },
    { "-key-update", BOOL, F(key_update) },
    { "-key-update-before-read", BOOL, F(key_update_before_read) },
    { "-write-different-record-sizes", BOOL, F(write_different_record_sizes) },
    { "-max-send-fragment", INT, F(max_send_fragment) },
    { "-export-keying-material", INT, F(export_keying_material) },
    { "-export-label", STRING, F(export_label) },
    { "-export-context", STRING, F(export_context) },
    { "-use-export-context", BOOL, F(use_export_context) },
    { "-is-handshaker-supported", BOOL, F(is_handshaker_supported) },
    /* the same on the wire here: synchronous I/O stands for BoringSSL's asynchronous modes, and
     * the handshake always runs before the exchange; TLS 1.3 needs no extended master secret
     * flag (BoringSSL reports it set), nor the old client-certificate callback (an API shape) */
    { "-async", NOOP, 0 },
    { "-implicit-handshake", NOOP, 0 },
    { "-handshake-twice", NOOP, 0 },
    { "-no-op-extra-handshake", NOOP, 0 },
    { "-no-tls11", NOOP, 0 },
    { "-no-tls1", NOOP, 0 },
    { "-expect-extended-master-secret", NOOP, 0 },
    /* (M3 step 9d) TLS 1.2's renegotiation_info is required both ways (RFC 5746: a peer without it
     * is refused), so every TLS 1.2 connection is "secure renegotiation"; TLS 1.3 has none to ask */
    { "-expect-secure-renegotiation", NOOP, 0 },
    { "-no-tls13", BOOL, F(no_tls13) },
    { "-no-tls12", BOOL, F(no_tls12) },
    { "-cipher", STRING, F(cipher) },
    { "-expect-cipher", INT, F(expect_cipher) },
    { "-use-old-client-cert-callback", NOOP, 0 },
    { "-expect-no-ech-name-override", NOOP, 0 },
    /* what the engine does not have: TLS 1.1 and older (RFC 8996), DTLS, QUIC (M4, ...), the client's
     * fallback signal (RFC 7507: our client never falls back), stapled OCSP and SCTs as BoringSSL's
     * flags give them, RFC 8701 GREASE and extension permutation, Channel ID, NPN, ALPS, SRTP, the
     * BoringSSL-only callbacks and hints, split handshakes, compliance policies, PSKs of TLS 1.2,
     * certificate selection among several credentials, raw public keys, PAKEs */
    { "-dtls", UNIMPL, 0 },
    { "-quic", UNIMPL, 0 },
    { "-fallback-scsv", UNIMPL, 0 },
    { "-enable-grease", UNIMPL, 0 },
    { "-permute-extensions", UNIMPL, 0 },
    { "-enable-ocsp-stapling", UNIMPL, 0 },
    { "-enable-signed-cert-timestamps", UNIMPL, 0 },
    { "-ocsp-response", UNIMPL_PARAM, 0 },
    { "-signed-cert-timestamps", UNIMPL_PARAM, 0 },
    { "-expect-ocsp-response", UNIMPL_PARAM, 0 },
    { "-expect-signed-cert-timestamps", UNIMPL_PARAM, 0 },
    { "-false-start", UNIMPL, 0 },
    { "-advertise-npn", UNIMPL_PARAM, 0 },
    { "-expect-next-proto", UNIMPL_PARAM, 0 },
    { "-select-next-proto", UNIMPL_PARAM, 0 },
    { "-application-settings", UNIMPL_PARAM, 0 },
    { "-expect-peer-application-settings", UNIMPL_PARAM, 0 },
    { "-srtp-profiles", UNIMPL_PARAM, 0 },
    { "-psk", UNIMPL_PARAM, 0 },
    { "-psk-identity", UNIMPL_PARAM, 0 },
    { "-send-channel-id", UNIMPL_PARAM, 0 },
    { "-enable-channel-id", UNIMPL, 0 },
    { "-expect-channel-id", UNIMPL_PARAM, 0 },
    { "-tls-unique", UNIMPL, 0 },
    { "-renegotiate-once", UNIMPL, 0 },
    { "-renegotiate-freely", UNIMPL, 0 },
    { "-renegotiate-ignore", UNIMPL, 0 },
    { "-renegotiate-explicit", UNIMPL, 0 },
    { "-expect-total-renegotiations", UNIMPL_PARAM, 0 },
    { "-expect-no-secure-renegotiation", UNIMPL, 0 },
    { "-handshaker-path", UNIMPL_PARAM, 0 },
    { "-handshake-hints", UNIMPL, 0 },
    { "-new-x509-credential", UNIMPL, 0 },
    { "-new-delegated-credential", UNIMPL, 0 },
    { "-new-psk-credential", UNIMPL, 0 },
    { "-new-rpk-credential", UNIMPL, 0 },
    { "-new-spake2plusv1-credential", UNIMPL, 0 },
    { "-delegated-credential", UNIMPL_PARAM, 0 },
    { "-install-cert-compression-algs", UNIMPL, 0 },
    { "-install-one-cert-compression-alg", UNIMPL_PARAM, 0 },
    { "-verify-fail", UNIMPL, 0 },
    { "-expect-verify-result", UNIMPL, 0 },
    { "-use-custom-verify-callback", UNIMPL, 0 },
    { "-send-alert", UNIMPL, 0 },
    { "-export-traffic-secrets", UNIMPL, 0 },
    { "-expect-ticket-age-skew", UNIMPL_PARAM, 0 },
    { "-expect-peer-verify-pref", UNIMPL_PARAM, 0 },
    { "-expect-ech-name-override", UNIMPL_PARAM, 0 },
    { "-max-cert-list", INT, F(max_cert_list) },
    { "-expect-msg-callback", UNIMPL_PARAM, 0 },
    { "-ticket-key", UNIMPL_PARAM, 0 },
    { "-use-ticket-callback", UNIMPL, 0 },
    { "-use-ticket-aead-callback", UNIMPL, 0 },
    { "-renew-ticket", UNIMPL, 0 },
    { "-skip-ticket", UNIMPL, 0 },
    { "-expect-ticket-renewal", UNIMPL, 0 },
    { "-use-early-callback", UNIMPL, 0 },
    { "-fail-early-callback", UNIMPL, 0 },
    { "-install-ddos-callback", UNIMPL, 0 },
    { "-fail-cert-callback", UNIMPL, 0 },
    { "-use-client-ca-list", UNIMPL_PARAM, 0 },
    { "-expect-client-ca-list", UNIMPL_PARAM, 0 },
    { "-read-with-unfinished-write", UNIMPL, 0 },
    { "-early-write-after-message", UNIMPL_PARAM, 0 },
    { "-select-empty-alpn", UNIMPL, 0 },
    { "-reject-alpn", UNIMPL, 0 },
    { "-expect-advertised-alpn", UNIMPL_PARAM, 0 },
    { "-allow-unknown-alpn-protos", UNIMPL, 0 },
    { "-curves-flags", UNIMPL_PARAM, 0 },
    { "-tls13-ciphers-flags", UNIMPL_PARAM, 0 },
    { "-no-key-shares", UNIMPL, 0 },
    { "-server-supported-groups-hint", UNIMPL_PARAM, 0 },
    { "-reject-unusable-ech-config", UNIMPL, 0 },
    { "-expect-certificate-types", UNIMPL_PARAM, 0 },
    { "-fips-202205", UNIMPL, 0 },
    { "-fips-202609", UNIMPL, 0 },
    { "-wpa-202304", UNIMPL, 0 },
    { "-cnsa-202407", UNIMPL, 0 },
    { "-cnsa1-202603", UNIMPL, 0 },
    { "-cnsa2-202603", UNIMPL, 0 },
    { "-jdk11-workaround", UNIMPL, 0 },
    { "-retain-only-sha256-client-cert", UNIMPL, 0 },
    { "-expect-sha256-client-cert", UNIMPL, 0 },
    { "-peek-then-read", UNIMPL, 0 },
    { "-expect-cipher-aes", UNIMPL_PARAM, 0 },
    { "-expect-cipher-no-aes", UNIMPL_PARAM, 0 },
    { "-cbc-record-splitting", UNIMPL, 0 },
    { "-partial-write", UNIMPL, 0 },
    { "-mtu", UNIMPL_PARAM, 0 },
    { "-quic-transport-params", UNIMPL_PARAM, 0 },
    { "-expect-quic-transport-params", UNIMPL_PARAM, 0 },
    { "-quic-use-legacy-codepoint", UNIMPL_PARAM, 0 },
    { "-quic-early-data-context", UNIMPL_PARAM, 0 },
    { "-write-settings", UNIMPL_PARAM, 0 },
    { "-write-hint-trace", UNIMPL_PARAM, 0 },
    { "-fuzzer-mode", UNIMPL, 0 },
    { "-wait-for-debugger", UNIMPL, 0 },
};

/* find_flag: the entry of a flag's name (without its prefixes), or NULL. */
static const struct flag *find_flag(const char *name)
{
    for (size_t i = 0; i < sizeof flags / sizeof flags[0]; i++)
        if (strcmp(flags[i].name, name) == 0)
            return &flags[i];
    return NULL;
}

/* takes_param: whether a flag of this kind is followed by a value. */
static int takes_param(enum kind kind)
{
    return kind != BOOL && kind != NOOP && kind != UNIMPL;
}

/* set_flag: stores one flag's value into one configuration. Returns 0, or -1 for a value the
 * kind cannot take (the reason printed).
 *   c  the configuration; f  the flag; value  its argument (NULL for BOOL). */
static int set_flag(struct config *c, const struct flag *f, const char *value)
{
    char *field = (char *)c + f->offset;
    char *end;
    switch (f->kind) {
    case BOOL:
        *(int *)field = 1;
        return 0;
    case INT:
        errno = 0;
        long long v = strtoll(value, &end, 10);
        if (errno != 0 || *end != '\0')
            return fail("%s: not a number: %s", f->name, value);
        if (f->offset == F(shim_id))
            *(long long *)field = v;
        else
            *(int *)field = (int)v;
        return 0;
    case STRING:
        *(const char **)field = value;
        return 0;
    case BASE64:
        return base64_decode(value, (struct blob *)field) == 0 ? 0 : fail("%s: not base64", f->name);
    case INTS: {
        struct ints *list = (struct ints *)field;
        errno = 0;
        long v2 = strtol(value, &end, 10);
        if (errno != 0 || *end != '\0' || list->count == VECTOR_MAX)
            return fail("%s: not a number, or too many: %s", f->name, value);
        list->values[list->count++] = (int)v2;
        list->set = 1;
        return 0;
    }
    case BASE64S: {
        struct blobs *list = (struct blobs *)field;
        if (list->count == ECH_SERVER_KEYS)
            unimplemented("%s more than %d times", f->name, ECH_SERVER_KEYS);
        return base64_decode(value, &list->values[list->count++]) == 0 ? 0 : fail("%s: not base64", f->name);
    }
    default:
        return 0;
    }
}

/* config_defaults: a configuration before any flag: BoringSSL's TestConfig defaults this shim
 * reads. */
static void config_defaults(struct config *c)
{
    memset(c, 0, sizeof *c);
    c->shim_initial_write = "hello";
    c->repeat_shim_initial_write = 1;
    c->export_label = "";
    c->export_context = "";
}

/* parse_flags: argv into the three configurations (test_config.cc's ParseConfig): prefixes
 * route a flag; an unknown or unimplemented flag ends the program with 89. Returns 0, or -1
 * for a malformed command line (the reason printed). */
static int parse_flags(int argc, char **argv, struct config *initial, struct config *resume, struct config *retry)
{
    for (int i = 1; i < argc; i++) {
        const char *name = argv[i];
        int skip = 0;
        /* -on-shim- and -on-handshaker- pick the process a flag is for: this one is the shim */
        if (strncmp(name, "-on-shim-", 9) == 0)
            name += 8;
        else if (strncmp(name, "-on-handshaker-", 15) == 0) {
            name += 14;
            skip = 1;
        }
        struct config *only = NULL;
        if (strncmp(name, "-on-initial-", 12) == 0) {
            name += 11;
            only = initial;
        } else if (strncmp(name, "-on-resume-", 11) == 0) {
            name += 10;
            only = resume;
        } else if (strncmp(name, "-on-retry-", 10) == 0) {
            name += 9;
            only = retry;
        }
        const struct flag *f = find_flag(name);
        if (f == NULL)
            unimplemented("flag %s", name);
        const char *value = NULL;
        if (takes_param(f->kind)) {
            if (i + 1 >= argc)
                return fail("%s takes a value", name);
            value = argv[++i];
        }
        if (skip)
            continue;
        if (f->kind == UNIMPL || f->kind == UNIMPL_PARAM)
            unimplemented("flag %s", name);
        if (only != NULL) {
            if (set_flag(only, f, value) != 0)
                return -1;
        } else if (set_flag(initial, f, value) != 0 || set_flag(resume, f, value) != 0 || set_flag(retry, f, value) != 0) {
            return -1;
        }
    }
    return 0;
}

/* ---- TLS 1.2 (M3 step 9d): the versions a configuration speaks, the suites a cipher string names. */

/* version_max: the highest version a configuration may speak - -max-version, lowered to TLS 1.2
 * by -no-tls13 (0x0304 when neither says). */
static int version_max(const struct config *c)
{
    int max = c->max_version != 0 ? c->max_version : 0x0304;
    if (c->no_tls13 && max > 0x0303)
        max = 0x0303;
    return max;
}

/* version_flags: the configuration flags that hold the engine to a configuration's versions -
 * HTTPASM_TLS_TLS13_ONLY when TLS 1.2 is out (-min-version 0x0304, -no-tls12), a server's
 * HTTPASM_TLS_TLS12_ONLY when TLS 1.3 is (-max-version 0x0303, -no-tls13); 0 for both versions.
 * check_supported refused what neither can give (a client held to TLS 1.2, no version left). */
static uint32_t version_flags(const struct config *c)
{
    if (c->min_version >= 0x0304 || c->no_tls12)
        return HTTPASM_TLS_TLS13_ONLY;
    if (c->server && version_max(c) == 0x0303)
        return HTTPASM_TLS_TLS12_ONLY;
    return 0;
}

/* The engine's TLS 1.2 suites by the names BoringSSL's cipher strings give them (IANA's and
 * OpenSSL's), each with its TLS 1.3 twin: the suite of the configuration's TLS 1.3 list that
 * brings it (a TLS 1.3 suite's AEAD and hash make two TLS 1.2 suites, ECDHE_ECDSA's and
 * ECDHE_RSA's: the key's kind chooses between them). */
static const struct {
    const char *iana, *openssl;
    uint16_t twin;
} tls12_suites[] = {
    { "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "ECDHE-ECDSA-AES128-GCM-SHA256", 0x1301 },
    { "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "ECDHE-RSA-AES128-GCM-SHA256", 0x1301 },
    { "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "ECDHE-ECDSA-AES256-GCM-SHA384", 0x1302 },
    { "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "ECDHE-RSA-AES256-GCM-SHA384", 0x1302 },
    { "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-ECDSA-CHACHA20-POLY1305", 0x1303 },
    { "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-RSA-CHACHA20-POLY1305", 0x1303 },
};

/* cipher_twins: the TLS 1.3 suites a cipher string's TLS 1.2 suites come from, in its order and
 * without repeats - when the string is a plain colon-separated list of the engine's own TLS 1.2
 * suites' names. BoringSSL's rule language (ALL, !AES, [a|b], 3DES) is not mapped, nor are the
 * suites the engine lacks: the string is then no such list. Footgun: a twin allows both its TLS
 * 1.2 suites (ECDHE_ECDSA's and ECDHE_RSA's), of which the key's kind takes one.
 * Returns their count (each in twins[0..3)), or 0 when the string is no such list.
 *   cipher  the -cipher string; twins  three entries. */
static int cipher_twins(const char *cipher, uint16_t twins[3])
{
    int count = 0;
    const char *at = cipher;
    while (*at != '\0') {
        size_t n = strcspn(at, ":");
        uint16_t twin = 0;
        for (size_t i = 0; i < sizeof tls12_suites / sizeof tls12_suites[0]; i++)
            if ((strlen(tls12_suites[i].iana) == n && strncmp(at, tls12_suites[i].iana, n) == 0)
                || (strlen(tls12_suites[i].openssl) == n && strncmp(at, tls12_suites[i].openssl, n) == 0))
                twin = tls12_suites[i].twin;
        if (twin == 0)
            return 0;                       /* a rule, or a suite the engine lacks */
        int seen = 0;
        for (int i = 0; i < count; i++)
            seen |= twins[i] == twin;
        if (!seen)
            twins[count++] = twin;
        at += n;
        if (*at == ':')
            at++;
    }
    return count;
}

/* check_supported: what one configuration asks that the engine has no way to give: the program
 * ends with 89. Versions: TLS 1.3 and (M3 step 9) TLS 1.2, each alone or both - not TLS 1.1 or
 * older (RFC 8996), nor a client held to TLS 1.2 (the engine's client offers TLS 1.3 whenever it
 * offers 1.2: init refuses HTTPASM_TLS_TLS12_ONLY on a client's configuration). */
static void check_supported(const struct config *c)
{
    int max = version_max(c);
    if (max < 0x0303)
        unimplemented("-max-version %#x: TLS 1.1 and older are not implemented (RFC 8996)", max);
    if (max == 0x0303 && version_flags(c) == HTTPASM_TLS_TLS13_ONLY)
        unimplemented("no version left: TLS 1.2 at most and TLS 1.3 at least");
    if (max == 0x0303 && !c->server)
        unimplemented("a client held to TLS 1.2: the engine's client offers TLS 1.3 beside it");
    if (c->min_version > 0x0304)
        unimplemented("-min-version %#x", c->min_version);
    if (c->expect_version != 0 && c->expect_version != 0x0303 && c->expect_version != 0x0304)
        unimplemented("-expect-version %#x: TLS 1.1 and older are not implemented (RFC 8996)", c->expect_version);
    uint16_t twins[3];
    if (c->cipher != NULL && version_flags(c) != HTTPASM_TLS_TLS13_ONLY && cipher_twins(c->cipher, twins) == 0)
        unimplemented("-cipher %s: BoringSSL's cipher rules are not mapped (a list of the engine's own TLS 1.2 suites' "
                      "names is)", c->cipher);
    if (c->verify_prefs.set)
        unimplemented("-verify-prefs: the engine verifies its fixed list of 11 schemes");
    if (c->expect_peer_signature_algorithm != 0 && c->server)
        unimplemented("-expect-peer-signature-algorithm on a server: the client's scheme is not reported");
    if (c->max_send_fragment != 0 && c->max_send_fragment < 16384)
        unimplemented("-max-send-fragment %d: the engine bounds its handshake records by the peer's record_size_limit "
                      "alone (application data could be cut, its flight not)", c->max_send_fragment);
    if (c->export_keying_material > 0 && c->export_label[0] == '\0')
        unimplemented("an empty exporter label: HkdfLabel's label<7..255> holds \"tls13 \" and at least one octet "
                      "(RFC 9846 7.1), so httpasm_tls13_exporter refuses it");
}

/* ---- The credential. */

/* credential: a key and its chain, from the PEM files of -key-file and -cert-file. */
struct credential {
    httpasm_private_key *key;           /* NULL: none */
    uint8_t *der;                       /* the chain's DER, one buffer */
    const uint8_t *certificates[16];
    size_t lengths[16];
    size_t count;
};

/* load_credential: the key and chain of a configuration's files. Returns 0 (no files: no
 * credential), or -1 (the reason printed); a key the engine cannot load (ML-DSA's, an encrypted
 * one) is unimplemented.
 *   c  the configuration; out  filled. */
static int load_credential(const struct config *c, struct credential *out)
{
    memset(out, 0, sizeof *out);
    if (c->key_file == NULL && c->cert_file == NULL)
        return 0;
    if (c->key_file == NULL || c->cert_file == NULL)
        return fail("-key-file and -cert-file go together");
    struct blob key, chain;
    if (read_file(c->key_file, &key) != 0 || read_file(c->cert_file, &chain) != 0)
        return -1;
    out->key = aligned_alloc(64, (sizeof *out->key + 63) / 64 * 64);
    if (out->key == NULL)
        return fail("out of memory");
    int kind = httpasm_private_key_load(out->key, key.data, key.length);
    if (kind <= 0)
        unimplemented("the key in %s does not load (%d): a kind the engine lacks", c->key_file, kind);
    size_t capacity = 0, count = 0;
    httpasm_pem_certificates(chain.data, chain.length, NULL, &capacity, NULL, NULL, &count);
    if (count == 0 || count > 16)
        return fail("%s: %zu certificates", c->cert_file, count);
    out->der = malloc(capacity);
    out->count = 16;
    if (out->der == NULL
        || httpasm_pem_certificates(chain.data, chain.length, out->der, &capacity, out->certificates, out->lengths, &out->count) != 0)
        return fail("%s does not read", c->cert_file);
    return 0;
}

/* scheme_of_bit: the SignatureScheme of a HTTPASM_TLS_SCHEME_BIT_* (the order of httpasm.h). */
static const uint16_t scheme_of_bit[11] = {
    0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B, 0x0403, 0x0503, 0x0603, 0x0807, 0x0808,
};

/* check_signing_prefs: -signing-prefs restricts the schemes BoringSSL's shim signs with; the
 * engine signs with the peer's first scheme its key makes and takes no list. Every scheme the key
 * makes being in the list, the list restricts nothing: fine. Otherwise the test may depend on the
 * restriction: unimplemented.
 *   c  the configuration; schemes  the configuration init's schemes bits. */
static void check_signing_prefs(const struct config *c, uint64_t schemes)
{
    if (!c->signing_prefs.set)
        return;
    uint16_t makes[11 + 6];
    int count = 0;
    for (int bit = 0; bit < 11; bit++)
        if (schemes >> bit & 1)
            makes[count++] = scheme_of_bit[bit];
    /* (M3 step 9d) where TLS 1.2 may be spoken, an EC key also signs ECDSA under the other two
     * hashes (TLS 1.2's scheme binds no curve) and an rsaEncryption key PKCS#1 v1.5 under three:
     * the list must hold those too, or it restricts the engine's TLS 1.2 choice */
    if (!(version_flags(c) & HTTPASM_TLS_TLS13_ONLY)) {
        if (schemes & (7u << 6)) {
            makes[count++] = 0x0403;
            makes[count++] = 0x0503;
            makes[count++] = 0x0603;
        }
        if (schemes & 7u) {
            makes[count++] = 0x0401;
            makes[count++] = 0x0501;
            makes[count++] = 0x0601;
        }
    }
    for (int k = 0; k < count; k++) {
        int listed = 0;
        for (int i = 0; i < c->signing_prefs.count; i++)
            if (c->signing_prefs.values[i] == makes[k])
                listed = 1;
        if (!listed)
            unimplemented("-signing-prefs without %#06x, which the key makes: the engine cannot restrict its schemes", makes[k]);
    }
}

/* ---- The engine's clock: the wall clock's first reading, held, shifted by -resumption-delay on
 * the resumptions - a clock only that flag moves, as BoringSSL's own shim keeps: the runner
 * checks a resumption's ticket age exactly (TLS13-TestValidTicketAge: -resumption-delay 10, an
 * age of 10,000 ms and not one more), and a running clock added the milliseconds between the
 * ticket's arrival and the next hello - one or more under load, failing the test (seen in a
 * full run beside tlsfuzzer's, M2 step 6d). A test's connections take milliseconds, so nothing
 * of the engine's (lifetimes, a delegated credential's validity, 0-RTT's freshness) needs the
 * clock to run within one. */

/* time_shift: the milliseconds the clock runs ahead (the current connection's delay). */
static uint64_t time_shift;

/* clock_base: the wall clock at its first reading (0 before it): every reading's base. */
static uint64_t clock_base;

/* shim_time: clock_base plus time_shift, as an httpasm_tls_time_fn (the shim runs one connection
 * at a time on one thread: the lazy first reading needs no lock).
 *   context  passed to httpasm_tls_time at the first reading. Returns milliseconds since the
 *   epoch. */
static uint64_t shim_time(void *context)
{
    if (clock_base == 0)
        clock_base = httpasm_tls_time(context);
    return clock_base + time_shift;
}

/* ---- One connection over the socket. */

/* The first ServerHello's random when it is a HelloRetryRequest (RFC 9846 4.1.3): SHA-256 of
 * "HelloRetryRequest". */
static const uint8_t hrr_random[32] = {
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
};

#define INPUT_SIZE (64 * 1024)  /* the records read, not yet taken: four of the largest */
#define FIRST_MAX (64 * 1024)   /* the peer's first handshake message gathered at most */

/* link: one TLS connection over its socket, as the shim drives it. */
struct link {
    int fd;
    int server;
    httpasm_tls13_connection *tls;
    uint8_t in[INPUT_SIZE];             /* octets read, from in_start to in_end */
    size_t in_start, in_end;
    uint8_t *data;                      /* application data taken, not yet read by the exchange */
    size_t data_start, data_end, data_capacity;
    int connected, closed, eof;         /* CONNECTED came; the peer's close_notify; its FIN */
    uint32_t connected_flags;           /* CONNECTED's flags */
    int early_data;                     /* a server's: EARLY_DATA came (0-RTT accepted) */
    int tickets;                        /* a client's: TICKET events, and (M3 step 9) TLS 1.2
                                           handshakes' sessions (CONNECTED's SESSION) */
    int tls13_only;                     /* a client's hello offered TLS 1.3 alone (HTTPASM_TLS_TLS13_ONLY):
                                           a protocol_version refusal is then the test's own */
    uint8_t session[16384];             /* a client's: the last ticket's session */
    int64_t session_length;
    int first_server_hello_seen, hrr;   /* the first ServerHello judged; it was a retry */
    uint8_t first[FIRST_MAX];           /* the peer's first handshake message, gathered from its
                                           plaintext records (BoGo splits them: SplitHandshakeRecords) */
    size_t first_length;
    int first_done;                     /* judged, or given up (past FIRST_MAX) */
    uint32_t alert;                     /* a failure's alert */
    int alert_ours;
    int tickets_at_shutdown;            /* a client's TICKET count before its shutdown began */
};

/* note_server_hello: judges a plaintext handshake record for the first ServerHello: a retry
 * when its random is the HelloRetryRequest's. A client sees the record coming in, a server its
 * own going out; only the first ServerHello of the connection counts.
 *   l  the link; record, length  one record (header first). */
static void note_server_hello(struct link *l, const uint8_t *record, size_t length)
{
    if (l->first_server_hello_seen || length < 5 + 4 + 2 + 32 || record[0] != 22 || record[5] != 2)
        return;
    l->first_server_hello_seen = 1;
    l->hrr = memcmp(record + 5 + 4 + 2, hrr_random, 32) == 0;
}

/* offers_version: whether a whole ClientHello message offers a version - its supported_versions
 * naming it, or without the extension its legacy_version at it or above (RFC 9846 4.2.1: a hello
 * without the extension offers TLS 1.2 or older, never 1.3). Returns 1 or 0; -1 for a message
 * that is no ClientHello (left to the engine).
 *   message, length  the message, its 4-octet header first (length: 4 + its body's at least);
 *   version  0x0304 or 0x0303. */
static int offers_version(const uint8_t *message, size_t length, unsigned version)
{
    if (length < 4 || message[0] != 1)
        return -1;
    const uint8_t *body = message + 4;
    size_t n = (size_t)message[1] << 16 | (size_t)message[2] << 8 | message[3];
    if (4 + n > length)
        return -1;
    if (n < 2)
        return 0;
    /* without supported_versions the legacy_version names the highest version offered, never
     * TLS 1.3 (4.2.1) */
    int legacy = version != 0x0304 && ((unsigned)body[0] << 8 | body[1]) >= version;
    size_t at = 2 + 32;                     /* legacy_version, random */
    if (at + 1 > n)
        return legacy;
    at += 1 + body[at];                     /* legacy_session_id */
    if (at + 2 > n)
        return legacy;
    at += 2 + ((size_t)body[at] << 8 | body[at + 1]);   /* cipher_suites */
    if (at + 1 > n)
        return legacy;
    at += 1 + body[at];                     /* legacy_compression_methods */
    if (at + 2 > n)
        return legacy;                      /* no extensions: an old version's hello */
    size_t end = at + 2 + ((size_t)body[at] << 8 | body[at + 1]);
    if (end > n)
        return legacy;
    for (at += 2; at + 4 <= end;) {
        unsigned type = (unsigned)body[at] << 8 | body[at + 1];
        size_t size = (size_t)body[at + 2] << 8 | body[at + 3];
        if (at + 4 + size > end)
            return legacy;
        if (type == 43 && size >= 1) {
            /* supported_versions: the list alone says (the legacy_version no longer counts) */
            for (size_t i = 1; i + 1 < size + 1 && i + 1 <= body[at + 4]; i += 2)
                if (((unsigned)body[at + 4 + i] << 8 | body[at + 4 + i + 1]) == version)
                    return 1;
            return 0;
        }
        at += 4 + size;
    }
    return legacy;
}

/* judge_first: gathers the peer's first handshake message from its plaintext records - BoGo's
 * SplitHandshakeRecords cuts it into many - and judges it once whole enough. A client's: the
 * server's first ServerHello, a retry when its random is RFC 9846 4.1.3's (its first 38 octets
 * suffice). A server's: the first ClientHello, whole; one that offers neither TLS 1.3 nor 1.2
 * means the test is one of TLS 1.1 or older (RFC 8996: not implemented), and the program ends
 * unimplemented. A message past FIRST_MAX is not judged (the engine's own rules then speak).
 *   l  the link; content, length  one plaintext handshake record's content, in order. */
static void judge_first(struct link *l, const uint8_t *content, size_t length)
{
    if (length > sizeof l->first - l->first_length) {
        l->first_done = 1;
        return;
    }
    memcpy(l->first + l->first_length, content, length);
    l->first_length += length;
    if (l->first_length < 4)
        return;
    if (!l->server) {
        if (l->first_length < 4 + 2 + 32)
            return;
        l->first_done = 1;
        l->first_server_hello_seen = l->first[0] == 2;
        l->hrr = l->first[0] == 2 && memcmp(l->first + 4 + 2, hrr_random, 32) == 0;
        return;
    }
    size_t whole = 4 + ((size_t)l->first[1] << 16 | (size_t)l->first[2] << 8 | l->first[3]);
    if (l->first_length < whole)
        return;
    l->first_done = 1;
    if (offers_version(l->first, l->first_length, 0x0304) == 0 && offers_version(l->first, l->first_length, 0x0303) == 0)
        unimplemented("the peer's ClientHello offers neither TLS 1.3 nor 1.2 (TLS 1.1 and older: RFC 8996)");
}

/* flush: writes the engine's whole output to the socket (a server's records judged for its
 * first ServerHello on the way). Returns 0, or -1 when the socket refuses.
 *   l  the link. */
static int flush(struct link *l)
{
    const uint8_t *out;
    size_t n;
    while ((n = httpasm_tls13_output(l->tls, &out)) > 0) {
        if (l->server && !l->first_server_hello_seen)
            note_server_hello(l, out, n);
        ssize_t sent = send(l->fd, out, n, MSG_NOSIGNAL);
        if (sent < 0) {
            if (errno == EINTR)
                continue;
            return fail("send: %s", strerror(errno));
        }
        httpasm_tls13_output_done(l->tls, (size_t)sent);
    }
    return 0;
}

/* keep_data: appends application data to the link's queue for the exchange to read.
 * Returns 0, or -1 when memory runs out.
 *   l  the link; data, length  the plaintext (in the input buffer: copied now). */
static int keep_data(struct link *l, const uint8_t *data, size_t length)
{
    if (l->data_start == l->data_end)
        l->data_start = l->data_end = 0;
    if (l->data_end + length > l->data_capacity) {
        size_t capacity = l->data_capacity == 0 ? 65536 : l->data_capacity;
        while (l->data_end + length > capacity)
            capacity *= 2;
        uint8_t *grown = realloc(l->data, capacity);
        if (grown == NULL)
            return fail("out of memory");
        l->data = grown;
        l->data_capacity = capacity;
    }
    memcpy(l->data + l->data_end, data, length);
    l->data_end += length;
    return 0;
}

/* pump: one step of the connection: the output written; then one whole record taken if one is
 * waiting (its event handled), else more octets read from the socket. Returns 0 after a step;
 * 1 when the socket reached its end (l->eof; nothing more will come); -1 when the connection
 * failed (the engine's alert, sent before returning, in l->alert; or the socket's error).
 *   l  the link. */
static int pump(struct link *l)
{
    if (flush(l) != 0)
        return -1;
    size_t waiting = l->in_end - l->in_start;
    if (waiting >= 5) {
        uint8_t *record = l->in + l->in_start;
        size_t content = (size_t)record[3] << 8 | record[4];
        if (!l->first_done && record[0] == 22 && waiting >= 5 + content)
            judge_first(l, record + 5, content);
        httpasm_tls13_event e;
        int64_t n = httpasm_tls13_receive(l->tls, record, waiting, &e);
        if (n < 0) {
            l->alert = e.alert;
            l->alert_ours = !(e.flags & HTTPASM_TLS_EVENT_PEER);
            flush(l);                       /* our alert goes before the close */
            /* a server refusing with protocol_version a hello of ours that offered TLS 1.2 (no
             * TLS13_ONLY) wants an older version: the test is one of TLS 1.1 or older (RFC 8996).
             * A TLS 1.3-only hello's refusal is the test's own failure */
            if (!l->server && !l->alert_ours && e.alert == 70 && !l->first_server_hello_seen && !l->tls13_only)
                unimplemented("the peer refused our hello (protocol_version): TLS 1.1 and older are not implemented");
            return fail("the connection failed: %s alert %u", l->alert_ours ? "our" : "the peer's", e.alert);
        }
        if (n > 0) {
            l->in_start += (size_t)n;
            switch (e.kind) {
            case HTTPASM_TLS_EVENT_CONNECTED:
                l->connected = 1;
                l->connected_flags = e.flags;
                /* (M3 step 9) a TLS 1.2 handshake's session: its ticket came inside the handshake
                 * (HTTPASM_TLS_EVENT_SESSION; index 0 until the next receive), counted and kept as
                 * a TLS 1.3 TICKET event's newest */
                if (e.flags & HTTPASM_TLS_EVENT_SESSION) {
                    l->tickets += 1;
                    l->session_length = httpasm_tls13_session_save(l->tls, 0, l->session, sizeof l->session);
                }
                break;
            case HTTPASM_TLS_EVENT_NONE:
                /* (M3 step 9) a renegotiation the engine refused (its warning no_renegotiation
                 * queued): BoringSSL's default (renegotiation never) fails the connection there,
                 * after its own warning - so does the shim, the warning sent first */
                if (e.flags & HTTPASM_TLS_EVENT_RENEGOTIATION) {
                    flush(l);
                    return fail("NO_RENEGOTIATION: the peer asked to renegotiate");
                }
                break;
            case HTTPASM_TLS_EVENT_DATA:
                if (keep_data(l, e.data, e.length) != 0)
                    return -1;
                break;
            case HTTPASM_TLS_EVENT_EARLY_DATA:
                l->early_data = 1;
                if (keep_data(l, e.data, e.length) != 0)
                    return -1;
                break;
            case HTTPASM_TLS_EVENT_CLOSED:
                l->closed = 1;
                break;
            case HTTPASM_TLS_EVENT_TICKET:
                /* the last ticket of the batch: BoringSSL's client keeps the newest session */
                l->tickets += (int)e.length;
                if (e.length > 0)
                    l->session_length = httpasm_tls13_session_save(l->tls, e.length - 1, l->session, sizeof l->session);
                break;
            default:
                break;
            }
            return flush(l);
        }
    }
    /* no whole record waiting: compact, then read */
    if (l->in_start > 0) {
        memmove(l->in, l->in + l->in_start, l->in_end - l->in_start);
        l->in_end -= l->in_start;
        l->in_start = 0;
    }
    if (l->in_end == sizeof l->in)
        return fail("a record larger than the input buffer");
    for (;;) {
        ssize_t got = recv(l->fd, l->in + l->in_end, sizeof l->in - l->in_end, 0);
        if (got > 0) {
            l->in_end += (size_t)got;
            return 0;
        }
        if (got == 0) {
            l->eof = 1;
            return 1;
        }
        if (errno != EINTR)
            return fail("recv: %s", strerror(errno));
    }
}

/* write_all: application data through the engine and out to the socket, every octet of it, in
 * calls of at most -max-send-fragment octets (each call seals its own records, so no record
 * carries more). A call that takes nothing - a client's 0-RTT allowance spent, which stays so
 * until the handshake completes (httpasm_tls13_send) - is followed by a step of the connection
 * (pump: the server's flight read), as BoringSSL's SSL_write completes the handshake before it
 * writes the rest. Returns 0, or -1 when the engine refuses (before its Finished, after a failure
 * or our close_notify), the socket does, or the peer ends without taking it.
 *   l  the link; c  the configuration; data, length  the octets. */
static int write_all(struct link *l, const struct config *c, const uint8_t *data, size_t length)
{
    size_t done = 0;
    int idle = 0;                           /* calls in a row that took nothing */
    while (done < length) {
        size_t chunk = length - done;
        if (c->max_send_fragment > 0 && chunk > (size_t)c->max_send_fragment)
            chunk = (size_t)c->max_send_fragment;
        int64_t took = httpasm_tls13_send(l->tls, data + done, chunk);
        if (took < 0)
            return fail("httpasm_tls13_send refused %zu octets", chunk);
        done += (size_t)took;
        if (flush(l) != 0)
            return -1;
        if (took > 0) {
            idle = 0;
            continue;
        }
        /* nothing taken: a full output (just drained: the next call takes) or a queued KeyUpdate
         * first, so once more; twice, the engine waits for the peer - read */
        if (idle++ == 0)
            continue;
        int r = pump(l);
        if (r < 0)
            return -1;
        if (r > 0)
            return fail("the peer closed with %zu octets of ours unsent", length - done);
    }
    return 0;
}

/* read_some: application data for the exchange: up to max octets from the queue, pumping the
 * connection until some arrived. Returns the octets copied; 0 at the end (the peer's
 * close_notify, or its FIN without one: l->closed tells); -1 when the connection failed.
 *   l  the link; out  the buffer; max  its octets. */
static ssize_t read_some(struct link *l, uint8_t *out, size_t max)
{
    while (l->data_start == l->data_end) {
        if (l->closed || l->eof)
            return 0;
        int r = pump(l);
        if (r < 0)
            return -1;
        if (r > 0 && l->data_start == l->data_end)
            return 0;
    }
    size_t n = l->data_end - l->data_start;
    if (n > max)
        n = max;
    memcpy(out, l->data + l->data_start, n);
    l->data_start += n;
    return (ssize_t)n;
}

/* ---- What the handshake must have done (bssl_shim.cc's CheckHandshakeProperties, for TLS 1.3). */

/* same_chain: whether the peer's certificate_list carries exactly the certificates of a PEM
 * file, in its order. Returns 1 or 0 (-1 when the file does not read).
 *   l  the link; path  the PEM file. */
static int same_chain(struct link *l, const char *path)
{
    struct credential expected;
    struct config only;
    config_defaults(&only);
    only.cert_file = path;
    struct blob text;
    if (read_file(path, &text) != 0)
        return -1;
    size_t capacity = 0, count = 0;
    httpasm_pem_certificates(text.data, text.length, NULL, &capacity, NULL, NULL, &count);
    if (count == 0 || count > 16)
        return -1;
    memset(&expected, 0, sizeof expected);
    expected.der = malloc(capacity);
    expected.count = 16;
    if (expected.der == NULL
        || httpasm_pem_certificates(text.data, text.length, expected.der, &capacity, expected.certificates, expected.lengths,
                                    &expected.count) != 0)
        return -1;
    const uint8_t *list;
    size_t length;
    int entries = httpasm_tls13_peer_certificates(l->tls, &list, &length);
    if (entries < 0 || (size_t)entries != expected.count)
        return 0;
    size_t at = 0;
    for (size_t i = 0; i < expected.count; i++) {
        const uint8_t *certificate;
        size_t n;
        httpasm_tls_extensions extensions;
        int64_t next = httpasm_tls13_certificate_entry(list, length, at, &certificate, &n, &extensions);
        if (next <= (int64_t)at || n != expected.lengths[i] || memcmp(certificate, expected.certificates[i], n) != 0)
            return 0;
        at = (size_t)next;
    }
    return 1;
}

/* check_connected: the flags' expectations of a completed handshake. Returns 0, or -1 with the
 * first one that failed printed.
 *   l  the link; c  the configuration; is_resume  a resumption (a session was offered or kept);
 *   offered_early  a client offered 0-RTT. */
static int check_connected(struct link *l, const struct config *c, int is_resume, int offered_early)
{
    uint32_t suite = 0, group = 0, scheme = 0;
    httpasm_tls13_negotiated(l->tls, &suite, &group, &scheme);
    int resumed = (l->connected_flags & HTTPASM_TLS_EVENT_RESUMED) != 0;
    /* (M3 step 9d) the version and the suite, either version's (TLS 1.2's suites by their own
     * codes: 0xC02B, 0xCCA8, ...) */
    int version = httpasm_tls13_version(l->tls);
    if (c->expect_version != 0 && version != c->expect_version)
        return fail("version %#x, not the %#x expected", version, c->expect_version);
    if (c->expect_cipher != 0 && (uint32_t)c->expect_cipher != suite)
        return fail("suite %#x, not the %#x expected", suite, c->expect_cipher);
    /* (a resumed TLS 1.2 connection exchanged no key: the engine reports group 0, where BoringSSL
     * reports the session's - judged on the full handshakes alone, as the scheme below) */
    if (c->expect_curve_id != 0 && (uint32_t)c->expect_curve_id != group && !(resumed && version == 0x0303))
        return fail("group %#x, not the %#x expected", group, c->expect_curve_id);
    /* (the engine reports the CertificateVerify's scheme; a resumption has none, where BoringSSL
     * reports the session's: judged on the full handshakes alone) */
    if (c->expect_peer_signature_algorithm != 0 && !resumed && (uint32_t)c->expect_peer_signature_algorithm != scheme)
        return fail("the peer signed with %#x, not the %#x expected", scheme, c->expect_peer_signature_algorithm);
    if (is_resume && resumed == c->expect_session_miss)
        return fail(resumed ? "the session resumed, a miss expected" : "the session did not resume");
    if (!is_resume && resumed)
        return fail("a first connection resumed");
    const uint8_t *alpn;
    size_t alpn_length = httpasm_tls13_alpn(l->tls, &alpn);
    if (c->expect_alpn != NULL
        && (alpn_length != strlen(c->expect_alpn) || memcmp(alpn, c->expect_alpn, alpn_length) != 0))
        return fail("protocol \"%.*s\", not \"%s\"", (int)alpn_length, alpn_length ? (const char *)alpn : "", c->expect_alpn);
    if (c->decline_alpn && alpn_length != 0)
        return fail("a protocol negotiated though declined");
    if (c->server) {
        const uint8_t *name;
        size_t name_length = httpasm_tls13_server_name(l->tls, &name);
        if (c->expect_server_name != NULL
            && (name_length != strlen(c->expect_server_name) || memcmp(name, c->expect_server_name, name_length) != 0))
            return fail("server_name \"%.*s\", not \"%s\"", (int)name_length, name_length ? (const char *)name : "", c->expect_server_name);
        if (c->expect_no_server_name && name_length != 0)
            return fail("a server_name came");
    }
    int accepted = (l->connected_flags & HTTPASM_TLS_EVENT_EARLY_ACCEPTED) != 0;
    if (c->expect_accept_early_data && !accepted)
        return fail("0-RTT was not accepted");
    if (c->server && c->expect_reject_early_data && accepted)
        return fail("0-RTT was accepted, a rejection expected");
    if (!c->server && c->expect_no_offer_early_data && offered_early)
        return fail("0-RTT was offered");
    if (c->expect_early_data_reason != NULL) {
        /* the engine reports accepted or not: "accept" against the rest */
        int want_accept = strcmp(c->expect_early_data_reason, "accept") == 0;
        if (want_accept != accepted)
            return fail("0-RTT %s, the reason expected \"%s\"", accepted ? "accepted" : "not accepted", c->expect_early_data_reason);
    }
    if (c->expect_hrr && !l->hrr)
        return fail("no HelloRetryRequest went");
    if (c->expect_no_hrr && l->hrr)
        return fail("a HelloRetryRequest went");
    if (c->expect_ech_accept && httpasm_tls13_ech(l->tls, NULL, NULL) != HTTPASM_TLS_ECH_ACCEPTED)
        return fail("ECH was not accepted (%d)", httpasm_tls13_ech(l->tls, NULL, NULL));
    if (c->expect_peer_cert_file != NULL && !resumed) {
        int same = same_chain(l, c->expect_peer_cert_file);
        if (same != 1)
            return fail("the peer's chain is not %s's", c->expect_peer_cert_file);
    }
    return 0;
}

/* ---- The configurations the engine runs a connection under. */

/* ticket_keys: a server's sealed-ticket keys for the whole process: every connection of one test
 * (the first and its resumptions) seals and takes tickets under the same keys. */
static httpasm_tls13_ticket_keys ticket_keys;
static int server_state_ready;

/* server_state: the ticket keys (fresh random), made once. Returns 0, or -1. */
static int server_state(void)
{
    if (server_state_ready)
        return 0;
    uint8_t name[16], secret[32];
    if (httpasm_tls_random(NULL, name, sizeof name) != 0 || httpasm_tls_random(NULL, secret, sizeof secret) != 0
        || httpasm_tls13_ticket_keys_add(&ticket_keys, name, secret) != 0)
        return fail("ticket keys");
    server_state_ready = 1;
    return 0;
}

/* The single-use ticket store a server with 0-RTT runs on (httpasm_tls_ticket_store_fn and
 * _take_fn): taking a ticket deletes it, which RFC 9846 8.1 names the strongest 0-RTT replay
 * defense and the engine accepts in place of a replay filter. A filter would refuse every 0-RTT
 * of a fresh process for its first generation (two tolerances: tens of seconds), the whole life
 * of a BoGo test. STORE_SLOTS tickets live at once (oldest overwritten). */
#define STORE_SLOTS 64
static struct {
    int used;
    uint8_t identity[16];
    httpasm_tls13_ticket_state state;
} store[STORE_SLOTS];
static unsigned store_next;

/* use_store: whether this test's server connections all run on the store (any of them enabling
 * 0-RTT - -on-resume-enable-early-data among them - makes the first one's tickets the store's
 * too, or the resumption could not take them); main sets it from the configurations. */
static int use_store;

/* store_put: keeps a ticket's state under 16 fresh random octets, its identity.
 *   context  unused; state  what the ticket stands for; identity, capacity  where the identity
 *   goes. Returns the identity's octets (16), or 0 to send no ticket (no room, no randomness). */
static int64_t store_put(void *context, const httpasm_tls13_ticket_state *state, uint8_t *identity, size_t capacity)
{
    (void)context;
    if (capacity < 16)
        return 0;
    unsigned slot = store_next++ % STORE_SLOTS;
    if (httpasm_tls_random(NULL, store[slot].identity, 16) != 0)
        return 0;
    store[slot].state = *state;
    store[slot].used = 1;
    memcpy(identity, store[slot].identity, 16);
    return 16;
}

/* store_take: the state an identity stands for, deleted as it is taken (single use).
 *   context  unused; identity, length  the PSK identity offered; state  filled. Returns 0, or
 *   -1 when no live ticket has it. */
static int store_take(void *context, const uint8_t *identity, size_t length, httpasm_tls13_ticket_state *state)
{
    (void)context;
    if (length != 16)
        return -1;
    for (int i = 0; i < STORE_SLOTS; i++) {
        if (store[i].used && memcmp(store[i].identity, identity, 16) == 0) {
            *state = store[i].state;
            store[i].used = 0;
            memset(&store[i].state, 0, sizeof store[i].state);  /* (its PSK) */
            return 0;
        }
    }
    return -1;
}

/* MESSAGE_DEFAULT: the largest handshake message the shim's configurations gather unless
 * -max-cert-list says otherwise: BoringSSL's default certificate-list bound (100 KiB), which the
 * runner's LargeMessage test sends near; the engine's own default (16 KiB) refuses that test's
 * chain. */
#define MESSAGE_DEFAULT (100 * 1024)

/* fill_lists: the groups and suites of -curves and -tls13-ciphers into a configuration's
 * arrays (same layout in both roles). Returns 0; a list over the engine's bound is unimplemented.
 *   c  the flags; groups, group_count, suites, suite_count  the configuration's fields. */
static void fill_lists(const struct config *c, uint16_t *groups, uint32_t *group_count, uint16_t *suites, uint32_t *suite_count)
{
    if (c->curves.set) {
        if (c->curves.count > HTTPASM_TLS_GROUPS_MAX)
            unimplemented("%d groups", c->curves.count);
        for (int i = 0; i < c->curves.count; i++)
            groups[i] = (uint16_t)c->curves.values[i];
        *group_count = (uint32_t)c->curves.count;
    }
    if (c->ciphers.set) {
        if (c->ciphers.count > 4)
            unimplemented("%d suites", c->ciphers.count);
        for (int i = 0; i < c->ciphers.count; i++)
            suites[i] = (uint16_t)c->ciphers.values[i];
        *suite_count = (uint32_t)c->ciphers.count;
    }
    /* (M3 step 9d) -cipher names TLS 1.2's suites, which the engine derives from its TLS 1.3
     * list: their twins become the list - for TLS 1.2 alone, or when no -tls13-ciphers speaks for
     * TLS 1.3 (BoringSSL's -cipher leaves TLS 1.3's suites alone: a test that negotiates TLS 1.3
     * under it sees ours cut to the twins; check_supported refused a string that is no list) */
    uint16_t twins[3];
    int count;
    if (c->cipher != NULL && version_flags(c) != HTTPASM_TLS_TLS13_ONLY && (count = cipher_twins(c->cipher, twins)) > 0
        && (!c->ciphers.set || version_flags(c) == HTTPASM_TLS_TLS12_ONLY)) {
        for (int i = 0; i < count; i++)
            suites[i] = twins[i];
        *suite_count = (uint32_t)count;
    }
}

/* alpn_list: a ProtocolNameList's contents from a protocol name (-select-alpn): its length
 * octet, then it. Returns the list's octets (0 for no name).
 *   name  the protocol, or NULL; out  room for 256 octets. */
static uint32_t alpn_list(const char *name, uint8_t *out)
{
    if (name == NULL)
        return 0;
    size_t n = strlen(name);
    if (n == 0 || n > 255)
        unimplemented("-select-alpn of %zu octets", n);
    out[0] = (uint8_t)n;
    memcpy(out + 1, name, n);
    return (uint32_t)(n + 1);
}

/* start_server: a server configuration and connection for one test connection. Returns 0, or
 * -1 (the reason printed); what the engine cannot be configured to do is unimplemented.
 *   l  the link (tls set); c  the flags; cred  the credential; config  filled; alpn  its room. */
static int start_server(struct link *l, const struct config *c, const struct credential *cred, httpasm_tls13_server_config *config,
                        uint8_t *alpn)
{
    if (cred->key == NULL)
        unimplemented("a server without a certificate (PSK-only)");
    if (server_state() != 0)
        return -1;
    memset(config, 0, sizeof *config);
    config->key = cred->key;
    config->random = httpasm_tls_random;
    config->time = shim_time;
    config->max_message = c->max_cert_list > 0 ? (uint32_t)c->max_cert_list : MESSAGE_DEFAULT;
    fill_lists(c, config->groups, &config->group_count, config->suites, &config->suite_count);
    /* BoringSSL's server takes its own first group the client supports, at the cost of a
     * HelloRetryRequest when the client shared another (the runner's -expect-hrr tests count on
     * it); the engine's default takes a shared group to save the round trip */
    config->flags |= HTTPASM_TLS_SERVER_GROUP_ORDER;
    config->flags |= version_flags(c);      /* (M3 step 9d: TLS 1.3 alone, TLS 1.2 alone, or both) */
    if (c->require_any_client_certificate)
        config->flags |= HTTPASM_TLS_CLIENT_AUTH_REQUIRE;
    else if (c->verify_peer)
        config->flags |= HTTPASM_TLS_CLIENT_AUTH_REQUEST;
    if (c->no_ticket) {
        /* no tickets at all: no resumption */
    } else if (use_store) {
        /* 0-RTT on the single-use store (no replay filter: see store_put), tickets allowing
         * 16 KiB of early data as the runner's own servers do - on this connection's word */
        config->ticket_store = store_put;
        config->ticket_take = store_take;
        if (c->enable_early_data)
            config->max_early_data = 16384;
    } else {
        config->ticket_keys = &ticket_keys;
    }
    if (!c->decline_alpn && c->select_alpn != NULL) {
        config->alpn = alpn;
        config->alpn_length = alpn_list(c->select_alpn, alpn);
    }
    /* ECH: each -ech-server-config with its key; those marked retry make the retry list */
    static httpasm_tls_ech_key ech_keys[ECH_SERVER_KEYS];
    static uint8_t ech_retry[HTTPASM_TLS_ECH_RETRY_MAX];
    if (c->ech_server_configs.count > 0) {
        if (c->ech_server_keys.count != c->ech_server_configs.count || c->ech_is_retry_config.count != c->ech_server_configs.count)
            return fail("ECH server configs, keys and retry flags differ in count");
        size_t retry_length = 2;
        for (int i = 0; i < c->ech_server_configs.count; i++) {
            ech_keys[i].config = c->ech_server_configs.values[i].data;
            ech_keys[i].config_length = c->ech_server_configs.values[i].length;
            ech_keys[i].key = c->ech_server_keys.values[i].data;
            ech_keys[i].key_length = c->ech_server_keys.values[i].length;
            if (c->ech_is_retry_config.values[i]) {
                if (retry_length + ech_keys[i].config_length > sizeof ech_retry)
                    unimplemented("retry configs past %d octets", HTTPASM_TLS_ECH_RETRY_MAX);
                memcpy(ech_retry + retry_length, ech_keys[i].config, ech_keys[i].config_length);
                retry_length += ech_keys[i].config_length;
            }
        }
        if (retry_length == 2)
            unimplemented("ECH keys without retry configs: the engine sends its current configs (RFC 9849 7.1)");
        ech_retry[0] = (uint8_t)((retry_length - 2) >> 8);
        ech_retry[1] = (uint8_t)(retry_length - 2);
        config->ech_keys = ech_keys;
        config->ech_key_count = (uint64_t)c->ech_server_configs.count;
        config->ech_retry = ech_retry;
        config->ech_retry_length = retry_length;
    }
    /* the Certificate message's room, measured first */
    int r = httpasm_tls13_server_config_init(config, cred->certificates, cred->lengths, cred->count, NULL, 0);
    if (r != -3)
        unimplemented("the server configuration (%d): a group, suite, key or ECH config the engine refuses", r);
    uint8_t *buffer = malloc(config->certificate_length);
    if (buffer == NULL)
        return fail("out of memory");
    r = httpasm_tls13_server_config_init(config, cred->certificates, cred->lengths, cred->count, buffer, config->certificate_length);
    if (r != 0)
        unimplemented("the server configuration (%d)", r);
    check_signing_prefs(c, config->schemes);
    uint8_t *memory = malloc(config->memory);
    if (memory == NULL || httpasm_tls13_server_init(l->tls, config, memory, config->memory) != 0)
        return fail("httpasm_tls13_server_init");
    return 0;
}

/* start_client: a client configuration and connection for one test connection: its hello
 * queued. Returns 0, or -1 (the reason printed).
 *   l  the link (tls set); c  the flags; cred  the credential (key NULL: none); config  filled;
 *   session, session_length  the session to offer (0: none); *offered_early  set when the hello
 *   offers 0-RTT. */
static int start_client(struct link *l, const struct config *c, const struct credential *cred, httpasm_tls13_client_config *config,
                        const uint8_t *session, int64_t session_length, int *offered_early)
{
    memset(config, 0, sizeof *config);
    config->key = cred->key;
    config->random = httpasm_tls_random;
    config->time = shim_time;
    /* shim_time is held between readings and moved only by -resumption-delay: exact milliseconds,
     * so a ticket's age goes as the readings' difference (the runner checks it to the
     * millisecond: TLS13-TestValidTicketAge-Client); a floored real clock would take 1 ms off */
    config->flags = HTTPASM_TLS_CLIENT_EXACT_CLOCK | version_flags(c);     /* (TLS13_ONLY at most: check_supported) */
    l->tls13_only = (version_flags(c) & HTTPASM_TLS_TLS13_ONLY) != 0;
    config->max_message = c->max_cert_list > 0 ? (uint32_t)c->max_cert_list : MESSAGE_DEFAULT;
    fill_lists(c, config->groups, &config->group_count, config->suites, &config->suite_count);
    if (c->key_shares.set) {
        /* the engine shares the first groups: -key-shares must name exactly those */
        if (!c->curves.set || c->key_shares.count > c->curves.count || c->key_shares.count == 0 || c->key_shares.count > 4)
            unimplemented("-key-shares other than the first of -curves");
        for (int i = 0; i < c->key_shares.count; i++)
            if (c->key_shares.values[i] != c->curves.values[i])
                unimplemented("-key-shares other than the first of -curves");
        config->share_count = (uint32_t)c->key_shares.count;
    } else if (config->group_count == 1) {
        config->share_count = 1;
    }
    if (c->advertise_alpn != NULL) {
        config->alpn = (const uint8_t *)c->advertise_alpn;
        config->alpn_length = (uint32_t)strlen(c->advertise_alpn);
    }
    if (c->ech_config_list.data != NULL || c->enable_ech_grease)
        config->flags |= HTTPASM_TLS_CLIENT_ECH;
    if (c->ech_config_list.data != NULL)
        l->tls13_only = 1;                  /* (a hello offering ECH offers TLS 1.3 alone: RFC 9849 6.1) */
    size_t count = cred->key != NULL ? cred->count : 0;
    int r = httpasm_tls13_client_config_init(config, cred->certificates, cred->lengths, count, NULL, 0);
    uint8_t *buffer = NULL;
    if (r == -3) {
        buffer = malloc(config->certificate_length);
        if (buffer == NULL)
            return fail("out of memory");
        r = httpasm_tls13_client_config_init(config, cred->certificates, cred->lengths, count, buffer, config->certificate_length);
    }
    if (r != 0)
        unimplemented("the client configuration (%d): a group, suite, protocol list or key the engine refuses", r);
    if (cred->key != NULL)
        check_signing_prefs(c, config->schemes);
    httpasm_tls13_client_options options;
    memset(&options, 0, sizeof options);
    if (c->host_name != NULL) {
        options.server_name = c->host_name;
        options.server_name_length = strlen(c->host_name);
    }
    if (session_length > 0) {
        options.session = session;
        options.session_length = (size_t)session_length;
        if (c->enable_early_data)
            options.flags |= HTTPASM_TLS_RESUME_EARLY_DATA;
    }
    if (c->ech_config_list.data != NULL) {
        options.ech_configs = c->ech_config_list.data;
        options.ech_configs_length = c->ech_config_list.length;
    } else if (c->enable_ech_grease) {
        options.flags |= HTTPASM_TLS_GREASE_ECH;
    }
    uint8_t *memory = malloc(config->memory);
    if (memory == NULL)
        return fail("out of memory");
    r = httpasm_tls13_client_init(l->tls, config, memory, config->memory, &options);
    if (r == -3)
        unimplemented("the client options (a server_name or ECH configs the engine refuses)");
    if (r == -2) {
        /* the session cannot be offered (its server_name, its lifetime): a full handshake */
        options.session = NULL;
        options.session_length = 0;
        options.flags &= ~(uint32_t)HTTPASM_TLS_RESUME_EARLY_DATA;
        r = httpasm_tls13_client_init(l->tls, config, memory, config->memory, &options);
    }
    if (r != 0)
        return fail("httpasm_tls13_client_init: %d", r);
    /* 0-RTT is offered when the session allows it - octet 1 of a saved session is its ticket's
     * flags (tls/client.asm's CS_FLAGS: a layout the C header calls opaque, read here by a test
     * tool alone) - and early data may then be sent at once: a send of 0 octets answers 0 while
     * early data may go, -1 before our Finished otherwise */
    *offered_early = session_length > 0 && c->enable_early_data && (session[1] & HTTPASM_TLS_TICKET_EARLY_DATA)
                     && httpasm_tls13_send(l->tls, (const uint8_t *)"", 0) == 0;
    return 0;
}

/* ---- The exchange after the handshake (bssl_shim.cc's DoExchange, TLS 1.3's part). */

/* exchange: what follows a handshake: keying material exported and written, the initial write,
 * then the echo of every read, inverted, until the peer's close_notify or FIN (or, with
 * -shim-shuts-down, our close_notify first). Returns 0, or -1.
 *   l  the link; c  the configuration (the retry's after a 0-RTT rejection); initial_written  the
 *   initial write already went as early data. */
static int exchange(struct link *l, const struct config *c, int initial_written)
{
    /* (M3 step 9d) what a TLS 1.2 connection refuses (httpasm.h's TLS 1.2 section): RFC 5705's
     * exporter is not implemented, and TLS 1.2 has no KeyUpdate - the test cannot run here */
    if (httpasm_tls13_version(l->tls) == 0x0303) {
        if (c->export_keying_material > 0)
            unimplemented("-export-keying-material over TLS 1.2: RFC 5705's exporter is not implemented");
        if (c->key_update || c->key_update_before_read)
            unimplemented("-key-update over TLS 1.2: TLS 1.2 has no KeyUpdate");
    }
    if (c->export_keying_material > 0) {
        uint8_t *out = malloc((size_t)c->export_keying_material);
        if (out == NULL)
            return fail("out of memory");
        const char *context = c->use_export_context ? c->export_context : NULL;
        if (httpasm_tls13_exporter(l->tls, (const uint8_t *)c->export_label, strlen(c->export_label), (const uint8_t *)context,
                                   context != NULL ? strlen(context) : 0, out, (size_t)c->export_keying_material) != 0)
            return fail("httpasm_tls13_exporter refused");
        if (write_all(l, c, out, (size_t)c->export_keying_material) != 0)
            return -1;
        free(out);
    }
    if (c->write_different_record_sizes) {
        static const size_t sizes[] = { 0, 1, 255, 256, 257, 16383, 16384, 16385, 32767, 32768, 32769 };
        static uint8_t buffer[32769];
        memset(buffer, 0x42, sizeof buffer);
        for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; i++)
            if (write_all(l, c, buffer, sizes[i]) != 0)
                return -1;
    } else {
        if (c->shim_writes_first && !initial_written)
            for (int i = 0; i < c->repeat_shim_initial_write; i++)
                if (write_all(l, c, (const uint8_t *)c->shim_initial_write, strlen(c->shim_initial_write)) != 0)
                    return -1;
        if (!c->shim_shuts_down) {
            size_t size = c->read_size > 0 ? (size_t)c->read_size : 512;
            uint8_t *buffer = malloc(size);
            if (buffer == NULL)
                return fail("out of memory");
            for (;;) {
                if (c->key_update_before_read && httpasm_tls13_key_update(l->tls, 0) != 0)
                    return fail("httpasm_tls13_key_update refused");
                ssize_t n = read_some(l, buffer, size);
                if (n < 0)
                    return -1;
                if (n == 0)
                    break;                  /* clean or not: the read loop ends either way */
                if (c->key_update && httpasm_tls13_key_update(l->tls, 0) != 0)
                    return fail("httpasm_tls13_key_update refused");
                for (ssize_t i = 0; i < n; i++)
                    buffer[i] ^= 0xFF;
                if (write_all(l, c, buffer, (size_t)n) != 0)
                    return -1;
            }
            free(buffer);
        }
    }
    /* the end: BoringSSL's shim shuts down quietly unless -check-close-notify; asked to shut down
     * first, it sends close_notify and (checking) waits for the peer's. Its ticket check comes
     * before the shutdown: tickets its shutdown reads past do not count */
    l->tickets_at_shutdown = l->tickets;
    if (c->shim_shuts_down || c->check_close_notify) {
        if (httpasm_tls13_close(l->tls) != 0)
            return fail("httpasm_tls13_close refused");
        if (flush(l) != 0)
            return -1;
        if (c->check_close_notify) {
            /* BoringSSL's second SSL_shutdown reads until the peer's close_notify and fails
             * with APPLICATION_DATA_ON_SHUTDOWN on any application data it meets on the way
             * (Shutdown-Shim-ApplicationData): the caller asked to close, so data the peer
             * still sends is refused rather than dropped. Empty records and warning alerts
             * leave nothing in the buffer and pass (Shutdown-Shim). Data already buffered
             * before our close_notify counts too: SSL_shutdown never returned it either. */
            while (!l->closed) {
                if (l->data_end > l->data_start)
                    return fail("APPLICATION_DATA_ON_SHUTDOWN: %zu octets of application data while waiting for the "
                                "peer's close_notify", (size_t)(l->data_end - l->data_start));
                int r = pump(l);
                if (r < 0)
                    return -1;
                if (r > 0)
                    return fail("the peer's FIN came without its close_notify");
            }
            if (l->data_end > l->data_start)
                return fail("APPLICATION_DATA_ON_SHUTDOWN: %zu octets of application data came with the peer's "
                            "close_notify", (size_t)(l->data_end - l->data_start));
        }
    }
    return 0;
}

/* connect_runner: the socket to the runner, the shim ID written. Returns the descriptor, or -1.
 *   c  the configuration. */
static int connect_runner(const struct config *c)
{
    int fd = socket(c->ipv6 ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return fail("socket: %s", strerror(errno));
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    int r;
    if (c->ipv6) {
        struct sockaddr_in6 a;
        memset(&a, 0, sizeof a);
        a.sin6_family = AF_INET6;
        a.sin6_port = htons((uint16_t)c->port);
        a.sin6_addr = in6addr_loopback;
        r = connect(fd, (struct sockaddr *)&a, sizeof a);
    } else {
        struct sockaddr_in a;
        memset(&a, 0, sizeof a);
        a.sin_family = AF_INET;
        a.sin_port = htons((uint16_t)c->port);
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        r = connect(fd, (struct sockaddr *)&a, sizeof a);
    }
    if (r != 0) {
        close(fd);
        return fail("connect: %s", strerror(errno));
    }
    uint8_t id[8];
    for (int i = 0; i < 8; i++)
        id[i] = (uint8_t)((unsigned long long)c->shim_id >> (8 * i));
    if (send(fd, id, sizeof id, MSG_NOSIGNAL) != (ssize_t)sizeof id) {
        close(fd);
        return fail("the shim ID did not go");
    }
    return fd;
}

/* session_kept: a client's session from the connection before (its ticket), for the next. */
static uint8_t session_kept[16384];
static int64_t session_kept_length;

/* drain_close: the socket's end as BoringSSL's shim ends it (its OwnedSocket's drain-on-close):
 * our side half-closed, then what the runner still sends read and dropped until its own end (a
 * second at most per read), then closed. Closing at once had the runner's next write - its
 * tickets after a client's Finished, say - meet a reset ("broken pipe") before it read the alert
 * we had sent: the runner then reported its write's error, not our alert.
 *   fd  the socket. */
static void drain_close(int fd)
{
    shutdown(fd, SHUT_WR);
    struct timeval wait = { 1, 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &wait, sizeof wait);
    char sink[4096];
    while (recv(fd, sink, sizeof sink, 0) > 0)
        ;
    close(fd);
}

static int run_link(struct link *l, const struct config *c, const struct config *retry, const struct credential *cred, int is_resume);

/* run_connection: one connection of the test (the first, or a resumption) over its own socket,
 * which ends drained whatever the outcome (drain_close). Returns run_link's answer.
 *   c  this connection's flags; retry  the retry's; cred  the credential; is_resume  not the
 *   first connection. */
static int run_connection(const struct config *c, const struct config *retry, const struct credential *cred, int is_resume)
{
    time_shift = is_resume ? (uint64_t)c->resumption_delay * 1000 : 0;
    struct link *l = calloc(1, sizeof *l);
    httpasm_tls13_connection *tls = aligned_alloc(64, (sizeof *tls + 63) / 64 * 64);
    if (l == NULL || tls == NULL)
        return fail("out of memory");
    memset(tls, 0, sizeof *tls);
    l->tls = tls;
    l->server = c->server;
    l->fd = connect_runner(c);
    if (l->fd < 0)
        return -1;
    int r = run_link(l, c, retry, cred, is_resume);
    httpasm_tls13_wipe(l->tls);
    drain_close(l->fd);
    return r;
}

/* run_link: the connection's TLS over its link: the handshake, its checks, the exchange; a
 * client's 0-RTT rejection retried at 1-RTT under the retry flags (BoringSSL's client then checks
 * the retry's expectations alone: the resumption's describe the early state the engine does not
 * report). Returns 0, or -1 (the reason printed).
 *   l  the link (socket and connection set); c, retry, cred, is_resume  as run_connection's. */
static int run_link(struct link *l, const struct config *c, const struct config *retry, const struct credential *cred, int is_resume)
{
    httpasm_tls13_server_config server_config;
    httpasm_tls13_client_config client_config;
    uint8_t alpn[256];
    int offered_early = 0;
    if (c->server) {
        if (start_server(l, c, cred, &server_config, alpn) != 0)
            return -1;
    } else {
        int64_t length = is_resume ? session_kept_length : 0;
        if (start_client(l, c, cred, &client_config, session_kept, length, &offered_early) != 0)
            return -1;
    }
    if (flush(l) != 0)
        return -1;
    /* a client offering 0-RTT writes first as early data, before any answer */
    int initial_written = 0;
    if (offered_early && c->shim_writes_first) {
        for (int i = 0; i < c->repeat_shim_initial_write; i++)
            if (write_all(l, c, (const uint8_t *)c->shim_initial_write, strlen(c->shim_initial_write)) != 0)
                return -1;
        initial_written = 1;
    }
    /* the handshake: until CONNECTED - or, on a server, the first 0-RTT data (BoringSSL's server
     * returns from its handshake once 0-RTT is accepted, and its exchange answers at half-RTT) */
    while (!l->connected && !(c->server && l->early_data)) {
        int r = pump(l);
        if (r < 0) {
            if (!c->server && httpasm_tls13_ech(l->tls, NULL, NULL) == HTTPASM_TLS_ECH_REJECTED) {
                const uint8_t *configs;
                size_t length;
                httpasm_tls13_ech(l->tls, &configs, &length);
                if (c->expect_no_ech_retry_configs && length != 0)
                    return fail("ECH rejected with retry configs, none expected");
                if (c->expect_ech_retry_configs.data != NULL
                    && (length != c->expect_ech_retry_configs.length || memcmp(configs, c->expect_ech_retry_configs.data, length) != 0))
                    return fail("ECH rejected with other retry configs than expected");
                return fail("ECH_REJECTED");
            }
            return -1;
        }
        if (r > 0)
            return fail("the peer closed during the handshake");
    }
    int rejected = !c->server && offered_early && (l->connected_flags & HTTPASM_TLS_EVENT_EARLY_REJECTED);
    if (rejected) {
        /* BoringSSL's client: the 0-RTT exchange fails with EARLY_DATA_REJECTED, then the
         * connection goes on at 1-RTT under the retry flags, checked by them */
        if (!c->expect_reject_early_data)
            return fail("0-RTT was rejected");
        if (check_connected(l, retry, is_resume, offered_early) != 0)
            return -1;
        c = retry;
        initial_written = 0;
    } else {
        if (l->connected && check_connected(l, c, is_resume, offered_early) != 0)
            return -1;
        if (!c->server && c->expect_reject_early_data)
            return fail("0-RTT was not rejected");
    }
    if (exchange(l, c, initial_written) != 0)
        return -1;
    /* a server's 0-RTT handshake completes inside the exchange: its checks once it did */
    if (c->server && !l->connected)
        return fail("the handshake did not complete");
    if (c->server && l->early_data && check_connected(l, c, is_resume, 0) != 0)
        return -1;
    if (!c->server) {
        /* BoringSSL's client expects a ticket in TLS 1.3 unless told otherwise (those its own
         * shutdown read past not counted). (M3 step 9d) A TLS 1.2 resumption the server did not
         * renew keeps the session it resumed - BoringSSL's client holds it as its session, the
         * same ticket good for the next resumption - so it counts as one, session_kept unchanged */
        int tls12 = httpasm_tls13_version(l->tls) == 0x0303;
        /* (TLS 1.2's ticket comes inside the handshake: a shim that shuts down first has it all the
         * same, where a TLS 1.3 one's shutdown reads past the tickets after the handshake) */
        int expect_session = !c->expect_no_session && (tls12 || !c->shim_shuts_down);
        int resumed12 = tls12 && (l->connected_flags & HTTPASM_TLS_EVENT_RESUMED) != 0;
        int have_session = l->tickets_at_shutdown > 0 || (resumed12 && l->tickets == 0);
        if (expect_session != have_session)
            return fail(have_session ? "a ticket came, none expected" : "no ticket came");
        if (l->tickets > 0) {
            if (l->session_length <= 0)
                return fail("the ticket's session did not save (%lld)", (long long)l->session_length);
            int early = (l->session[1] & HTTPASM_TLS_TICKET_EARLY_DATA) != 0;
            if (expect_session && c->expect_ticket_supports_early_data != early)
                return fail(early ? "the ticket allows 0-RTT, not expected" : "the ticket does not allow 0-RTT");
            memcpy(session_kept, l->session, (size_t)l->session_length);
            session_kept_length = l->session_length;
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    signal(SIGPIPE, SIG_IGN);
    static struct config initial, resume, retry;
    config_defaults(&initial);
    config_defaults(&resume);
    config_defaults(&retry);
    if (parse_flags(argc, argv, &initial, &resume, &retry) != 0)
        return 1;
    if (initial.is_handshaker_supported) {
        /* the runner asks once, before its tests: "No" leaves the split-handshake tests out */
        printf("No\n");
        return 0;
    }
    check_supported(&initial);
    if (initial.resume_count > 0)
        check_supported(&resume);
    use_store = initial.enable_early_data || (initial.resume_count > 0 && resume.enable_early_data);
    struct credential initial_credential, resume_credential;
    if (load_credential(&initial, &initial_credential) != 0 || load_credential(&resume, &resume_credential) != 0)
        return 1;
    for (int i = 0; i <= initial.resume_count; i++) {
        const struct config *c = i == 0 ? &initial : &resume;
        if (run_connection(c, &retry, i == 0 ? &initial_credential : &resume_credential, i > 0) != 0)
            return 1;
    }
    return 0;
}
