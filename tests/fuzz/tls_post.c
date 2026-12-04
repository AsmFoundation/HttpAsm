/*
 * tls_post.c - fuzzes what a TLS 1.3 connection takes after its handshake (M2 step 6f): the
 * records of a peer that completed the handshake - a client any server lets finish, or the server
 * any client is pointed at - sealed under the connection's real application traffic keys, so
 * their contents reach the engine's post-handshake reading: tls/engine.asm's record dispatch
 * (alerts, close_notify, user_canceled, empty records, interleaving, KeyUpdate both ways),
 * tls/client.asm's NewSessionTicket and CertificateRequest, tls/server.asm's post-handshake
 * authentication. Random octets never reach any of it: tls_server.c and tls_client.c stop at the
 * encryption, and the HTTPS fuzzers' peer (tls_peer.h) only ever sends well-formed records.
 *
 * Setup: a server and a client of the library's own (the server with tls_server.c's Ed25519 fuzz
 * key and certificate; x25519 alone; one suite per server configuration, so each of the three
 * suites has its connection; the server with HTTPASM_TLS_CLIENT_AUTH_POST and no ticket keys, so
 * it sends no tickets and its first application record is the harness's to count; the client
 * offering post_handshake_auth with (7c) a key and leaf of its own, the fuzz certificate its
 * issuer and the chain's second certificate, and holding the fuzz certificate's OCSP response
 * about that leaf, which it staples to an answer whose request asks - suite 0's server,
 * validating, asks (HTTPASM_TLS_STATUS_REQUEST: its requests carry status_request, and a client's
 * staples are judged with its chain, every certificate hard: the template's good, a fuzzed one's
 * syntax reaching tls/extensions.asm's checks and its octets the stapled path's judgment); both
 * with a key log; a counter as the random source, a fixed clock) handshake in memory once per CPU
 * tier and suite - (8b) suite 0's server also judging a validated answer's SCTs, softly (HTTPASM_TLS_CT_SOFT: the
 * model's outcomes stand), against one log, its requests carrying signed_certificate_timestamp, and the client holding
 * an SCT list naming that log (a signature no key made), which its answers carry when asked - and both
 * connections, their memories and the counter are saved: each input starts from that state,
 * restored by copy (a handshake per input would take nearly all the time). The key log hands the
 * harness each side's application traffic secret (both sides log it; setup checks they agree and
 * that every tier derived the same).
 *
 * The input: the fuzz hash's lowest bit picks the receiver (the server, the client's records
 * sealed to it; or the client, the server's); its next bit a CertificateRequest first (a server
 * receiver: httpasm_tls13_request_certificate before the input, so a client's Certificate,
 * CertificateVerify and Finished are judged against a request; a client receiver: the server's
 * own request, captured at setup and sealed ahead of the input, which the client answers); the
 * next two the input's role: 0 records as written, 1 a template with the input written over it
 * from an offset the hash picks, 2 the template whole then the input's records, 3 the input's
 * records then a close_notify. The templates are valid post-handshake traffic: a client's, two
 * NewSessionTickets in one record, a KeyUpdate asking for ours in its own, then application data;
 * a server's, the library's own client's answer to that request (captured at setup per suite:
 * the request draws its context from the counter, which each input restores, so the answer
 * stays valid). The next bits: the suite; whether the receiver sent its close_notify first
 * (httpasm_tls13_close: what it still reads then, 6.1); then the offset; the cuts. An input's
 * records are each [type][length, 2 octets little-endian][padding] and the content (cut to what
 * is left and to 2^14), sealed by the harness in that inner type with that padding (type 0, which
 * the sealer refuses, is passed over), at most 512 of them; then the wire goes to the receiver
 * cut where the hash says (fuzz_cuts), against an inaccessible page. The harness follows its own
 * KeyUpdates as a peer does: a KeyUpdate message that ends a handshake record moves its sealing
 * key to the next generation (RFC 9846 7.2).
 *
 * A model of the receiving rules (RFC 9846 5.1, 5.4, 6, 4.6.3), written apart from the assembly,
 * says for each record what must happen - before the receiver's close_notify was read:
 *   - application data with content, outside a handshake message, on a connection not in the
 *     middle of a client's answer (a server receiver that asked: lenient there): DATA with exactly
 *     the record's content, in place; empty application data: nothing, or the failure the bound on
 *     records that bring nothing gives;
 *   - application data, an empty handshake record, change_cipher_spec, an unknown type, or an
 *     alert record of other than two octets: the failure, at that record - so is a KeyUpdate whose
 *     length is not 1, whose value is not 0 or 1, or that does not end its record (5.1: a key
 *     change ends its record), and application data inside a handshake message (5.1: no
 *     interleaving);
 *   - close_notify: CLOSED (both levels: 6's level is no longer read), then every later record
 *     taken and ignored; user_canceled: nothing (or the bound's failure); any other alert: FAILED
 *     with that alert as the peer's (alerts between a handshake message's records: either, the
 *     alert read or the interleaving refused);
 *   - everything else (handshake messages): any answer the contract allows, events only those the
 *     role may see - TICKET for a client (1 to 4 tickets; each saved by session_save, the count
 *     exactly, and each saved session either refused by a new client_init with -2 or taken with
 *     its ticket as the PSK identity in the hello it then queues), AUTHENTICATED for a server that
 *     asked - and never CONNECTED or EARLY_DATA;
 *   - never bad_record_mac of the receiver's own (every record is sealed under the key the
 *     receiver must hold: a receiver that moves its read key anywhere but a KeyUpdate at a
 *     record's end fails this), nor internal_error (the memory holds what a connection queues) -
 *     a peer's alert may name either;
 *   - (8b) every AUTHENTICATED's peer_ct: 1 exactly when suite 0 validated the answer's chain (its SCTs judged), 0
 *     for a declined answer (the last verdict cleared, as peer_verified's) and at the other suites; the template's
 *     answer at suite 0 its one SCT judged SIGNATURE (NO_SCTS); the same verdict at every tier;
 *   - the templates whole (mode 2): a client takes both tickets and the data, a server that asked
 *     reports AUTHENTICATED.
 * And for every input, at every CPU tier:
 *   - each call's answer one receive may give (the octets of exactly the next record, 0 only when
 *     it is not whole, with no event; -1 with FAILED), after a failure -1 again with the same alert
 *     and nothing more out;
 *   - the receiver's output whole records under its own write key, opened by the harness
 *     (following the receiver's KeyUpdates): handshake messages its role sends after the
 *     handshake (a server's CertificateRequest, a client's Certificate, CertificateVerify and
 *     Finished, KeyUpdate update_not_requested - each ending its record), its close_notify when it
 *     was told to close, and its own failure's alert last when it failed by its own alert (none
 *     when the peer's alert ended it); never application data;
 *   - the same answers, events, round trips and output at every tier;
 *   - no write past the receiver's memory (between inaccessible pages) and no read past the wire.
 */
#include "fuzz.h"

/* tls_server.c's fuzz key (PKCS#8 Ed25519) and its certificate */
static const uint8_t key_der[48] = {
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    0x05, 0x55, 0x06, 0x5a, 0xde, 0x7a, 0x65, 0xe3, 0x96, 0x71, 0x53, 0x36, 0x26, 0x7d, 0x7b, 0x22,
    0xc8, 0x82, 0xde, 0x0a, 0xa2, 0xd4, 0x8a, 0xc0, 0x61, 0x68, 0xee, 0x4e, 0x6e, 0x82, 0xa8, 0x41,
};
static const uint8_t cert_der[312] = {
    0x30, 0x82, 0x01, 0x34, 0x30, 0x81, 0xe7, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x4b, 0xd7,
    0x09, 0x49, 0xd0, 0xc0, 0xda, 0x8f, 0x6a, 0xb7, 0x51, 0x2a, 0x28, 0x13, 0x87, 0x8a, 0x3e, 0x94,
    0x3f, 0xe2, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 0x66, 0x75, 0x7a, 0x7a, 0x30, 0x20, 0x17, 0x0d, 0x32, 0x36,
    0x31, 0x31, 0x32, 0x38, 0x30, 0x34, 0x32, 0x35, 0x34, 0x31, 0x5a, 0x18, 0x0f, 0x32, 0x31, 0x32,
    0x36, 0x31, 0x31, 0x30, 0x34, 0x30, 0x34, 0x32, 0x35, 0x34, 0x31, 0x5a, 0x30, 0x0f, 0x31, 0x0d,
    0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 0x66, 0x75, 0x7a, 0x7a, 0x30, 0x2a, 0x30,
    0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x43, 0xdf, 0x9b, 0xa0, 0x7b, 0xcb, 0xf6,
    0xd3, 0x6f, 0x1f, 0x2d, 0x95, 0xe6, 0x84, 0xa4, 0xf1, 0x5e, 0x5a, 0x34, 0xa3, 0x60, 0xf8, 0x54,
    0x64, 0x3a, 0xd4, 0xc9, 0x53, 0x34, 0xcd, 0x2a, 0x19, 0xa3, 0x53, 0x30, 0x51, 0x30, 0x1d, 0x06,
    0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xb9, 0x3c, 0xa5, 0x04, 0x44, 0xe6, 0x1f, 0x04,
    0x43, 0x15, 0xba, 0x69, 0x64, 0xd7, 0xf6, 0xeb, 0xe9, 0xba, 0x58, 0x90, 0x30, 0x1f, 0x06, 0x03,
    0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0xb9, 0x3c, 0xa5, 0x04, 0x44, 0xe6, 0x1f,
    0x04, 0x43, 0x15, 0xba, 0x69, 0x64, 0xd7, 0xf6, 0xeb, 0xe9, 0xba, 0x58, 0x90, 0x30, 0x0f, 0x06,
    0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x05,
    0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x41, 0x00, 0x1f, 0xdd, 0x64, 0x30, 0x0f, 0x64, 0x6b, 0xb9,
    0xee, 0x3a, 0x8b, 0xd2, 0x47, 0x5e, 0xb4, 0x84, 0xb9, 0x80, 0xbf, 0x58, 0xe4, 0x8e, 0xaa, 0x8d,
    0x90, 0x65, 0xea, 0x58, 0xb1, 0x19, 0xce, 0x52, 0x4a, 0x5b, 0x4f, 0x95, 0x26, 0x93, 0x22, 0x4e,
    0x04, 0x59, 0x01, 0x8d, 0x30, 0x03, 0x03, 0xbd, 0x58, 0x2d, 0x9e, 0x5e, 0x72, 0x0a, 0x13, 0xf5,
    0xc7, 0x1e, 0xed, 0xc8, 0x82, 0x0c, 0x5b, 0x0b,
};

/* (7c) The client's own credential: an Ed25519 key and a leaf the fuzz certificate (a CA:
 * basicConstraints cA) issued for it - CN=fuzz-client, clientAuth, digitalSignature, from
 * 2026-12-03 for 100 years (openssl genpkey; openssl x509 -req -CA fuzz -days 36500) - so suite
 * 0's server, trusting the fuzz certificate, validates a path [leaf] and judges the leaf's
 * status: an end entity trusted as itself, as the fuzz certificate alone would be, is never
 * judged (an anchor is trusted as given), and its staple never reaches the judgment. */
static const uint8_t client_key_der[48] = {
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    0x4a, 0xa3, 0xf9, 0xed, 0xb7, 0x3d, 0x50, 0x0f, 0x6b, 0xc5, 0x76, 0x3e, 0xa0, 0xf4, 0x6f, 0xe5,
    0x53, 0x53, 0x6c, 0xb1, 0xe3, 0xff, 0xc2, 0xc1, 0xbb, 0xf1, 0xd0, 0x6e, 0x8e, 0xe2, 0xbf, 0x3b,
};
static const uint8_t client_cert_der[335] = {
    0x30, 0x82, 0x01, 0x4b, 0x30, 0x81, 0xfe, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x02, 0x7c, 0x01,
    0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55,
    0x04, 0x03, 0x0c, 0x04, 0x66, 0x75, 0x7a, 0x7a, 0x30, 0x20, 0x17, 0x0d, 0x32, 0x36, 0x31, 0x32,
    0x30, 0x33, 0x30, 0x33, 0x30, 0x33, 0x30, 0x36, 0x5a, 0x18, 0x0f, 0x32, 0x31, 0x32, 0x36, 0x31,
    0x31, 0x30, 0x39, 0x30, 0x33, 0x30, 0x33, 0x30, 0x36, 0x5a, 0x30, 0x16, 0x31, 0x14, 0x30, 0x12,
    0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x0b, 0x66, 0x75, 0x7a, 0x7a, 0x2d, 0x63, 0x6c, 0x69, 0x65,
    0x6e, 0x74, 0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x23, 0x27,
    0x17, 0x34, 0xdc, 0x87, 0x4a, 0x0b, 0x57, 0x7a, 0x63, 0xa7, 0xc9, 0x11, 0x28, 0x1f, 0xe7, 0x1e,
    0x62, 0x68, 0xf5, 0xea, 0x2f, 0x96, 0xe1, 0x72, 0xbc, 0x88, 0xc9, 0x25, 0xeb, 0x79, 0xa3, 0x75,
    0x30, 0x73, 0x30, 0x0c, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x02, 0x30, 0x00,
    0x30, 0x0e, 0x06, 0x03, 0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x07, 0x80,
    0x30, 0x13, 0x06, 0x03, 0x55, 0x1d, 0x25, 0x04, 0x0c, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01,
    0x05, 0x05, 0x07, 0x03, 0x02, 0x30, 0x1d, 0x06, 0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14,
    0xb2, 0xb1, 0x45, 0xc7, 0xa5, 0xab, 0xd7, 0x84, 0xfe, 0x6c, 0xa5, 0x2b, 0x03, 0xfc, 0x71, 0x0d,
    0xb5, 0x19, 0x4e, 0x01, 0x30, 0x1f, 0x06, 0x03, 0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80,
    0x14, 0xb9, 0x3c, 0xa5, 0x04, 0x44, 0xe6, 0x1f, 0x04, 0x43, 0x15, 0xba, 0x69, 0x64, 0xd7, 0xf6,
    0xeb, 0xe9, 0xba, 0x58, 0x90, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x41, 0x00, 0x19,
    0x25, 0x40, 0x3f, 0x29, 0xa9, 0x4a, 0xee, 0x18, 0xf2, 0x78, 0x8d, 0x6f, 0xaf, 0x3d, 0xea, 0x4b,
    0x9c, 0xdc, 0xbb, 0x6c, 0x83, 0xf9, 0x0b, 0x4c, 0x2f, 0x81, 0xdf, 0x9d, 0x97, 0xac, 0xa5, 0x30,
    0x48, 0x43, 0x5f, 0xd7, 0xae, 0xe3, 0xc8, 0xe0, 0x4f, 0x95, 0x92, 0xe2, 0x48, 0xe0, 0xb4, 0xa1,
    0xe2, 0xd6, 0xbd, 0xa5, 0xfb, 0x6b, 0x4c, 0xb9, 0x05, 0x30, 0x64, 0x20, 0x8d, 0x4d, 0x0d,
};

/* (7c) The fuzz certificate's OCSP response about the client's leaf, which the client staples:
 * good, SHA-256 CertID, signed by the fuzz key (the leaf's issuer), by key hash, no nonce or
 * certificates, current from 2026-12-03 for 100 years (openssl ocsp -index ... -rsigner fuzz
 * -ndays 36500 -resp_no_certs -resp_key_id) - the fuzz clock's 2027-01-01 within, so the
 * template's answer is VERIFIED by its staple. */
static const uint8_t staple_der[282] = {
    0x30, 0x82, 0x01, 0x16, 0x0a, 0x01, 0x00, 0xa0, 0x82, 0x01, 0x0f, 0x30, 0x82, 0x01, 0x0b, 0x06,
    0x09, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01, 0x04, 0x81, 0xfd, 0x30, 0x81, 0xfa,
    0x30, 0x81, 0xad, 0xa2, 0x16, 0x04, 0x14, 0xb9, 0x3c, 0xa5, 0x04, 0x44, 0xe6, 0x1f, 0x04, 0x43,
    0x15, 0xba, 0x69, 0x64, 0xd7, 0xf6, 0xeb, 0xe9, 0xba, 0x58, 0x90, 0x18, 0x0f, 0x32, 0x30, 0x32,
    0x36, 0x31, 0x32, 0x30, 0x33, 0x30, 0x33, 0x30, 0x33, 0x30, 0x36, 0x5a, 0x30, 0x81, 0x81, 0x30,
    0x7f, 0x30, 0x57, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    0x05, 0x00, 0x04, 0x20, 0x28, 0x4d, 0xa6, 0xd6, 0xfc, 0x47, 0x21, 0xd8, 0xaa, 0x3b, 0x0d, 0x2f,
    0x96, 0x5d, 0x38, 0x5f, 0x0c, 0xc4, 0xea, 0x68, 0x5c, 0x08, 0x96, 0x54, 0x24, 0x92, 0x86, 0x35,
    0xb2, 0xf7, 0xf2, 0x77, 0x04, 0x20, 0x3d, 0xd4, 0x75, 0x50, 0xe5, 0x88, 0xca, 0xf5, 0x19, 0x7f,
    0xf3, 0x43, 0x9f, 0xd0, 0xe1, 0xe8, 0x23, 0xd5, 0x6c, 0x38, 0x8e, 0xbc, 0xb5, 0x7e, 0x39, 0x56,
    0x08, 0xed, 0xbd, 0xc5, 0xba, 0x92, 0x02, 0x02, 0x7c, 0x01, 0x80, 0x00, 0x18, 0x0f, 0x32, 0x30,
    0x32, 0x36, 0x31, 0x32, 0x30, 0x33, 0x30, 0x33, 0x30, 0x33, 0x30, 0x36, 0x5a, 0xa0, 0x11, 0x18,
    0x0f, 0x32, 0x31, 0x32, 0x36, 0x31, 0x31, 0x30, 0x39, 0x30, 0x33, 0x30, 0x33, 0x30, 0x36, 0x5a,
    0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x41, 0x00, 0xe9, 0x83, 0x7e, 0xc3, 0x9a, 0x2f,
    0x20, 0xee, 0xef, 0x1a, 0x9a, 0x9b, 0xe6, 0x36, 0x4f, 0x31, 0xce, 0xff, 0x7f, 0xd9, 0x7a, 0xea,
    0x26, 0xf9, 0xa6, 0xb6, 0xe3, 0xa9, 0xfd, 0x28, 0x64, 0x1c, 0x86, 0x4e, 0xb0, 0x0f, 0xe6, 0xa5,
    0x9e, 0x2d, 0x8d, 0x77, 0x5c, 0xf4, 0x57, 0x44, 0x69, 0x12, 0xce, 0xf4, 0x1f, 0xff, 0x18, 0x5b,
    0x27, 0xa9, 0x5a, 0xbf, 0xdf, 0xf0, 0xc6, 0x6c, 0x06, 0x08,
};

enum {
    SUITES = 3,
    ROLE_SERVER = 0,                    /* conns[s][ROLE_SERVER] */
    ROLE_CLIENT = 1,
    RECORDS_MAX = 512,                  /* an input's records at most (the rest is passed over) */
    TEMPLATE_MAX = 8192,                /* a template's contents, octets */
    TEMPLATE_RECORDS = 8,
    SEALED_MAX = RECORDS_MAX + 2 * TEMPLATE_RECORDS + 2,    /* the records one input seals */
    WIRE_MAX = 256 * 1024,              /* their octets: FUZZ_MAX of content, 5 + 1 + 255 + 16 a record */
    CALLS_MAX = 4096,
    OUTPUT_MAX = 256 * 1024,            /* the receiver's own records */
    HS_MAX = 128 * 1024,                /* the handshake stream a model keeps (past it: lenient) */
    SESSION_MAX = HTTPASM_TLS_SESSION_HEADER + 65536,
    CONTENT_MAX = 16384,                /* 2^14: a record's content (5.1) */
    INNER_MAX = CONTENT_MAX + 1,        /* TLSInnerPlaintext's octets at most (record_size_limit's) */
    USER_CANCELED = 90,
    TICKETS_PENDING = 4,                /* HTTPASM_TLS_TICKETS_PENDING: the tickets one record may
                                           bring that a client keeps (httpasm_abi.inc) */
};

static const uint16_t suite_codes[SUITES] = {
    HTTPASM_TLS_AES_128_GCM_SHA256, HTTPASM_TLS_AES_256_GCM_SHA384, HTTPASM_TLS_CHACHA20_POLY1305_SHA256,
};

/* hash_of: a suite's hash (HTTPASM_HASH_*), its octets in *length.
 *   suite  one of suite_codes. */
static int hash_of(uint16_t suite, size_t *length)
{
    *length = suite == HTTPASM_TLS_AES_256_GCM_SHA384 ? 48 : 32;
    return suite == HTTPASM_TLS_AES_256_GCM_SHA384 ? HTTPASM_HASH_SHA384 : HTTPASM_HASH_SHA256;
}

static httpasm_private_key key;
static httpasm_private_key client_key;  /* (7c) the client's own: its leaf's */
static httpasm_tls13_server_config server_configs[SUITES];
/* (6f) the trust store suite 0's server validates the client's answers under: the fuzz
   certificate, as the CA of the leaf the template's answer sends (7c: until then the template
   sent the fuzz certificate itself, an end entity trusted as itself) */
static httpasm_trust_store store;
static uint8_t store_room[16384];
/* (8b) suite 0's CT log - a P-256 key's SubjectPublicKeyInfo (tests/native/transparency_tls.h's tt_log_p256: the
   private key is no one's here) - and the client's SCT list: one v1 SCT naming that log (its id the key's SHA-256, made
   at setup), stamped a day before the clock, no extensions, ECDSA P-256 under SHA-256, a 70-octet DER signature no key
   made: the engine finds the log and judges the signature (SIGNATURE) when the template's answer carries the list, and
   an input rewriting the template reaches its octets */
static const uint8_t ct_log_key[91] = {
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04, 0x1f, 0x80, 0x6a, 0xae, 0x8f,
    0x6e, 0x44, 0x18, 0x4f, 0x73, 0x31, 0xc1, 0x85, 0x02, 0x59, 0xfd, 0x2d, 0xcd, 0xac, 0x73, 0xb3,
    0x7f, 0x94, 0x5f, 0x74, 0xc2, 0x4e, 0xca, 0xb9, 0x77, 0x84, 0x3c, 0xa6, 0xc4, 0x7b, 0x60, 0x28,
    0xde, 0x77, 0x89, 0x96, 0x5c, 0xd8, 0x99, 0xa6, 0x58, 0xed, 0x9f, 0x7d, 0x91, 0x18, 0x9d, 0xe9,
    0x64, 0x39, 0xf2, 0x1d, 0x4f, 0x38, 0x19, 0xa9, 0xcf, 0x03, 0x60,
};
static httpasm_ct_log ct_log;
static uint8_t ct_list[2 + 2 + 117];
static httpasm_tls13_client_config client_config;
/* the Certificate messages (the client's: [leaf, CA], (7c) its stapled twin and (8c) the SCT twins of both, within
   8,192 octets - setup's init would refuse a buffer short of them) */
static uint8_t server_messages[SUITES][1024], client_message[8192];
/* the live connections, [suite][role]: each input restores one; a connection's own address stays
 * the one its handshake ran at (its memory's pointers too) */
static httpasm_tls13_connection conns[SUITES][2] __attribute__((aligned(64)));
static uint8_t *memories[SUITES][2];
static size_t memory_sizes[SUITES][2];
/* the saved state after each tier's handshake: the connections, their memories, the counter */
static httpasm_tls13_connection saved[FUZZ_TIERS][SUITES][2] __attribute__((aligned(64)));
static uint8_t *saved_memories[FUZZ_TIERS][SUITES][2];
static uint64_t saved_counters[FUZZ_TIERS][SUITES];
/* each role's application write secret ([s][ROLE_SERVER]: SERVER_TRAFFIC_SECRET_0) */
static uint8_t secrets[SUITES][2][48];
static int secret_set[SUITES][2];
static int logging = -1;                /* the suite whose handshake the key log hears (-1: none) */
static uint64_t counter;
/* the round trip's client (a TICKET's sessions offered again) and its memory */
static httpasm_tls13_connection scratch __attribute__((aligned(64)));
static uint8_t *scratch_memory;

/* draw: the random source, a counter's octets: the same at every tier for the same input.
 *   context  unused; out, length  where the octets go. Returns 0 (it never fails). */
static int draw(void *context, uint8_t *out, size_t length)
{
    (void)context;
    for (size_t i = 0; i < length; i++)
        out[i] = (uint8_t)((++counter * 0x9E3779B97F4A7C15ull) >> 56);
    return 0;
}

/* fuzz_clock: both configurations' clock, a fixed instant (tickets are judged against it).
 *   context  unused. Returns 2027-01-01T00:00:00Z in milliseconds. */
static uint64_t fuzz_clock(void *context)
{
    (void)context;
    return 1798761600000ull;
}

/* fuzz_keylog: both configurations' key log: each application traffic secret kept for the
 * harness (RFC 9850's CLIENT_ and SERVER_TRAFFIC_SECRET_0), and the second time a secret is heard
 * - the other side's line, or another tier's handshake - required to be the same octets.
 *   context  unused; label  the label; random  unused; secret, length  the secret. Aborts on a
 *   secret longer than 48 octets or one that differs (the harness would seal under a key the
 *   receiver does not hold). */
static void fuzz_keylog(void *context, const char *label, const uint8_t random[32], const uint8_t *secret, size_t length)
{
    (void)context;
    (void)random;
    int role = strcmp(label, "SERVER_TRAFFIC_SECRET_0") == 0 ? ROLE_SERVER
             : strcmp(label, "CLIENT_TRAFFIC_SECRET_0") == 0 ? ROLE_CLIENT : -1;
    if (role < 0 || logging < 0)
        return;
    if (length > 48)
        abort();
    if (secret_set[logging][role]) {
        if (memcmp(secrets[logging][role], secret, length) != 0)
            abort();
        return;
    }
    memcpy(secrets[logging][role], secret, length);
    secret_set[logging][role] = 1;
}

/* guarded: `size` octets ending exactly against an inaccessible page, with another before them
 * (tls_server.c's): a write past a connection's memory faults at once.
 *   size  the octets. Returns their start; aborts when the pages cannot be mapped. */
static uint8_t *guarded(size_t size)
{
    size_t pages = (size + FUZZ_PAGE - 1) / FUZZ_PAGE;
    uint8_t *map = mmap(NULL, (pages + 2) * FUZZ_PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (map == MAP_FAILED || mprotect(map, FUZZ_PAGE, PROT_NONE) != 0
        || mprotect(map + (pages + 1) * FUZZ_PAGE, FUZZ_PAGE, PROT_NONE) != 0)
        abort();
    return map + (pages + 1) * FUZZ_PAGE - size;
}

/* find: whether needle[0..m) occurs in hay[0..n) (memmem, which glibc declares under _GNU_SOURCE
 * alone). An empty needle is found. */
static int find(const uint8_t *hay, size_t n, const uint8_t *needle, size_t m)
{
    if (m == 0)
        return 1;
    for (size_t i = 0; i + m <= n; i++)
        if (hay[i] == needle[0] && memcmp(hay + i, needle, m) == 0)
            return 1;
    return 0;
}

/* setup_pump: one side's whole output fed to the other during setup (copied: receive opens
 * records in place); the events the receiver reports OR-ed into *events as bits (1 << kind).
 *   from, to  the connections; events  may be NULL. Aborts when the receiver fails or does not
 *   take a record whole (setup's traffic is the library's own: it must go through). */
static void setup_pump(httpasm_tls13_connection *from, httpasm_tls13_connection *to, unsigned *events)
{
    static uint8_t wire[1 << 16];
    const uint8_t *queued;
    size_t n = httpasm_tls13_output(from, &queued);
    if (n > sizeof wire)
        abort();
    memcpy(wire, queued, n);
    httpasm_tls13_output_done(from, n);
    for (size_t at = 0; at < n;) {
        httpasm_tls13_event e;
        int64_t r = httpasm_tls13_receive(to, wire + at, n - at, &e);
        if (r <= 0)
            abort();
        if (events != NULL)
            *events |= 1u << e.kind;
        at += (size_t)r;
    }
}

/* restore: a connection and its memory as the tier's handshake left them.
 *   t  the tier; s  the suite; role  ROLE_SERVER or ROLE_CLIENT. */
static void restore(size_t t, int s, int role)
{
    memcpy(&conns[s][role], &saved[t][s][role], sizeof conns[s][role]);
    memcpy(memories[s][role], saved_memories[t][s][role], memory_sizes[s][role]);
}

/* handshake: one suite's whole handshake at the current tier, both connections then saved with
 * their memories and the counter. Aborts when anything is refused or the two do not both end
 * connected with nothing queued.
 *   t  the tier (the saved state's index); s  the suite. */
static void handshake(size_t t, int s)
{
    httpasm_tls13_connection *server = &conns[s][ROLE_SERVER], *client = &conns[s][ROLE_CLIENT];
    counter = 0;
    logging = s;
    if (httpasm_tls13_server_init(server, &server_configs[s], memories[s][ROLE_SERVER], memory_sizes[s][ROLE_SERVER]) != 0
        || httpasm_tls13_client_init(client, &client_config, memories[s][ROLE_CLIENT], memory_sizes[s][ROLE_CLIENT], NULL) != 0)
        abort();
    setup_pump(client, server, NULL);       /* the hello */
    setup_pump(server, client, NULL);       /* the server's flight */
    setup_pump(client, server, NULL);       /* the client's Finished */
    const uint8_t *queued;
    if (httpasm_tls13_negotiated(server, NULL, NULL, NULL) != 2 || httpasm_tls13_negotiated(client, NULL, NULL, NULL) != 2
        || httpasm_tls13_output(server, &queued) != 0 || httpasm_tls13_output(client, &queued) != 0
        || !secret_set[s][ROLE_SERVER] || !secret_set[s][ROLE_CLIENT])
        abort();
    logging = -1;
    for (int role = 0; role < 2; role++) {
        memcpy(&saved[t][s][role], &conns[s][role], sizeof conns[s][role]);
        saved_memories[t][s][role] = malloc(memory_sizes[s][role]);
        if (saved_memories[t][s][role] == NULL)
            abort();
        memcpy(saved_memories[t][s][role], memories[s][role], memory_sizes[s][role]);
    }
    saved_counters[t][s] = counter;
}

/* A template: valid post-handshake traffic, its records' contents one after another. */
typedef struct template {
    uint8_t octets[TEMPLATE_MAX];
    size_t n;
    uint8_t types[TEMPLATE_RECORDS];
    size_t ends[TEMPLATE_RECORDS];      /* each record's end in octets */
    size_t records;
} template;

/* tickets_template: a server's (two NewSessionTickets in one record, a KeyUpdate asking for ours,
 * application data); request_template: the server's own CertificateRequest record; auth_templates:
 * the library's client's answer to it, per suite. */
static template tickets_template, request_template, auth_templates[SUITES];

/* template_add: one record appended to a template.
 *   tp  the template; type  its inner type; content, length  its content. Aborts past the bounds. */
static void template_add(template *tp, uint8_t type, const uint8_t *content, size_t length)
{
    if (tp->records == TEMPLATE_RECORDS || tp->n + length > TEMPLATE_MAX)
        abort();
    memcpy(tp->octets + tp->n, content, length);
    tp->n += length;
    tp->types[tp->records] = type;
    tp->ends[tp->records++] = tp->n;
}

/* open_records: a connection's sealed output opened in place under its write secret, record by
 * record, each record's type and content appended to a template. Setup's records - the server's
 * CertificateRequest, the client's answer - carry whole handshake messages and no KeyUpdate, so
 * one key opens them all; the walk of each record's messages checks that.
 *   o, n  the records (written: opened in place); s  the suite; secret  the writer's application
 *   secret; tp  where the records go. Aborts when a record does not open, or holds part of a
 *   message or a KeyUpdate (setup's records are the library's own: the harness's view of them
 *   would be wrong). */
static void open_records(uint8_t *o, size_t n, int s, const uint8_t *secret, template *tp)
{
    static httpasm_tls13_record_key rk __attribute__((aligned(64)));
    if (httpasm_tls13_record_key_init(&rk, suite_codes[s], secret) != 0)
        abort();
    for (size_t at = 0; at < n;) {
        int64_t whole = httpasm_tls_record_length(o + at, n - at);
        uint8_t type;
        if (whole <= 0)
            abort();
        int64_t length = httpasm_tls13_open(&rk, o + at, (size_t)whole, &type);
        if (length < 0 || type != HTTPASM_TLS_CONTENT_HANDSHAKE)
            abort();
        const uint8_t *content = o + at + 5;
        for (size_t m = 0; m < (size_t)length;) {
            if ((size_t)length - m < 4)
                abort();
            size_t body = (size_t)content[m + 1] << 16 | (size_t)content[m + 2] << 8 | content[m + 3];
            if ((size_t)length - m - 4 < body || content[m] == HTTPASM_TLS_KEY_UPDATE)
                abort();
            m += 4 + body;
        }
        template_add(tp, type, content, (size_t)length);
        at += (size_t)whole;
    }
}

/* make_templates: the client's template by hand (RFC 9846 4.6.1's NewSessionTicket: a lifetime
 * of 7,200 s, an age_add, a one-octet nonce, a 32-octet ticket, the first with early_data's 1,024
 * octets; then KeyUpdate update_requested, then "hello"); the server's request and the client's
 * answer by the library's own connections, restored at tier 0, per suite, each answer checked to
 * end in AUTHENTICATED. Aborts on any refusal. */
static void make_templates(void)
{
    static const uint8_t tickets[] = {
        /* NewSessionTicket 1: 54 octets */
        4, 0, 0, 54, 0, 0, 0x1c, 0x20, 0x01, 0x02, 0x03, 0x04, 1, 0x00, 0, 32,
        0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
        0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf,
        0, 8, 0, 42, 0, 4, 0, 0, 4, 0,
        /* NewSessionTicket 2: 46 octets, no extensions */
        4, 0, 0, 46, 0, 0, 0x1c, 0x20, 0x05, 0x06, 0x07, 0x08, 1, 0x01, 0, 32,
        0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7, 0xc8, 0xc9, 0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf,
        0xd0, 0xd1, 0xd2, 0xd3, 0xd4, 0xd5, 0xd6, 0xd7, 0xd8, 0xd9, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
        0, 0,
    };
    static const uint8_t update[] = { HTTPASM_TLS_KEY_UPDATE, 0, 0, 1, 1 };
    template_add(&tickets_template, HTTPASM_TLS_CONTENT_HANDSHAKE, tickets, sizeof tickets);
    template_add(&tickets_template, HTTPASM_TLS_CONTENT_HANDSHAKE, update, sizeof update);
    template_add(&tickets_template, HTTPASM_TLS_CONTENT_APPLICATION_DATA, (const uint8_t *)"hello", 5);

    static uint8_t copy[1 << 16];
    httpasm_cpu_limit(fuzz_caps[0]);
    for (int s = 0; s < SUITES; s++) {
        httpasm_tls13_connection *server = &conns[s][ROLE_SERVER], *client = &conns[s][ROLE_CLIENT];
        restore(0, s, ROLE_SERVER);
        restore(0, s, ROLE_CLIENT);
        counter = saved_counters[0][s];
        if (httpasm_tls13_request_certificate(server) != 0)
            abort();
        /* the request, sealed: a copy opened for the template (the first suite's), the records
           fed to the client */
        const uint8_t *queued;
        size_t n = httpasm_tls13_output(server, &queued);
        if (n == 0 || n > sizeof copy)
            abort();
        memcpy(copy, queued, n);
        if (s == 0)
            open_records(copy, n, s, secrets[s][ROLE_SERVER], &request_template);
        unsigned events = 0;
        setup_pump(server, client, &events);
        /* the client's answer: opened for the suite's template, fed to the server */
        n = httpasm_tls13_output(client, &queued);
        if (n == 0 || n > sizeof copy)
            abort();
        memcpy(copy, queued, n);
        open_records(copy, n, s, secrets[s][ROLE_CLIENT], &auth_templates[s]);
        events = 0;
        setup_pump(client, server, &events);
        if (!(events & 1u << HTTPASM_TLS_EVENT_AUTHENTICATED))
            abort();
        httpasm_tls13_wipe(server);
        httpasm_tls13_wipe(client);
    }
    httpasm_cpu_limit(HTTPASM_CPU_ALL);
}

/* setup: the key, the configurations, the memories, every tier's handshakes, the templates, once.
 * Aborts on any refusal (the fuzzer would test nothing). */
static void setup(void)
{
    if (httpasm_private_key_load(&key, key_der, sizeof key_der) != HTTPASM_KEY_ED25519
        || httpasm_private_key_load(&client_key, client_key_der, sizeof client_key_der) != HTTPASM_KEY_ED25519)
        abort();
    const uint8_t *chain[1] = { cert_der };
    size_t lengths[1] = { sizeof cert_der };
    /* (7c) the client's chain: its leaf, then the fuzz certificate that issued it */
    const uint8_t *client_chain[2] = { client_cert_der, cert_der };
    size_t client_lengths[2] = { sizeof client_cert_der, sizeof cert_der };
    client_config.key = &client_key;
    client_config.random = draw;
    client_config.time = fuzz_clock;
    client_config.flags = HTTPASM_TLS_CLIENT_POST_AUTH;
    client_config.groups[0] = HTTPASM_TLS_GROUP_X25519;
    client_config.group_count = 1;
    client_config.share_count = 1;
    client_config.keylog = fuzz_keylog;
    /* (7c) the staple the client's answers carry when a request asks for it (suite 0's): one entry
       per chain certificate, as init reads them - the leaf's response, none for the CA (arrays one
       short read past their end: under libFuzzer's redzone a zero, in the replay's build the next
       object, a staple init refuses) */
    static const uint8_t *const staples[2] = { staple_der, NULL };
    static const size_t staple_lengths[2] = { sizeof staple_der, 0 };
    client_config.ocsp = staples;
    client_config.ocsp_lengths = staple_lengths;
    /* (8b) the client's SCT list (above), sent in its leaf's entry to a request that asks (8c: the SCT twins) */
    uint8_t *sct = ct_list;
    sct[0] = 0, sct[1] = 2 + 117;               /* the list's octets: one item */
    sct[2] = 0, sct[3] = 117;                   /* the SerializedSCT's */
    sct[4] = 0;                                 /* v1 */
    httpasm_sha256(ct_log_key, sizeof ct_log_key, sct + 5);     /* the log's id */
    uint64_t stamp = 1798761600000ull - 86400000ull;            /* a day before fuzz_clock */
    for (int i = 0; i < 8; i++)
        sct[37 + i] = (uint8_t)(stamp >> (56 - 8 * i));
    sct[45] = 0, sct[46] = 0;                   /* no extensions */
    sct[47] = 4, sct[48] = 3;                   /* ecdsa with sha256 */
    sct[49] = 0, sct[50] = 70;                  /* the signature: SEQUENCE { INTEGER, INTEGER } of 32 octets each */
    sct[51] = 0x30, sct[52] = 0x44, sct[53] = 0x02, sct[54] = 0x20;
    memset(sct + 55, 0x11, 32);
    sct[87] = 0x02, sct[88] = 0x20;
    memset(sct + 89, 0x22, 32);
    client_config.scts = ct_list;
    client_config.scts_length = sizeof ct_list;
    memset(&ct_log, 0, sizeof ct_log);
    ct_log.key = ct_log_key;
    ct_log.key_length = sizeof ct_log_key;
    ct_log.operator_id = 1;
    ct_log.state = HTTPASM_CT_LOG_USABLE;
    if (httpasm_ct_log_init(&ct_log) != 0)
        abort();
    if (httpasm_tls13_client_config_init(&client_config, client_chain, client_lengths, 2, client_message, sizeof client_message) != 0)
        abort();
    /* (6f) suite 0's server validates (its fuzzed chains reach tls/verify.asm); the others hand
       the chain to the caller as M2 did */
    if (httpasm_trust_store_room(1, sizeof cert_der) > sizeof store_room
        || httpasm_trust_store_init(&store, store_room, sizeof store_room) != 0
        || httpasm_trust_store_add(&store, cert_der, sizeof cert_der) != 1)
        abort();
    for (int s = 0; s < SUITES; s++) {
        httpasm_tls13_server_config *config = &server_configs[s];
        config->key = &key;
        config->random = draw;
        config->time = fuzz_clock;
        /* (7c) suite 0's validating server asks for the client's staple and judges it (hard, every
           certificate: the template's good staple makes its answer VERIFIED) */
        config->flags = HTTPASM_TLS_CLIENT_AUTH_POST | (s == 0 ? HTTPASM_TLS_STATUS_REQUEST | HTTPASM_TLS_CT_SOFT : 0);
        config->trust = s == 0 ? &store : NULL;
        /* (8b) and judges a validated answer's SCTs, softly, against the one log */
        config->ct_logs = s == 0 ? &ct_log : NULL;
        config->ct_log_count = s == 0 ? 1 : 0;
        config->groups[0] = HTTPASM_TLS_GROUP_X25519;
        config->group_count = 1;
        config->suites[0] = suite_codes[s];
        config->suite_count = 1;
        config->keylog = fuzz_keylog;
        if (httpasm_tls13_server_config_init(config, chain, lengths, 1, server_messages[s], sizeof server_messages[s]) != 0)
            abort();
        memory_sizes[s][ROLE_SERVER] = config->memory;
        memory_sizes[s][ROLE_CLIENT] = client_config.memory;
        memories[s][ROLE_SERVER] = guarded(config->memory);
        memories[s][ROLE_CLIENT] = guarded(client_config.memory);
    }
    scratch_memory = guarded(client_config.memory);
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        for (int s = 0; s < SUITES; s++)
            handshake(t, s);
    }
    httpasm_cpu_limit(HTTPASM_CPU_ALL);
    make_templates();
}

/* ---- One input's records, and the model's verdict on each. */

/* What the model says a record must bring (before the receiver read a close_notify). */
enum {
    EXPECT_LENIENT,                     /* any answer the contract allows */
    EXPECT_FAIL,                        /* FAILED at this record */
    EXPECT_DATA,                        /* DATA with exactly the content */
    EXPECT_DATA_LOOSE,                  /* DATA with the content, or FAILED (a client's answer under way) */
    EXPECT_NOTHING,                     /* NONE, or FAILED (the bound on records that bring nothing) */
    EXPECT_CLOSE,                       /* CLOSED */
    EXPECT_PEER_ALERT,                  /* FAILED by the peer's alert, the record's */
};

/* One record the harness seals: its inner type, padding and content, and the model's verdict. */
typedef struct sealed_record {
    uint8_t type;
    size_t padding;
    const uint8_t *content;
    size_t length;
    int expect;                         /* EXPECT_* */
    uint8_t alert;                      /* EXPECT_PEER_ALERT's description */
    int key_update;                     /* 1: a KeyUpdate ends it: the harness's key moves after it */
    int template_end;                   /* 1: a whole template's last record (mode 2's positive checks) */
} sealed_record;

static sealed_record recs[SEALED_MAX];
static size_t rec_n;
static uint8_t hs[HS_MAX];              /* the model's handshake stream: the message not yet whole */
static size_t hs_n;
static int hs_lost;                     /* 1: a message past HS_MAX: the model says nothing more */

/* model_add: one record appended to the input's list (type 0, which the sealer refuses, passed
 * over), with the model's verdict (the enum's) and its KeyUpdate flag, after the handshake stream
 * as the earlier records left it.
 *   type, padding, content, length  the record (length <= CONTENT_MAX, length + 1 + padding <=
 *   INNER_MAX); role  the receiver; asked  1 when a server receiver asked for a certificate. */
static void model_add(uint8_t type, size_t padding, const uint8_t *content, size_t length, int role, int asked)
{
    if (type == 0 || rec_n == SEALED_MAX)
        return;
    sealed_record *r = &recs[rec_n++];
    *r = (sealed_record){ type, padding, content, length, EXPECT_LENIENT, 0, 0, 0 };
    switch (type) {
    case HTTPASM_TLS_CONTENT_APPLICATION_DATA:
        if (hs_lost)
            break;
        if (hs_n > 0)
            r->expect = EXPECT_FAIL;                /* inside a handshake message (5.1) */
        else if (length == 0)
            r->expect = EXPECT_NOTHING;             /* 5.4 allows it; it counts toward the bound */
        else
            r->expect = role == ROLE_SERVER && asked ? EXPECT_DATA_LOOSE : EXPECT_DATA;
        break;
    case HTTPASM_TLS_CONTENT_ALERT:
        if (length != 2)
            r->expect = EXPECT_FAIL;                /* none: unexpected_message; others: decode_error */
        else if (hs_n > 0 || hs_lost)
            r->expect = EXPECT_LENIENT;             /* between a message's records: either way */
        else if (content[1] == HTTPASM_TLS_ALERT_CLOSE_NOTIFY)
            r->expect = EXPECT_CLOSE;
        else if (content[1] == USER_CANCELED)
            r->expect = EXPECT_NOTHING;
        else
            r->expect = EXPECT_PEER_ALERT, r->alert = content[1];
        break;
    case HTTPASM_TLS_CONTENT_HANDSHAKE:
        if (length == 0) {
            r->expect = EXPECT_FAIL;                /* no handshake record is empty (5.1) */
            break;
        }
        if (hs_lost)
            break;
        if (hs_n + length > HS_MAX) {
            hs_lost = 1;
            break;
        }
        memcpy(hs + hs_n, content, length);
        hs_n += length;
        /* the whole messages: a KeyUpdate among them judged (4.6.3: one octet, 0 or 1; 5.1: the
           last octets of its record) */
        size_t at = 0;
        while (hs_n - at >= 4) {
            size_t body = (size_t)hs[at + 1] << 16 | (size_t)hs[at + 2] << 8 | hs[at + 3];
            if (hs_n - at - 4 < body)
                break;
            if (hs[at] == HTTPASM_TLS_KEY_UPDATE) {
                if (body != 1 || hs[at + 4] > 1 || at + 5 != hs_n)
                    r->expect = EXPECT_FAIL;
                else
                    r->key_update = 1;
            }
            at += 4 + body;
        }
        memmove(hs, hs + at, hs_n - at);
        hs_n -= at;
        break;
    default:
        r->expect = EXPECT_FAIL;                    /* change_cipher_spec once protected, or no type of
                                                       TLS 1.3's (5) */
        break;
    }
}

/* model_template: a template's records, each its own (EXPECT_ by the model), the last marked.
 *   tp  the template; octets  its contents (the template's own, or a copy the input wrote over);
 *   role, asked  as model_add's; positive  1 to mark the last record for mode 2's checks. */
static void model_template(const template *tp, const uint8_t *octets, int role, int asked, int positive)
{
    for (size_t i = 0; i < tp->records; i++) {
        size_t start = i ? tp->ends[i - 1] : 0;
        model_add(tp->types[i], 0, octets + start, tp->ends[i] - start, role, asked);
    }
    if (positive && rec_n > 0)
        recs[rec_n - 1].template_end = 1;
}

/* model_input: an input's records ([type][length, little-endian][padding] then the content, cut
 * to what is left and to 2^14; the padding cut so the inner plaintext stays within 2^14 + 1), at
 * most RECORDS_MAX.
 *   data, n  the input; role, asked  as model_add's. */
static void model_input(const uint8_t *data, size_t n, int role, int asked)
{
    size_t at = 0, count = 0;
    while (n - at >= 4 && count < RECORDS_MAX) {
        uint8_t type = data[at];
        size_t length = (size_t)data[at + 1] | (size_t)data[at + 2] << 8;
        size_t padding = data[at + 3];
        at += 4;
        if (length > n - at)
            length = n - at;
        if (length > CONTENT_MAX)
            length = CONTENT_MAX;
        if (length + 1 + padding > INNER_MAX)
            padding = INNER_MAX - 1 - length;
        model_add(type, padding, data + at, length, role, asked);
        at += length;
        count++;
    }
}

/* ---- What one tier saw. */

static int64_t answers[FUZZ_TIERS][CALLS_MAX];
static uint32_t events[FUZZ_TIERS][CALLS_MAX];
static size_t calls[FUZZ_TIERS];
static uint8_t output[FUZZ_TIERS][OUTPUT_MAX];
static size_t output_n[FUZZ_TIERS];
static uint64_t trips[FUZZ_TIERS];      /* the round trips' sessions and answers, hashed */
static int ct_answers[FUZZ_TIERS];      /* (8b) the last AUTHENTICATED's peer_ct, -1 for none */
static httpasm_ct_result ct_results[FUZZ_TIERS];    /* and its result */

/* take: the receiver's queued output appended to the tier's and taken off the connection.
 *   t  the tier; c  the receiver. */
static void take(size_t t, httpasm_tls13_connection *c)
{
    const uint8_t *out;
    size_t n = httpasm_tls13_output(c, &out);
    FUZZ_CHECK(output_n[t] + n <= OUTPUT_MAX, "output past %d octets", OUTPUT_MAX);
    memcpy(output[t] + output_n[t], out, n);
    output_n[t] += n;
    httpasm_tls13_output_done(c, n);
}

/* trip_mix: a value folded into the tier's round-trip hash (FNV-1a).
 *   t  the tier; p, n  the octets. */
static void trip_mix(size_t t, const void *p, size_t n)
{
    const uint8_t *o = p;
    for (size_t i = 0; i < n; i++)
        trips[t] = (trips[t] ^ o[i]) * 0x100000001b3u;
}

/* round_trip: a TICKET event's sessions, each saved and offered by a new client: saved exactly
 * `count` of them (session_save answering 0 past them), each either refused by client_init with
 * -2 (a session it cannot offer) or taken, its ticket then the PSK identity in the hello queued.
 *   t  the tier; c  the receiving client; count  the event's length; must_take  1 when the
 *   tickets are the template's (valid: each must be taken). The counter is kept as it was (the
 *   receiver's draws stay the input's alone). */
static void round_trip(size_t t, httpasm_tls13_connection *c, size_t count, int must_take)
{
    static uint8_t session[SESSION_MAX], hello[1 << 17];
    uint64_t keep = counter;
    for (size_t j = 0; j < count; j++) {
        int64_t m = httpasm_tls13_session_save(c, j, session, sizeof session);
        FUZZ_CHECK(m > HTTPASM_TLS_SESSION_HEADER && (size_t)m <= sizeof session, "ticket %zu of %zu saved: %lld", j, count, (long long)m);
        httpasm_tls13_client_options options = { .session = session, .session_length = (size_t)m };
        int r = httpasm_tls13_client_init(&scratch, &client_config, scratch_memory, client_config.memory, &options);
        FUZZ_CHECK(r == 0 || r == -2, "a saved session's client_init answered %d", r);
        FUZZ_CHECK(r == 0 || !must_take, "the template's ticket %zu refused (%d)", j, r);
        trip_mix(t, &m, sizeof m);
        trip_mix(t, session, (size_t)m);
        trip_mix(t, &r, sizeof r);
        if (r == 0) {
            /* the hello's handshake octets, gathered from its plaintext records, carry the ticket */
            const uint8_t *queued;
            size_t q = httpasm_tls13_output(&scratch, &queued), h = 0;
            FUZZ_CHECK(q > 0, "a session taken, no hello");
            for (size_t at = 0; at + 5 <= q;) {
                size_t length = (size_t)queued[at + 3] << 8 | queued[at + 4];
                FUZZ_CHECK(at + 5 + length <= q && h + length <= sizeof hello, "the hello's records");
                if (queued[at] == HTTPASM_TLS_CONTENT_HANDSHAKE) {
                    memcpy(hello + h, queued + at + 5, length);
                    h += length;
                }
                at += 5 + length;
            }
            FUZZ_CHECK(find(hello, h, session + HTTPASM_TLS_SESSION_HEADER, (size_t)m - HTTPASM_TLS_SESSION_HEADER),
                       "the hello does not carry the session's ticket (%lld octets)", (long long)m - HTTPASM_TLS_SESSION_HEADER);
            trip_mix(t, queued, q);
        }
        httpasm_tls13_wipe(&scratch);
    }
    FUZZ_CHECK(httpasm_tls13_session_save(c, count, session, sizeof session) == 0, "a ticket past the event's %zu", count);
    counter = keep;
}

/* check_output: the receiver's records, opened under its own write secret (moved at its
 * KeyUpdates): whole records of the protected kind; handshake messages its role sends after the
 * handshake, a KeyUpdate update_not_requested ending its record; alerts of two octets - its
 * close_notify when it was told to close, after which nothing goes (RFC 9846 6.1: "the sender
 * will not send any more messages on this connection" - an error alert neither), and otherwise
 * its own failure's alert, last, when it failed by its own alert; never application data.
 *   o, n  the output (copied: opened in place); s  the suite; role  the receiver's; closed  1
 *   when it sent close_notify (after a server's request, when it asked); own_alert  its failure's
 *   alert, -1 when it did not fail by its own. */
static void check_output(const uint8_t *o, size_t n, int s, int role, int closed, int own_alert)
{
    static uint8_t copy[OUTPUT_MAX];
    static httpasm_tls13_record_key rk __attribute__((aligned(64)));
    static uint8_t stream[OUTPUT_MAX];
    size_t stream_n = 0;
    memcpy(copy, o, n);
    size_t hash_length;
    int hash = hash_of(suite_codes[s], &hash_length);
    uint8_t secret[48];
    memcpy(secret, secrets[s][role], sizeof secret);
    FUZZ_CHECK(httpasm_tls13_record_key_init(&rk, suite_codes[s], secret) == 0, "our key");
    int last_alert = -1, close_seen = 0;
    for (size_t at = 0; at < n;) {
        FUZZ_CHECK(n - at >= 5, "a record header cut at %zu", at);
        unsigned outer = copy[at], length = (unsigned)copy[at + 3] << 8 | copy[at + 4];
        FUZZ_CHECK(outer == HTTPASM_TLS_CONTENT_APPLICATION_DATA, "a record of outer type %u after the handshake", outer);
        FUZZ_CHECK(copy[at + 1] == 3 && copy[at + 2] == 3, "legacy_record_version %02x%02x", copy[at + 1], copy[at + 2]);
        FUZZ_CHECK(length >= 17 && length <= 16384u + 256 && n - at - 5 >= length, "a record of %u octets", length);
        FUZZ_CHECK(!close_seen, "a record after our close_notify (6.1)");
        FUZZ_CHECK(last_alert < 0, "a record after our alert %d", last_alert);
        uint8_t type;
        int64_t cl = httpasm_tls13_open(&rk, copy + at, 5 + length, &type);
        FUZZ_CHECK(cl >= 0, "our record %zu does not open under our key: %lld", at, (long long)cl);
        const uint8_t *content = copy + at + 5;
        if (type == HTTPASM_TLS_CONTENT_ALERT) {
            FUZZ_CHECK(cl == 2, "an alert of %lld octets", (long long)cl);
            if (content[1] == HTTPASM_TLS_ALERT_CLOSE_NOTIFY) {
                FUZZ_CHECK(closed && content[0] == 1, "a close_notify we were not told to send (level %u)", content[0]);
                close_seen = 1;
            } else {
                FUZZ_CHECK(content[0] == 2, "an error alert at level %u", content[0]);
                last_alert = content[1];
            }
        } else if (type == HTTPASM_TLS_CONTENT_HANDSHAKE) {
            FUZZ_CHECK(cl > 0 && stream_n + (size_t)cl <= sizeof stream, "a handshake record of %lld octets", (long long)cl);
            memcpy(stream + stream_n, content, (size_t)cl);
            stream_n += (size_t)cl;
            size_t walked = 0;
            int update = 0;
            while (stream_n - walked >= 4) {
                size_t body = (size_t)stream[walked + 1] << 16 | (size_t)stream[walked + 2] << 8 | stream[walked + 3];
                if (stream_n - walked - 4 < body)
                    break;
                unsigned kind = stream[walked];
                if (role == ROLE_SERVER)
                    FUZZ_CHECK(kind == HTTPASM_TLS_KEY_UPDATE || kind == HTTPASM_TLS_CERTIFICATE_REQUEST, "a server's message %u", kind);
                else
                    FUZZ_CHECK(kind == HTTPASM_TLS_KEY_UPDATE || kind == HTTPASM_TLS_CERTIFICATE || kind == HTTPASM_TLS_CERTIFICATE_VERIFY
                                   || kind == HTTPASM_TLS_FINISHED,
                               "a client's message %u", kind);
                if (kind == HTTPASM_TLS_KEY_UPDATE) {
                    FUZZ_CHECK(body == 1 && stream[walked + 4] == 0, "our KeyUpdate: %zu octets, value %u", body, stream[walked + 4]);
                    FUZZ_CHECK(walked + 5 == stream_n, "our KeyUpdate does not end its record");
                    update = 1;
                }
                walked += 4 + body;
            }
            memmove(stream, stream + walked, stream_n - walked);
            stream_n -= walked;
            if (update) {
                uint8_t next[48];
                FUZZ_CHECK(httpasm_tls13_update_secret(hash, secret, next) == 0, "the next secret");
                memcpy(secret, next, hash_length);
                FUZZ_CHECK(httpasm_tls13_record_key_init(&rk, suite_codes[s], secret) == 0, "our next key");
            }
        } else {
            FUZZ_CHECK(0, "a record of inner type %u in our output", type);
        }
        at += 5 + length;
    }
    FUZZ_CHECK(stream_n == 0, "our output ends inside a handshake message (%zu octets)", stream_n);
    FUZZ_CHECK(close_seen == closed, "told to close: %d, close_notify sent: %d", closed, close_seen);
    if (own_alert >= 0 && !closed)
        FUZZ_CHECK(last_alert == own_alert, "failed with %d, our last alert %d", own_alert, last_alert);
    else
        FUZZ_CHECK(last_alert < 0, "an alert %d (our failure %d, closed %d)", last_alert, own_alert, closed);
}

/* LLVMFuzzerTestOneInput: the peer's post-handshake records (the file's header), at every tier.
 *   data, n  the input. Returns 0. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n)
{
    static int ready;
    static uint8_t overwritten[TEMPLATE_MAX];
    static uint8_t sealed[WIRE_MAX];
    static size_t starts[SEALED_MAX], lengths[SEALED_MAX];
    static httpasm_tls13_record_key wk __attribute__((aligned(64)));
    static uint8_t *wire_end;
    if (n > FUZZ_MAX)
        return 0;
    if (!ready) {
        setup();
        size_t pages = WIRE_MAX / FUZZ_PAGE;
        uint8_t *map = mmap(NULL, (pages + 1) * FUZZ_PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (map == MAP_FAILED || mprotect(map + pages * FUZZ_PAGE, FUZZ_PAGE, PROT_NONE) != 0)
            abort();
        wire_end = map + pages * FUZZ_PAGE;
        ready = 1;
    }
    uint64_t hash = fuzz_hash(data, n);
    int role = (hash & 1) ? ROLE_SERVER : ROLE_CLIENT;    /* the receiver */
    int ask = (int)(hash >> 1) & 1;
    unsigned mode = (unsigned)(hash >> 2) & 3;
    int s = (int)((hash >> 4) % SUITES);
    int close_first = (int)(hash >> 6) & 1;
    int asked = role == ROLE_SERVER && ask;

    /* the records and the model's verdicts: the same at every tier */
    rec_n = 0;
    hs_n = 0;
    hs_lost = 0;
    if (role == ROLE_CLIENT && ask)
        model_template(&request_template, request_template.octets, role, asked, 0);
    const template *tp = role == ROLE_CLIENT ? &tickets_template : &auth_templates[s];
    int positive = mode == 2 && (role == ROLE_CLIENT || asked) && !close_first;
    switch (mode) {
    case 0:
        model_input(data, n, role, asked);
        break;
    case 1: {
        memcpy(overwritten, tp->octets, tp->n);
        size_t at = tp->n ? (size_t)((hash >> 8) % tp->n) : 0;
        size_t k = n < tp->n - at ? n : tp->n - at;
        memcpy(overwritten + at, data, k);
        model_template(tp, overwritten, role, asked, 0);
        break;
    }
    case 2:
        model_template(tp, tp->octets, role, asked, positive);
        model_input(data, n, role, asked);
        break;
    default: {
        static const uint8_t close_notify[2] = { 1, HTTPASM_TLS_ALERT_CLOSE_NOTIFY };
        model_input(data, n, role, asked);
        model_add(HTTPASM_TLS_CONTENT_ALERT, 0, close_notify, 2, role, asked);
        break;
    }
    }

    size_t hash_length;
    int suite_hash = hash_of(suite_codes[s], &hash_length);
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        restore(t, s, role);
        counter = saved_counters[t][s];
        httpasm_tls13_connection *c = &conns[s][role];
        calls[t] = 0;
        output_n[t] = 0;
        trips[t] = 0xcbf29ce484222325u;
        ct_answers[t] = -1;
        memset(&ct_results[t], 0, sizeof ct_results[t]);
        if (asked)
            FUZZ_CHECK(httpasm_tls13_request_certificate(c) == 0, "request_certificate");
        if (close_first)
            FUZZ_CHECK(httpasm_tls13_close(c) == 0, "close");
        take(t, c);

        /* the records sealed by the harness as the peer, its key moved after each KeyUpdate */
        uint8_t secret[48];
        memcpy(secret, secrets[s][1 - role], sizeof secret);
        FUZZ_CHECK(httpasm_tls13_record_key_init(&wk, suite_codes[s], secret) == 0, "the peer's key");
        size_t w = 0;
        for (size_t i = 0; i < rec_n; i++) {
            int64_t k = httpasm_tls13_seal(&wk, recs[i].type, recs[i].content, recs[i].length, recs[i].padding, sealed + w,
                                           sizeof sealed - w);
            FUZZ_CHECK(k > 0, "sealing record %zu (type %u, %zu octets, padding %zu): %lld", i, recs[i].type, recs[i].length,
                       recs[i].padding, (long long)k);
            starts[i] = w;
            lengths[i] = (size_t)k;
            w += (size_t)k;
            if (recs[i].key_update) {
                uint8_t next[48];
                FUZZ_CHECK(httpasm_tls13_update_secret(suite_hash, secret, next) == 0, "the peer's next secret");
                memcpy(secret, next, hash_length);
                FUZZ_CHECK(httpasm_tls13_record_key_init(&wk, suite_codes[s], secret) == 0, "the peer's next key");
            }
        }
        uint8_t *wire = wire_end - w;
        memcpy(wire, sealed, w);

        /* the wire as TCP cuts it */
        size_t cuts[16];
        size_t k = fuzz_cuts(hash >> 24, w, cuts, 16);
        size_t at = 0, next = 0;
        int failed = 0, closed = 0, peer = 0;
        uint32_t alert = 0;
        size_t tickets_seen = 0;
        int authenticated = 0, data_seen = 0, verified = 0;
        for (size_t cut = 0; cut <= k && !failed; cut++) {
            size_t have = cut < k ? cuts[cut] : w;
            while (at < have && !failed) {
                httpasm_tls13_event e;
                int64_t r = httpasm_tls13_receive(c, wire + at, have - at, &e);
                FUZZ_CHECK(calls[t] < CALLS_MAX, "calls");
                answers[t][calls[t]] = r;
                events[t][calls[t]] = e.kind | e.alert << 8 | e.flags << 16;
                calls[t]++;
                take(t, c);
                if (r == 0) {
                    FUZZ_CHECK(e.kind == HTTPASM_TLS_EVENT_NONE, "0 with event %u", e.kind);
                    FUZZ_CHECK(have - at < lengths[next], "0 with record %zu whole (%zu of %zu)", next, have - at, lengths[next]);
                    break;
                }
                const sealed_record *rec = &recs[next];
                if (r < 0) {
                    FUZZ_CHECK(r == -1 && e.kind == HTTPASM_TLS_EVENT_FAILED, "answer %lld, event %u", (long long)r, e.kind);
                    FUZZ_CHECK(!closed, "failed after the peer's close_notify (record %zu)", next);
                    /* the receiver's own verdicts (the peer's alert may name anything) */
                    if (!(e.flags & HTTPASM_TLS_EVENT_PEER)) {
                        FUZZ_CHECK(e.alert != HTTPASM_TLS_ALERT_BAD_RECORD_MAC, "bad_record_mac at record %zu: the keys moved elsewhere", next);
                        FUZZ_CHECK(e.alert != HTTPASM_TLS_ALERT_INTERNAL_ERROR, "internal_error at record %zu", next);
                    }
                    FUZZ_CHECK(rec->expect != EXPECT_DATA && rec->expect != EXPECT_CLOSE,
                               "record %zu (type %u, %zu octets) failed with %u: it must be taken", next, rec->type, rec->length, e.alert);
                    if (rec->expect == EXPECT_PEER_ALERT)
                        FUZZ_CHECK(e.alert == rec->alert && (e.flags & HTTPASM_TLS_EVENT_PEER), "the peer's alert %u: %u, flags %u",
                                   rec->alert, e.alert, e.flags);
                    failed = 1;
                    alert = e.alert;
                    peer = (e.flags & HTTPASM_TLS_EVENT_PEER) != 0;
                    break;
                }
                FUZZ_CHECK(next < rec_n && at == starts[next] && (size_t)r == lengths[next], "consumed %lld at %zu: record %zu is %zu at %zu",
                           (long long)r, at, next, next < rec_n ? lengths[next] : 0, next < rec_n ? starts[next] : 0);
                FUZZ_CHECK(e.kind != HTTPASM_TLS_EVENT_CONNECTED && e.kind != HTTPASM_TLS_EVENT_EARLY_DATA && e.kind != HTTPASM_TLS_EVENT_FAILED,
                           "event %u after the handshake", e.kind);
                if (closed) {
                    FUZZ_CHECK(e.kind == HTTPASM_TLS_EVENT_NONE, "event %u after the peer's close_notify", e.kind);
                } else {
                    FUZZ_CHECK(rec->expect != EXPECT_FAIL, "record %zu (type %u, %zu octets) taken: it must fail", next, rec->type, rec->length);
                    FUZZ_CHECK(rec->expect != EXPECT_PEER_ALERT, "the peer's alert %u taken", rec->alert);
                    if (rec->expect == EXPECT_DATA || rec->expect == EXPECT_DATA_LOOSE)
                        FUZZ_CHECK(e.kind == HTTPASM_TLS_EVENT_DATA, "record %zu's %zu octets of data: event %u", next, rec->length, e.kind);
                    if (rec->expect == EXPECT_NOTHING)
                        FUZZ_CHECK(e.kind == HTTPASM_TLS_EVENT_NONE, "record %zu brings nothing: event %u", next, e.kind);
                    if (rec->expect == EXPECT_CLOSE)
                        FUZZ_CHECK(e.kind == HTTPASM_TLS_EVENT_CLOSED, "close_notify: event %u", e.kind);
                    switch (e.kind) {
                    case HTTPASM_TLS_EVENT_DATA:
                        FUZZ_CHECK(rec->type == HTTPASM_TLS_CONTENT_APPLICATION_DATA && e.length == rec->length && e.data == wire + at + 5
                                       && memcmp(e.data, rec->content, rec->length) == 0,
                                   "DATA of %zu octets for record %zu (type %u, %zu octets)", e.length, next, rec->type, rec->length);
                        data_seen++;
                        break;
                    case HTTPASM_TLS_EVENT_CLOSED:
                        FUZZ_CHECK(rec->type == HTTPASM_TLS_CONTENT_ALERT && rec->length == 2 && rec->content[1] == 0, "CLOSED for record %zu", next);
                        closed = 1;
                        break;
                    case HTTPASM_TLS_EVENT_TICKET:
                        FUZZ_CHECK(role == ROLE_CLIENT && rec->type == HTTPASM_TLS_CONTENT_HANDSHAKE && e.length >= 1 && e.length <= TICKETS_PENDING,
                                   "TICKET of %zu on record %zu (type %u)", e.length, next, rec->type);
                        tickets_seen += e.length;
                        round_trip(t, c, e.length, positive);
                        break;
                    case HTTPASM_TLS_EVENT_AUTHENTICATED: {
                        FUZZ_CHECK(asked && rec->type == HTTPASM_TLS_CONTENT_HANDSHAKE, "AUTHENTICATED without a request");
                        int count = httpasm_tls13_peer_certificates(c, NULL, NULL);
                        FUZZ_CHECK(count >= 0, "AUTHENTICATED without a chain");
                        /* (6f) VERIFIED exactly when the engine validated this answer's chain: only
                           under suite 0's store, only a chain of certificates */
                        int judged = httpasm_tls13_peer_verified(c, NULL);
                        FUZZ_CHECK(((e.flags & HTTPASM_TLS_EVENT_VERIFIED) != 0) == (judged == 1), "AUTHENTICATED's flags %u, peer_verified %d",
                                   e.flags, judged);
                        FUZZ_CHECK(judged == 0 || (s == 0 && count > 0), "validated without a store (suite %d) or a chain (%d)", s, count);
                        authenticated = 1;
                        verified = judged == 1;
                        /* (8b) the SCTs judged exactly when suite 0 validated a chain (softly: the verdict recorded,
                           the event's flags the path's); a declined answer clears the last verdict, as
                           peer_verified's */
                        ct_answers[t] = httpasm_tls13_peer_ct(c, &ct_results[t]);
                        FUZZ_CHECK(ct_answers[t] == (judged == 1 && s == 0 ? 1 : 0), "AUTHENTICATED: peer_ct %d, peer_verified %d, suite %d",
                                   ct_answers[t], judged, s);
                        break;
                    }
                    default:
                        break;
                    }
                }
                if (rec->template_end) {
                    /* the whole template taken: what it holds came through */
                    if (role == ROLE_CLIENT)
                        FUZZ_CHECK(tickets_seen == 2 && data_seen == 1, "the template: %zu tickets, %d data", tickets_seen, data_seen);
                    else
                        FUZZ_CHECK(authenticated && (s != 0 || verified), "the template's answer: AUTHENTICATED %d, validated %d",
                                   authenticated, verified);
                    /* (8b) suite 0: the answer's one SCT judged - its log found, its signature no key made */
                    if (role != ROLE_CLIENT && s == 0)
                        FUZZ_CHECK(ct_answers[t] == 1 && ct_results[t].count == 1 && ct_results[t].source[0] == HTTPASM_SCT_TLS
                                       && ct_results[t].why[0] == HTTPASM_SCT_SIGNATURE && ct_results[t].verdict == HTTPASM_CT_NO_SCTS,
                                   "the template's SCT: answer %d, count %u, why %u, verdict %u", ct_answers[t], ct_results[t].count,
                                   ct_results[t].why[0], ct_results[t].verdict);
                }
                at += (size_t)r;
                next++;
            }
        }
        if (failed) {
            /* a failed connection answers the same again, and says nothing more */
            httpasm_tls13_event e;
            int64_t again = httpasm_tls13_receive(c, wire, w, &e);
            FUZZ_CHECK(again == -1 && e.kind == HTTPASM_TLS_EVENT_FAILED && e.alert == alert, "after the failure: %lld, alert %u",
                       (long long)again, e.alert);
            const uint8_t *out;
            FUZZ_CHECK(httpasm_tls13_output(c, &out) == 0, "output after the failure");
        } else {
            FUZZ_CHECK(next == rec_n, "%zu of %zu records taken, no failure", next, rec_n);
        }
        check_output(output[t], output_n[t], s, role, close_first, failed && !peer ? (int)alert : -1);
        httpasm_tls13_wipe(c);
        if (t > 0) {
            FUZZ_CHECK(calls[t] == calls[0] && memcmp(answers[t], answers[0], calls[0] * sizeof answers[0][0]) == 0
                           && memcmp(events[t], events[0], calls[0] * sizeof events[0][0]) == 0,
                       "tier %zu answered otherwise", t);
            FUZZ_CHECK(output_n[t] == output_n[0] && memcmp(output[t], output[0], output_n[0]) == 0, "tier %zu sent other octets", t);
            FUZZ_CHECK(trips[t] == trips[0], "tier %zu's round trips differ", t);
            FUZZ_CHECK(ct_answers[t] == ct_answers[0] && memcmp(&ct_results[t], &ct_results[0], sizeof ct_results[0]) == 0,
                       "tier %zu's CT verdict differs", t);
        }
    }
    httpasm_cpu_limit(HTTPASM_CPU_ALL);
    return 0;
}
