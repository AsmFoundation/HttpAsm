/*
 * tests/interop/quicossl.c - interop (M4 step 4a-2): HttpAsm's QUIC connection (httpasm_quic_*: the handshake, both
 * roles, Retry, Version Negotiation; step 4b: streams and flow control) against OpenSSL 3.5's own QUIC stack
 * (OSSL_QUIC_client_method, and 3.5's server: SSL_new_listener over OSSL_QUIC_server_method) - a QUIC implementation
 * written apart from ours - in one process, the datagrams carried by a BIO datagram pair.
 *
 * (4b) The stream cases send 3 MiB on a bidirectional stream and get them echoed back on it - past both sides' initial
 * windows, so each side opens its windows (MAX_DATA, MAX_STREAM_DATA) as the other's octets are consumed: OpenSSL's
 * client to our server (which echoes every octet a stream tells, from a copy it keeps until acknowledged), and our
 * client to OpenSSL's server (which accepts the stream and echoes what it reads). A case passes when the octets came
 * back whole, in order, with the FIN, and neither side refused or closed anything. Until step 5 our side has no loss
 * recovery: the pair's buffers are made large enough that no datagram is dropped.
 *
 * (4c) Every stream case also requires our side to have issued connection IDs (NEW_ID: OpenSSL's limit lets it), and
 * prints (a line run.sh does not read) the PLPMTU our DPLPMTUD found from OpenSSL's acknowledgments of its probes and
 * the IDs issued and retired. OpenSSL 3.5.9 supports no active migration: its channel sends disable_active_migration
 * whatever its role (ssl/quic/quic_channel.c's transport parameters), and its client never moves on its own. So the
 * paths are proven the two ways that leaves. OpenSSL's client is NAT-rebound mid-transfer - from then on the pump gives
 * our server its datagrams as coming from another port (the pair carries no addresses: OpenSSL sees one peer
 * throughout) - and our server follows it at once (MIGRATED, EF_PEER) and validates the new address by OpenSSL's
 * PATH_RESPONSE to its PATH_CHALLENGE (PATH_VALIDATED) while the 3 MiB go on (RFC 9000 9.3, 8.2). And our client, told
 * disable_active_migration, never probes or moves to another local address (httpasm_quic_probe and httpasm_quic_migrate
 * answer -1 at every try: 9-3#1) through a transfer that completes.
 *
 * (4d) Two stream cases also update the 1-RTT keys mid-transfer, both ways (RFC 9001 6): OpenSSL's side asks for an
 * update with SSL_key_update (its QUIC initiates one, once its handshake is confirmed and its last update acknowledged)
 * and ours makes one with httpasm_quic_update_keys - each tried at every turn from its point in the transfer until it is
 * taken (either side refuses while its last update is unacknowledged, ours also while it keeps the previous read keys
 * and within three PTOs of an acknowledgment that confirmed its last) - two updates by one side and one by the other,
 * so a peer's second update after our acknowledgment is taken (6.2-3's KEY_UPDATE_ERROR is for updates in a row only).
 * A case passes when every update was taken and the 3 MiB still came back whole: neither side could read the other's
 * packets past an update it did not follow. The updates go in a fixed order (OpenSSL's, ours, OpenSSL's - or ours,
 * OpenSSL's, ours), each as soon as the one before was taken, and the transfer is paced (8 KiB a turn, 2 ms a turn) so
 * that they fall within it. OpenSSL's SSL_key_update starts an update as soon as its last one was acknowledged, without
 * the three PTOs its spontaneous updates wait (RFC 9001 6.5-6's SHOULD), even while its receive side is still in the
 * PTO after the peer's last update during which it takes a packet of the other Key Phase for the old generation
 * (ssl/quic/quic_record_rx.c's UPDATING state) - so the packets a peer sends at once under the new keys, as 6.2-2 has
 * it, fail to open there and are lost. (M4 step 5a) Our recovery carries those losses - declared lost, or reclaimed by
 * a probe timeout, what they held goes again - which the transfer completing shows. (4d spaced the updates 250 ms
 * apart: this case's first run, unspaced, stalled on exactly that loss, nothing being sent again before 5a.)
 *
 * (5c) Two stream cases run with our side on CUBIC (RFC 9438) and its own slow start, HyStart++ (RFC 9406), over a
 * lossy pair: once connected, one datagram of ours in 50 is lost on the way (never written into the pair), so our side
 * declares losses and sends again - congestion events: CUBIC's cut and its climb back along its curve, HyStart++ ended
 * by the first loss - while the 3 MiB go each way; a case passes as its lossless twin does. (The key-update cases, whose
 * updates once lost packets on OpenSSL's side, lose none since 5a: a white-box look at the end of those transfers found
 * every window still in slow start.)
 *
 * (5d) Careful Resume (RFC 9959) with OpenSSL's client returning: OpenSSL 3.5.9's QUIC client keeps the newest NEW_TOKEN
 * token per server address in its SSL_CTX (ssl/quic/quic_impl.c's token store) and puts it in its next connection's
 * Initial. Two stream cases share one SSL_CTX against our server configured for Careful Resume (and a claims register):
 * the first echoes 3 MiB - our server observes what its round trips deliver and its NEW_TOKEN tokens carry it -, the
 * second, the client returning, must be armed by the newest token at accept (our server in the Reconnaissance Phase as
 * the handshake starts) and echo its 3 MiB whole. Both run over a path with a round trip: our datagrams go into the pair
 * 20 ms after our send made them (over the bare pair every round trip is one burst of the pacer's - the acknowledgment
 * of a round's first packet comes back at once - so no round delivers past the initial window and no token carries an
 * observation: right for a path of no round trip, and no test of the resume). The returning case also requires our
 * server to have jumped - the Unvalidated Phase among the phases it went through (conn.inc's .cr_phase, read white-box
 * after each call): over the 20 ms path both connections' least round trips are the delay's, so the jump's judging
 * (RFC 9959 3.2-6.5.1: within half to ten times of saved_rtt) passes wherever the case runs. The phases, the token the
 * client's first Initial carried and our observation are printed for the record.
 *
 * Each case pairs one of our connections with one OpenSSL QUIC object and moves datagrams between them as a network
 * would: what OpenSSL writes into its end of the pair is read from ours and given to our connection (httpasm_quic_accept
 * for a server's first datagram, else httpasm_quic_receive); what our connection sends (httpasm_quic_send's bursts, cut
 * into their datagrams) is written into our end for OpenSSL to read. Both clocks are the process's: ours is
 * CLOCK_MONOTONIC in microseconds, given to every call and to httpasm_quic_expire when the connection's deadline comes;
 * OpenSSL keeps its own and runs its timers in SSL_handle_events. A case passes when both handshakes complete - ours
 * reports CONNECTED with h3 and the version expected, OpenSSL's handshake answers 1 with h3 selected - and neither side
 * closed; or, where a case expects our refusal, when ours closed with that error.
 *
 * Usage: quicossl          (prints one line a case: "case <name> ok" or "case <name> fail <why>"; exits 1 when any case
 *                           failed, 2 when the setup failed)
 * Built by tests/interop/run.sh (the peer "quicossl") against the Release libhttpasm.so and tests/interop/openssl/
 * build.sh's static OpenSSL 3.5.9 (its codecs' libraries linked too), as quictls.c.
 */
#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/quic.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <httpasm.h>

/* The credentials: a P-256 key and its self-signed certificate, made here (OpenSSL's server's and ours). */
static EVP_PKEY *server_key;
static X509 *server_cert;
static uint8_t server_der[2048];
static size_t server_der_length;
static httpasm_private_key our_server_key;

/* The protocol both roles speak. */
static const uint8_t h3[] = { 2, 'h', '3' };

/* Address token and stateless reset keys for our server. */
static httpasm_aes_gcm_key token_key __attribute__((aligned(16)));
static uint8_t reset_key[32];

static int failures;

/* With QUICOSSL_TRACE set, every datagram each way and our calls' answers go to stderr (a failing case's story). */
static int tracing;

/* The addresses the pair's datagrams carry (OpenSSL's QUIC sends to a peer address and answers a datagram's source):
 * ours, and OpenSSL's side's. Made in main. */
static BIO_ADDR *our_address, *their_address;

/* address: a loopback address and port (host order). Returns it, or NULL. */
static BIO_ADDR *address(uint32_t host, uint16_t port)
{
    BIO_ADDR *a = BIO_ADDR_new();
    struct in_addr in = { htonl(host) };
    if (a != NULL && BIO_ADDR_rawmake(a, AF_INET, &in, sizeof in, htons(port)) != 1) {
        BIO_ADDR_free(a);
        return NULL;
    }
    return a;
}

/* The pair's buffer each way (4b): the stream cases' bursts never fill it - (5c) a case loses datagrams only on purpose
 * (struct ours' drop), which our recovery (M4 step 5) sends again. */
enum { PAIR_BUFFER = 8 << 20 };

/* pair: a BIO datagram pair whose ends carry source and destination addresses. Returns 1, or 0. */
static int pair(BIO **theirs_end, BIO **ours_end)
{
    uint32_t caps = BIO_DGRAM_CAP_HANDLES_SRC_ADDR | BIO_DGRAM_CAP_HANDLES_DST_ADDR | BIO_DGRAM_CAP_PROVIDES_SRC_ADDR
                    | BIO_DGRAM_CAP_PROVIDES_DST_ADDR;
    return BIO_new_bio_dgram_pair(theirs_end, PAIR_BUFFER, ours_end, PAIR_BUFFER) == 1 && BIO_dgram_set_caps(*theirs_end, caps) == 1
           && BIO_dgram_set_caps(*ours_end, caps) == 1 && BIO_dgram_set_local_addr_enable(*ours_end, 1) == 1;
}

/* send_ours: one of our datagrams into our end, from our address to OpenSSL's side's. Returns 1 when it went. */
static int send_ours(BIO *ours_end, const uint8_t *octets, size_t n)
{
    BIO_MSG msg = { .data = (void *)octets, .data_len = n, .peer = their_address, .local = our_address };
    size_t sent = 0;
    return BIO_sendmmsg(ours_end, &msg, sizeof msg, 1, 0, &sent) == 1 && sent == 1;
}

/* now_us: the process's monotonic clock in microseconds (our connections' time). */
static uint64_t now_us(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000u + (uint64_t)t.tv_nsec / 1000u;
}

/* report: one case's verdict line (why: NULL for ok). */
static void report(const char *name, const char *why)
{
    if (why == NULL) {
        printf("case %s ok\n", name);
    } else {
        printf("case %s fail %s\n", name, why);
        failures++;
    }
    fflush(stdout);
}

/* select_h3: OpenSSL's server takes h3 when offered. */
static int select_h3(SSL *s, const unsigned char **out, unsigned char *out_length, const unsigned char *in,
                     unsigned int in_length, void *arg)
{
    (void)s;
    (void)arg;
    for (unsigned int at = 0; at < in_length; at += 1u + in[at]) {
        if (in[at] == 2 && at + 3 <= in_length && memcmp(in + at + 1, "h3", 2) == 0) {
            *out = in + at + 1;
            *out_length = 2;
            return SSL_TLSEXT_ERR_OK;
        }
    }
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

/* make_credential: a P-256 key and its self-signed certificate (a day either side of now), the DER into der. */
static int make_credential(EVP_PKEY **key, X509 **cert, uint8_t *der, size_t *der_length, const char *cn)
{
    *key = EVP_EC_gen("P-256");
    *cert = X509_new();
    if (*key == NULL || *cert == NULL)
        return -1;
    X509_set_version(*cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(*cert), 1);
    X509_gmtime_adj(X509_getm_notBefore(*cert), -86400);
    X509_gmtime_adj(X509_getm_notAfter(*cert), 86400);
    X509_set_pubkey(*cert, *key);
    X509_NAME *name = X509_get_subject_name(*cert);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, (const unsigned char *)cn, -1, -1, 0);
    X509_set_issuer_name(*cert, name);
    if (X509_sign(*cert, *key, EVP_sha256()) == 0)
        return -1;
    int n = i2d_X509(*cert, NULL);
    if (n <= 0 || (size_t)n > sizeof server_der)
        return -1;
    uint8_t *p = der;
    i2d_X509(*cert, &p);
    *der_length = (size_t)n;
    return 0;
}

/* load_ours: our copy of an OpenSSL key, its PKCS#8 PEM read by httpasm_private_key_load. */
static int load_ours(httpasm_private_key *ours, EVP_PKEY *key)
{
    BIO *bio = BIO_new(BIO_s_mem());
    if (bio == NULL || PEM_write_bio_PrivateKey(bio, key, NULL, NULL, 0, NULL, NULL) == 0)
        return -1;
    char *pem;
    long length = BIO_get_mem_data(bio, &pem);
    int r = httpasm_private_key_load(ours, (const uint8_t *)pem, (size_t)length);
    BIO_free(bio);
    return r > 0 ? 0 : -1;
}

/* ---- our side ---- */

/* Our configurations (one of each role, made once). */
static httpasm_tls13_server_config tls_server;
static httpasm_tls13_client_config tls_client;
static uint8_t certificate[4096];
static httpasm_quic_config server_config, client_config, client_v2_config;
static httpasm_quic_config server_cubic_config, client_cubic_config;   /* (5c) CUBIC, its own slow start (HyStart++) */
/* (5d) Our server with Careful Resume, and its claims register (a 0-RTT replay filter's shape, on the connections' clock
 * in milliseconds - CLOCK_MONOTONIC's: started at 0, its first two generations, which refuse every claim, long gone). */
static httpasm_quic_config server_resume_config;
static uint8_t resume_claims[64 + 8 * 64] __attribute__((aligned(64)));

/* The path our connections see (the addresses bind our server's tokens; the pair carries none). */
static const httpasm_quic_path path = { .local = { .family = 2, .port = 443, .address = { 127, 0, 0, 1 } },
                                        .remote = { .family = 2, .port = 4433, .address = { 127, 0, 0, 1 } } };
/* (4c) The path our client tries to probe and move to in the refusing case: another local port (a label: the pair has
 * none). */
static const httpasm_quic_path moved_path = { .local = { .family = 2, .port = 444, .address = { 127, 0, 0, 1 } },
                                              .remote = { .family = 2, .port = 4433, .address = { 127, 0, 0, 1 } } };
/* (4c) The path our server sees OpenSSL's client on once its NAT rebinds it in the rebinding case: the client's address
 * from another port (a label, as path's). */
static const httpasm_quic_path rebound_path = { .local = { .family = 2, .port = 443, .address = { 127, 0, 0, 1 } },
                                                .remote = { .family = 2, .port = 4434, .address = { 127, 0, 0, 1 } } };

/* params: our transport parameters - an idle timeout, flow control, three unidirectional streams. */
static httpasm_quic_params params(void)
{
    httpasm_quic_params p;
    memset(&p, 0, sizeof p);
    p.max_idle_timeout = 30000;
    p.initial_max_data = 1 << 20;
    p.initial_max_stream_data_bidi_local = 1 << 18;
    p.initial_max_stream_data_bidi_remote = 1 << 18;
    p.initial_max_stream_data_uni = 1 << 18;
    p.initial_max_streams_bidi = 100;
    p.initial_max_streams_uni = 3;
    p.present = (1ull << 0x01) | (1ull << 0x04) | (1ull << 0x05) | (1ull << 0x06) | (1ull << 0x07) | (1ull << 0x08) | (1ull << 0x09);
    return p;
}

/* our_configs: our TLS and QUIC configurations, both roles (and a client offering version 2 first). Returns 0 or -1. */
static int our_configs(void)
{
    const uint8_t *chain[1] = { server_der };
    size_t lengths[1] = { server_der_length };
    tls_server.key = &our_server_key;
    tls_server.random = httpasm_tls_random;
    tls_server.time = httpasm_tls_time;
    tls_server.flags = HTTPASM_TLS_QUIC;
    tls_server.alpn = h3;
    tls_server.alpn_length = sizeof h3;
    if (httpasm_tls13_server_config_init(&tls_server, chain, lengths, 1, certificate, sizeof certificate) != 0)
        return -1;
    tls_client.random = httpasm_tls_random;
    tls_client.time = httpasm_tls_time;
    tls_client.flags = HTTPASM_TLS_QUIC;
    tls_client.alpn = h3;
    tls_client.alpn_length = sizeof h3;
    if (httpasm_tls13_client_config_init(&tls_client, NULL, NULL, 0, NULL, 0) != 0)
        return -1;
    uint8_t token_octets[16];
    if (httpasm_tls_random(NULL, token_octets, 16) != 0 || httpasm_tls_random(NULL, reset_key, 32) != 0
        || httpasm_aes_gcm_init(&token_key, token_octets, 16) != 0)
        return -1;
    server_config.flags = HTTPASM_QUIC_CF_SERVER;
    server_config.tls_server = &tls_server;
    server_config.params = params();
    server_config.segments = 4096;      /* (4b) the echo writes each event's octets: many writes await their ACKs */
    server_config.versions[0] = HTTPASM_QUIC_V1;
    server_config.versions[1] = HTTPASM_QUIC_V2;
    server_config.random = httpasm_tls_random;
    server_config.reset_key = reset_key;
    server_config.token_key = &token_key;
    client_config.tls_client = &tls_client;
    client_config.params = params();
    client_config.versions[0] = HTTPASM_QUIC_V1;
    client_config.random = httpasm_tls_random;
    client_v2_config = client_config;
    client_v2_config.versions[0] = HTTPASM_QUIC_V2;
    client_v2_config.versions[1] = HTTPASM_QUIC_V1;
    client_v2_config.version = HTTPASM_QUIC_V2;
    server_cubic_config = server_config;
    server_cubic_config.cc = HTTPASM_QUIC_CC_CUBIC;
    client_cubic_config = client_config;
    client_cubic_config.cc = HTTPASM_QUIC_CC_CUBIC;
    server_resume_config = server_config;
    server_resume_config.flags |= HTTPASM_QUIC_CF_RESUME;
    server_resume_config.resume_claims = (httpasm_tls13_replay *)resume_claims;
    if (httpasm_tls13_replay_init((httpasm_tls13_replay *)resume_claims, sizeof resume_claims, 10000, 0) != 0)
        return -1;
    return httpasm_quic_config_init(&server_config) != 0 || httpasm_quic_config_init(&client_config) != 0
                   || httpasm_quic_config_init(&client_v2_config) != 0 || httpasm_quic_config_init(&server_cubic_config) != 0
                   || httpasm_quic_config_init(&client_cubic_config) != 0 || httpasm_quic_config_init(&server_resume_config) != 0
               ? -1
               : 0;
}

/* (4b) The stream cases' octets each way (the file's header), and the pattern main fills them with; the events array
 * each of our calls gets - room for a burst's STREAM events, as an application gives (with HTTPASM_QUIC_EVENTS_MIN,
 * 4 for data, most octets of a 3 MiB transfer would wait in the 32 KiB pool, and a full pool drops packets). */
enum { REQUEST_LENGTH = 3 << 20, OUR_EVENTS = 64 };
static uint8_t request[REQUEST_LENGTH];

/* One of our connections in a case: the connection, its memory, its role, and what its events said. */
struct ours {
    httpasm_quic_connection *c;
    uint8_t *memory;
    const httpasm_quic_config *config;
    int server;
    int started;                        /* a server's accept took a datagram */
    int retry;                          /* a server's: answer the first Initial without a token with a Retry */
    int connected, closed;
    uint32_t version;                   /* CONNECTED's */
    char protocol[8];
    uint64_t error;                     /* CLOSED's */
    /* (4b) The application: every octet the streams told, kept in order (NULL: the case moves none) - a server echoes
     * each event's octets back on its stream from here, so they outlive the write (the library references them until
     * they are acknowledged); the FIN; a stream call refusing what it should have taken. */
    uint8_t *kept;
    size_t kept_length;
    int echo, fin, refused;
    /* (4c) The IDs we issued and the peer retired; a path validated (or failed); a move told, and its flags. */
    int new_ids, retired_ids, validated, path_failed, migrated;
    uint32_t migrated_flags;
    /* (4c) The path OpenSSL's datagrams are given to ours on after the first (NULL: path) - the rebinding case moves it
     * to model the peer's NAT, which the pair itself cannot show. */
    const httpasm_quic_path *rx_path;
    /* (5c) One datagram of ours in drop lost on the way once connected (0: none), and ours counted to pick them; how
     * many went lost. */
    int drop;
    uint64_t datagrams, dropped;
    /* (5d) Careful Resume's phase right after accept (1: the Reconnaissance Phase - a token armed it), and every phase
     * seen after a call (bit p: phase p); the token the client's first Initial carried, octets (0: none). */
    int armed_phase, phases;
    uint64_t first_token;
    /* (5d) A one-way delay on our datagrams (0: none): each goes into the pair delay_us after our send made it - a ring of
     * them, which the pump flushes as each falls due (a full ring writes at once). */
    uint64_t delay_us;
    struct held_datagram { uint64_t due; size_t n; uint8_t octets[1500]; } *held;
    size_t held_head, held_count;
};
enum { HELD_MAX = 8192 };                   /* (5d) our datagrams the delay holds at once at most */

/* (5d) Careful Resume's phase, white-box: conn.inc's .cr_phase (0 none, 1 Reconnaissance, 2 Unvalidated, 3 Validating,
 * 4 Safe Retreat) - the build stops here when the connection's layout moves. */
enum { CONN_CR_PHASE = 8952, CONN_OBS_CWND = 8936, CONN_OBS_TOLD = 8944 };
/* (M4 step 10 grew the connection at its end: the offsets above stand) */
_Static_assert(HTTPASM_QUIC_CONNECTION_SIZE == 8976, "conn.inc's layout moved: update CONN_CR_PHASE");
static int cr_phase(const httpasm_quic_connection *c)
{
    return ((const uint8_t *)c)[CONN_CR_PHASE];
}

/* our_events: one call's events into the case's record; (4b) each STREAM event's octets kept, consumed at once, and
 * echoed when the case asks. */
static void our_events(struct ours *o, const httpasm_quic_event *events, int64_t count)
{
    for (int64_t i = 0; i < count; i++) {
        if (events[i].kind == HTTPASM_QUIC_EVENT_CONNECTED) {
            o->connected = 1;
            o->version = (uint32_t)events[i].a;
            size_t n = events[i].length < sizeof o->protocol - 1 ? (size_t)events[i].length : sizeof o->protocol - 1;
            memcpy(o->protocol, events[i].data, n);
            o->protocol[n] = 0;
        } else if (events[i].kind == HTTPASM_QUIC_EVENT_CLOSED) {
            o->closed = 1;
            o->error = events[i].a;
        } else if (events[i].kind == HTTPASM_QUIC_EVENT_NEW_ID) {
            o->new_ids++;
        } else if (events[i].kind == HTTPASM_QUIC_EVENT_RETIRED_ID) {
            o->retired_ids++;
        } else if (events[i].kind == HTTPASM_QUIC_EVENT_PATH_VALIDATED) {
            if (events[i].flags & HTTPASM_QUIC_EF_FAILED)
                o->path_failed = 1;
            else
                o->validated = 1;
        } else if (events[i].kind == HTTPASM_QUIC_EVENT_MIGRATED) {
            o->migrated = 1;
            o->migrated_flags = events[i].flags;
        } else if (events[i].kind == HTTPASM_QUIC_EVENT_STREAM) {
            const httpasm_quic_event *e = &events[i];
            int fin = (e->flags & HTTPASM_QUIC_EF_FIN) != 0;
            if (o->kept == NULL || o->kept_length + e->length > REQUEST_LENGTH) {
                o->refused = 1;         /* more than the case sent: its stream's octets are not the case's */
                continue;
            }
            uint8_t *at = o->kept + o->kept_length;
            if (e->length > 0)
                memcpy(at, e->data, e->length);
            o->kept_length += e->length;
            /* Consumed at once (an event of no octets - the FIN alone - may have ended its stream: no answer asked). */
            if (httpasm_quic_stream_consumed(o->c, e->a, e->length) != 0 && e->length > 0)
                o->refused = 1;
            if (o->echo && (e->length > 0 || fin) && httpasm_quic_stream_write(o->c, e->a, at, e->length, fin) != 0)
                o->refused = 1;
            if (fin)
                o->fin = 1;
            if (tracing)
                fprintf(stderr, "  ours: STREAM %llu at %llu, %llu octets%s\n", (unsigned long long)e->a,
                        (unsigned long long)e->b, (unsigned long long)e->length, fin ? ", FIN" : "");
        }
    }
}

/* our_take: one datagram OpenSSL sent, given to our connection - a server's first to accept (or answered with a Retry
 * when the case asks for one and it carries no token), the rest to receive. Returns 0, or -1 when accept refused it
 * (the datagram dropped, as a server does). The Retry, if any, goes into rbio. */
static int our_take(struct ours *o, uint8_t *datagram, size_t n, BIO *wbio)
{
    uint64_t now = now_us();
    httpasm_quic_event events[OUR_EVENTS];
    if (o->server && !o->started) {
        httpasm_quic_header_view view;
        if (o->retry && httpasm_quic_header(datagram, n, 8, &view) == 0 && view.type == HTTPASM_QUIC_PACKET_INITIAL
            && view.token_length == 0) {
            uint8_t retry[512];
            int64_t r = httpasm_quic_send_retry(o->config, &view, &path, now, retry, sizeof retry);
            if (r > 0)
                send_ours(wbio, retry, (size_t)r);
            return 0;
        }
        if (httpasm_quic_header(datagram, n, 8, &view) == 0 && view.type == HTTPASM_QUIC_PACKET_INITIAL)
            o->first_token = view.token_length;     /* (5d) */
        int answer = httpasm_quic_accept(o->c, o->config, o->memory, o->config->memory, datagram, n, &path,
                                         HTTPASM_QUIC_ECN_NOT_ECT, now);
        if (tracing)
            fprintf(stderr, "  ours: accept of %zu octets (first %02x) answered %d\n", n, datagram[0], answer);
        if (answer == -1)
            return -1;
        o->started = 1;
        o->armed_phase = cr_phase(o->c);    /* (5d) */
        o->phases |= 1 << o->armed_phase;
        if (answer == -2)
            o->closed = 1;
        return 0;
    }
    int64_t count = httpasm_quic_receive(o->c, datagram, n, o->rx_path != NULL ? o->rx_path : &path, 0, now, events,
                                         OUR_EVENTS);
    if (tracing)
        fprintf(stderr, "  ours: receive of %zu octets (first %02x) answered %lld, state %d\n", n, datagram[0], (long long)count,
                httpasm_quic_state(o->c));
    our_events(o, events, count);
    o->phases |= 1 << cr_phase(o->c);       /* (5d) */
    return 0;
}

/* our_send: what our connection owes now (its timers run first when due), each burst cut into its datagrams and
 * written into wbio. */
static void our_send(struct ours *o, BIO *wbio)
{
    if (o->server && !o->started)
        return;
    uint64_t now = now_us();
    if (httpasm_quic_deadline(o->c) <= now) {
        httpasm_quic_event events[OUR_EVENTS];
        int64_t count = httpasm_quic_expire(o->c, now, events, OUR_EVENTS);
        our_events(o, events, count);
    }
    static uint8_t out[1 << 16];
    for (int round = 0; round < 64; round++) {
        httpasm_quic_burst burst;
        int64_t sent = httpasm_quic_send(o->c, out, sizeof out, now, &burst);
        if (sent <= 0)
            break;
        for (uint64_t at = 0; at < burst.length; at += burst.size) {
            uint64_t size = burst.length - at < burst.size ? burst.length - at : burst.size;
            if (o->drop != 0 && o->connected && ++o->datagrams % (uint64_t)o->drop == 0) {
                o->dropped++;                   /* (5c) lost on the way */
                continue;
            }
            if (o->delay_us != 0 && o->held != NULL && o->held_count < HELD_MAX && size <= sizeof o->held[0].octets) {
                /* (5d) held for the path's delay: the pump writes it when due */
                struct held_datagram *h = &o->held[(o->held_head + o->held_count++) % HELD_MAX];
                h->due = now + o->delay_us;
                h->n = (size_t)size;
                memcpy(h->octets, out + at, (size_t)size);
                continue;
            }
            int written = send_ours(wbio, out + at, (size_t)size);
            if (tracing)
                fprintf(stderr, "  ours: sent %llu octets (first %02x), written %d\n", (unsigned long long)size, out[at], written);
        }
        o->phases |= 1 << cr_phase(o->c);   /* (5d) */
    }
}

/* our_start: one of our connections: a server waiting for its first datagram, or a client with its first flight
 * queued. Returns 0, or -1. */
static int our_start(struct ours *o, const httpasm_quic_config *config, int server)
{
    memset(o, 0, sizeof *o);
    o->config = config;
    o->server = server;
    o->c = aligned_alloc(64, (sizeof *o->c + 63) / 64 * 64);
    o->memory = malloc(config->memory);
    if (o->c == NULL || o->memory == NULL)
        return -1;
    if (server)
        return 0;
    httpasm_tls13_client_options options = { .server_name = "localhost", .server_name_length = 9 };
    if (httpasm_quic_connect(o->c, config, o->memory, config->memory, &path, &options, now_us()) != 0)
        return -1;
    o->started = 1;
    return 0;
}

/* our_finish: the connection wiped and freed. */
static void our_finish(struct ours *o)
{
    if (o->started)
        httpasm_quic_wipe(o->c);
    free(o->c);
    free(o->memory);
    free(o->kept);                      /* (after the wipe: the echo's writes referenced it until then) */
    free(o->held);                      /* (5d) */
}

/* ---- the cases ---- */

/* pump: every datagram waiting in rbio (OpenSSL's, read from our end of the pair) given to our connection, then what
 * ours owes written into it. Returns how many datagrams moved either way. */
static int pump(struct ours *o, BIO *ours_end)
{
    static uint8_t datagram[65536];
    int moved = 0;
    /* (5d) our datagrams the path's delay held, written as each falls due */
    uint64_t now = now_us();
    while (o->held_count > 0 && o->held[o->held_head].due <= now) {
        send_ours(ours_end, o->held[o->held_head].octets, o->held[o->held_head].n);
        o->held_head = (o->held_head + 1) % HELD_MAX;
        o->held_count--;
        moved++;
    }
    for (;;) {
        int n = BIO_read(ours_end, datagram, sizeof datagram);
        if (n <= 0)
            break;
        our_take(o, datagram, (size_t)n, ours_end);
        moved++;
    }
    size_t before = BIO_ctrl_pending(ours_end);
    (void)before;
    our_send(o, ours_end);
    return moved;
}

/* check: the case's verdict from both sides. Returns NULL (passed) or why not. */
static const char *check(const struct ours *o, int theirs_done, SSL *s, uint32_t version)
{
    static char why[256];
    const unsigned char *alpn = NULL;
    unsigned int alpn_length = 0;
    if (s != NULL)
        SSL_get0_alpn_selected(s, &alpn, &alpn_length);
    if (o->closed) {
        snprintf(why, sizeof why, "ours closed with 0x%llx", (unsigned long long)o->error);
    } else if (!o->connected) {
        snprintf(why, sizeof why, "ours never connected (state %d)", httpasm_quic_state(o->c));
    } else if (strcmp(o->protocol, "h3") != 0) {
        snprintf(why, sizeof why, "ours spoke %s", o->protocol);
    } else if (o->version != version) {
        snprintf(why, sizeof why, "ours in version 0x%x, expected 0x%x", o->version, version);
    } else if (!theirs_done) {
        unsigned long e = ERR_peek_last_error();
        snprintf(why, sizeof why, "OpenSSL's handshake did not complete (%s)", e != 0 ? ERR_reason_error_string(e) : "no error queued");
    } else if (alpn_length != 2 || memcmp(alpn, "h3", 2) != 0) {
        snprintf(why, sizeof why, "OpenSSL's protocol is not h3");
    } else {
        return NULL;
    }
    return why;
}

/* their_client: OpenSSL's QUIC client to our server (answering its first Initial with a Retry when asked). */
static void their_client(const char *name, int retry)
{
    struct ours o;
    BIO *theirs_end = NULL, *ours_end = NULL;
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_client_method());
    if (ctx == NULL || our_start(&o, &server_config, 1) != 0 || !pair(&theirs_end, &ours_end)) {
        report(name, "the setup");
        return;
    }
    o.retry = retry;
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    SSL *s = SSL_new(ctx);
    SSL_set_bio(s, theirs_end, theirs_end);
    SSL_set_blocking_mode(s, 0);
    SSL_set1_initial_peer_addr(s, our_address);
    SSL_set_alpn_protos(s, h3, sizeof h3);
    SSL_set_tlsext_host_name(s, "localhost");
    int done = 0;
    for (int round = 0; round < 2000 && !(done && o.connected) && !o.closed; round++) {
        if (!done) {
            int r = SSL_connect(s);
            if (r == 1) {
                done = 1;
            } else if (SSL_get_error(s, r) != SSL_ERROR_WANT_READ && SSL_get_error(s, r) != SSL_ERROR_WANT_WRITE) {
                if (tracing) {
                    fprintf(stderr, "  theirs: SSL_connect %d, error %d\n", r, SSL_get_error(s, r));
                    ERR_print_errors_fp(stderr);
                }
                break;
            }
        } else {
            SSL_handle_events(s);
        }
        if (pump(&o, ours_end) == 0) {
            struct timespec pause = { 0, 200000 };  /* (0.2 ms: OpenSSL's timers run on its own clock) */
            nanosleep(&pause, NULL);
        }
    }
    report(name, check(&o, done, s, HTTPASM_QUIC_V1));
    SSL_free(s);
    BIO_free(ours_end);
    SSL_CTX_free(ctx);
    our_finish(&o);
}

/* their_server: our client (of the configuration given) to OpenSSL's QUIC server, a listener over the pair: the
 * handshake completes in the version given, or (refusal non-zero) our client closes with that error. */
static void their_server(const char *name, const httpasm_quic_config *config, uint32_t version, uint64_t refusal)
{
    struct ours o;
    BIO *theirs_end = NULL, *ours_end = NULL;
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_server_method());
    if (ctx == NULL || SSL_CTX_use_certificate(ctx, server_cert) != 1 || SSL_CTX_use_PrivateKey(ctx, server_key) != 1
        || our_start(&o, config, 0) != 0 || !pair(&theirs_end, &ours_end)) {
        report(name, "the setup");
        return;
    }
    SSL_CTX_set_alpn_select_cb(ctx, select_h3, NULL);
    SSL *listener = SSL_new_listener(ctx, 0);
    if (listener == NULL) {
        report(name, "OpenSSL's listener");
        return;
    }
    SSL_set_bio(listener, theirs_end, theirs_end);
    SSL_set_blocking_mode(listener, 0);
    if (SSL_listen(listener) != 1) {
        report(name, "OpenSSL's listen");
        return;
    }
    SSL *s = NULL;
    int done = 0;
    for (int round = 0; round < 2000 && !(done && o.connected) && !o.closed; round++) {
        SSL_handle_events(listener);   /* (its timers, and the datagrams our end wrote) */
        if (s == NULL)
            s = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
        if (s != NULL && !done) {
            int r = SSL_do_handshake(s);
            if (r == 1) {
                done = 1;
            } else if (tracing && SSL_get_error(s, r) != SSL_ERROR_WANT_READ && SSL_get_error(s, r) != SSL_ERROR_WANT_WRITE) {
                fprintf(stderr, "  theirs: SSL_do_handshake %d, error %d\n", r, SSL_get_error(s, r));
                ERR_print_errors_fp(stderr);
            }
        } else if (s != NULL) {
            SSL_handle_events(s);
        }
        if (pump(&o, ours_end) == 0) {
            struct timespec pause = { 0, 200000 };
            nanosleep(&pause, NULL);
        }
    }
    if (tracing) {
        fprintf(stderr, "  theirs: a connection %s, handshake %s\n", s != NULL ? "accepted" : "never accepted", done ? "done" : "not done");
        ERR_print_errors_fp(stderr);
    }
    static char why[160];
    if (refusal == 0) {
        report(name, check(&o, done, s, version));
    } else if (o.closed && o.error == refusal && !o.connected) {
        report(name, NULL);
    } else {
        snprintf(why, sizeof why, "ours %s (0x%llx), expected a close with 0x%llx", o.closed ? "closed" : "did not close",
                 (unsigned long long)o.error, (unsigned long long)refusal);
        report(name, why);
    }
    SSL_free(s);
    SSL_free(listener);
    BIO_free(ours_end);
    SSL_CTX_free(ctx);
    our_finish(&o);
}

/* (4b) The stream cases' time limit, from the handshake's end: a transfer that has not finished by then failed. (4d)
 * The key update cases' pace: a turn's octets written (or read, by OpenSSL's server) and its pause (nanoseconds) - the
 * file's header ((5a) their updates unspaced). */
enum { STREAM_SECONDS = 20, PACED_CHUNK = 8192, PACED_PAUSE = 2000000 };

/* stream_verdict: a stream case's verdict from what came back. Returns NULL (passed) or why not.
 *   o  ours; got, length  the octets the requester collected; fin  its FIN came; theirs_failed  OpenSSL refused a call. */
static const char *stream_verdict(const struct ours *o, const uint8_t *got, size_t length, int fin, const char *theirs_failed)
{
    static char why[256];
    if (o->closed)
        snprintf(why, sizeof why, "ours closed with 0x%llx", (unsigned long long)o->error);
    else if (o->refused)
        snprintf(why, sizeof why, "a stream call of ours refused what it should have taken");
    else if (theirs_failed != NULL)
        snprintf(why, sizeof why, "OpenSSL's %s failed", theirs_failed);
    else if (!fin || length != REQUEST_LENGTH)
        snprintf(why, sizeof why, "%zu of %d octets came back%s within %d s", length, REQUEST_LENGTH, fin ? " with the FIN" : "",
                 STREAM_SECONDS);
    else if (memcmp(got, request, REQUEST_LENGTH) != 0)
        snprintf(why, sizeof why, "the octets came back changed");
    else if (o->new_ids == 0)
        snprintf(why, sizeof why, "ours issued no connection ID (4c: NEW_ID once confirmed, as OpenSSL's limit lets it)");
    else
        return NULL;
    return why;
}

/* record_4c: (4c) a stream case's line for the record (not a case line: run.sh reads none of it) - the PLPMTU our
 * DPLPMTUD found from OpenSSL's acknowledgments, and the IDs issued and retired. */
static void record_4c(const struct ours *o)
{
    if (httpasm_quic_state(o->c) <= HTTPASM_QUIC_STATE_CONNECTED)
        printf("  4c: our PLPMTU %zu, %d IDs of ours issued, %d retired\n", httpasm_quic_max_datagram(o->c), o->new_ids,
               o->retired_ids);
}

/* their_client_stream: OpenSSL's QUIC client to our server, then 3 MiB on a bidirectional stream of OpenSSL's, our
 * server echoing every octet back on it (4b); (4c) with rebind set, OpenSSL's client is NAT-rebound once half the
 * request went - its datagrams reach ours from rebound_path from then on - and the case also requires our server to have
 * followed it (MIGRATED with EF_PEER alone) and validated the new address (PATH_VALIDATED, no failure: OpenSSL answered
 * the PATH_CHALLENGE, RFC 9000 8.2.2); (4d) with updates set, OpenSSL's client asks for a key update once a quarter of
 * the request went, our server makes one from half on, OpenSSL's client asks again from three quarters on - in that
 * order, each tried at every turn until it is taken ((5a) unspaced: recovery carries what an update loses), the
 * request written 8 KiB a turn with a 2 ms pause - and the case also requires all three taken (the file's header).
 * (5c) ours: our server's configuration (its congestion controller and slow start); drop: one datagram of our server's
 * in drop lost on the way once connected (0: none) - and the case also requires that some were. (5d) shared: OpenSSL's
 * SSL_CTX for the client (its token store: a client returning to our server), kept for the caller - NULL: one of the
 * case's own; returning: the case also requires our server armed for Careful Resume at accept (the token OpenSSL's
 * client brought carried an observation) and to have jumped (the Unvalidated Phase seen); with a configuration that
 * resumes, the path has a 20 ms round trip (the file's header) and the phases our server went through are printed. */
static void their_client_stream(const char *name, int rebind, int updates, const httpasm_quic_config *ours, int drop,
                                SSL_CTX *shared, int returning)
{
    struct ours o;
    BIO *theirs_end = NULL, *ours_end = NULL;
    SSL_CTX *ctx = shared != NULL ? shared : SSL_CTX_new(OSSL_QUIC_client_method());
    if (ctx == NULL || our_start(&o, ours, 1) != 0 || !pair(&theirs_end, &ours_end)
        || (o.kept = malloc(REQUEST_LENGTH)) == NULL) {
        report(name, "the setup");
        return;
    }
    o.drop = drop;
    o.echo = 1;
    if (ours->flags & HTTPASM_QUIC_CF_RESUME) {
        /* (5d) a path with a round trip (the file's header) */
        o.delay_us = 20000;
        if ((o.held = malloc(sizeof *o.held * HELD_MAX)) == NULL) {
            report(name, "the setup");
            return;
        }
    }
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    SSL *s = SSL_new(ctx);
    SSL_set_bio(s, theirs_end, theirs_end);
    SSL_set_blocking_mode(s, 0);
    SSL_set1_initial_peer_addr(s, our_address);
    SSL_set_alpn_protos(s, h3, sizeof h3);
    SSL_set_tlsext_host_name(s, "localhost");
    SSL_set_default_stream_mode(s, SSL_DEFAULT_STREAM_MODE_NONE);   /* (streams by SSL_new_stream alone) */
    int done = 0;
    for (int round = 0; round < 2000 && !(done && o.connected) && !o.closed; round++) {
        if (!done) {
            int r = SSL_connect(s);
            if (r == 1)
                done = 1;
            else if (SSL_get_error(s, r) != SSL_ERROR_WANT_READ && SSL_get_error(s, r) != SSL_ERROR_WANT_WRITE)
                break;
        } else {
            SSL_handle_events(s);
        }
        if (pump(&o, ours_end) == 0) {
            struct timespec pause = { 0, 200000 };
            nanosleep(&pause, NULL);
        }
    }
    const char *handshake = check(&o, done, s, HTTPASM_QUIC_V1);
    /* (one octet past the request: reads go on until the stream's end shows - OpenSSL marks it finished once a read
     * meets it - and an echo longer than the request shows as a length) */
    static uint8_t back[REQUEST_LENGTH + 1];
    size_t written = 0, got = 0;
    int concluded = 0, finished = 0;
    const char *failed = NULL;
    SSL *st = handshake == NULL ? SSL_new_stream(s, 0) : NULL;
    if (handshake == NULL && st == NULL)
        failed = "SSL_new_stream";
    if (st != NULL)
        SSL_set_mode(st, SSL_MODE_ENABLE_PARTIAL_WRITE);
    uint64_t until = now_us() + STREAM_SECONDS * 1000000ull;
    int theirs_updated = 0, ours_updated = 0;       /* (4d) the key updates taken */
    while (st != NULL && failed == NULL && !finished && !o.closed && now_us() < until) {
        size_t n = 0;
        /* (4c) the NAT's rebinding, mid-transfer: OpenSSL's datagrams come from another port from here on */
        if (rebind && o.rx_path == NULL && written >= REQUEST_LENGTH / 2)
            o.rx_path = &rebound_path;
        /* (4d) the key updates, in order (the file's header; (5a) unspaced): OpenSSL's from a quarter of the request,
         * ours from half, OpenSSL's again from three quarters - a refused one tried again next turn (an error left on
         * OpenSSL's queue would read as SSL_ERROR_SSL below) */
        if (updates) {
            int theirs_due = (theirs_updated == 0 && written >= REQUEST_LENGTH / 4)
                             || (theirs_updated == 1 && ours_updated && written >= REQUEST_LENGTH / 4 * 3);
            if (theirs_due) {
                if (SSL_key_update(s, SSL_KEY_UPDATE_REQUESTED) == 1) {
                    theirs_updated++;
                } else {
                    ERR_clear_error();
                }
            } else if (theirs_updated == 1 && !ours_updated && written >= REQUEST_LENGTH / 2
                       && httpasm_quic_update_keys(o.c, now_us()) == 0) {
                ours_updated = 1;
            }
        }
        if (written < REQUEST_LENGTH) {
            size_t most = updates ? PACED_CHUNK : 65536;
            size_t chunk = REQUEST_LENGTH - written < most ? REQUEST_LENGTH - written : most;
            if (SSL_write_ex(st, request + written, chunk, &n))
                written += n;
            else if (SSL_get_error(st, 0) != SSL_ERROR_WANT_WRITE && SSL_get_error(st, 0) != SSL_ERROR_WANT_READ)
                failed = "SSL_write_ex";
        } else if (!concluded) {
            concluded = SSL_stream_conclude(st, 0) == 1;
        }
        while (got < sizeof back && SSL_read_ex(st, back + got, sizeof back - got, &n) && n > 0)
            got += n;
        finished = SSL_get_stream_read_state(st) == SSL_STREAM_STATE_FINISHED;
        SSL_handle_events(s);
        if (pump(&o, ours_end) == 0 || updates) {
            struct timespec pause = { 0, updates ? PACED_PAUSE : 200000 };   /* (4d) paced: the file's header */
            nanosleep(&pause, NULL);
        }
    }
    if (tracing)
        fprintf(stderr, "  theirs: wrote %zu, concluded %d, read %zu, finished %d\n", written, concluded, got, finished);
    const char *verdict = handshake != NULL ? handshake : stream_verdict(&o, back, got, finished, failed);
    char why[256] = "";
    if (verdict == NULL && rebind) {
        /* (4c) followed at once as the peer's move, the new address validated by OpenSSL's answer, nothing failed */
        if (!o.migrated || o.migrated_flags != HTTPASM_QUIC_EF_PEER)
            snprintf(why, sizeof why, "our server's move: told %d, flags 0x%x", o.migrated, o.migrated_flags);
        else if (!o.validated || o.path_failed)
            snprintf(why, sizeof why, "the new address's validation: validated %d, failed %d", o.validated, o.path_failed);
        if (why[0] != 0)
            verdict = why;
    }
    if (verdict == NULL && updates && (theirs_updated != 2 || !ours_updated)) {
        snprintf(why, sizeof why, "key updates taken: OpenSSL's client %d of 2, our server %d of 1", theirs_updated, ours_updated);
        verdict = why;
    }
    if (verdict == NULL && drop != 0 && o.dropped == 0)
        verdict = "none of our server's datagrams was lost (5c)";
    if (verdict == NULL && returning && o.armed_phase != 1) {
        snprintf(why, sizeof why, "our server was not armed for Careful Resume at accept (phase %d)", o.armed_phase);
        verdict = why;
    } else if (verdict == NULL && returning && !(o.phases & (1 << 2))) {
        snprintf(why, sizeof why, "our server never jumped (phases seen 0x%02x)", o.phases);
        verdict = why;
    }
    report(name, verdict);
    if (handshake == NULL)
        record_4c(&o);
    if (ours->flags & HTTPASM_QUIC_CF_RESUME) {
        uint64_t observed, told;
        memcpy(&observed, (const uint8_t *)o.c + CONN_OBS_CWND, 8);
        memcpy(&told, (const uint8_t *)o.c + CONN_OBS_TOLD, 8);
        printf("  5d: the client's token %llu octets, Careful Resume at accept %d, phases seen 0x%02x (bit p: none 0, "
               "Reconnaissance 1, Unvalidated 2, Validating 3, Safe Retreat 4), observed %llu, told %llu\n",
               (unsigned long long)o.first_token, o.armed_phase, o.phases, (unsigned long long)observed,
               (unsigned long long)told);
    }
    SSL_free(st);
    SSL_free(s);
    BIO_free(ours_end);
    if (shared == NULL)
        SSL_CTX_free(ctx);
    our_finish(&o);
}

/* their_server_stream: our client to OpenSSL's QUIC server, then 3 MiB on a bidirectional stream of ours, OpenSSL's
 * server accepting the stream and echoing what it reads (4b); (4c) with try_move set, our client tries at every turn of
 * the transfer to probe moved_path and to move there, and once more after it ended (its handshake confirmed by then:
 * OpenSSL sends HANDSHAKE_DONE as its handshake completes) - each refused (-1), OpenSSL's server having sent
 * disable_active_migration (RFC 9000 9-3#1: no new local address toward the handshake's) - and the case also requires
 * that no try was taken and no path event told; (4d) with updates set, our client makes a key update once OpenSSL's
 * server has read a quarter of the request, OpenSSL's server asks for one from half on, our client makes another from
 * three quarters on - in that order, each tried at every turn until it is taken ((5a) unspaced: recovery carries what
 * an update loses), OpenSSL's server reading 8 KiB a turn with a 2 ms pause - and the case also requires all three
 * taken (the file's header). (5c) ours: our client's configuration (its congestion controller and slow start); drop:
 * one datagram of our client's in drop lost on the way once connected (0: none) - and the case also requires that some
 * were. */
static void their_server_stream(const char *name, int try_move, int updates, const httpasm_quic_config *ours, int drop)
{
    struct ours o;
    BIO *theirs_end = NULL, *ours_end = NULL;
    SSL_CTX *ctx = SSL_CTX_new(OSSL_QUIC_server_method());
    if (ctx == NULL || SSL_CTX_use_certificate(ctx, server_cert) != 1 || SSL_CTX_use_PrivateKey(ctx, server_key) != 1
        || our_start(&o, ours, 0) != 0 || !pair(&theirs_end, &ours_end) || (o.kept = malloc(REQUEST_LENGTH)) == NULL) {
        report(name, "the setup");
        return;
    }
    o.drop = drop;
    SSL_CTX_set_alpn_select_cb(ctx, select_h3, NULL);
    SSL *listener = SSL_new_listener(ctx, 0);
    if (listener == NULL) {
        report(name, "OpenSSL's listener");
        return;
    }
    SSL_set_bio(listener, theirs_end, theirs_end);
    SSL_set_blocking_mode(listener, 0);
    if (SSL_listen(listener) != 1) {
        report(name, "OpenSSL's listen");
        return;
    }
    SSL *s = NULL;
    int done = 0;
    for (int round = 0; round < 2000 && !(done && o.connected) && !o.closed; round++) {
        SSL_handle_events(listener);
        if (s == NULL) {
            s = SSL_accept_connection(listener, SSL_ACCEPT_CONNECTION_NO_BLOCK);
            if (s != NULL)
                SSL_set_incoming_stream_policy(s, SSL_INCOMING_STREAM_POLICY_ACCEPT, 0);
        }
        if (s != NULL && !done)
            done = SSL_do_handshake(s) == 1;
        else if (s != NULL)
            SSL_handle_events(s);
        if (pump(&o, ours_end) == 0) {
            struct timespec pause = { 0, 200000 };
            nanosleep(&pause, NULL);
        }
    }
    const char *handshake = check(&o, done, s, HTTPASM_QUIC_V1);
    const char *failed = NULL;
    if (handshake == NULL) {
        int64_t stream = httpasm_quic_stream_open(o.c, 0);
        if (stream < 0 || httpasm_quic_stream_write(o.c, (uint64_t)stream, request, REQUEST_LENGTH, 1) != 0)
            o.refused = 1;
    }
    static uint8_t echo[REQUEST_LENGTH + 1];        /* (one octet past: as their_client_stream's reads) */
    size_t read = 0, echoed = 0;
    int concluded = 0, tries = 0, taken = 0;
    SSL *st = NULL;
    uint64_t until = now_us() + STREAM_SECONDS * 1000000ull;
    int theirs_updated = 0, ours_updated = 0;       /* (4d) the key updates taken */
    while (handshake == NULL && failed == NULL && !o.refused && !o.fin && !o.closed && now_us() < until) {
        SSL_handle_events(listener);
        SSL_handle_events(s);
        /* (4d) the key updates, in order (the file's header; (5a) unspaced): ours from a quarter of what OpenSSL's
         * server read, OpenSSL's from half, ours again from three quarters - a refused one tried again next turn
         * (OpenSSL's error cleared off its queue) */
        if (updates) {
            int ours_due = (ours_updated == 0 && read >= REQUEST_LENGTH / 4)
                           || (ours_updated == 1 && theirs_updated && read >= REQUEST_LENGTH / 4 * 3);
            if (ours_due) {
                if (httpasm_quic_update_keys(o.c, now_us()) == 0) {
                    ours_updated++;
                }
            } else if (ours_updated == 1 && !theirs_updated && read >= REQUEST_LENGTH / 2) {
                if (SSL_key_update(s, SSL_KEY_UPDATE_REQUESTED) == 1) {
                    theirs_updated = 1;
                } else {
                    ERR_clear_error();
                }
            }
        }
        /* (4c) a probe and a move tried at every turn: each must be refused, before confirmation and after it alike */
        if (try_move) {
            tries++;
            if (httpasm_quic_probe(o.c, &moved_path, now_us()) != -1 || httpasm_quic_migrate(o.c, &moved_path, now_us()) != -1)
                taken++;
        }
        if (st == NULL) {
            st = SSL_accept_stream(s, SSL_ACCEPT_STREAM_NO_BLOCK);
            if (st != NULL)
                SSL_set_mode(st, SSL_MODE_ENABLE_PARTIAL_WRITE);
        }
        if (st != NULL) {
            size_t n = 0;
            if (updates) {                          /* (4d) paced: one read of 8 KiB at most a turn */
                size_t want = sizeof echo - read < PACED_CHUNK ? sizeof echo - read : PACED_CHUNK;
                if (want > 0 && SSL_read_ex(st, echo + read, want, &n) && n > 0)
                    read += n;
            } else {
                while (read < sizeof echo && SSL_read_ex(st, echo + read, sizeof echo - read, &n) && n > 0)
                    read += n;
            }
            if (echoed < read) {
                if (SSL_write_ex(st, echo + echoed, read - echoed, &n))
                    echoed += n;
                else if (SSL_get_error(st, 0) != SSL_ERROR_WANT_WRITE && SSL_get_error(st, 0) != SSL_ERROR_WANT_READ)
                    failed = "SSL_write_ex";
            }
            if (!concluded && echoed == read && SSL_get_stream_read_state(st) == SSL_STREAM_STATE_FINISHED)
                concluded = SSL_stream_conclude(st, 0) == 1;
        }
        if (pump(&o, ours_end) == 0 || updates) {
            struct timespec pause = { 0, updates ? PACED_PAUSE : 200000 };   /* (4d) paced: the file's header */
            nanosleep(&pause, NULL);
        }
    }
    if (tracing)
        fprintf(stderr, "  theirs: read %zu, echoed %zu, concluded %d; ours got %zu, FIN %d\n", read, echoed, concluded,
                o.kept_length, o.fin);
    const char *verdict = handshake != NULL ? handshake : stream_verdict(&o, o.kept, o.kept_length, o.fin, failed);
    char why[256] = "";
    if (verdict == NULL && try_move) {
        /* (4c) once more after the transfer - confirmed for certain - then the tally: every try refused, no path event */
        tries++;
        if (httpasm_quic_probe(o.c, &moved_path, now_us()) != -1 || httpasm_quic_migrate(o.c, &moved_path, now_us()) != -1)
            taken++;
        if (taken != 0 || o.migrated || o.validated || o.path_failed)
            snprintf(why, sizeof why, "our client moved though told disable_active_migration: %d of %d tries taken, "
                     "MIGRATED %d, PATH_VALIDATED %d, failed %d", taken, tries, o.migrated, o.validated, o.path_failed);
        if (why[0] != 0)
            verdict = why;
    }
    if (verdict == NULL && updates && (ours_updated != 2 || !theirs_updated)) {
        snprintf(why, sizeof why, "key updates taken: our client %d of 2, OpenSSL's server %d of 1", ours_updated, theirs_updated);
        verdict = why;
    }
    if (verdict == NULL && drop != 0 && o.dropped == 0)
        verdict = "none of our client's datagrams was lost (5c)";
    report(name, verdict);
    if (handshake == NULL)
        record_4c(&o);
    SSL_free(st);
    SSL_free(s);
    SSL_free(listener);
    BIO_free(ours_end);
    SSL_CTX_free(ctx);
    our_finish(&o);
}

int main(void)
{
    tracing = getenv("QUICOSSL_TRACE") != NULL;
    for (size_t i = 0; i < REQUEST_LENGTH; i++)
        request[i] = (uint8_t)(i * 31 + (i >> 11));   /* (a pattern no shifted copy matches) */
    our_address = address(0x7f000001u, 443);
    their_address = address(0x7f000002u, 4433);
    if (our_address == NULL || their_address == NULL) {
        fprintf(stderr, "quicossl: the addresses\n");
        return 2;
    }
    if (make_credential(&server_key, &server_cert, server_der, &server_der_length, "localhost") != 0
        || load_ours(&our_server_key, server_key) != 0 || our_configs() != 0) {
        fprintf(stderr, "quicossl: the credentials or our configurations\n");
        return 2;
    }
    their_client("quicossl: OpenSSL 3.5.9's QUIC client to our server", 0);
    their_client("quicossl: OpenSSL 3.5.9's QUIC client to our server, which answers with a Retry", 1);
    their_server("quicossl: our client to OpenSSL 3.5.9's QUIC server (which validates the address with a Retry)", &client_config,
                 HTTPASM_QUIC_V1, 0);
    /* OpenSSL 3.5.9 sends no version_information (its parameters stop at 0x10). RFC 9368 4-7#2 forbids a client that
     * acted on a Version Negotiation to complete without it - but for a new attempt in version 1, whose servers of RFC
     * 9000 alone may not send it (8-1#1): (M4 step 12a) ours follows the Version Negotiation to version 1, then
     * OpenSSL's Retry, and completes as if the server had named version 1 alone. (Until 12a it refused the server's
     * parameters with VERSION_NEGOTIATION_ERROR, which this case expected.) */
    their_server("quicossl: our client offering version 2 first to OpenSSL 3.5.9's QUIC server follows its Version "
                 "Negotiation and completes in version 1 without version_information (RFC 9368 8-1#1)",
                 &client_v2_config, HTTPASM_QUIC_V1, 0);
    their_client_stream("quicossl: OpenSSL 3.5.9's QUIC client sends 3 MiB on a stream to our server, which echoes them", 0, 0,
                        &server_config, 0, NULL, 0);
    their_server_stream("quicossl: our client sends 3 MiB on a stream to OpenSSL 3.5.9's QUIC server, which echoes them", 0, 0,
                        &client_config, 0);
    /* (4c) OpenSSL 3.5.9 moves nowhere and sends disable_active_migration: its client is moved by a NAT instead, and our
     * client's tries to move are refused (the file's header) */
    their_client_stream("quicossl: OpenSSL 3.5.9's QUIC client, NAT-rebound mid-transfer, is followed by our server, which "
                        "validates its new address by OpenSSL's PATH_RESPONSE (4c: RFC 9000 9.3, 8.2)", 1, 0, &server_config, 0,
                        NULL, 0);
    their_server_stream("quicossl: our client, told disable_active_migration by OpenSSL 3.5.9's QUIC server, never probes or "
                        "moves to another local address through its transfer (4c: RFC 9000 9-3#1)", 1, 0, &client_config, 0);
    /* (4d) the 1-RTT keys updated mid-transfer, both ways (the file's header) */
    their_client_stream("quicossl: OpenSSL 3.5.9's QUIC client updates its keys twice mid-transfer and our server once, and "
                        "the 3 MiB come back whole (4d: RFC 9001 6)", 0, 1, &server_config, 0, NULL, 0);
    their_server_stream("quicossl: our client updates its keys twice mid-transfer and OpenSSL 3.5.9's QUIC server once, and "
                        "the 3 MiB come back whole (4d: RFC 9001 6)", 0, 1, &client_config, 0);
    /* (5c) CUBIC and HyStart++ over a pair that loses one of our datagrams in 50 (the file's header) */
    their_client_stream("quicossl: OpenSSL 3.5.9's QUIC client sends 3 MiB on a stream to our server on CUBIC and HyStart++, "
                        "one of whose datagrams in 50 is lost, and gets them back whole (5c: RFC 9438, RFC 9406)", 0, 0,
                        &server_cubic_config, 50, NULL, 0);
    their_server_stream("quicossl: our client on CUBIC and HyStart++, one of whose datagrams in 50 is lost, sends 3 MiB on a "
                        "stream to OpenSSL 3.5.9's QUIC server and gets them back whole (5c: RFC 9438, RFC 9406)", 0, 0,
                        &client_cubic_config, 50);
    /* (5d) Careful Resume: one SSL_CTX's client twice to our server, the second bringing the newest token (the file's
     * header) */
    SSL_CTX *returning = SSL_CTX_new(OSSL_QUIC_client_method());
    if (returning == NULL) {
        report("quicossl: Careful Resume's SSL_CTX", "SSL_CTX_new");
    } else {
        their_client_stream("quicossl: OpenSSL 3.5.9's QUIC client sends 3 MiB to our server on Careful Resume, which echoes "
                            "them and tells its observation in its NEW_TOKEN tokens (5d: RFC 9959 3.1)", 0, 0,
                            &server_resume_config, 0, returning, 0);
        their_client_stream("quicossl: OpenSSL 3.5.9's QUIC client returns with our newest token, which arms our server's "
                            "Careful Resume, and its 3 MiB come back whole (5d: RFC 9959 3.2)", 0, 0, &server_resume_config,
                            0, returning, 1);
        SSL_CTX_free(returning);
    }
    return failures != 0 ? 1 : 0;
}
