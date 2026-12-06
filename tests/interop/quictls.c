/*
 * tests/interop/quictls.c - interop (M4 step 3): HttpAsm's TLS 1.3 QUIC mode (httpasm_tls13_quic_*, RFC 9001 4's
 * interface between TLS and a QUIC transport) against OpenSSL 3.5's interface for third-party QUIC stacks
 * (SSL_set_quic_tls_cbs: CRYPTO data through callbacks, secrets yielded by level and direction, the transport
 * parameters both ways) - an implementation written apart from ours, in both roles, in one process.
 *
 * Each case pairs one of our connections with one OpenSSL SSL object and moves CRYPTO data between them as two QUIC
 * transports would: our chunks go into OpenSSL's stream of their level, which its crypto_recv_rcd hands over at the
 * level OpenSSL reads (its last read secret's); OpenSSL's crypto_send data goes into our stream of the level OpenSSL
 * writes at (its last write secret's), given to httpasm_tls13_quic_receive once our connection reads that level (its
 * read secrets say which, as a transport learns it: RFC 9001 4.1.4). A case passes when both handshakes complete with
 * no failure and no alert, and every level's secrets agree - each of ours (httpasm_tls13_quic_secret) equal to
 * OpenSSL's yielded secret of the other direction - with the transport parameters, the protocol and the suite each
 * side's as the other sent or chose them; the 0-RTT cases add the early secret and both sides' acceptance; the
 * refusal cases expect our connection's QUIC error.
 *
 * Usage: quictls          (prints one line a case: "case <name> ok" or "case <name> fail <why>"; exits 1 when any
 *                          case failed, 2 when the setup failed)
 * Built by tests/interop/run.sh (the peer "quictls") against the Release libhttpasm.so and tests/interop/openssl/
 * build.sh's static OpenSSL 3.5.9 (its codecs' libraries linked too).
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bio.h>
#include <openssl/core_dispatch.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <httpasm.h>

/* A level's stream between the two sides: room for any handshake of these cases (a hello, a flight, tickets). */
#define STREAM 65536

/* The levels' streams one side has received and not given to its TLS yet. */
struct inbox {
    uint8_t data[4][STREAM];            /* by level: Initial (OpenSSL's NONE), 0-RTT, Handshake, 1-RTT */
    size_t length[4];
};

/* OpenSSL's side of a case: its SSL, the streams it reads, what it yielded, and where its sends go. */
struct theirs {
    SSL *ssl;
    struct inbox in;                    /* our chunks, by level */
    struct inbox *to;                   /* our inbox: where its crypto_send data goes */
    int read_level, write_level;        /* its last yielded secrets' levels (NONE before any) */
    int given_level;                    /* the level crypto_recv_rcd gave from (released from it later) */
    uint8_t read_secret[4][48], write_secret[4][48];
    size_t read_length[4], write_length[4];
    uint8_t params[4096];               /* the transport parameters it got from us */
    size_t params_length;
    int have_params;
    int alert;                          /* the alert it tried to send (0: none) */
    int broken;                         /* a callback was given what it cannot take */
};

/* Our side of a case: the connection, its memory, the streams it has received, and what its events said. */
struct ours {
    httpasm_tls13_connection *c;
    uint8_t *memory;
    struct inbox in;                    /* OpenSSL's sends, by level */
    uint8_t scratch[STREAM];            /* quic_receive's input: a copy (the engine reads messages in place) */
    int read_level;                     /* as learned from our read secrets */
    int connected, failed;
    uint32_t flags, alert;
    uint8_t session[4096];              /* the first session saved from a TICKET event */
    int64_t session_length;
};

/* The credentials every case uses: a P-256 key and its self-signed certificate per role, made here. */
static EVP_PKEY *server_key, *client_key;
static X509 *server_cert, *client_cert;
static uint8_t server_der[2048], client_der[2048];
static size_t server_der_length, client_der_length;
static httpasm_private_key our_server_key, our_client_key;

/* Our ticket keys and replay filter (one world for the process, as a server process's). */
static httpasm_tls13_ticket_keys ticket_keys;
static uint8_t replay_block[64 + 8 * 4096] __attribute__((aligned(64)));

/* The transport parameters each role sends (opaque to TLS: RFC 9000 18's encoding, a few of them). */
static const uint8_t our_params[] = { 0x01, 0x02, 0x67, 0x10, 0x04, 0x04, 0x80, 0x10, 0x00, 0x00, 0x0f, 0x04, 1, 2, 3, 4 };
static const uint8_t their_params[] = { 0x01, 0x02, 0x67, 0x10, 0x04, 0x04, 0x80, 0x08, 0x00, 0x00, 0x0f, 0x04, 9, 8, 7, 6 };

/* The protocol both roles speak. */
static const uint8_t h3[] = { 2, 'h', '3' };

static int failures;

/* ---- OpenSSL's callbacks (RFC 9001 4.1's interface as OpenSSL 3.5 shapes it) ---- */

/* crypto_send: its CRYPTO data at its current write level, appended to our stream of that level. */
static int their_send(SSL *s, const unsigned char *buf, size_t length, size_t *consumed, void *arg)
{
    struct theirs *t = arg;
    (void)s;
    struct inbox *to = t->to;
    if (to->length[t->write_level] + length > STREAM) {
        t->broken = 1;
        return 0;
    }
    memcpy(to->data[t->write_level] + to->length[t->write_level], buf, length);
    to->length[t->write_level] += length;
    *consumed = length;
    return 1;
}

/* crypto_recv_rcd: what it has received at the level it reads now (none: 0 octets, it waits). */
static int their_receive(SSL *s, const unsigned char **buf, size_t *bytes, void *arg)
{
    struct theirs *t = arg;
    (void)s;
    t->given_level = t->read_level;
    *buf = t->in.data[t->read_level];
    *bytes = t->in.length[t->read_level];
    return 1;
}

/* crypto_release_rcd: the octets given, taken - from the level they were given at, which its reading them may have
 * moved past (a ServerHello read at Initial makes it read at Handshake before this comes). */
static int their_release(SSL *s, size_t bytes, void *arg)
{
    struct theirs *t = arg;
    (void)s;
    size_t *length = &t->in.length[t->given_level];
    if (bytes > *length) {
        t->broken = 1;
        return 0;
    }
    memmove(t->in.data[t->given_level], t->in.data[t->given_level] + bytes, *length - bytes);
    *length -= bytes;
    return 1;
}

/* yield_secret: a secret by level and direction (0 read, 1 write), its level the direction's current one. */
static int their_secret(SSL *s, uint32_t level, int direction, const unsigned char *secret, size_t length, void *arg)
{
    struct theirs *t = arg;
    (void)s;
    if (level < 1 || level > 3 || length > 48 || (direction != 0 && direction != 1)) {
        t->broken = 1;
        return 0;
    }
    if (direction == 1) {
        memcpy(t->write_secret[level], secret, length);
        t->write_length[level] = length;
        t->write_level = (int)level;
    } else {
        memcpy(t->read_secret[level], secret, length);
        t->read_length[level] = length;
        t->read_level = (int)level;
    }
    return 1;
}

/* got_transport_params: our parameters as it read them from our hello or EncryptedExtensions. */
static int their_params_cb(SSL *s, const unsigned char *params, size_t length, void *arg)
{
    struct theirs *t = arg;
    (void)s;
    if (length > sizeof t->params) {
        t->broken = 1;
        return 0;
    }
    memcpy(t->params, params, length);
    t->params_length = length;
    t->have_params = 1;
    return 1;
}

/* alert: the alert it would send (QUIC closes with CRYPTO_ERROR + it). */
static int their_alert(SSL *s, unsigned char code, void *arg)
{
    struct theirs *t = arg;
    (void)s;
    t->alert = code == 0 ? 256 : code;
    return 1;
}

static const OSSL_DISPATCH dispatch[] = {
    { OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_SEND, (void (*)(void))their_send },
    { OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RECV_RCD, (void (*)(void))their_receive },
    { OSSL_FUNC_SSL_QUIC_TLS_CRYPTO_RELEASE_RCD, (void (*)(void))their_release },
    { OSSL_FUNC_SSL_QUIC_TLS_YIELD_SECRET, (void (*)(void))their_secret },
    { OSSL_FUNC_SSL_QUIC_TLS_GOT_TRANSPORT_PARAMS, (void (*)(void))their_params_cb },
    { OSSL_FUNC_SSL_QUIC_TLS_ALERT, (void (*)(void))their_alert },
    { 0, NULL }
};

/* An OpenSSL server's ALPN choice: "h3" when offered (no_application_protocol otherwise). */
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

/* Accepts any client certificate (the cases judge the exchange, not a PKI). */
static int accept_any(int ok, X509_STORE_CTX *store)
{
    (void)ok;
    (void)store;
    return 1;
}

/* ---- the credentials ---- */

/* A P-256 key and its self-signed certificate (a day either side of now), the certificate's DER into der. */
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
    if (n <= 0 || (size_t)n > 2048)
        return -1;
    uint8_t *p = der;
    i2d_X509(*cert, &p);
    *der_length = (size_t)n;
    return 0;
}

/* Our copy of an OpenSSL key: its PKCS#8 PEM, read by httpasm_private_key_load. */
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

/* What a case configures of ours. */
struct our_settings {
    uint16_t groups[4];
    uint32_t group_count;
    uint16_t suites[3];
    uint32_t suite_count;
    uint32_t share_count;
    uint32_t flags;                     /* HTTPASM_TLS_CLIENT_AUTH_REQUIRE, ... (HTTPASM_TLS_QUIC always) */
    int authenticate;                   /* a client's key and certificate */
    uint32_t max_early_data;            /* a server's tickets allow 0-RTT */
    const uint8_t *session;             /* a client's session to offer */
    size_t session_length;
    int early;                          /* offer 0-RTT with it */
};

/* Starts one of our QUIC connections: a server (client 0) or a client, as the settings say. Returns 0, or -1. */
static int our_start(struct ours *o, int client, const struct our_settings *s)
{
    static httpasm_tls13_server_config server;
    static httpasm_tls13_client_config config;
    static uint8_t certificate[4096];
    memset(o, 0, sizeof *o);
    o->c = aligned_alloc(64, (sizeof *o->c + 63) / 64 * 64);
    if (o->c == NULL)
        return -1;
    const uint8_t *chain[1];
    size_t lengths[1];
    if (!client) {
        memset(&server, 0, sizeof server);
        server.key = &our_server_key;
        server.random = httpasm_tls_random;
        server.time = httpasm_tls_time;
        memcpy(server.groups, s->groups, sizeof s->groups);
        server.group_count = s->group_count;
        memcpy(server.suites, s->suites, sizeof s->suites);
        server.suite_count = s->suite_count;
        server.flags = HTTPASM_TLS_QUIC | s->flags;
        server.alpn = h3;
        server.alpn_length = sizeof h3;
        server.ticket_keys = &ticket_keys;
        server.replay = (httpasm_tls13_replay *)replay_block;
        server.max_early_data = s->max_early_data;
        chain[0] = server_der;
        lengths[0] = server_der_length;
        if (httpasm_tls13_server_config_init(&server, chain, lengths, 1, certificate, sizeof certificate) != 0)
            return -1;
        o->memory = malloc(server.memory);
        return o->memory == NULL ? -1
                                 : httpasm_tls13_quic_server_init(o->c, &server, o->memory, server.memory, our_params,
                                                                  sizeof our_params, (const uint8_t *)"h3 v1", 5);
    }
    memset(&config, 0, sizeof config);
    config.random = httpasm_tls_random;
    config.time = httpasm_tls_time;
    memcpy(config.groups, s->groups, sizeof s->groups);
    config.group_count = s->group_count;
    memcpy(config.suites, s->suites, sizeof s->suites);
    config.suite_count = s->suite_count;
    config.share_count = s->share_count;
    config.flags = HTTPASM_TLS_QUIC | s->flags;
    config.alpn = h3;
    config.alpn_length = sizeof h3;
    int r;
    if (s->authenticate) {
        config.key = &our_client_key;
        chain[0] = client_der;
        lengths[0] = client_der_length;
        r = httpasm_tls13_client_config_init(&config, chain, lengths, 1, certificate, sizeof certificate);
    } else {
        r = httpasm_tls13_client_config_init(&config, NULL, NULL, 0, NULL, 0);
    }
    if (r != 0)
        return -1;
    httpasm_tls13_client_options options;
    memset(&options, 0, sizeof options);
    options.server_name = "localhost";
    options.server_name_length = 9;
    options.session = s->session;
    options.session_length = s->session_length;
    options.flags = s->early ? HTTPASM_TLS_RESUME_EARLY_DATA : 0;
    o->memory = malloc(config.memory);
    return o->memory == NULL ? -1
                             : httpasm_tls13_quic_client_init(o->c, &config, o->memory, config.memory, &options, our_params,
                                                              sizeof our_params);
}

/* The level our connection reads, as a transport learns it: its read secrets handed over so far. */
static int our_level(const struct ours *o)
{
    uint8_t secret[48];
    if (httpasm_tls13_quic_secret(o->c, HTTPASM_QUIC_APPLICATION, 0, secret, NULL) > 0)
        return HTTPASM_QUIC_APPLICATION;
    if (httpasm_tls13_quic_secret(o->c, HTTPASM_QUIC_HANDSHAKE, 0, secret, NULL) > 0)
        return HTTPASM_QUIC_HANDSHAKE;
    return o->read_level;
}

/* Our chunks, each appended to OpenSSL's stream of its level. Returns the octets moved. */
static size_t our_send(struct ours *o, struct theirs *t)
{
    size_t moved = 0;
    for (;;) {
        int level;
        const uint8_t *out;
        size_t n = httpasm_tls13_quic_output(o->c, &level, &out);
        if (n == 0)
            return moved;
        if (t->in.length[level] + n > STREAM) {
            t->broken = 1;
            return moved;
        }
        memcpy(t->in.data[level] + t->in.length[level], out, n);
        t->in.length[level] += n;
        httpasm_tls13_quic_output_done(o->c, n);
        moved += n;
    }
}

/* Gives our connection what it has received at the level it reads (an older level's data too: ours to refuse),
 * holding a newer level's until it reads that one. Returns the octets given. */
static size_t our_receive(struct ours *o)
{
    size_t given = 0;
    while (!o->failed) {
        int level = -1;
        for (int l = 0; l < 4; l++) {
            if (o->in.length[l] != 0) {
                level = l;
                break;
            }
        }
        if (level < 0 || level > o->read_level)
            return given;
        size_t n = o->in.length[level];
        memcpy(o->scratch, o->in.data[level], n);
        o->in.length[level] = 0;
        httpasm_tls13_event e;
        int64_t r = httpasm_tls13_quic_receive(o->c, level, o->scratch, n, &e);
        given += n;
        if (r < 0) {
            o->failed = 1;
            o->alert = e.alert;
            return given;
        }
        if (e.kind == HTTPASM_TLS_EVENT_CONNECTED) {
            o->connected = 1;
            o->flags = e.flags;
        } else if (e.kind == HTTPASM_TLS_EVENT_TICKET && o->session_length == 0) {
            o->session_length = httpasm_tls13_session_save(o->c, 0, o->session, sizeof o->session);
        }
        int learned = our_level(o);
        if (learned > o->read_level)
            o->read_level = learned;
    }
    return given;
}

/* ---- OpenSSL's side ---- */

/* What a case configures of OpenSSL's. */
struct their_settings {
    const char *groups;                 /* SSL_set1_groups_list's, or NULL (OpenSSL's default) */
    const char *suites;                 /* SSL_set_ciphersuites's, or NULL */
    int authenticate;                   /* a client's certificate; a server's request for one */
    int early;                          /* 0-RTT enabled (a server's tickets allow it; a client offers it) */
    SSL_SESSION *session;               /* a client's session, or NULL */
    const uint8_t *params;              /* the parameters (NULL: their_params) */
    size_t params_length;
    int no_alpn;                        /* a client offering no protocols */
};

/* The contexts, one per role, made once (an OpenSSL server's session cache spans its connections). */
static SSL_CTX *server_ctx, *client_ctx;

/* Starts OpenSSL's side of a case. Returns 0, or -1. */
static int their_start(struct theirs *t, int client, struct inbox *to, const struct their_settings *s)
{
    memset(t, 0, sizeof *t);
    t->to = to;
    t->ssl = SSL_new(client ? client_ctx : server_ctx);
    if (t->ssl == NULL)
        return -1;
    if (s->groups != NULL && SSL_set1_groups_list(t->ssl, s->groups) != 1)
        return -1;
    if (s->suites != NULL && SSL_set_ciphersuites(t->ssl, s->suites) != 1)
        return -1;
    if (client) {
        SSL_set_connect_state(t->ssl);
        SSL_set_tlsext_host_name(t->ssl, "localhost");
        if (!s->no_alpn && SSL_set_alpn_protos(t->ssl, h3, sizeof h3) != 0)
            return -1;
        if (s->authenticate && (SSL_use_certificate(t->ssl, client_cert) != 1 || SSL_use_PrivateKey(t->ssl, client_key) != 1))
            return -1;
        if (s->session != NULL && SSL_set_session(t->ssl, s->session) != 1)
            return -1;
    } else {
        SSL_set_accept_state(t->ssl);
        if (s->authenticate)
            SSL_set_verify(t->ssl, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, accept_any);
    }
    if (SSL_set_quic_tls_cbs(t->ssl, dispatch, t) != 1)
        return -1;
    const uint8_t *params = s->params != NULL ? s->params : their_params;
    size_t length = s->params != NULL ? s->params_length : sizeof their_params;
    if (SSL_set_quic_tls_transport_params(t->ssl, params, length) != 1)
        return -1;
    if (s->early && SSL_set_quic_tls_early_data_enabled(t->ssl, 1) != 1)
        return -1;
    return 0;
}

/* Lets OpenSSL read what it has and write what it will: its handshake, then (complete) post-handshake data -
 * tickets - through SSL_read_ex of no octets, as the interface asks. Returns 1 once its handshake completed. */
static int their_step(struct theirs *t)
{
    if (!SSL_is_init_finished(t->ssl)) {
        int r = SSL_do_handshake(t->ssl);
        if (r != 1) {
            int e = SSL_get_error(t->ssl, r);
            if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE)
                t->broken = t->broken != 0 ? t->broken : 2;
            return 0;
        }
    }
    uint8_t none[1];
    size_t n;
    if (SSL_read_ex(t->ssl, none, 0, &n) != 1) {
        int e = SSL_get_error(t->ssl, 0);
        if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_ZERO_RETURN)
            ERR_clear_error();
    }
    return 1;
}

/* ---- a case ---- */

/* Reports a case. */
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

/* Runs the two sides until neither moves (our side the client when our_client). Returns OpenSSL's completion. */
static int pump(struct ours *o, struct theirs *t, int our_client)
{
    int done = 0;
    if (!our_client)
        done = their_step(t);               /* OpenSSL's hello first */
    for (int round = 0; round < 32; round++) {
        size_t moved = our_send(o, t);
        size_t before = o->in.length[0] + o->in.length[1] + o->in.length[2] + o->in.length[3];
        done = their_step(t);
        size_t sent = o->in.length[0] + o->in.length[1] + o->in.length[2] + o->in.length[3] - before;
        moved += sent + our_receive(o);
        if (moved == 0 && round > 0)
            break;
    }
    return done;
}

/* Every level's secrets agree: ours of a direction equal OpenSSL's of the other, of its length; levels with
 * expect_early include 0-RTT. Returns NULL, or what differs. */
static const char *secrets_agree(const struct ours *o, const struct theirs *t, int expect_early)
{
    static char why[160];
    for (int level = 1; level <= 3; level++) {
        if (level == 1 && !expect_early)
            continue;
        for (int write = 0; write <= 1; write++) {
            uint8_t secret[48];
            uint32_t suite = 0;
            int n = httpasm_tls13_quic_secret(o->c, level, write, secret, &suite);
            /* our write secret is their read one, and the reverse; 0-RTT's goes one way alone */
            const uint8_t *theirs = write ? t->read_secret[level] : t->write_secret[level];
            size_t length = write ? t->read_length[level] : t->write_length[level];
            if (level == 1 && length == 0 && n == 0)
                continue;
            if (n <= 0 || (size_t)n != length || memcmp(secret, theirs, length) != 0) {
                snprintf(why, sizeof why, "level %d %s secret: ours %d octets, theirs %zu, %s", level, write ? "write" : "read",
                         n, length, n > 0 && (size_t)n == length ? "different" : "missing");
                return why;
            }
        }
    }
    return NULL;
}

/* The common end of a completed case: no failure, no alert, nothing broken; the secrets, the parameters, the
 * protocol and the suite each side's as the other made them. Returns NULL, or why not. */
static const char *agreed(const struct ours *o, const struct theirs *t, int done, int expect_early)
{
    static char why[200];
    if (o->failed) {
        snprintf(why, sizeof why, "ours failed 0x%x", o->alert);
        return why;
    }
    if (t->alert != 0 || t->broken != 0) {
        snprintf(why, sizeof why, "theirs alert %d broken %d (%s)", t->alert, t->broken, ERR_reason_error_string(ERR_peek_error()));
        return why;
    }
    if (!o->connected || !done)
        return "a handshake did not complete";
    const char *secrets = secrets_agree(o, t, expect_early);
    if (secrets != NULL)
        return secrets;
    const uint8_t *params;
    size_t length;
    if (httpasm_tls13_quic_params(o->c, &params, &length) != 0 || length != sizeof their_params
        || memcmp(params, their_params, length) != 0)
        return "our copy of their parameters differs";
    if (!t->have_params || t->params_length != sizeof our_params || memcmp(t->params, our_params, sizeof our_params) != 0)
        return "their copy of our parameters differs";
    const uint8_t *name;
    const unsigned char *their_name;
    unsigned int their_length;
    SSL_get0_alpn_selected(t->ssl, &their_name, &their_length);
    if (httpasm_tls13_alpn(o->c, &name) != 2 || memcmp(name, "h3", 2) != 0 || their_length != 2 || memcmp(their_name, "h3", 2) != 0)
        return "the protocol is not h3 on both sides";
    uint32_t suite;
    httpasm_tls13_negotiated(o->c, &suite, NULL, NULL);
    if (SSL_CIPHER_get_protocol_id(SSL_get_current_cipher(t->ssl)) != suite)
        return "the suites differ";
    return NULL;
}

/* Frees a case's two sides (ours wiped first: its secrets). OpenSSL's is marked shut down first, as a QUIC stack
 * closing with CONNECTION_CLOSE leaves it: freed otherwise, OpenSSL takes the connection for one that ended badly and
 * marks its session not resumable (ssl_clear_bad_session), which a 0-RTT case's second connection needs. */
static void finish(struct ours *o, struct theirs *t)
{
    if (o->c != NULL) {
        httpasm_tls13_wipe(o->c);
        free(o->c);
    }
    free(o->memory);
    if (t->ssl != NULL)
        SSL_set_shutdown(t->ssl, SSL_SENT_SHUTDOWN | SSL_RECEIVED_SHUTDOWN);
    SSL_free(t->ssl);
}

/* A full handshake: our role and OpenSSL's, under one suite and group (each side holding only them). */
static void handshake(const char *name, int our_client, const char *suite_name, uint16_t suite, const char *group_name,
                      uint16_t group)
{
    static struct ours o;
    static struct theirs t;
    struct our_settings s = { .groups = { group }, .group_count = 1, .suites = { suite }, .suite_count = 1 };
    struct their_settings ts = { .groups = group_name, .suites = suite_name };
    if (our_start(&o, our_client, &s) != 0 || their_start(&t, !our_client, &o.in, &ts) != 0) {
        report(name, "the setup failed");
        finish(&o, &t);
        return;
    }
    int done = pump(&o, &t, our_client);
    report(name, agreed(&o, &t, done, 0));
    finish(&o, &t);
}

/* A HelloRetryRequest: the client's one share in a group the server does not take. */
static void retry(const char *name, int our_client)
{
    static struct ours o;
    static struct theirs t;
    struct our_settings s = our_client ? (struct our_settings){ .groups = { 0x001d, 0x0017 }, .group_count = 2, .share_count = 1 }
                                       : (struct our_settings){ .groups = { 0x0017 }, .group_count = 1 };
    struct their_settings ts = { .groups = our_client ? "P-256" : "X25519:P-256" };
    if (our_start(&o, our_client, &s) != 0 || their_start(&t, !our_client, &o.in, &ts) != 0) {
        report(name, "the setup failed");
        finish(&o, &t);
        return;
    }
    int done = pump(&o, &t, our_client);
    const char *why = agreed(&o, &t, done, 0);
    uint32_t group;
    httpasm_tls13_negotiated(o.c, NULL, &group, NULL);
    if (why == NULL && group != 0x0017)
        why = "not P-256 after the retry";
    report(name, why);
    finish(&o, &t);
}

/* Client authentication: OpenSSL's server asking ours, or ours asking OpenSSL's client. */
static void authentication(const char *name, int our_client)
{
    static struct ours o;
    static struct theirs t;
    struct our_settings s = { .authenticate = our_client, .flags = our_client ? 0 : HTTPASM_TLS_CLIENT_AUTH_REQUIRE };
    struct their_settings ts = { .authenticate = 1 };
    if (our_start(&o, our_client, &s) != 0 || their_start(&t, !our_client, &o.in, &ts) != 0) {
        report(name, "the setup failed");
        finish(&o, &t);
        return;
    }
    int done = pump(&o, &t, our_client);
    const char *why = agreed(&o, &t, done, 0);
    if (why == NULL && !our_client && httpasm_tls13_peer_certificates(o.c, NULL, NULL) != 1)
        why = "our server kept no client certificate";
    if (why == NULL && our_client) {
        X509 *peer = SSL_get1_peer_certificate(t.ssl);
        if (peer == NULL || X509_cmp(peer, client_cert) != 0)
            why = "their server holds no certificate of ours";
        X509_free(peer);
    }
    report(name, why);
    finish(&o, &t);
}

/* Resumption with 0-RTT: a first handshake for a ticket, then a resumed one offering 0-RTT, accepted, with the
 * 0-RTT secret agreed. */
static void zero_rtt(const char *name, int our_client)
{
    static struct ours o;
    static struct theirs t;
    struct our_settings s = { .max_early_data = 16384 };
    /* OpenSSL's server enables 0-RTT for its tickets to allow it; its client has nothing to enable it for yet
     * (OpenSSL refuses SSL_set_quic_tls_early_data_enabled on a client without a session) */
    struct their_settings ts = { .early = our_client };
    if (our_start(&o, our_client, &s) != 0 || their_start(&t, !our_client, &o.in, &ts) != 0) {
        report(name, "the first handshake's setup failed");
        finish(&o, &t);
        return;
    }
    int done = pump(&o, &t, our_client);
    const char *why = agreed(&o, &t, done, 0);
    static uint8_t session[4096];
    size_t session_length = 0;
    SSL_SESSION *their_session = NULL;
    if (why == NULL && our_client) {
        if (o.session_length <= 0)
            why = "no ticket came to our client";
        else
            memcpy(session, o.session, session_length = (size_t)o.session_length);
    } else if (why == NULL) {
        their_session = SSL_get1_session(t.ssl);
        if (their_session == NULL || SSL_SESSION_get_max_early_data(their_session) != 0xFFFFFFFFu)
            why = "their client's session allows no 0-RTT of 0xffffffff";
    }
    finish(&o, &t);
    if (why != NULL) {
        report(name, why);
        SSL_SESSION_free(their_session);
        return;
    }
    struct our_settings resumed = { .max_early_data = 16384, .session = session, .session_length = session_length, .early = 1 };
    struct their_settings their_resumed = { .early = 1, .session = their_session };
    if (our_start(&o, our_client, &resumed) != 0 || their_start(&t, !our_client, &o.in, &their_resumed) != 0) {
        report(name, "the resumption's setup failed");
        finish(&o, &t);
        SSL_SESSION_free(their_session);
        return;
    }
    done = pump(&o, &t, our_client);
    why = agreed(&o, &t, done, 1);
    static char flags[160];
    if (why == NULL && o.flags != (HTTPASM_TLS_EVENT_RESUMED | HTTPASM_TLS_EVENT_EARLY_ACCEPTED)) {
        snprintf(flags, sizeof flags, "ours reported flags 0x%x, not a resumption with 0-RTT accepted (theirs: reused %d, early %d)",
                 o.flags, SSL_session_reused(t.ssl), SSL_get_early_data_status(t.ssl));
        why = flags;
    }
    if (why == NULL && (!SSL_session_reused(t.ssl) || SSL_get_early_data_status(t.ssl) != SSL_EARLY_DATA_ACCEPTED))
        why = "theirs did not report a resumption with 0-RTT accepted";
    if (why == NULL && (t.read_length[1] == 0) == (t.write_length[1] == 0))
        why = "0-RTT's secret went neither or both ways";
    report(name, why);
    finish(&o, &t);
    SSL_SESSION_free(their_session);
}

/* Post-handshake authentication offered by OpenSSL's client (SSL_set_post_handshake_auth: its hello carries
 * post_handshake_auth) and refused by our server all the same (RFC 9001 4.4-5#1: "A server MUST NOT use post-handshake
 * client authentication"): connected, httpasm_tls13_request_certificate answers -1 and queues nothing. */
static void post_handshake(const char *name)
{
    static struct ours o;
    static struct theirs t;
    struct our_settings s = { .flags = HTTPASM_TLS_CLIENT_AUTH_REQUEST };
    struct their_settings ts = { .authenticate = 1 };
    if (our_start(&o, 0, &s) != 0 || their_start(&t, 1, &o.in, &ts) != 0) {
        report(name, "the setup failed");
        finish(&o, &t);
        return;
    }
    SSL_set_post_handshake_auth(t.ssl, 1);
    their_step(&t);                             /* its hello, read for the extension before our server takes it */
    int offered = 0;
    const uint8_t *h = o.in.data[0];
    size_t n = o.in.length[0], at = 4 + 34;
    if (n > at) {
        at += 1 + h[at];
        at += 2 + (size_t)((h[at] << 8) | h[at + 1]);
        at += 1 + h[at];
        size_t end = at + 2 + (size_t)((h[at] << 8) | h[at + 1]);
        for (at += 2; at + 4 <= end && end <= n; at += 4 + (size_t)((h[at + 2] << 8) | h[at + 3]))
            offered |= ((h[at] << 8) | h[at + 1]) == 49;
    }
    int done = pump(&o, &t, 0);
    const char *why = agreed(&o, &t, done, 0);
    int level;
    const uint8_t *out;
    if (why == NULL && !offered)
        why = "OpenSSL's QUIC client did not offer post_handshake_auth";
    if (why == NULL && (httpasm_tls13_request_certificate(o.c) != -1 || httpasm_tls13_quic_output(o.c, &level, &out) != 0))
        why = "our server made a post-handshake request over QUIC";
    report(name, why);
    finish(&o, &t);
}

/* A refusal of ours: OpenSSL's client sending what our server must refuse, with the QUIC error expected. */
static void refusal(const char *name, const struct their_settings *ts, uint32_t expected)
{
    static struct ours o;
    static struct theirs t;
    struct our_settings s = { 0 };
    if (our_start(&o, 0, &s) != 0 || their_start(&t, 1, &o.in, ts) != 0) {
        report(name, "the setup failed");
        finish(&o, &t);
        return;
    }
    pump(&o, &t, 0);
    static char why[96];
    if (!o.failed || o.alert != expected) {
        snprintf(why, sizeof why, "ours %s 0x%x, expected 0x%x", o.failed ? "failed" : "did not fail", o.alert, expected);
        report(name, why);
    } else {
        report(name, NULL);
    }
    finish(&o, &t);
}

int main(void)
{
    if (make_credential(&server_key, &server_cert, server_der, &server_der_length, "localhost") != 0
        || make_credential(&client_key, &client_cert, client_der, &client_der_length, "client") != 0
        || load_ours(&our_server_key, server_key) != 0 || load_ours(&our_client_key, client_key) != 0) {
        fprintf(stderr, "quictls: the credentials\n");
        return 2;
    }
    uint8_t ticket_name[16], ticket_secret[32];
    if (httpasm_tls_random(NULL, ticket_name, 16) != 0 || httpasm_tls_random(NULL, ticket_secret, 32) != 0
        || httpasm_tls13_ticket_keys_add(&ticket_keys, ticket_name, ticket_secret) != 0
        /* the filter two tolerances back: past its first generation, so 0-RTT is not refused as fresh from a start */
        || httpasm_tls13_replay_init((httpasm_tls13_replay *)replay_block, sizeof replay_block, 10000,
                                     httpasm_tls_time(NULL) - 20000) != 0) {
        fprintf(stderr, "quictls: the ticket keys or the replay filter\n");
        return 2;
    }
    server_ctx = SSL_CTX_new(TLS_server_method());
    client_ctx = SSL_CTX_new(TLS_client_method());
    if (server_ctx == NULL || client_ctx == NULL || SSL_CTX_use_certificate(server_ctx, server_cert) != 1
        || SSL_CTX_use_PrivateKey(server_ctx, server_key) != 1) {
        fprintf(stderr, "quictls: OpenSSL's contexts\n");
        return 2;
    }
    SSL_CTX_set_min_proto_version(server_ctx, TLS1_3_VERSION);
    SSL_CTX_set_min_proto_version(client_ctx, TLS1_3_VERSION);
    SSL_CTX_set_alpn_select_cb(server_ctx, select_h3, NULL);
    SSL_CTX_set_max_early_data(server_ctx, 0xFFFFFFFFu);
    SSL_CTX_set_session_cache_mode(client_ctx, SSL_SESS_CACHE_CLIENT);

    /* full handshakes, each suite and kind of group, both roles */
    static const struct {
        const char *suite_name;
        uint16_t suite;
        const char *group_name;
        uint16_t group;
    } shapes[] = {
        { "TLS_AES_128_GCM_SHA256", 0x1301, "X25519", 0x001d },
        { "TLS_AES_256_GCM_SHA384", 0x1302, "P-384", 0x0018 },
        { "TLS_CHACHA20_POLY1305_SHA256", 0x1303, "X25519MLKEM768", 0x11ec },
        { "TLS_AES_128_GCM_SHA256", 0x1301, "P-256", 0x0017 },
    };
    for (size_t i = 0; i < sizeof shapes / sizeof shapes[0]; i++) {
        char name[160];
        snprintf(name, sizeof name, "quictls: our client to OpenSSL 3.5.9's server, %s, %s", shapes[i].suite_name, shapes[i].group_name);
        handshake(name, 1, shapes[i].suite_name, shapes[i].suite, shapes[i].group_name, shapes[i].group);
        snprintf(name, sizeof name, "quictls: OpenSSL 3.5.9's client to our server, %s, %s", shapes[i].suite_name, shapes[i].group_name);
        handshake(name, 0, shapes[i].suite_name, shapes[i].suite, shapes[i].group_name, shapes[i].group);
    }
    retry("quictls: our client retried by OpenSSL 3.5.9's server (HelloRetryRequest)", 1);
    retry("quictls: OpenSSL 3.5.9's client retried by our server (HelloRetryRequest)", 0);
    authentication("quictls: our client authenticated to OpenSSL 3.5.9's server", 1);
    authentication("quictls: OpenSSL 3.5.9's client authenticated to our server", 0);
    zero_rtt("quictls: our client resumed with 0-RTT by OpenSSL 3.5.9's server", 1);
    zero_rtt("quictls: OpenSSL 3.5.9's client resumed with 0-RTT by our server", 0);
    post_handshake("quictls: our server makes no post-handshake request to OpenSSL 3.5.9's client that offered it");

    /* refusals: parameters past our room (TRANSPORT_PARAMETER_ERROR), no protocol (0x0178) */
    static uint8_t many[HTTPASM_TLS_QUIC_PARAMS_MAX + 1];
    struct their_settings too_many = { .params = many, .params_length = sizeof many };
    refusal("quictls: our server refuses OpenSSL 3.5.9's client's parameters past its room", &too_many,
            HTTPASM_QUIC_TRANSPORT_PARAMETER_ERROR);
    struct their_settings no_alpn = { .no_alpn = 1 };
    refusal("quictls: our server refuses OpenSSL 3.5.9's client offering no protocol", &no_alpn,
            HTTPASM_QUIC_CRYPTO_ERROR + 120);

    SSL_CTX_free(server_ctx);
    SSL_CTX_free(client_ctx);
    return failures != 0 ? 1 : 0;
}
