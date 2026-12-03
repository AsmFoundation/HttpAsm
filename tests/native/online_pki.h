/*
 * online_pki.h - the online verification's PKI for the native checks (M3 step 7d): online.h's templates made real for a
 * responder at a port - the port's five digits written into every "127.0.0.1:00000" the certificates' authorityInfoAccess
 * and cRLDistributionPoints hold (so no length moves), each TBS signed with the fuzzers' fixed Ed25519 key (the seed 01
 * 02 ... 20) and wrapped: three Certificates, two CertificateLists, two OCSPResponses (successful, basic). And
 * on_serve_start: a responder on a thread of its own, answering each request's target from them (no allocation, so it
 * can live beside tests/native/faults.c's counting allocator). Header-only, every function static: included by faults.c,
 * registers.c and stack.c.
 *
 * The routes (on_pki_route): /root.cer, /ca.cer (the certificates), /root.crl, /ca.crl, and /ocsp/ca, /ocsp/leaf (any
 * target under them: an OCSP GET's base64 follows the responder's path) - what the CA's and the leaf's extensions name.
 */
#ifndef HTTPASM_TESTS_ONLINE_PKI_H
#define HTTPASM_TESTS_ONLINE_PKI_H

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "httpasm.h"
#include "online.h"

/* ON_FUNCTION: each helper's linkage - static (every includer has its own copy), and unused allowed: faults.c serves
 * the PKI from its own server and never starts on_serve's, stack.c and registers.c do (-Werror=unused-function). */
#define ON_FUNCTION static __attribute__((unused))

/* Each object's room: a certificate (the templates are 200 to 360 octets), a CRL, a response. */
enum { ON_CERT_MAX = 1024, ON_CRL_MAX = 512, ON_OCSP_MAX = 1024 };

/* The PKI for one port: every object signed and wrapped. */
typedef struct {
    uint16_t port;                                   /* the responder's, written into the certificates */
    uint8_t root[ON_CERT_MAX], ca[ON_CERT_MAX], leaf[ON_CERT_MAX];
    size_t root_length, ca_length, leaf_length;
    uint8_t root_crl[ON_CRL_MAX], ca_crl[ON_CRL_MAX];
    size_t root_crl_length, ca_crl_length;
    uint8_t ca_ocsp[ON_OCSP_MAX], leaf_ocsp[ON_OCSP_MAX];   /* the root's response about the CA, the CA's about the leaf */
    size_t ca_ocsp_length, leaf_ocsp_length;
} on_pki;

/* The Ed25519 AlgorithmIdentifier, and id-pkix-ocsp-basic's OBJECT IDENTIFIER (RFC 6960 4.2.1). */
static const uint8_t on_ed25519[] = { 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70 };
static const uint8_t on_basic_oid[] = { 0x06, 0x09, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01 };

/* on_header: an element's identifier and DER length (n octets of contents) at out. Returns its octets (2 to 4: every
 * object here is below 64 KiB). */
ON_FUNCTION size_t on_header(uint8_t *out, uint8_t tag, size_t n)
{
    size_t h = 0;
    out[h++] = tag;
    if (n < 0x80) {
        out[h++] = (uint8_t)n;
    } else if (n < 0x100) {
        out[h++] = 0x81;
        out[h++] = (uint8_t)n;
    } else {
        out[h++] = 0x82;
        out[h++] = (uint8_t)(n >> 8);
        out[h++] = (uint8_t)n;
    }
    return h;
}

/* on_header_size: on_header's octets for n octets of contents. */
ON_FUNCTION size_t on_header_size(size_t n)
{
    return n < 0x80 ? 2 : n < 0x100 ? 3 : 4;
}

/* on_patch: every "127.0.0.1:00000" in tbs[0..n) given the port's five digits (leading zeros: an http URI's port may
 * carry them - httpasm_url_read reads "00080" as 80 - so no length moves). */
ON_FUNCTION void on_patch(uint8_t *tbs, size_t n, uint16_t port)
{
    static const char placeholder[] = "127.0.0.1:00000";
    const size_t length = sizeof placeholder - 1;
    char digits[5];
    unsigned value = port;
    for (int i = 4; i >= 0; i--) {
        digits[i] = (char)('0' + value % 10);
        value /= 10;
    }
    for (size_t i = 0; i + length <= n; i++)
        if (memcmp(tbs + i, placeholder, length) == 0)
            memcpy(tbs + i + length - 5, digits, 5);
}

/* on_wrap: tbs[0..n) as a Certificate (or a CertificateList: the same shape) signed by key into out: SEQUENCE { tbs,
 * Ed25519, BIT STRING { 0 unused bits, the signature } }. Returns its octets. */
ON_FUNCTION size_t on_wrap(uint8_t *out, const uint8_t *tbs, size_t n, const httpasm_ed25519_private_key *key)
{
    size_t body = n + sizeof on_ed25519 + 3 + 64;
    size_t h = on_header(out, 0x30, body);
    memcpy(out + h, tbs, n);
    h += n;
    memcpy(out + h, on_ed25519, sizeof on_ed25519);
    h += sizeof on_ed25519;
    out[h++] = 0x03;
    out[h++] = 65;
    out[h++] = 0x00;
    httpasm_ed25519_sign(out + h, key, tbs, n);
    return h + 64;
}

/* on_respond: the ResponseData tbs[0..n) signed by key and wrapped into a successful OCSPResponse at out:
 * OCSPResponse { ENUMERATED 0, [0] EXPLICIT ResponseBytes { id-pkix-ocsp-basic, OCTET STRING { BasicOCSPResponse {
 * tbs, Ed25519, BIT STRING } } } } - no certs (the issuer itself signs). Returns its octets. */
ON_FUNCTION size_t on_respond(uint8_t *out, const uint8_t *tbs, size_t n, const httpasm_ed25519_private_key *key)
{
    size_t basic_body = n + sizeof on_ed25519 + 3 + 64;
    size_t basic = on_header_size(basic_body) + basic_body;
    size_t octets = on_header_size(basic) + basic;
    size_t bytes_body = sizeof on_basic_oid + octets;
    size_t bytes = on_header_size(bytes_body) + bytes_body;
    size_t explicit_ = on_header_size(bytes) + bytes;
    size_t h = on_header(out, 0x30, 3 + explicit_);
    out[h++] = 0x0A;
    out[h++] = 0x01;
    out[h++] = 0x00;
    h += on_header(out + h, 0xA0, bytes);
    h += on_header(out + h, 0x30, bytes_body);
    memcpy(out + h, on_basic_oid, sizeof on_basic_oid);
    h += sizeof on_basic_oid;
    h += on_header(out + h, 0x04, basic);
    h += on_header(out + h, 0x30, basic_body);
    memcpy(out + h, tbs, n);
    h += n;
    memcpy(out + h, on_ed25519, sizeof on_ed25519);
    h += sizeof on_ed25519;
    out[h++] = 0x03;
    out[h++] = 65;
    out[h++] = 0x00;
    httpasm_ed25519_sign(out + h, key, tbs, n);
    return h + 64;
}

/* on_pki_make: the PKI for a responder at port, into p (everything in it; nothing allocated). */
ON_FUNCTION void on_pki_make(on_pki *p, uint16_t port)
{
    uint8_t seed[32];
    for (int i = 0; i < 32; i++)
        seed[i] = (uint8_t)(i + 1);
    httpasm_ed25519_private_key key;
    httpasm_ed25519_private_key_init(&key, seed);
    uint8_t tbs[ON_CERT_MAX];
    p->port = port;
    p->root_length = on_wrap(p->root, on_root_tbs, sizeof on_root_tbs, &key);
    memcpy(tbs, on_ca_tbs, sizeof on_ca_tbs);
    on_patch(tbs, sizeof on_ca_tbs, port);
    p->ca_length = on_wrap(p->ca, tbs, sizeof on_ca_tbs, &key);
    memcpy(tbs, on_leaf_tbs, sizeof on_leaf_tbs);
    on_patch(tbs, sizeof on_leaf_tbs, port);
    p->leaf_length = on_wrap(p->leaf, tbs, sizeof on_leaf_tbs, &key);
    p->root_crl_length = on_wrap(p->root_crl, on_root_crl_tbs, sizeof on_root_crl_tbs, &key);
    p->ca_crl_length = on_wrap(p->ca_crl, on_ca_crl_tbs, sizeof on_ca_crl_tbs, &key);
    p->ca_ocsp_length = on_respond(p->ca_ocsp, on_ca_ocsp_tbs, sizeof on_ca_ocsp_tbs, &key);
    p->leaf_ocsp_length = on_respond(p->leaf_ocsp, on_leaf_ocsp_tbs, sizeof on_leaf_ocsp_tbs, &key);
}

/* on_starts: whether target[0..n) starts with prefix (a route's whole path, or the path and a "/" after it). */
ON_FUNCTION int on_starts(const uint8_t *target, size_t n, const char *prefix)
{
    size_t length = strlen(prefix);
    return n >= length && memcmp(target, prefix, length) == 0 && (n == length || target[length] == '/');
}

/* on_pki_route: the body p serves for a request-target (on_pki's routes), or NULL (a 404); *length its octets. */
ON_FUNCTION const uint8_t *on_pki_route(const on_pki *p, const uint8_t *target, size_t n, size_t *length)
{
    struct { const char *path; const uint8_t *body; size_t length; } routes[] = {
        { "/root.cer", p->root, p->root_length },        { "/ca.cer", p->ca, p->ca_length },
        { "/root.crl", p->root_crl, p->root_crl_length }, { "/ca.crl", p->ca_crl, p->ca_crl_length },
        { "/ocsp/ca", p->ca_ocsp, p->ca_ocsp_length },     { "/ocsp/leaf", p->leaf_ocsp, p->leaf_ocsp_length },
    };
    for (size_t i = 0; i < sizeof routes / sizeof routes[0]; i++)
        if (on_starts(target, n, routes[i].path)) {
            *length = routes[i].length;
            return routes[i].body;
        }
    return NULL;
}

/* A responder on its own thread: its listening socket and the PKI it serves. */
typedef struct {
    int listener;
    const on_pki *pki;
    uint16_t port;
} on_server;

/* on_send_all: n octets to fd (MSG_NOSIGNAL: a peer gone is the loop's own end). Returns 0, or -1. */
ON_FUNCTION int on_send_all(int fd, const void *data, size_t n)
{
    const uint8_t *at = (const uint8_t *)data;
    while (n > 0) {
        ssize_t w = send(fd, at, n, MSG_NOSIGNAL);
        if (w <= 0)
            return -1;
        at += w;
        n -= (size_t)w;
    }
    return 0;
}

/* on_serve_loop: each connection's request head read to its end, its target's body answered (200, Content-Length,
 * Connection: close) or a 404, the connection closed. The fetches send GETs (an OCSP request's URL here is far below RFC
 * 9919 6's 255 octets), so no request carries a body to read past its head. */
ON_FUNCTION void *on_serve_loop(void *argument)
{
    on_server *s = (on_server *)argument;
    for (;;) {
        int fd = accept(s->listener, NULL, NULL);
        if (fd < 0) {
            if (s->listener < 0)
                break;
            continue;
        }
        char request[4096];
        size_t got = 0;
        int whole = 0;
        while (got < sizeof request && !whole) {
            ssize_t r = recv(fd, request + got, sizeof request - got, 0);
            if (r <= 0)
                break;
            got += (size_t)r;
            for (size_t i = 0; i + 4 <= got && !whole; i++)        /* the head's end (no memmem: no _GNU_SOURCE needed) */
                whole = memcmp(request + i, "\r\n\r\n", 4) == 0;
        }
        const char *space = memchr(request, ' ', got);
        const char *end = space != NULL ? memchr(space + 1, ' ', got - (size_t)(space + 1 - request)) : NULL;
        size_t length = 0;
        const uint8_t *body = end != NULL ? on_pki_route(s->pki, (const uint8_t *)space + 1, (size_t)(end - space - 1), &length) : NULL;
        char head[128];
        int h = body != NULL ? snprintf(head, sizeof head, "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n", length)
                             : snprintf(head, sizeof head, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        if (on_send_all(fd, head, (size_t)h) == 0 && body != NULL)
            on_send_all(fd, body, length);
        close(fd);
    }
    return NULL;
}

/* on_serve_start: a responder on 127.0.0.1 at a free port, its PKI made for that port into p, served from a detached
 * thread for the process's life. Returns 0, or -1 when the socket or the thread could not be made. */
ON_FUNCTION int on_serve_start(on_server *s, on_pki *p)
{
    s->listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in at = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t size = sizeof at;
    if (s->listener < 0 || bind(s->listener, (struct sockaddr *)&at, sizeof at) != 0 || listen(s->listener, 64) != 0
        || getsockname(s->listener, (struct sockaddr *)&at, &size) != 0)
        return -1;
    s->port = ntohs(at.sin_port);
    on_pki_make(p, s->port);
    s->pki = p;
    pthread_t thread;
    if (pthread_create(&thread, NULL, on_serve_loop, s) != 0)
        return -1;
    pthread_detach(thread);
    return 0;
}

#endif
