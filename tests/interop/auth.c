/*
 * auth.c - httpasm-auth (M5's client, C5): HTTP authentication as a program. Servers written apart from ours judge what the library
 * answers their challenges with, and the library judges what they prove in return (tests/interop/run.sh's peer "auth": Apache's
 * mod_auth_digest and mod_auth_basic, lighttpd's mod_auth, nginx, squid).
 *
 * The requests go over the library's blocking client, HTTP/1.1 in the clear, on one connection for as long as the server keeps it. The first
 * one carries no credentials: the challenge that httpasm_auth_choose picks out of its answer is the one answered. Then come --requests more,
 * each with credentials of its own: Basic's once written, Digest's from one session, so that every request after the first uses the nonce again
 * with the next count. An Authentication-Info in an answer is checked (its proof) and taken (another nonce makes another session). A
 * request refused all the same is tried once more where the new challenge says stale, with a new session.
 *
 * With --connect the server is a proxy, asked for a tunnel each time: CONNECT, whose request-target and Digest uri are the origin's host and port
 * (RFC 9112 3.2.3, RFC 7616 3.4.6), 407 and the Proxy- fields. A tunnel that opened is closed at once, and the next is asked for on a connection of
 * its own.
 *
 * What happened goes to standard output, a line each, KEY=VALUE pairs for a script to check:
 *
 *   challenge status=S scheme=basic|digest|ntlm|negotiate|none strength=0|1|2 offers=none|auth|auth-int|both
 *   request=N status=S count=C qop=none|auth|auth-int proof=proven|none|wrong next=0|1 stale=0|1
 *                                        S the status, C the nonce count it was given (0 for Basic, and without a qop), proof= what the
 *                                        answer proved, next= whether it named another nonce, stale= whether it took a second try
 *   taken=A of=M proven=P                the requests answered 200, of all; those whose answer proved that the server knows the password
 *
 * Options (each a word and its value): --host A.B.C.D (127.0.0.1), --port N (required), --path P (/), --user U, --password W, --schemes
 * basic|digest|any (any), --requests N (3), --post TEXT (a POST with that content; its digest goes along, for auth-int), --connect HOST:PORT (a tunnel
 * there; without --path and --post), --pause-ms N between two requests (0).
 * Exit status: 0 when every request after the challenge was answered 200; 1 otherwise; 2 for a usage error.
 * A test program: the password stands on its command line, and nothing here may carry a real one.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>

#include "httpasm.h"

static httpasm_address address = { .family = AF_INET };
static httpasm_client *client;
static const char *path = "/", *user = "", *password = "", *post, *tunnel;
static char authority[64];

/* The credentials in use: a scheme's bit, Basic's value, Digest's session. */
static uint32_t scheme;
static uint8_t basic[1024];
static size_t basic_length;
static httpasm_digest *session;

static void die(const char *what, long code)
{
    fprintf(stderr, "auth: %s (%ld)\n", what, code);
    exit(1);
}

/* renew: a session's memory, the old one wiped and freed. */
static httpasm_digest *renew(httpasm_digest *next)
{
    if (session != NULL) {
        httpasm_digest_wipe(session);
        free(session);
    }
    return session = next;
}

/* field: an answer's field of a name (one that has no id), or NULL. */
static const httpasm_field *field(const httpasm_client_response *answer, const char *name)
{
    for (uint32_t i = 0; i < answer->head.field_count; i++)
        if (answer->head.fields[i].name_length == strlen(name) && strncasecmp((const char *)answer->head.fields[i].name, name, strlen(name)) == 0)
            return &answer->head.fields[i];
    return NULL;
}

/* content_digest: the digest of a content by the session's hash, in two pieces. */
static const uint8_t *content_digest(const void *content, size_t length, uint8_t digest[32])
{
    httpasm_sha512_ctx h;
    httpasm_digest_content_init(session, &h);
    httpasm_digest_content_update(session, &h, content, length / 2);
    httpasm_digest_content_update(session, &h, (const uint8_t *)content + length / 2, length - length / 2);
    httpasm_digest_content_final(session, &h, digest);
    return digest;
}

/* once: one request, with the credentials in use if there are any (request->count and ->qop then say what Digest gave it). A connection that the
 * server closed between two requests is made anew, once. */
static void once(httpasm_digest_request *digest_request, httpasm_client_response *answer)
{
    static uint8_t value[4096];
    uint8_t digest[32];
    const char *name = tunnel != NULL ? "Proxy-Authorization" : "Authorization", *method = tunnel != NULL ? "CONNECT" : post != NULL ? "POST" : "GET";
    const char *target = tunnel != NULL ? tunnel : path, *host = tunnel != NULL ? tunnel : authority;
    httpasm_field credentials = { .name = (const uint8_t *)name, .name_length = (uint32_t)strlen(name), .value = value, .flags = HTTPASM_FIELD_FLAG_NEVER_INDEXED };
    httpasm_request request = { .method = (const uint8_t *)method, .method_length = (uint32_t)strlen(method), .target = (const uint8_t *)target,
                                .target_length = (uint32_t)strlen(target), .authority = (const uint8_t *)host, .authority_length = (uint32_t)strlen(host),
                                .fields = &credentials };
    if (scheme == HTTPASM_AUTH_BASIC) {
        memcpy(value, basic, basic_length);
        credentials.value_length = (uint32_t)basic_length;
    } else if (scheme == HTTPASM_AUTH_DIGEST) {
        *digest_request = (httpasm_digest_request){ .method = request.method, .method_length = request.method_length, .target = request.target,
                                                    .target_length = request.target_length };
        if (post != NULL || httpasm_digest_qop(session) == HTTPASM_DIGEST_AUTH_INT)
            digest_request->content = content_digest(post != NULL ? post : "", post != NULL ? strlen(post) : 0, digest);
        int64_t n = httpasm_digest_write(session, digest_request, value, sizeof value);
        if (n <= 0)
            die("no credentials for the request", (long)n);
        credentials.value_length = (uint32_t)n;
    }
    request.field_count = credentials.value_length != 0;
    for (int again = 0;; again++) {
        int error = 0;
        if (client == NULL && (client = httpasm_client_connect(&address, 10000, &error)) == NULL)
            die("no connection", error);
        error = httpasm_client_send(client, &request, (const uint8_t *)post, post != NULL ? strlen(post) : 0, answer);
        if (error == 0)
            return;
        httpasm_client_close(client);
        client = NULL;
        if (again || (error != -ENOTCONN && error != -ECONNRESET))
            die("no answer", error);
    }
}

/* choose: the strongest challenge of an answer, the server's or the proxy's. */
static uint32_t choose(const httpasm_client_response *answer, uint32_t schemes, httpasm_challenge *challenge)
{
    return httpasm_auth_choose(answer->head.fields, answer->head.field_count, tunnel != NULL ? HTTPASM_FIELD_PROXY_AUTHENTICATE : HTTPASM_FIELD_WWW_AUTHENTICATE,
                               schemes, challenge);
}

/* answer_to: the credentials for the strongest challenge of an answer; the scheme's bit, or 0. Prints the challenge's line. */
static uint32_t answer_to(const httpasm_client_response *answer, uint32_t schemes, int print)
{
    static const char *const offers[] = { "none", "auth", "auth-int", "both" };
    httpasm_challenge challenge;
    uint32_t chosen = choose(answer, schemes, &challenge);
    uint8_t random[24];
    if (chosen == HTTPASM_AUTH_DIGEST) {
        size_t size = httpasm_digest_size(&challenge, strlen(user));
        httpasm_digest *next = aligned_alloc(16, (size + 15) & ~(size_t)15);
        if (next == NULL || httpasm_random(random, sizeof random) != 0)
            die("no memory, or no random octets", 0);
        int error = httpasm_digest_init(next, size, &challenge, (const uint8_t *)user, strlen(user), (const uint8_t *)password, strlen(password), random, sizeof random);
        if (error != 0)
            die("no session", error);
        renew(next);
    } else if (chosen == HTTPASM_AUTH_BASIC) {
        int64_t n = httpasm_basic_write(basic, sizeof basic, (const uint8_t *)user, strlen(user), (const uint8_t *)password, strlen(password));
        if (n <= 0)
            die("no credentials", (long)n);
        basic_length = (size_t)n;
    }
    if (print)
        printf("challenge status=%u scheme=%s strength=%d offers=%s\n", answer->head.status,
               chosen == HTTPASM_AUTH_BASIC ? "basic" : chosen == HTTPASM_AUTH_DIGEST ? "digest" : "none", chosen == HTTPASM_AUTH_DIGEST ? httpasm_digest_strength(&challenge) : 0,
               chosen == HTTPASM_AUTH_DIGEST ? offers[httpasm_digest_qop(session)] : "none");
    return scheme = chosen;
}

int main(int argc, char **argv)
{
    uint32_t schemes = HTTPASM_AUTH_BASIC | HTTPASM_AUTH_DIGEST, requests = 3, pause_ms = 0, taken = 0, proven = 0;
    if (inet_pton(AF_INET, "127.0.0.1", address.address) != 1)
        return 2;
    for (int i = 1; i < argc; i += 2) {
        const char *name = argv[i], *value = i + 1 < argc ? argv[i + 1] : NULL;
        if (value == NULL)
            goto usage;
        if (strcmp(name, "--host") == 0) {
            if (inet_pton(AF_INET, value, address.address) != 1)
                goto usage;
        } else if (strcmp(name, "--port") == 0)
            address.port = (uint16_t)atoi(value);
        else if (strcmp(name, "--path") == 0)
            path = value;
        else if (strcmp(name, "--user") == 0)
            user = value;
        else if (strcmp(name, "--password") == 0)
            password = value;
        else if (strcmp(name, "--requests") == 0)
            requests = (uint32_t)atoi(value);
        else if (strcmp(name, "--post") == 0)
            post = value;
        else if (strcmp(name, "--connect") == 0)
            tunnel = value;
        else if (strcmp(name, "--pause-ms") == 0)
            pause_ms = (uint32_t)atoi(value);
        else if (strcmp(name, "--schemes") == 0 && (strcmp(value, "any") == 0 || strcmp(value, "basic") == 0 || strcmp(value, "digest") == 0))
            schemes = value[0] == 'a' ? schemes : value[0] == 'b' ? HTTPASM_AUTH_BASIC : HTTPASM_AUTH_DIGEST;
        else
            goto usage;
    }
    if (address.port == 0 || (tunnel != NULL && post != NULL))
        goto usage;
    snprintf(authority, sizeof authority, "localhost:%u", address.port);

    httpasm_client_response answer;
    httpasm_digest_request request = { 0 };
    once(&request, &answer);
    if (answer_to(&answer, schemes, 1) == 0)
        return 1;
    for (uint32_t i = 1; i <= requests; i++) {
        static const char *const qops[] = { "none", "auth", "auth-int" };
        int stale = 0, next = 0, proof = 0;
        if (pause_ms != 0)
            nanosleep(&(struct timespec){ .tv_sec = pause_ms / 1000, .tv_nsec = pause_ms % 1000 * 1000000L }, NULL);
        once(&request, &answer);
        if (answer.head.status == (tunnel != NULL ? 407 : 401) && scheme == HTTPASM_AUTH_DIGEST) {
            httpasm_challenge challenge;
            stale = choose(&answer, HTTPASM_AUTH_DIGEST, &challenge) != 0 && httpasm_digest_stale(&challenge);
            if (stale) {
                answer_to(&answer, HTTPASM_AUTH_DIGEST, 0);
                once(&request, &answer);
            }
        }
        const httpasm_field *info = field(&answer, tunnel != NULL ? "Proxy-Authentication-Info" : "Authentication-Info");
        if (info != NULL && scheme == HTTPASM_AUTH_DIGEST) {
            uint8_t digest[32];
            request.content = content_digest(answer.body, answer.body_length, digest);
            proof = httpasm_digest_verify(session, &request, info->value, info->value_length);
            size_t size = httpasm_digest_next_size(session, info->value_length);
            httpasm_digest *later = aligned_alloc(16, (size + 15) & ~(size_t)15);
            if (later == NULL)
                die("no memory", 0);
            next = httpasm_digest_next(session, info->value, info->value_length, later, size);
            if (next == 1)
                renew(later);
            else
                free(later);
        }
        printf("request=%u status=%u count=%u qop=%s proof=%s next=%d stale=%d\n", i, answer.head.status, scheme == HTTPASM_AUTH_DIGEST ? request.count : 0,
               scheme == HTTPASM_AUTH_DIGEST ? qops[request.qop] : "none", proof == 1 ? "proven" : proof == 0 ? "none" : "wrong", next, stale);
        taken += answer.head.status == 200;
        proven += proof == 1;
    }
    printf("taken=%u of=%u proven=%u\n", taken, requests, proven);
    renew(NULL);
    if (client != NULL)
        httpasm_client_close(client);
    return taken == requests ? 0 : 1;

usage:
    fprintf(stderr, "usage: auth --port N [--host A.B.C.D] [--path P] [--user U] [--password W] [--schemes basic|digest|any] [--requests N] [--post TEXT | --connect HOST:PORT] "
                    "[--pause-ms N]\n");
    return 2;
}
