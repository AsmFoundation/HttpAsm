/*
 * cost.c - requests of one kind through the asynchronous upstream client, for cost.sh, which says what one costs.
 *
 * cost PORT TOTAL INFLIGHT MODE [close] [auth] [pin] [workers=N] [forward | connect=PROXY | connects=PROXY | socks5=PROXY]: TOTAL GETs of /bytes/128
 * (tests/interop/serve.c's) to 127.0.0.1:PORT with httpasm_upstream_post, INFLIGHT at once. Each done() posts the next, so with one worker that one carries
 * them all and no other thread wakes it, and with more of them every worker posts to every other.
 *   MODE   h1 (HTTP/1.1 in the clear), h1s (over TLS), h2c (HTTP/2 by prior knowledge), h2s (over TLS), h3
 *   close  each asks for the connection to be closed: over HTTP/1.1 every one is a dial
 *   auth   each brings an Authorization field, "Bearer " and 128 letters
 *   pin    each has HTTPASM_REQUEST_PIN
 *   workers=N  the client's workers: 1 by default
 *   forward         (C5) the server at PORT is an HTTP proxy that reads each request and answers for its origin, as serve.c does for any: h1 alone
 *   connect=PROXY   (C5) through a tunnel to the server, which the HTTP proxy at that port opens (relay.c); connects=PROXY: over TLS to the proxy itself
 *   socks5=PROXY    (C5) the same by a SOCKS 5 server that asks for a user name and a password
 * It prints the wall and the process's CPU time, microseconds a request, and how many connections are open at the end. The server's certificate is not
 * judged: a fixed one is no part of the question.
 * Exit status: 0 when every answer was a 200 with 128 octets; 1 when one was not, or nothing began; 2 for a wrong call; 3 where this library cannot send
 * such a request (it is built against older ones too).
 */
#include <arpa/inet.h>
#include <dirent.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "httpasm.h"

static httpasm_server *server;
static httpasm_upstream *upstream;
static httpasm_request request;

/* Requests one after the other: INFLIGHT chains go on beside each other. Each is one thread's at a time - whoever runs its done() - and has a cache line of
 * its own: a counter that every worker writes would cost more than what is to be measured. */
struct chain {
    _Alignas(64) long left;                         /* its requests, the one on its way among them */
    long failures;
    int first_error, first_status;                  /* of the first that failed */
};
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t over = PTHREAD_COND_INITIALIZER;
static long running;                                /* chains; under lock */

/* done(): counts the answer, posts its chain's next request, and says so when that was the last one.
 *   context   its chain
 *   response  the answer, or NULL with an error (a negative errno, or -HTTPASM_ERROR_*) */
static void done(void *context, httpasm_exchange *exchange, const httpasm_client_response *response, int error)
{
    struct chain *chain = context;
    (void)exchange;
    if (error != 0 || response->head.status != 200 || response->body_length != 128) {
        if (chain->failures++ == 0) {
            chain->first_error = error;
            chain->first_status = error == 0 ? response->head.status : 0;
        }
    }
    if (--chain->left > 0) {
        if (httpasm_upstream_post(server, upstream, &request, NULL, 0, done, chain) != 0)
            abort();                                /* (its done() never comes, and nobody would end the wait) */
        return;
    }
    pthread_mutex_lock(&lock);
    if (--running == 0)
        pthread_cond_signal(&over);
    pthread_mutex_unlock(&lock);
}

/* The sockets this process has: the client's connections, for it has no others. */
static int sockets(void)
{
    int count = 0;
    DIR *folder = opendir("/proc/self/fd");
    for (struct dirent *e; folder != NULL && (e = readdir(folder)) != NULL;) {
        char name[300], target[64];
        snprintf(name, sizeof name, "/proc/self/fd/%s", e->d_name);
        ssize_t length = readlink(name, target, sizeof target - 1);
        count += length > 7 && memcmp(target, "socket:", 7) == 0;
    }
    if (folder != NULL)
        closedir(folder);
    return count;
}

/* A clock's reading in seconds. */
static double now(clockid_t clock)
{
    struct timespec t;
    clock_gettime(clock, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

int main(int argc, char **argv)
{
    if (argc < 5)
        return 2;
    long total = atol(argv[2]), inflight = atol(argv[3]);
    const char *mode = argv[4];
    int close = 0, auth = 0, pin = 0, workers = 1;
    const char *way = NULL;                         /* the way through a proxy, with its port behind a "=" */
    for (int i = 5; i < argc; i++) {
        close |= strcmp(argv[i], "close") == 0;
        auth |= strcmp(argv[i], "auth") == 0;
        pin |= strcmp(argv[i], "pin") == 0;
        if (strncmp(argv[i], "workers=", 8) == 0)
            workers = atoi(argv[i] + 8);
        else if (strcmp(argv[i], "forward") == 0 || strchr(argv[i], '=') != NULL)
            way = argv[i];
    }
#ifndef HTTPASM_REQUEST_PIN
    if (pin)
        return 3;
#endif
#ifndef HTTPASM_ERROR_PROXY
    if (way != NULL)
        return 3;
#endif
    if (total < 1 || inflight < 1 || inflight > total || workers < 1 || (mode[0] != 'h'))
        return 2;
    int three = strcmp(mode, "h3") == 0, tls = strlen(mode) == 3 && mode[2] == 's', two = mode[1] == '2';

    /* One member, the server. Its certificate is taken as it comes: no trust store, no callback that would ask. */
    static httpasm_tls13_client_config config;
    static httpasm_tls13_client_options options;
    static httpasm_quic_config quic;
    httpasm_upstream_member member;
    memset(&member, 0, sizeof member);
    member.address.family = AF_INET;
    member.address.port = (uint16_t)atoi(argv[1]);
    uint32_t loopback = htonl(INADDR_LOOPBACK);
    memcpy(member.address.address, &loopback, 4);
    member.flags = (httpasm_upstream_member_flags)((tls ? HTTPASM_UPSTREAM_MEMBER_TLS : 0) | (two ? HTTPASM_UPSTREAM_MEMBER_H2C : 0) | (three ? HTTPASM_UPSTREAM_MEMBER_H3 : 0));
    httpasm_upstream_options uo;
    memset(&uo, 0, sizeof uo);
    uo.members = &member;
    uo.member_count = 1;
    if (tls || three) {
        static uint8_t certificate[64];             /* (no certificate of the client's: the room its message needs) */
        config.random = httpasm_tls_random;
        config.time = httpasm_tls_time;
        config.flags = three ? HTTPASM_TLS_QUIC : 0;
        config.alpn = (const uint8_t *)(three ? "\x02h3" : two ? "\x02h2" : "\x08http/1.1");
        config.alpn_length = two || three ? 3 : 9;
        if (httpasm_tls13_client_config_init(&config, NULL, NULL, 0, certificate, sizeof certificate) != 0
            || (three && httpasm_quic_config_h3_client(&quic, &config) != 0))
            return 1;
        options.server_name = "localhost";
        options.server_name_length = 9;
        uo.tls = tls ? &config : NULL;
        uo.quic = three ? &quic : NULL;
        uo.tls_options = &options;
    }
#ifdef HTTPASM_ERROR_PROXY
    static httpasm_upstream_proxy proxy;
    if (way != NULL) {
        const char *port = strchr(way, '=');
        if (port == NULL) {
            proxy.kind = HTTPASM_UPSTREAM_PROXY_FORWARD;
        } else {
            /* What is dialled is the proxy; where the tunnel leads, the server, stands in the options. */
            proxy.kind = way[0] == 's' ? HTTPASM_UPSTREAM_PROXY_SOCKS5 : HTTPASM_UPSTREAM_PROXY_CONNECT;
            proxy.host = (const uint8_t *)"localhost";
            proxy.host_length = 9;
            proxy.port = member.address.port;
            member.address.port = (uint16_t)atoi(port + 1);
        }
        if (proxy.kind == HTTPASM_UPSTREAM_PROXY_SOCKS5) {
            proxy.user = (const uint8_t *)"user";
            proxy.user_length = 4;
            proxy.password = (const uint8_t *)"password";
            proxy.password_length = 8;
        }
        if (strncmp(way, "connects=", 9) == 0) {
            static httpasm_tls13_client_config proxys;
            static uint8_t none[64];
            proxys.random = httpasm_tls_random;
            proxys.time = httpasm_tls_time;
            proxys.alpn = (const uint8_t *)"\x08http/1.1";
            proxys.alpn_length = 9;
            if (httpasm_tls13_client_config_init(&proxys, NULL, NULL, 0, none, sizeof none) != 0)
                return 1;
            proxy.tls = &proxys;
        }
        uo.proxy = &proxy;
    }
#endif
    int error = 0;
    upstream = httpasm_upstream_create(&uo, &error);
    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.flags = HTTPASM_SERVER_NO_LISTEN;
    o.workers = (uint32_t)workers;
    server = upstream != NULL ? httpasm_server_create(&o, &error) : NULL;
    if (server == NULL || httpasm_server_start(server) != 0) {
        fprintf(stderr, "cost: no client (%d)\n", error);
        return 1;
    }

    static uint8_t bearer[7 + 128];
    memcpy(bearer, "Bearer ", 7);
    memset(bearer + 7, 'x', 128);
    static httpasm_field field;
    field.name = (const uint8_t *)"Authorization";
    field.name_length = 13;
    field.value = bearer;
    field.value_length = sizeof bearer;
    memset(&request, 0, sizeof request);
    request.method = (const uint8_t *)"GET";
    request.method_length = 3;
    request.target = (const uint8_t *)"/bytes/128";
    request.target_length = 10;
    request.authority = (const uint8_t *)"localhost";
    request.authority_length = 9;
    request.fields = &field;
    request.field_count = (uint32_t)auth;
#ifdef HTTPASM_REQUEST_PIN
    if (pin)
        request.flags |= HTTPASM_REQUEST_PIN;
#endif
    if (close)
        request.flags |= HTTPASM_REQUEST_CLOSE;

    struct chain *chains = aligned_alloc(64, (size_t)inflight * sizeof *chains);
    if (chains == NULL)
        return 1;
    memset(chains, 0, (size_t)inflight * sizeof *chains);
    running = inflight;                             /* (before the first post: a chain may be over before the last one begins) */
    double wall = now(CLOCK_MONOTONIC), cpu = now(CLOCK_PROCESS_CPUTIME_ID);
    for (long i = 0; i < inflight; i++) {
        chains[i].left = total / inflight + (i < total % inflight);
        if (httpasm_upstream_post(server, upstream, &request, NULL, 0, done, &chains[i]) != 0)
            return 1;
    }
    pthread_mutex_lock(&lock);
    while (running != 0)
        pthread_cond_wait(&over, &lock);
    pthread_mutex_unlock(&lock);
    wall = now(CLOCK_MONOTONIC) - wall;
    cpu = now(CLOCK_PROCESS_CPUTIME_ID) - cpu;
    int open = sockets();
    httpasm_server_stop(server);
    httpasm_server_destroy(server);
    httpasm_upstream_destroy(upstream);
    printf("%.3f %.3f %d\n", wall / (double)total * 1e6, cpu / (double)total * 1e6, open);
    long failures = 0;
    for (long i = 0; i < inflight; i++) {
        if (chains[i].failures != 0 && failures == 0)
            fprintf(stderr, "cost: the first failure of a chain: error %d, status %d\n", chains[i].first_error, chains[i].first_status);
        failures += chains[i].failures;
    }
    if (failures != 0)
        fprintf(stderr, "cost: %ld of %ld failed\n", failures, total);
    return failures == 0 ? 0 : 1;
}
