/*
 * ringserve.c - a server whose answers all come from another thread, as the ASP.NET Core server's do in its default model, without .NET: ring delivery, and for each worker one thread, its taker, that takes the
 * requests out of the worker's ring and answers them (httpasm_ring_take, httpasm_exchange_respond). It answers GET /bytes/N with N octets, as httpasm-serve does, so that cycles.py measures both; whoever wants to
 * know what the way from thread to thread costs compares the two.
 *
 * Usage: ringserve [--port N] [--workers N] [--taker CPU] [--lend 1]
 *   --port N       where it listens, on 127.0.0.1 (default 8080)
 *   --workers N    how many workers, and as many takers (default 1)
 *   --taker CPU    the processor that the takers run on (default: wherever the process may)
 *   --lend 1       the answers' octets lent, not copied (2026-12-30: httpasm_exchange_respond_borrowed; exit status 1 with a library that has no such function). As httpasm-serve's --lend on: a program of
 *                  its own for cycles.py, by a script that adds the option
 * It prints "taker TID" as each starts, for whoever counts a thread by itself, and runs until SIGINT or SIGTERM.
 * Exit status: 0; 1 when the server cannot be made or started, with the library's own number for it.
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "httpasm.h"

/* Here as well as in the header, and weak: server.sh builds this program against the libraries of older commits, too, whose header and library do not have it. NULL there (main refuses --lend then). */
__attribute__((weak)) int httpasm_exchange_respond_borrowed(httpasm_exchange *exchange, uint16_t status, const httpasm_field *fields, uint32_t count, const uint8_t *body, size_t length,
                                                            void (*done)(void *context), void *context);

enum { BATCH = 64, CONTENT = 1 << 20 };                     /* requests taken at once, and the largest answer */

static httpasm_server *server;                              /* the one server; every taker takes from it */
static uint8_t content[CONTENT];                            /* what is answered: x's, never written after main has filled it */
static int taker_cpu = -1;                                  /* --taker, or -1 */
static int lends;                                           /* --lend */

/*
 * take: a taker's life: every request of its worker's ring is answered, until the server has stopped and the ring is empty. It never sleeps with requests in its hands, so an answer waits for the others of its
 * batch at the most.
 *   argument: the worker's number, as a pointer.
 *   returns NULL.
 */
static void *take(void *argument)
{
    uint32_t worker = (uint32_t)(uintptr_t)argument;
    httpasm_ring_entry taken[BATCH];
    httpasm_field type = { .name = (const uint8_t *)"content-type", .value = (const uint8_t *)"text/plain", .name_length = 12, .value_length = 10 };
    if (taker_cpu >= 0) {
        cpu_set_t set;
        CPU_ZERO(&set);
        CPU_SET(taker_cpu, &set);
        sched_setaffinity(0, sizeof set, &set);
    }
    printf("taker %ld\n", syscall(SYS_gettid));
    fflush(stdout);
    for (;;) {
        int n = httpasm_ring_take(server, worker, taken, BATCH, -1);
        if (n < 0)
            return NULL;
        for (int i = 0; i < n; i++) {
            const httpasm_request *request = httpasm_exchange_request(taken[i].exchange);      /* (nobody asked for events) */
            size_t length = 0;
            if (request->target_length <= 7 || memcmp(request->target, "/bytes/", 7) != 0)
                length = 13;                                /* anything else: as long as "Hello, World!" */
            else
                for (uint32_t k = 7; k < request->target_length; k++)
                    length = length * 10 + (size_t)(request->target[k] - '0');
            if (length > CONTENT)
                length = CONTENT;
            if (lends)
                httpasm_exchange_respond_borrowed(taken[i].exchange, 200, &type, 1, content, length, NULL, NULL);    /* (nobody to tell: the content is there for good) */
            else
                httpasm_exchange_respond(taken[i].exchange, 200, &type, 1, content, length);
        }
    }
}

/*
 * main: the options, the server and its takers, then the wait for a signal and an orderly end: the server stops first, which is what lets the takers return, and is destroyed last, for they use it.
 *   returns 0, or 1 when there is no server, or the library cannot do what --lend asks for.
 */
int main(int count, char **arguments)
{
    httpasm_server_options options = { .workers = 1, .ring_slots = 4096, .port = 8080, .address4 = 0x0100007F, .flags = HTTPASM_SERVER_IPV4 };
    for (int i = 1; i + 1 < count; i += 2) {
        int value = atoi(arguments[i + 1]);
        if (strcmp(arguments[i], "--port") == 0)
            options.port = (uint16_t)value;
        else if (strcmp(arguments[i], "--workers") == 0)
            options.workers = (uint32_t)value;
        else if (strcmp(arguments[i], "--taker") == 0)
            taker_cpu = value;
        else if (strcmp(arguments[i], "--lend") == 0)
            lends = value;
    }
    if (lends && httpasm_exchange_respond_borrowed == NULL) {
        fprintf(stderr, "ringserve: this library copies every answer\n");
        return 1;
    }
    memset(content, 'x', sizeof content);
    sigset_t ends;
    sigemptyset(&ends);
    sigaddset(&ends, SIGINT);
    sigaddset(&ends, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &ends, NULL);                /* (before any thread is made: they inherit it, and only sigwait below hears the signal) */
    int error = 0;
    server = httpasm_server_create(&options, &error);
    if (server == NULL || (error = httpasm_server_start(server)) != 0) {
        fprintf(stderr, "ringserve: no server (%d)\n", error);
        return 1;
    }
    pthread_t *takers = calloc(options.workers, sizeof *takers);
    for (uint32_t w = 0; w < options.workers; w++)
        pthread_create(&takers[w], NULL, take, (void *)(uintptr_t)w);
    int came;
    sigwait(&ends, &came);
    httpasm_server_stop(server);
    for (uint32_t w = 0; w < options.workers; w++)
        pthread_join(takers[w], NULL);
    httpasm_server_destroy(server);
    free(takers);
    return 0;
}
