/*
 * workserve.c - a server whose handler takes as long as each request says: GET /US answers 128 octets after so many microseconds of work on the worker's own thread, as a program does that computes something there. latency.py asks it how long
 * requests take beside others that are quick or slow; httpasm-serve's handler, which cycles.py uses, takes next to nothing.
 *
 * Usage: workserve [--port N] [--workers N]
 *   --port N       where it listens, on 127.0.0.1 (default 0: where the kernel finds a free port. A number of one's own may be another server's of the same user already, and the two would share the connections)
 *   --workers N    how many workers (default 1)
 * It prints "port N" once it answers there, and runs until SIGINT or SIGTERM.
 * Exit status: 0; 1 when the server cannot be made or started, with the library's own number for it.
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "httpasm.h"

/* now: ns, on the clock that only goes on. */
static int64_t now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000000000LL + t.tv_nsec;
}

/*
 * handler: works for as long as the target says, then answers. It computes and does not sleep, so the worker is as busy as it would be with work; and it blocks the worker, which a handler that takes milliseconds should not do: that
 * others wait then is what is measured.
 */
static void handler(void *context, httpasm_exchange *exchange)
{
    (void)context;
    static const uint8_t content[128];
    const httpasm_request *request = httpasm_exchange_request(exchange);
    int64_t us = 0;
    for (uint32_t i = 1; i < request->target_length && request->target[i] >= '0' && request->target[i] <= '9'; i++)
        us = us * 10 + (request->target[i] - '0');
    if (us != 0)                                            /* (a handler of 0 us does not look at the clock either) */
        for (int64_t until = now() + us * 1000; now() < until;) { }
    httpasm_exchange_respond(exchange, 200, NULL, 0, content, sizeof content);
}

/*
 * main: the options and the server, then the wait for a signal and an orderly end.
 *   returns 0, or 1 when there is no server.
 */
int main(int count, char **arguments)
{
    httpasm_server_options options = { .handler = handler, .workers = 1, .address4 = 0x0100007F, .flags = HTTPASM_SERVER_IPV4 };
    for (int i = 1; i + 1 < count; i += 2) {
        if (strcmp(arguments[i], "--port") == 0)
            options.port = (uint16_t)atoi(arguments[i + 1]);
        else if (strcmp(arguments[i], "--workers") == 0)
            options.workers = (uint32_t)atoi(arguments[i + 1]);
    }
    sigset_t ends;
    sigemptyset(&ends);
    sigaddset(&ends, SIGINT);
    sigaddset(&ends, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &ends, NULL);                /* (before any thread is made: they inherit it, and only sigwait below hears the signal) */
    int error = 0;
    httpasm_server *server = httpasm_server_create(&options, &error);
    if (server == NULL || (error = httpasm_server_start(server)) != 0) {
        fprintf(stderr, "workserve: no server (%d)\n", error);
        return 1;
    }
    printf("port %d\n", httpasm_server_port(server));
    fflush(stdout);
    int came;
    sigwait(&ends, &came);
    httpasm_server_stop(server);
    httpasm_server_destroy(server);
    return 0;
}
