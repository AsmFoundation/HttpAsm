# An answer in parts

Some answers are not there as a whole when they begin: events that are told as they happen, a download that is larger than the memory it may
have, a report whose lines come one by one. Such an answer leaves in parts, each as soon as it is made. This program has one of each kind:
`/ticks` tells a number every tenth of a second, and every other target gets 64 MiB that are made while they leave.

Not in 0.1.0-prerelease2.

<!-- file: parts.c -->
```c
/*
 * parts.c - answers in parts: what leaves while it is made. /ticks tells a number every 100 ms, ten of them, as
 * server-sent events; every other target gets 64 MiB, of which the server holds a few hundred KiB at a time.
 *
 * Run: ./parts [port]   (8080 by default; 0: any free port, printed)
 */
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "httpasm.h"

#define PIECE   65536u          /* one part of a download, */
#define TOTAL   (1024 * PIECE)  /* all of it, */
#define MOST    (4 * PIECE)     /* and how much of it may wait in the server for a client that reads slowly */

static uint8_t piece[PIECE];    /* what a download is made of */
static atomic_int unfinished;   /* the answers that have no end yet: none may be left as the server is destroyed */

/* One download: whose it is, and how far it has come. */
struct download {
    httpasm_exchange *exchange;
    uint32_t given;
};

/*
 * go_on: gives a download's next parts, until as much waits as may, or until the last. Called by the handler, and then
 * by hears() whenever there is room again: always on the worker of its connection, so never twice at once.
 *   download  freed here behind the last part, or once the client is gone
 */
static void go_on(struct download *download)
{
    for (;;) {
        httpasm_answer_part part;
        memset(&part, 0, sizeof part);
        if (download->given == 0) {
            part.flags = HTTPASM_PART_BEGIN;
            part.status = 200;
            part.length = TOTAL;            /* the client is told, for it is known. HTTPASM_LENGTH_UNKNOWN where it is not */
        }
        part.octets = piece;
        part.size = PIECE;
        download->given += PIECE;
        if (download->given == TOTAL)
            part.flags |= HTTPASM_PART_END;

        int64_t waits = httpasm_exchange_part(download->exchange, &part);
        if (waits < 0) {
            /* The client is gone, or there is no memory. An answer that was begun needs its end all the same. */
            httpasm_exchange_abort(download->exchange, 0);
            break;
        }
        if (part.flags & HTTPASM_PART_END)
            break;
        if (waits > MOST) {
            uint32_t now = httpasm_exchange_watch(download->exchange, HTTPASM_EVENT_ROOM, MOST / 2, download);
            if (now == 0)
                return;                     /* hears() goes on with it: nothing here may touch it any more */
            if (now == HTTPASM_EVENT_FAILED) {
                httpasm_exchange_abort(download->exchange, 0);      /* nobody would come back to it */
                break;
            }
            /* (Else there is room by now: the client was quicker than the question.) */
        }
    }
    free(download);
    atomic_fetch_sub(&unfinished, 1);
}

/*
 * hears: the options' event. What httpasm_exchange_watch asked for is so: no more than MOST / 2 octets of a download
 * wait, or its client is gone, which its next part finds out.
 *   context        unused
 *   event_context  the download
 */
static void hears(void *context, void *event_context)
{
    (void)context;
    go_on(event_context);
}

/*
 * tick: a thread for each /ticks. Tells ten events, and the client has each as soon as it is told.
 *   argument  the exchange
 * Returns NULL.
 */
static void *tick(void *argument)
{
    static const httpasm_field type = { (const uint8_t *)"content-type", (const uint8_t *)"text/event-stream", 12, 17, 0, 0, 0 };
    static const struct timespec tenth = { 0, 100000000 };
    httpasm_exchange *exchange = argument;
    for (int i = 1; i <= 10; i++) {
        char event[32];
        httpasm_answer_part part;
        memset(&part, 0, sizeof part);
        if (i == 1) {
            part.flags = HTTPASM_PART_BEGIN;
            part.status = 200;
            part.fields = &type;
            part.field_count = 1;
            part.length = HTTPASM_LENGTH_UNKNOWN;
        } else {
            nanosleep(&tenth, NULL);
        }
        if (i == 10)
            part.flags |= HTTPASM_PART_END;
        part.octets = (const uint8_t *)event;
        part.size = (size_t)snprintf(event, sizeof event, "data: %d\n\n", i);
        if (httpasm_exchange_part(exchange, &part) < 0) {
            httpasm_exchange_abort(exchange, 0);
            break;
        }
    }
    atomic_fetch_sub(&unfinished, 1);
    return NULL;
}

/*
 * handler: has each answer come later, and begins it.
 *   context   unused
 *   exchange  the request
 */
static void handler(void *context, httpasm_exchange *exchange)
{
    (void)context;
    const httpasm_request *request = httpasm_exchange_request(exchange);
    int ticks = request->target_length == 6 && memcmp(request->target, "/ticks", 6) == 0;
    struct download *download = ticks ? NULL : calloc(1, sizeof *download);
    if ((!ticks && download == NULL) || httpasm_exchange_defer(exchange) != 0) {
        free(download);
        httpasm_exchange_respond(exchange, 503, NULL, 0, NULL, 0);
        return;
    }
    atomic_fetch_add(&unfinished, 1);
    if (!ticks) {
        download->exchange = exchange;
        go_on(download);
        return;
    }
    pthread_t thread;
    if (pthread_create(&thread, NULL, tick, exchange) == 0) {
        pthread_detach(thread);
    } else {
        httpasm_exchange_respond(exchange, 503, NULL, 0, NULL, 0);      /* nothing has left, so any status can be said still */
        atomic_fetch_sub(&unfinished, 1);
    }
}

int main(int argc, char **argv)
{
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &signals, NULL);   /* before any thread: they all inherit it */
    memset(piece, '.', sizeof piece);

    httpasm_server_options options;
    memset(&options, 0, sizeof options);
    options.handler = handler;
    options.event = hears;
    options.port = (uint16_t)(argc > 1 ? atoi(argv[1]) : 8080);
    int error = 0;
    httpasm_server *server = httpasm_server_create(&options, &error);
    int started = server != NULL ? httpasm_server_start(server) : error;
    if (started != 0) {
        fprintf(stderr, "parts: the server did not start (%d)\n", started);
        return 1;
    }
    printf("listening on port %u\n", httpasm_server_port(server));
    fflush(stdout);

    int received;
    sigwait(&signals, &received);

    /* Answers that are under way have 5 s to end. Behind that their clients are gone, which hears() and tick() find out. */
    httpasm_server_stop(server);
    while (atomic_load(&unfinished) != 0)
        nanosleep(&(struct timespec){ 0, 10000000 }, NULL);
    httpasm_server_destroy(server);
    return 0;
}
```

## How it works

- **`httpasm_exchange_part`** gives the next piece of an answer, from any thread, once the request is deferred. The first part has
  `HTTPASM_PART_BEGIN` and the head with it, the last one has `HTTPASM_PART_END`, and what a part brings leaves as soon as the client takes it.
- **The length is told where it is known.** Without one HTTP/1.1 sends the content in chunks; HTTP/2 and HTTP/3 need neither.
- **It returns how much waits.** The server takes all that it is given, so a program that is faster than its client would fill the memory. This one stops at 256 KiB and asks
  `httpasm_exchange_watch` to hear once half of that has left. `options.event` is called then, on the worker of that connection: give the next parts there, but do not block.
- **A client that is gone** shows in the next part (`-EPIPE`). `httpasm_exchange_watch` tells it as well, with `HTTPASM_EVENT_GONE`, to a program that has nothing to send for a long time.
- **Every answer needs its end:** the last part, or `httpasm_exchange_abort` where there is none. Until then it holds its connection, and `httpasm_server_destroy` may not be called.
- **A HEAD is answered by the same parts.** Their content is not sent, and nothing of it waits.

With [rings](rings.md) there is no function to call: the events come as entries of the ring.

## Try it

```sh
./parts 8080 &
curl -N http://127.0.0.1:8080/ticks
curl -s http://127.0.0.1:8080/large | wc -c
kill -INT %1
```

```output
listening on port 8080
data: 1

data: 2

(eight more, a tenth of a second apart)
67108864
```
