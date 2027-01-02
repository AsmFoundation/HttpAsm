# Rings

With ring delivery, the workers never call the program. Each worker publishes its requests into its own ring at
the end of each turn, and one thread of the program's per worker takes them in batches and answers them, from
any thread. Nothing the program does - a garbage collection, a blocked thread - holds up the network side. The
ASP.NET Core server takes its requests this way.

<!-- file: rings.c -->
```c
/*
 * rings.c - ring delivery: the workers never call the program; each publishes its requests into its
 * own ring, and one thread per worker takes them in batches and answers them.
 *
 * Run: ./rings [port]   (8080 by default; 0: any free port, printed)
 */
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "httpasm.h"

static httpasm_server *server;

/*
 * take: one worker's taker. Takes up to 64 entries at a time from the worker's ring, waiting in the
 * kernel while it is empty, and answers each. Ends when the server stopped and the ring is empty.
 *   argument  the worker's index, cast
 * Returns NULL.
 */
static void *take(void *argument)
{
    uint32_t worker = (uint32_t)(uintptr_t)argument;
    httpasm_ring_entry batch[64];
    for (;;) {
        int n = httpasm_ring_take(server, worker, batch, 64, -1);   /* -1: wait until one comes */
        if (n == -ECANCELED)
            return NULL;                                             /* stopped, and nothing left */
        if (n < 0) {
            fprintf(stderr, "rings: worker %u's ring answered %d\n", worker, n);
            return NULL;
        }
        for (int i = 0; i < n; i++) {
            /* Every exchange a ring gives is deferred already: answer it from this thread, once.
             * (An entry without one is an event, for which this program never asks.) */
            static const char body[] = "taken from a ring\n";
            httpasm_exchange_respond(batch[i].exchange, 200, NULL, 0, (const uint8_t *)body, sizeof body - 1);
        }
    }
}

int main(int argc, char **argv)
{
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &signals, NULL);

    /* ring_slots instead of a handler: each worker's ring of 1,024 requests. A request that finds its
     * worker's ring full is refused at once - HTTP/1.1 503, HTTP/2 REFUSED_STREAM - and never reaches
     * the program. */
    httpasm_server_options options;
    memset(&options, 0, sizeof options);
    options.ring_slots = 1024;
    options.port = (uint16_t)(argc > 1 ? atoi(argv[1]) : 8080);
    int error = 0;
    server = httpasm_server_create(&options, &error);
    int started = server != NULL ? httpasm_server_start(server) : error;
    if (started != 0) {
        fprintf(stderr, "rings: the server did not start (%d)\n", started);
        return 1;
    }

    /* One taker per worker: a ring has one consumer. */
    uint32_t workers = httpasm_server_workers(server);
    pthread_t *takers = calloc(workers, sizeof *takers);
    if (takers == NULL) {
        fprintf(stderr, "rings: no memory\n");
        return 1;
    }
    for (uint32_t w = 0; w < workers; w++) {
        if (pthread_create(&takers[w], NULL, take, (void *)(uintptr_t)w) != 0) {
            fprintf(stderr, "rings: taker %u did not start\n", w);
            return 1;
        }
    }
    printf("listening on port %u, %u workers\n", httpasm_server_port(server), workers);
    fflush(stdout);

    int received;
    sigwait(&signals, &received);

    /* The takers answer what is in flight while stop waits; once it returns, each empty ring answers
     * -ECANCELED and its taker ends. */
    httpasm_server_stop(server);
    for (uint32_t w = 0; w < workers; w++)
        pthread_join(takers[w], NULL);
    free(takers);
    httpasm_server_destroy(server);
    return 0;
}
```

## How it works

- **A worker defers every request itself** and publishes the turn's requests together at the turn's end (or as
  soon as 64 have gathered). The program's code never runs on a worker.
- **`httpasm_ring_take`** takes up to `max` entries, waiting in the kernel on a futex while the ring is empty
  (`-1`: until one comes; `0`: not at all). One thread per ring may take. A .NET caller makes it a normal
  P/Invoke, never `SuppressGCTransition`, so a garbage collection does not wait for it. (In 0.1.0-prerelease2 it
  fills an array of `httpasm_exchange *`. The entries came behind that version, since a ring also brings events:
  `httpasm_exchange_watch`.)
- **A client that pipelines is served side by side.** Requests that it sent over HTTP/1.1 without waiting for the answers are taken together, up to 32 of them, as
  long as all have a method that only reads (GET, HEAD, OPTIONS, TRACE) and none has a content. Answer them in any order, from any thread: the answers leave in the order
  of the requests, and one that is early is kept until its turn. So a batch may hold several requests of one connection, as it may over HTTP/2.
- **A full ring refuses at once** - HTTP/1.1 with 503 (or the status set, and Retry-After), HTTP/2 with
  REFUSED_STREAM, HTTP/3 with H3_REQUEST_REJECTED - so overload costs the server nothing more.
- **Stopping:** the takers keep answering while `httpasm_server_stop` waits; afterwards each empty ring answers
  `-ECANCELED`.

## Try it

```sh
./rings 8080 &
curl http://127.0.0.1:8080/
kill -INT %1
```

```output
listening on port 8080, 32 workers
taken from a ring
```

The workers' count is the machine's - one per CPU the process may run on: 32 on the development machine.
