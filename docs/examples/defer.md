# Answering later

A handler must not block its worker. A program whose answers wait on something - a database, another
service, a computation - defers the request and answers it later, from any thread. Here a background thread
answers every request.

<!-- file: defer.c -->
```c
/*
 * defer.c - answering later, from another thread: the handler defers every request to a background
 * thread, as a program whose answers wait on a database or another service would.
 *
 * Run: ./defer [port]   (8080 by default; 0: any free port, printed)
 */
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "httpasm.h"

/* One deferred exchange, waiting for the answering thread. */
struct job {
    httpasm_exchange *exchange;
    struct job *next;
};

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t ready = PTHREAD_COND_INITIALIZER;
static struct job *head, *tail;     /* the queue, oldest first: under lock */
static int closing;                 /* the server stopped: empty the queue, then end (under lock) */

/*
 * handler: defers the request and queues it. From the defer on, the exchange is this program's to
 * answer, once, from any thread; the worker goes on with its other connections at once.
 *   context   unused
 *   exchange  the request
 */
static void handler(void *context, httpasm_exchange *exchange)
{
    (void)context;
    struct job *job = malloc(sizeof *job);
    /* No memory for the job: answer now, in the handler, rather than defer what nobody would answer. */
    if (job == NULL || httpasm_exchange_defer(exchange) != 0) {
        free(job);
        httpasm_exchange_respond(exchange, 503, NULL, 0, NULL, 0);
        return;
    }
    job->exchange = exchange;
    job->next = NULL;
    pthread_mutex_lock(&lock);
    if (tail != NULL)
        tail->next = job;
    else
        head = job;
    tail = job;
    pthread_cond_signal(&ready);
    pthread_mutex_unlock(&lock);
}

/*
 * answer: the background thread. Takes the queue's jobs in order and answers each; ends once the
 * server stopped and the queue is empty, so no deferred exchange is left unanswered.
 *   unused  the thread's argument
 * Returns NULL.
 */
static void *answer(void *unused)
{
    (void)unused;
    for (;;) {
        pthread_mutex_lock(&lock);
        while (head == NULL && !closing)
            pthread_cond_wait(&ready, &lock);
        struct job *job = head;
        if (job != NULL) {
            head = job->next;
            if (head == NULL)
                tail = NULL;
        }
        pthread_mutex_unlock(&lock);
        if (job == NULL)
            return NULL;

        /* The request stays valid until the exchange is answered, so this thread may read it. */
        const httpasm_request *request = httpasm_exchange_request(job->exchange);
        char body[320];
        int n = snprintf(body, sizeof body, "answered later: %.*s\n", (int)request->target_length,
                         (const char *)request->target);
        if (n < 0)
            n = 0;
        else if ((size_t)n >= sizeof body)
            n = (int)sizeof body - 1;
        /* The answer is serialized on this thread and posted to the exchange's worker, which is woken:
         * the body is copied before respond returns. */
        httpasm_exchange_respond(job->exchange, 200, NULL, 0, (const uint8_t *)body, (size_t)n);
        free(job);
    }
}

int main(int argc, char **argv)
{
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &signals, NULL);   /* before any thread: they all inherit it */

    pthread_t answering;
    if (pthread_create(&answering, NULL, answer, NULL) != 0) {
        fprintf(stderr, "defer: the answering thread did not start\n");
        return 1;
    }

    httpasm_server_options options;
    memset(&options, 0, sizeof options);
    options.handler = handler;
    options.port = (uint16_t)(argc > 1 ? atoi(argv[1]) : 8080);
    int error = 0;
    httpasm_server *server = httpasm_server_create(&options, &error);
    int started = server != NULL ? httpasm_server_start(server) : error;
    if (started != 0) {
        fprintf(stderr, "defer: the server did not start (%d)\n", started);
        return 1;
    }
    printf("listening on port %u\n", httpasm_server_port(server));
    fflush(stdout);

    int received;
    sigwait(&signals, &received);

    /* stop waits up to 5 s for deferred exchanges too: the answering thread keeps answering meanwhile. */
    httpasm_server_stop(server);
    pthread_mutex_lock(&lock);
    closing = 1;
    pthread_cond_signal(&ready);
    pthread_mutex_unlock(&lock);
    pthread_join(answering, NULL);
    /* Every deferred exchange is answered by now: destroy frees what is left. */
    httpasm_server_destroy(server);
    return 0;
}
```

## How it works

- **`httpasm_exchange_defer`** in the handler keeps the exchange open. The worker goes on at once; the
  connection waits, and so do requests pipelined behind it on HTTP/1.1, since answers leave in request order.
  HTTP/2's and HTTP/3's streams are independent: a deferred stream holds up nothing else.
- **`httpasm_exchange_respond` from another thread** serializes the answer on that thread, posts it to the
  exchange's worker on a lock-free stack, and wakes the worker if it sleeps.
- **The request stays valid until it is answered,** so the answering thread may read it.
- **Every deferred exchange must be answered before `httpasm_server_destroy`.** An answer after the stop is
  dropped and its memory freed by the destroy; an exchange never answered leaks its connection's memory.

## Try it

```sh
./defer 8080 &
curl http://127.0.0.1:8080/hello
kill -INT %1
```

```output
listening on port 8080
answered later: /hello
```

For the library's own batch delivery to a thread of the program's, see [Rings](rings.md). For an answer that leaves while it is made, see [An answer in parts](parts.md).
