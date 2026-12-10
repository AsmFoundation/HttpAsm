# A first server

The smallest HttpAsm server: one handler answering every request, on one port, over HTTP/1.1 and over
HTTP/2 with prior knowledge, until Ctrl+C or SIGTERM.

<!-- file: hello.c -->
```c
/*
 * hello.c - the smallest HttpAsm server: one handler answering every request, on one port, over
 * HTTP/1.1 and HTTP/2 with prior knowledge (cleartext), until Ctrl+C or SIGTERM.
 *
 * Run: ./hello [port]   (8080 by default; 0 asks the kernel for a free port, printed)
 */
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "httpasm.h"

/*
 * hello: the handler. The library calls it on the worker thread that read the request, with the
 * request whole (head, body, trailers). It answers before returning, so the answer is written
 * straight into the connection's output on that thread: no copy, no thread switch.
 *   context   the options' context (unused here)
 *   exchange  the request and its answer, valid until answered
 */
static void hello(void *context, httpasm_exchange *exchange)
{
    (void)context;
    static const char body[] = "Hello from HttpAsm\n";
    /* The library writes Date, Content-Length and Connection itself: a handler names only its own
     * fields. Lower-case names serve every HTTP version. */
    static const httpasm_field type = { (const uint8_t *)"content-type", (const uint8_t *)"text/plain",
                                        12, 10, 0, 0, 0 };
    /* 0, or a negative code when the status or a field is refused (nothing is sent then): this
     * fixed answer cannot be refused. */
    httpasm_exchange_respond(exchange, 200, &type, 1, (const uint8_t *)body, sizeof body - 1);
}

int main(int argc, char **argv)
{
    /* Block SIGINT and SIGTERM before the server's threads exist: they inherit the mask, so the
     * signals reach this thread's sigwait instead of a worker. */
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &signals, NULL);

    /* A zero field takes its default: a worker per CPU, a 1 MiB body limit, a 60 s idle timeout,
     * both address families on their unspecified addresses. */
    httpasm_server_options options;
    memset(&options, 0, sizeof options);
    options.handler = hello;
    options.port = (uint16_t)(argc > 1 ? atoi(argv[1]) : 8080);

    int error = 0;
    httpasm_server *server = httpasm_server_create(&options, &error);
    if (server == NULL) {
        fprintf(stderr, "hello: the server was not created (%d)\n", error);
        return 1;
    }
    /* start binds every worker's sockets and starts the workers; nothing runs when it fails. */
    int started = httpasm_server_start(server);
    if (started != 0) {
        fprintf(stderr, "hello: the server did not start (%d)\n", started);   /* -98: the port is taken */
        httpasm_server_destroy(server);
        return 1;
    }
    printf("listening on port %u\n", httpasm_server_port(server));
    fflush(stdout);

    int received;
    sigwait(&signals, &received);

    /* No new connections; exchanges in flight get up to 5 s; stop returns once every worker exited. */
    httpasm_server_stop(server);
    httpasm_server_destroy(server);
    return 0;
}
```

## How it works

- **The handler runs on a worker.** A server starts one worker thread per CPU the process may run on, each
  with its own listening socket on the port; the kernel spreads connections across them. The handler is
  called on the worker that read the request, with the request whole.
- **It answers before it returns.** The answer is written into the connection's output at once. A handler
  must not block: every connection of its worker waits meanwhile. To answer later, defer the request (see
  [Answering later](defer.md)).
- **The library owns the framing.** It adds Date, Content-Length or chunked framing, and Connection; it
  leaves the body out for HEAD, 1xx, 204 and 304.
- **One port, both versions.** A connection whose first octets are HTTP/2's client preface speaks HTTP/2;
  any other speaks HTTP/1.1.

## Try it

```sh
./hello 8080 &
curl http://127.0.0.1:8080/                          # HTTP/1.1
curl --http2-prior-knowledge http://127.0.0.1:8080/  # HTTP/2
kill -INT %1
```

```output
listening on port 8080
Hello from HttpAsm
Hello from HttpAsm
```

The same program in assembly is [hello.asm](nasm.md). See [Serving HTTP](../guide/server.md) for every
option.
