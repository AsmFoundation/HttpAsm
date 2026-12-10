# A client

One GET with HttpAsm's client over HTTP/1.1: the status, the fields and the body printed.

<!-- file: client.c -->
```c
/*
 * client.c - one GET with HttpAsm's client over HTTP/1.1, printing the status, the fields and the
 * body.
 *
 * Run: ./client <IPv4 address> <port> [path]
 */
#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "httpasm.h"

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: client <IPv4 address> <port> [path]\n");
        return 2;
    }
    const char *path = argc > 3 ? argv[3] : "/";
    struct in_addr address;
    if (inet_pton(AF_INET, argv[1], &address) != 1) {
        fprintf(stderr, "client: not an IPv4 address: %s\n", argv[1]);
        return 2;
    }

    /* The address in network byte order, the port in host order. 5000 ms bounds the connect and
     * each later wait for the server - each wait, not their sum: see the limit below. */
    int error = 0;
    httpasm_client *client = httpasm_client_connect(address.s_addr, (uint16_t)atoi(argv[2]), 5000, &error);
    if (client == NULL) {
        fprintf(stderr, "client: the connect failed (%d)\n", error);
        return 1;
    }
    /* Without bounds the server sets the cost: a server sending one octet per wait would hold a
     * send for as long as it liked. 16 MiB of answer and 10 s for the whole request, at most. */
    httpasm_client_limit(client, (size_t)16 << 20, 10000);

    httpasm_request request;
    memset(&request, 0, sizeof request);
    request.method = (const uint8_t *)"GET";
    request.method_length = 3;
    request.target = (const uint8_t *)path;
    request.target_length = (uint32_t)strlen(path);
    request.authority = (const uint8_t *)argv[1];   /* sent as Host */
    request.authority_length = (uint32_t)strlen(argv[1]);

    /* The answer is read whole before send returns: interim answers skipped, the body decoded. */
    httpasm_client_response response;
    int result = httpasm_client_send(client, &request, NULL, 0, &response);
    if (result != 0) {
        fprintf(stderr, "client: the request failed (%d)\n", result);
        httpasm_client_close(client);
        return 1;
    }

    /* Every pointer in the answer points into the client's buffers: valid until its next call. */
    printf("%u\n", response.head.status);
    for (uint32_t i = 0; i < response.head.field_count; i++) {
        const httpasm_field *f = &response.head.fields[i];
        printf("%.*s: %.*s\n", (int)f->name_length, (const char *)f->name, (int)f->value_length,
               (const char *)f->value);
    }
    printf("\n");
    fwrite(response.body, 1, response.body_length, stdout);
    httpasm_client_close(client);
    return 0;
}
```

## How it works

- **One connection, one thread.** The client is blocking: the calling thread drives its connection, and one
  thread at a time may use a client.
- **The answer is read whole.** `httpasm_client_send` writes the request, adding its framing, and returns once
  the final answer is complete: interim answers skipped, a chunked body decoded, trailers kept apart.
- **Bound it.** `timeout_ms` bounds each wait, not their sum. `httpasm_client_limit` bounds the octets of an
  answer and the time of a whole request: a client talking to a server it does not trust wants both.
- **The same calls serve HTTPS and HTTP/3:** `httpasm_client_connect_tls` and `httpasm_client_connect_quic`
  make the client; `httpasm_client_send` and `httpasm_client_close` work alike (see
  [An HTTP/3 server and client](http3.md)).

## Try it

Against [the first server](hello.md):

```sh
./client 127.0.0.1 8080 /
```

```output
200
Date: Thu, 10 Dec 2026 06:21:46 GMT
Content-Length: 19
content-type: text/plain

Hello from HttpAsm
```

The fields the library writes come first, in HTTP/1.1's usual case; the handler's own keep the case it gave
them. See [Fetching with the client](../guide/client.md).
