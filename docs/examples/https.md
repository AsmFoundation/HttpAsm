# An HTTPS server

The first server over TLS: HTTP/2 or HTTP/1.1 chosen by ALPN, the key and the certificate chain read from PEM
files.

<!-- file: https.c -->
```c
/*
 * https.c - the first server over TLS: HTTP/2 or HTTP/1.1 chosen by ALPN, from a private key and a
 * certificate chain in PEM files (the leaf first).
 *
 * Run: ./https <key.pem> <chain.pem> [port]   (8443 by default; 0: any free port, printed)
 */
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "httpasm.h"

/*
 * read_file: a whole file into memory the caller frees.
 *   path    the file
 *   length  out: its octets
 * Returns the contents, or NULL when the file does not read (or is empty).
 */
static uint8_t *read_file(const char *path, size_t *length)
{
    FILE *f = fopen(path, "rb");
    if (f == NULL)
        return NULL;
    uint8_t *data = NULL;
    long size = fseek(f, 0, SEEK_END) == 0 ? ftell(f) : -1;
    if (size > 0 && fseek(f, 0, SEEK_SET) == 0 && (data = malloc((size_t)size)) != NULL
        && fread(data, 1, (size_t)size, f) != (size_t)size) {
        free(data);
        data = NULL;
    }
    fclose(f);
    *length = size > 0 ? (size_t)size : 0;
    return data;
}

/* hello: answers every request, as the first server does. */
static void hello(void *context, httpasm_exchange *exchange)
{
    (void)context;
    static const char body[] = "Hello from HttpAsm over TLS\n";
    httpasm_exchange_respond(exchange, 200, NULL, 0, (const uint8_t *)body, sizeof body - 1);
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: https <key.pem> <chain.pem> [port]\n");
        return 2;
    }
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &signals, NULL);

    /* The key, prepared once - PEM or DER; PKCS #8, PKCS #1 or SEC1 - and kept for the server's life.
     * Its octets are the secret: the file's text is wiped as soon as it is read, the key at the end. */
    static httpasm_private_key key;
    size_t key_length = 0;
    uint8_t *key_text = read_file(argv[1], &key_length);
    int kind = key_text != NULL ? httpasm_private_key_load(&key, key_text, key_length) : -1;
    if (key_text != NULL) {
        explicit_bzero(key_text, key_length);
        free(key_text);
    }
    if (kind < 1) {
        fprintf(stderr, "https: the key does not read (%d)\n", kind);
        return 1;
    }

    /* The chain's PEM blocks decoded to DER: measured first (capacity and count 0), then decoded. */
    size_t chain_length = 0;
    uint8_t *chain_text = read_file(argv[2], &chain_length);
    size_t capacity = 0, count = 0;
    if (chain_text == NULL || httpasm_pem_certificates(chain_text, chain_length, NULL, &capacity, NULL, NULL, &count) != -2) {
        fprintf(stderr, "https: the chain does not read\n");
        return 1;
    }
    uint8_t *der = malloc(capacity);
    const uint8_t **certificates = calloc(count, sizeof *certificates);
    size_t *lengths = calloc(count, sizeof *lengths);
    if (der == NULL || certificates == NULL || lengths == NULL
        || httpasm_pem_certificates(chain_text, chain_length, der, &capacity, certificates, lengths, &count) != 0) {
        fprintf(stderr, "https: the chain does not decode\n");
        return 1;
    }

    /* The configuration every connection shares: the key, the random source and the clock, the
     * protocols in our order of preference ("h2", then "http/1.1"). Read-only while the server runs. */
    static httpasm_tls13_server_config config;
    config.key = &key;
    config.random = httpasm_tls_random;
    config.time = httpasm_tls_time;
    static const uint8_t protocols[] = "\x02h2\x08http/1.1";
    config.alpn = protocols;
    config.alpn_length = sizeof protocols - 1;
    /* init builds the Certificate message into a buffer of ours, which must outlive the server:
     * measured first (-3 gives its size), then made. It checks the leaf's key is ours too. */
    int made = httpasm_tls13_server_config_init(&config, certificates, lengths, count, NULL, 0);
    if (made == -3) {
        uint8_t *message = malloc(config.certificate_length);
        made = message != NULL
                   ? httpasm_tls13_server_config_init(&config, certificates, lengths, count, message,
                                                      config.certificate_length)
                   : -1;
    }
    if (made != 0) {
        fprintf(stderr, "https: the configuration was refused (%d)\n", made);
        return 1;
    }

    httpasm_server_options options;
    memset(&options, 0, sizeof options);
    options.handler = hello;
    options.tls = &config;          /* every connection speaks TLS: TLS 1.3, or 1.2 to a client that has no more */
    options.port = (uint16_t)(argc > 3 ? atoi(argv[3]) : 8443);
    int error = 0;
    httpasm_server *server = httpasm_server_create(&options, &error);
    int started = server != NULL ? httpasm_server_start(server) : error;
    if (started != 0) {
        fprintf(stderr, "https: the server did not start (%d)\n", started);
        return 1;
    }
    printf("listening on port %u\n", httpasm_server_port(server));
    fflush(stdout);

    int received;
    sigwait(&signals, &received);
    httpasm_server_stop(server);
    httpasm_server_destroy(server);
    explicit_bzero(&key, sizeof key);
    return 0;
}
```

## How it works

- **The key** is prepared once by `httpasm_private_key_load` and kept for the server's life; its structure
  holds the secret, so it is wiped at the end.
- **The chain** is decoded from PEM by `httpasm_pem_certificates`, the leaf first.
- **The configuration** holds what every connection shares. `httpasm_tls13_server_config_init` checks it whole -
  the leaf's key must be the configuration's key - builds the Certificate message, and writes the memory each
  connection takes. It is read on every worker at once, so it stays as init made it while the server runs.
- **ALPN chooses the protocol:** `h2` speaks HTTP/2, `http/1.1` or none speaks HTTP/1.1. The server offers both
  versions of TLS: 1.3, and 1.2 to a client that offers no more.

## Try it

With a test CA and a certificate for `localhost` (any certificate does; this makes one with OpenSSL):

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -keyout ca.key -out ca.pem -subj "/CN=Example CA" \
    -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,cRLSign
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout key.pem -out leaf.csr -subj /CN=localhost
printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\nbasicConstraints=critical,CA:FALSE\n' > leaf.ext
openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile leaf.ext -out leaf.pem
cat leaf.pem ca.pem > chain.pem

./https key.pem chain.pem 8443 &
curl --cacert ca.pem --resolve localhost:8443:127.0.0.1 https://localhost:8443/
curl --cacert ca.pem --resolve localhost:8443:127.0.0.1 --http1.1 https://localhost:8443/
kill -INT %1
```

```output
listening on port 8443
Hello from HttpAsm over TLS
Hello from HttpAsm over TLS
```

See [HTTPS](../guide/https.md) for tickets, client certificates, many names on one server, and the rest.
