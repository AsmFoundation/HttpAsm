# An HTTP/3 server and client

The HTTPS server again, now also serving HTTP/3 over QUIC on the same port's UDP side and advertising it to its
HTTPS clients; then HttpAsm's own client fetching from it over HTTP/3, the server's chain validated.

## The server

<!-- file: http3.c -->
```c
/*
 * http3.c - HTTPS and HTTP/3 on one port: TLS on TCP (h2 and http/1.1 by ALPN), QUIC on UDP (h3),
 * one key and chain for both. HTTPS answers carry Alt-Svc, so clients learn of HTTP/3.
 *
 * Run: ./http3 <key.pem> <chain.pem> [port]   (8443 by default; 0: any free port, printed)
 */
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "httpasm.h"

/* read_file: a whole file into memory the caller frees; NULL when it does not read. */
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

/* hello: answers every request, naming the version it came in (11 HTTP/1.1, 20 HTTP/2, 30 HTTP/3). */
static void hello(void *context, httpasm_exchange *exchange)
{
    (void)context;
    char body[64];
    int n = snprintf(body, sizeof body, "Hello over HTTP version %u\n", httpasm_exchange_request(exchange)->version);
    httpasm_exchange_respond(exchange, 200, NULL, 0, (const uint8_t *)body, (size_t)n);
}

/*
 * configure: a TLS server configuration of the key and chain, offering the protocols given, with
 * the flags given (HTTPASM_TLS_QUIC for QUIC's). Its Certificate message is made into memory this
 * function allocates, which the program keeps for its life.
 * Returns init's answer: 0, or a negative code.
 */
static int configure(httpasm_tls13_server_config *config, const httpasm_private_key *key, uint32_t flags,
                     const uint8_t *protocols, uint32_t protocols_length, const uint8_t *const *certificates,
                     const size_t *lengths, size_t count)
{
    config->key = key;
    config->random = httpasm_tls_random;
    config->time = httpasm_tls_time;
    config->flags = flags;
    config->alpn = protocols;
    config->alpn_length = protocols_length;
    int made = httpasm_tls13_server_config_init(config, certificates, lengths, count, NULL, 0);
    if (made == -3) {
        uint8_t *message = malloc(config->certificate_length);
        made = message != NULL
                   ? httpasm_tls13_server_config_init(config, certificates, lengths, count, message,
                                                      config->certificate_length)
                   : -1;
    }
    return made;
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: http3 <key.pem> <chain.pem> [port]\n");
        return 2;
    }
    sigset_t signals;
    sigemptyset(&signals);
    sigaddset(&signals, SIGINT);
    sigaddset(&signals, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &signals, NULL);

    static httpasm_private_key key;
    size_t key_length = 0, chain_length = 0, capacity = 0, count = 0;
    uint8_t *key_text = read_file(argv[1], &key_length);
    int kind = key_text != NULL ? httpasm_private_key_load(&key, key_text, key_length) : -1;
    if (key_text != NULL) {
        explicit_bzero(key_text, key_length);
        free(key_text);
    }
    uint8_t *chain_text = read_file(argv[2], &chain_length);
    if (kind < 1 || chain_text == NULL
        || httpasm_pem_certificates(chain_text, chain_length, NULL, &capacity, NULL, NULL, &count) != -2) {
        fprintf(stderr, "http3: the key or the chain does not read\n");
        return 1;
    }
    uint8_t *der = malloc(capacity);
    const uint8_t **certificates = calloc(count, sizeof *certificates);
    size_t *lengths = calloc(count, sizeof *lengths);
    if (der == NULL || certificates == NULL || lengths == NULL
        || httpasm_pem_certificates(chain_text, chain_length, der, &capacity, certificates, lengths, &count) != 0) {
        fprintf(stderr, "http3: the chain does not decode\n");
        return 1;
    }

    /* Two TLS configurations of one key and chain: TCP's offers h2 and http/1.1; QUIC's is TLS 1.3 in
     * QUIC's mode and offers h3 alone. */
    static httpasm_tls13_server_config tcp_tls, quic_tls;
    static const uint8_t tcp_protocols[] = "\x02h2\x08http/1.1";
    static const uint8_t quic_protocols[] = "\x02h3";
    if (configure(&tcp_tls, &key, 0, tcp_protocols, sizeof tcp_protocols - 1, certificates, lengths, count) != 0
        || configure(&quic_tls, &key, HTTPASM_TLS_QUIC, quic_protocols, sizeof quic_protocols - 1, certificates,
                     lengths, count) != 0) {
        fprintf(stderr, "http3: a TLS configuration was refused\n");
        return 1;
    }

    /* QUIC's configuration: the server's role, its TLS, its transport parameters, its versions, and
     * two secret keys drawn now - the stateless reset tokens' and the address tokens' (for Retry and
     * NEW_TOKEN). The server keeps all of it by pointer for its life. */
    static httpasm_quic_config quic;
    static httpasm_aes_gcm_key token_key __attribute__((aligned(16)));
    static uint8_t reset_key[32];
    uint8_t token_octets[16];
    if (httpasm_tls_random(NULL, token_octets, sizeof token_octets) != 0
        || httpasm_tls_random(NULL, reset_key, sizeof reset_key) != 0
        || httpasm_aes_gcm_init(&token_key, token_octets, sizeof token_octets) != 0) {
        fprintf(stderr, "http3: no random keys\n");
        return 1;
    }
    explicit_bzero(token_octets, sizeof token_octets);
    quic.flags = HTTPASM_QUIC_CF_SERVER;
    quic.tls_server = &quic_tls;
    quic.params.max_idle_timeout = 30000;                       /* ms */
    quic.params.initial_max_data = 16 << 20;
    quic.params.initial_max_stream_data_bidi_local = 1 << 20;
    quic.params.initial_max_stream_data_bidi_remote = 1 << 20;
    quic.params.initial_max_stream_data_uni = 1 << 20;
    quic.params.initial_max_streams_bidi = 128;                 /* requests at once */
    quic.params.initial_max_streams_uni = 3;                    /* HTTP/3's control and QPACK streams */
    /* Which parameters are present: a bit per RFC 9000 18.2 identifier, 0x01 and 0x04 to 0x09. */
    quic.params.present = (1ull << 0x01) | (1ull << 0x04) | (1ull << 0x05) | (1ull << 0x06) | (1ull << 0x07)
                          | (1ull << 0x08) | (1ull << 0x09);
    quic.versions[0] = HTTPASM_QUIC_V1;
    quic.versions[1] = HTTPASM_QUIC_V2;
    quic.random = httpasm_tls_random;
    quic.reset_key = reset_key;
    quic.token_key = &token_key;
    if (httpasm_quic_config_init(&quic) != 0) {
        fprintf(stderr, "http3: the QUIC configuration was refused\n");
        return 1;
    }

    httpasm_server_options options;
    memset(&options, 0, sizeof options);
    options.handler = hello;
    options.tls = &tcp_tls;
    options.quic = &quic;           /* a UDP socket per worker and family beside each TCP listener */
    options.port = (uint16_t)(argc > 3 ? atoi(argv[3]) : 8443);
    int error = 0;
    httpasm_server *server = httpasm_server_create(&options, &error);
    int started = server != NULL ? httpasm_server_start(server) : error;
    if (started != 0) {
        fprintf(stderr, "http3: the server did not start (%d)\n", started);
        return 1;
    }
    printf("listening on port %u, TCP and UDP\n", httpasm_server_port(server));
    fflush(stdout);

    int received;
    sigwait(&signals, &received);
    httpasm_server_stop(server);
    httpasm_server_destroy(server);
    explicit_bzero(&key, sizeof key);
    explicit_bzero(&token_key, sizeof token_key);
    explicit_bzero(reset_key, sizeof reset_key);
    return 0;
}
```

## The client

<!-- file: h3get.c -->
```c
/*
 * h3get.c - one GET over HTTP/3 with HttpAsm's client, the server's chain validated against the
 * anchors given and its name held to the one given.
 *
 * Run: ./h3get <IPv4 or IPv6 address> <port> <server name> <anchors.pem> [path]
 */
#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "httpasm.h"

int main(int argc, char **argv)
{
    if (argc < 5) {
        fprintf(stderr, "usage: h3get <IPv4 or IPv6 address> <port> <server name> <anchors.pem> [path]\n");
        return 2;
    }
    const char *path = argc > 5 ? argv[5] : "/";

    /* The library's one address type: the family, the port in host order, the octets in network
     * order (an IPv4 address in the first four). */
    httpasm_address address;
    memset(&address, 0, sizeof address);
    address.port = (uint16_t)atoi(argv[2]);
    if (inet_pton(AF_INET, argv[1], address.address) == 1)
        address.family = AF_INET;
    else if (inet_pton(AF_INET6, argv[1], address.address) == 1)
        address.family = AF_INET6;
    else {
        fprintf(stderr, "h3get: not an IPv4 or IPv6 address: %s\n", argv[1]);
        return 2;
    }

    /* The anchors the server's chain must reach. Without a store the engine would prove only that the
     * server holds its certificate's key - not who the server is. */
    int error = 0;
    const char *paths[] = { argv[4] };
    httpasm_trust_store *anchors = httpasm_trust_store_load(paths, 1, &error);
    if (anchors == NULL) {
        fprintf(stderr, "h3get: the anchors do not read (%d)\n", error);
        return 1;
    }

    /* The client's TLS: QUIC's mode, ALPN h3, the store (which needs the clock), the random source. */
    static httpasm_tls13_client_config tls;
    static const uint8_t protocols[] = "\x02h3";
    tls.random = httpasm_tls_random;
    tls.time = httpasm_tls_time;
    tls.flags = HTTPASM_TLS_QUIC;
    tls.alpn = protocols;
    tls.alpn_length = sizeof protocols - 1;
    tls.trust = anchors;
    int made = httpasm_tls13_client_config_init(&tls, NULL, NULL, 0, NULL, 0);
    if (made != 0) {
        fprintf(stderr, "h3get: the TLS configuration was refused (%d)\n", made);
        return 1;
    }

    /* Connect: the handshake completes before this returns, the server's chain validated and held to
     * the server name, which also goes as every request's :authority. */
    httpasm_client *client = httpasm_client_connect_quic(&address, 5000, &tls, argv[3], NULL, 0, &error);
    if (client == NULL) {
        fprintf(stderr, "h3get: the connect failed (%d)\n", error);
        return 1;
    }
    httpasm_client_limit(client, (size_t)16 << 20, 10000);

    httpasm_request request;
    memset(&request, 0, sizeof request);
    request.method = (const uint8_t *)"GET";
    request.method_length = 3;
    request.target = (const uint8_t *)path;
    request.target_length = (uint32_t)strlen(path);
    httpasm_client_response response;
    int result = httpasm_client_send(client, &request, NULL, 0, &response);
    if (result != 0) {
        fprintf(stderr, "h3get: the request failed (%d)\n", result);
        httpasm_client_close(client);
        return 1;
    }
    printf("%u\n", response.head.status);
    fwrite(response.body, 1, response.body_length, stdout);
    httpasm_client_close(client);
    httpasm_trust_store_free(anchors);
    return 0;
}
```

## How it works

- **One port, two transports.** `options.quic` adds a UDP socket per worker and address family beside each TCP
  listener, on the same port. A classic BPF program steers each datagram to the worker that owns its
  connection.
- **Two TLS configurations, one key.** QUIC's is TLS 1.3 in QUIC's mode (`HTTPASM_TLS_QUIC`) and offers `h3`
  alone; TCP's offers `h2` and `http/1.1`.
- **QUIC's configuration** holds the transport parameters (HTTP/3 needs at least three unidirectional streams
  of 1,024 octets each: the server refuses less), the versions, and two secret keys: the stateless reset
  tokens' and the address tokens'.
- **Alt-Svc:** the first answer of each HTTPS connection carries `Alt-Svc: h3=":8443"; ma=86400`, so a client
  that reads it uses HTTP/3 for the origin's next requests.
- **The client validates** the server's chain against the anchors and holds its name to `localhost` before the
  connect returns.

## Try it

With the certificate files of [the HTTPS server](https.md):

```sh
./http3 key.pem chain.pem 8443 &
./h3get 127.0.0.1 8443 localhost ca.pem /
curl -si --cacert ca.pem --resolve localhost:8443:127.0.0.1 https://localhost:8443/ | grep -i alt-svc
kill -INT %1
```

```output
listening on port 8443, TCP and UDP
200
Hello over HTTP version 30
alt-svc: h3=":8443"; ma=86400
```

See [HTTP/3](../guide/http3.md).
