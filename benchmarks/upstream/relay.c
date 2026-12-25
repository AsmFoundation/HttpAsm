/*
 * relay.c - (M5's client, C5) a proxy for cost.sh: it opens tunnels to one port of 127.0.0.1, whatever origin it is asked for, one connection at a time. The proxy itself is
 * the native tests' (tests/native/proxy_peer.h); what it costs is nobody's question here, for the client is another process.
 *
 * relay http ORIGIN [CERT KEY]   an HTTP proxy that grants every CONNECT; over TLS with a certificate chain and its key, both PEM
 * relay socks5 ORIGIN            a SOCKS 5 server that asks for a user name and a password, and takes any
 *
 * It prints its port, which the kernel chose, and serves until a signal ends it.
 * Exit status: 1 when it cannot serve; 2 for a wrong call.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "httpasm.h"
#include "../../tests/native/proxy_peer.h"

/* contents: a file's octets, their number in *length. A file that cannot be read ends the program. */
static uint8_t *contents(const char *path, size_t *length)
{
    static const size_t most = 1 << 20;
    FILE *f = fopen(path, "rb");
    uint8_t *octets = malloc(most);
    if (f == NULL || octets == NULL) {
        fprintf(stderr, "relay: %s cannot be read\n", path);
        exit(1);
    }
    *length = fread(octets, 1, most, f);
    fclose(f);
    return octets;
}

/* credential: a server's TLS configuration under a certificate chain and a key, both PEM files. What does not load ends the program. */
static const httpasm_tls13_server_config *credential(const char *chain, const char *key)
{
    static httpasm_private_key loaded;
    static httpasm_tls13_server_config config;
    static uint8_t message[16 << 10];               /* the Certificate message, made by init */
    const uint8_t *certificates[4];
    size_t lengths[4], count = 4, capacity = 0, octets;
    const uint8_t *text = contents(key, &octets);
    int good = httpasm_private_key_load(&loaded, text, octets) > 0;
    text = contents(chain, &octets);
    size_t found = 0;
    httpasm_pem_certificates(text, octets, NULL, &capacity, NULL, NULL, &found);
    uint8_t *der = malloc(capacity);
    good = good && der != NULL && found > 0 && httpasm_pem_certificates(text, octets, der, &capacity, certificates, lengths, &count) == 0;
    config.key = &loaded;
    config.random = httpasm_tls_random;
    config.time = httpasm_tls_time;
    config.alpn = (const uint8_t *)"\x08http/1.1";
    config.alpn_length = 9;
    if (!good || httpasm_tls13_server_config_init(&config, certificates, lengths, count, message, sizeof message) != 0) {
        fprintf(stderr, "relay: no credential in %s and %s\n", chain, key);
        exit(1);
    }
    return &config;
}

int main(int argc, char **argv)
{
    const int socks = argc == 3 && strcmp(argv[1], "socks5") == 0;
    if (!socks && ((argc != 3 && argc != 5) || strcmp(argv[1], "http") != 0))
        return 2;
    pp_script script;
    memset(&script, 0, sizeof script);
    script.origin = (uint16_t)atoi(argv[2]);
    script.socks = socks;
    script.tls = argc == 5 ? credential(argv[3], argv[4]) : NULL;
    const int port = pp_start(&script);
    if (port < 0) {
        fprintf(stderr, "relay: no port\n");
        return 1;
    }
    printf("%d\n", port);
    fflush(stdout);                                 /* (a file, mostly: cost.sh waits for the line) */
    for (;;)
        pause();
}
