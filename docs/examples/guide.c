/* =============================================================================
 * guide.c - the C blocks of the guide's pages, compiled: each block stands word for word (verify.sh writes it into
 * PAGE-NUMBER.inc) inside a function that has what its page says before it. So no page can show a call that httpasm.h does
 * not have, or a field that has another name by now. Compiled and never run: what the whole programs do is what the
 * examples' own pages are for.
 *
 * verify.sh compiles this file with every warning an error, and names a block that no function here takes, and a function
 * whose block is gone from its page.
 * ============================================================================= */
#include <arpa/inet.h>
#include <stdint.h>
#include <string.h>
#include "httpasm.h"

/* Validating certificates, "On a client": a configuration, and a store that was loaded before. */
int certificates_1(httpasm_tls13_client_config config, httpasm_trust_store *store);
int certificates_1(httpasm_tls13_client_config config, httpasm_trust_store *store)
{
#include "certificates-1.inc"
    return config.trust != NULL;
}

/* Validating certificates, "Fetching what is missing": the options that the page leaves to the program. */
int certificates_2(httpasm_tls13_client_config config, httpasm_online_options options, size_t chain_max);
int certificates_2(httpasm_tls13_client_config config, httpasm_online_options options, size_t chain_max)
{
    int error;
#include "certificates-2.inc"
    return config.verify != NULL;
}

/* The client, its first block: whole by itself. */
int client_1(void);
int client_1(void)
{
#include "client-1.inc"
    return address.port;
}

/* The client, its second block: a connected client, and a content. */
int client_2(httpasm_client *client, const uint8_t *body, size_t body_length);
int client_2(httpasm_client *client, const uint8_t *body, size_t body_length)
{
#include "client-2.inc"
    return result;
}

/* The client, its third block: a connected client. */
int client_3(httpasm_client *client);
int client_3(httpasm_client *client)
{
#include "client-3.inc"
    return 0;
}

/* The client, its fourth block: an address, a request and room for the response. */
int client_4(httpasm_address address, httpasm_request request, httpasm_client_response response);
int client_4(httpasm_address address, httpasm_request request, httpasm_client_response response)
{
#include "client-4.inc"
    return result;
}

/* Getting started: whole by itself. */
int getting_started_1(void);
int getting_started_1(void)
{
#include "getting-started-1.inc"
    return 0;
}

/* HTTPS: a key in PEM and a chain of certificates in DER. */
int https_1(const uint8_t *key_pem, size_t key_length, const uint8_t *const *chain, const size_t *lengths, size_t count);
int https_1(const uint8_t *key_pem, size_t key_length, const uint8_t *const *chain, const size_t *lengths, size_t count)
{
#include "https-1.inc"
    return made;
}

/* HTTPS, "Judging clients' certificates": the function that the server asks, whole, and how a program hands a question to a thread of its own. */
int hand_over(void *context, httpasm_tls_question *question, const httpasm_tls13_connection *tls);
#include "https-2.inc"
httpasm_tls_judge_fn https_2(void);
httpasm_tls_judge_fn https_2(void)
{
    return judge;
}

/* HTTPS, what that thread does with the question: what it knows of a client, and how it finds that by the certificates, are the program's own. */
struct client;
struct client *client_by_certificates(const uint8_t *list, size_t length);
void https_3(httpasm_tls_question *question, const httpasm_tls13_connection *tls);
void https_3(httpasm_tls_question *question, const httpasm_tls13_connection *tls)
{
#include "https-3.inc"
}

/* The server: a handler of the program's own. */
int server_1(httpasm_handler handler);
int server_1(httpasm_handler handler)
{
#include "server-1.inc"
    return error;
}

/* The server, what a program keeps of a connection: what it holds of a client is its own, and so is how that is made and given back. */
struct client *client_new(httpasm_exchange *exchange);
void client_free(struct client *client);
struct client *server_2(httpasm_exchange *exchange);
struct client *server_2(httpasm_exchange *exchange)
{
#include "server-2.inc"
    return client;
}

/* The server, "Large answers": a file that the program has in memory, and what it does once nobody reads it any more. */
struct file {
    const uint8_t *octets;
    size_t length;
};
int server_3(httpasm_exchange *exchange, const httpasm_field *fields, struct file *file, void (*file_released)(void *));
int server_3(httpasm_exchange *exchange, const httpasm_field *fields, struct file *file, void (*file_released)(void *))
{
#include "server-3.inc"
    return rc;
}

/* The server, "An answer in parts": a deferred request, one event of many, and whether it is the first. */
int64_t server_4(httpasm_exchange *exchange, const httpasm_field *fields, const uint8_t *event, size_t event_length, int first);
int64_t server_4(httpasm_exchange *exchange, const httpasm_field *fields, const uint8_t *event, size_t event_length, int first)
{
#include "server-4.inc"
    return waits;
}

/* The server, "Targets that are no URIs": the options of the page's first block. */
uint32_t server_5(httpasm_server_options options);
uint32_t server_5(httpasm_server_options options)
{
#include "server-5.inc"
    return options.limits.flags;
}

/* The server, "Limits for the parts of a head": the options of the page's first block. */
uint32_t server_6(httpasm_server_options options);
uint32_t server_6(httpasm_server_options options)
{
#include "server-6.inc"
    return options.limits.max_line;
}

/* The server, "HTTP/2's limits": the options of the page's first block. */
uint32_t server_7(httpasm_server_options options);
uint32_t server_7(httpasm_server_options options)
{
#include "server-7.inc"
    return options.h2.max_streams;
}

/* The server, "How long a client is waited for": the options of the page's first block. */
uint32_t server_8(httpasm_server_options options);
uint32_t server_8(httpasm_server_options options)
{
#include "server-8.inc"
    return options.times.keep_alive_ms;
}

/* The server, "How many clients there may be": the options of the page's first block. */
uint32_t server_9(httpasm_server_options options);
uint32_t server_9(httpasm_server_options options)
{
#include "server-9.inc"
    return options.max_connections;
}

/* CPU tiers, of the architecture's pages: whole by itself. */
int cpu_tiers_1(void);
int cpu_tiers_1(void)
{
#include "cpu-tiers-1.inc"
    return found == used;
}
