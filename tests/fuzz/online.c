/*
 * online.c - fuzzes online.asm (M3 step 7d, the online verification) end to end: httpasm_chain_verify_online over
 * tests/native/online_pki.h's PKI - a root, a CA and a leaf whose authorityInfoAccess and cRLDistributionPoints name a
 * server thread of this process - each fetch answered either with the PKI's own object for its target (the genuine
 * answer) or with the input's next body (anything at all): what the online object does with each answer - reads it
 * as an OCSP response, a CRL for its store, a certificate or a certs-only message; keeps it, drops it on trial,
 * evicts for room - is driven by the input.
 *
 * The input: octet 0 the control - bit 0 HTTPASM_ONLINE_NO_OCSP, bit 1 _NO_CRLS, bit 2 the leaf alone (its CA from
 * caIssuers), bit 3 revocation not asked, bit 4 HTTPASM_REVOCATION_SOFT, bit 5 _END_ENTITY, bits 6-7 max_fetches - 1;
 * octet 1 which requests the PKI answers (bit i the i-th request in order: genuine; else the input's next body);
 * octet 2 max_octets in KiB (0: the default); the rest the bodies, each [2 octets: length, big-endian][the octets] -
 * a request finding none left is answered 404.
 *
 * For every input it requires:
 *   - each verification's answer 0 or -1 (the arguments are well-formed: never -2), -1's error one of the path errors;
 *   - the fetches within max_fetches each verification, and the cache within its bounds: its octets at most
 *     max_octets, its entries no more than the fetches made (an entry is one fetch's), its store's CRLs no more than
 *     its entries (each one a CRL entry's) and a room held exactly while the store holds a CRL;
 *   - a second verification on the same object, every request answered by the PKI now: valid when revocation and the
 *     issuer could be fetched (no NO_OCSP with NO_CRLS, no NO_ISSUERS case), an answer of 0 or -1 otherwise - the
 *     first verification's answers left no entry that shuts a genuine one out (a forged answer kept as fresh would);
 *   - with every request answered by the PKI and nothing forbidden, the first verification valid too;
 *   - (7d3b) the leaf's staple from the same object (httpasm_online_staple): -1, or a response someone served - the
 *     PKI's, or one of the input's bodies - copied whole, its expiry not before the staple's time, and -EMSGSIZE for a
 *     room one octet short of it (never -2).
 */
#include "fuzz.h"

#include <errno.h>
#include <pthread.h>

#include "../native/online_pki.h"

static on_pki pki;
static int listener;
static uint16_t port;

/* The server's script for the input at hand (set before its verification starts; the server reads it while the
 * verification waits in its fetch): the bodies, the genuine mask, the requests served so far. */
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static const uint8_t *bodies;
static size_t bodies_length, bodies_at;
static unsigned genuine_mask;
static unsigned requests;
static int all_genuine;

/* next_body: the input's next body (its octets in *length), or NULL when none is left. Under the lock. */
static const uint8_t *next_body(size_t *length)
{
    if (bodies_at + 2 > bodies_length)
        return NULL;
    size_t n = (size_t)bodies[bodies_at] << 8 | bodies[bodies_at + 1];
    if (n > bodies_length - bodies_at - 2)
        n = bodies_length - bodies_at - 2;
    const uint8_t *body = bodies + bodies_at + 2;
    bodies_at += 2 + n;
    *length = n;
    return body;
}

/* serve: the server thread: per connection, the request's head read, then the answer - the PKI's object for the
 * target when this request's bit is set (or every request is), else the input's next body - framed by
 * Content-Length (404 with none), the connection closed. */
static void *serve(void *unused)
{
    (void)unused;
    for (;;) {
        int fd = accept(listener, NULL, NULL);
        if (fd < 0)
            continue;
        char request[4096];
        size_t got = 0;
        int whole = 0;
        while (got < sizeof request && !whole) {
            ssize_t r = recv(fd, request + got, sizeof request - got, 0);
            if (r <= 0)
                break;
            got += (size_t)r;
            whole = memmem(request, got, "\r\n\r\n", 4) != NULL;
        }
        const char *space = memchr(request, ' ', got);
        const char *end = space != NULL ? memchr(space + 1, ' ', got - (size_t)(space + 1 - request)) : NULL;
        size_t length = 0;
        const uint8_t *body = NULL;
        pthread_mutex_lock(&lock);
        unsigned index = requests++;
        int genuine = all_genuine || (index < 8 && (genuine_mask >> index & 1));
        if (genuine && end != NULL)
            body = on_pki_route(&pki, (const uint8_t *)space + 1, (size_t)(end - space - 1), &length);
        else if (!genuine)
            body = next_body(&length);
        pthread_mutex_unlock(&lock);
        char head[128];
        int h = body != NULL ? snprintf(head, sizeof head, "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n", length)
                             : snprintf(head, sizeof head, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        if (on_send_all(fd, head, (size_t)h) == 0 && body != NULL)
            on_send_all(fd, body, length);
        close(fd);
    }
    return NULL;
}

/* LLVMFuzzerInitialize: the listening socket, the PKI for its port, the server thread. Aborts if they fail. */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    listener = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in at = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t len = sizeof at;
    FUZZ_CHECK(listener >= 0 && bind(listener, (struct sockaddr *)&at, sizeof at) == 0 && listen(listener, 16) == 0
                   && getsockname(listener, (struct sockaddr *)&at, &len) == 0,
               "the listener: %d", errno);
    port = ntohs(at.sin_port);
    on_pki_make(&pki, port);
    pthread_t t;
    FUZZ_CHECK(pthread_create(&t, NULL, serve, NULL) == 0, "the server thread");
    return 0;
}

/* verify: one verification on online over the PKI as the control says, its answer checked (0 or -1, an error of
 * the path's). Returns the answer. */
static int verify(httpasm_online *online, unsigned control, httpasm_chain_result *result)
{
    static httpasm_trust_store store;
    static uint8_t store_room[16384];
    static uint8_t work[1 << 20];
    FUZZ_CHECK(httpasm_trust_store_init(&store, store_room, sizeof store_room) == 0
                   && httpasm_trust_store_add(&store, pki.root, pki.root_length) == 1,
               "the root");
    const uint8_t *chain[2] = { pki.leaf, pki.ca };
    size_t lengths[2] = { pki.leaf_length, pki.ca_length };
    size_t count = (control & 4) ? 1 : 2;
    httpasm_revocation revocation;
    memset(&revocation, 0, sizeof revocation);
    revocation.flags = ((control & 16) ? HTTPASM_REVOCATION_SOFT : 0) | ((control & 32) ? HTTPASM_REVOCATION_END_ENTITY : 0);
    httpasm_path_options options;
    memset(&options, 0, sizeof options);
    options.time = ON_TIME;
    options.revocation = (control & 8) ? NULL : &revocation;
    size_t room = httpasm_online_work(count);
    FUZZ_CHECK(room <= sizeof work, "the work room: %zu", room);
    int status = httpasm_chain_verify_online(result, online, &store, chain, lengths, count, &options, work, room);
    FUZZ_CHECK(status == 0 || status == -1, "answer %d", status);
    if (status == 0)
        FUZZ_CHECK(result->path.error == 0, "valid with error %d", result->path.error);
    else
        FUZZ_CHECK(result->path.error >= 1 && result->path.error <= 23 && result->path.error != HTTPASM_PATH_ERROR_WORK,
                   "error %d", result->path.error);
    return status;
}

/* staple: (7d3b) the leaf's staple from online, every answer genuine now - checked: -1 (nothing to staple: the chain
 * not valid, or no response decided the leaf - a CRL the cache holds may have), or a response's octets copied whole
 * that someone served: the PKI's genuine one about the leaf, or one of the input's bodies (only an authentic response
 * decides, and an input's can be one by carrying the genuine signed data with its unsigned parts changed), its expiry
 * not before the staple's time; then a room one octet short of it is -EMSGSIZE. Never -2: the arguments are
 * well-formed, and the room (128 KiB) holds any body an input can carry.
 *   online  the object; input, n  the whole input (its bodies from octet 3). */
static void staple(httpasm_online *online, const uint8_t *input, size_t n)
{
    static httpasm_trust_store store;
    static uint8_t store_room[16384];
    static uint8_t work[1 << 20];
    static uint8_t out[1 << 17];
    FUZZ_CHECK(httpasm_trust_store_init(&store, store_room, sizeof store_room) == 0
                   && httpasm_trust_store_add(&store, pki.root, pki.root_length) == 1,
               "the staple's root");
    const uint8_t *chain[2] = { pki.leaf, pki.ca };
    size_t lengths[2] = { pki.leaf_length, pki.ca_length };
    size_t room = httpasm_online_work(2);
    httpasm_chain_result result;
    int64_t expires = 0;
    int64_t octets = httpasm_online_staple(online, &result, &store, chain, lengths, 2, ON_TIME, out, sizeof out, &expires, work, room);
    FUZZ_CHECK(octets == -1 || (octets > 0 && (size_t)octets <= sizeof out), "staple %lld", (long long)octets);
    if (octets <= 0)
        return;
    FUZZ_CHECK(expires >= ON_TIME, "a staple fresh until %lld only", (long long)expires);
    int served = (size_t)octets == pki.leaf_ocsp_length && memcmp(out, pki.leaf_ocsp, pki.leaf_ocsp_length) == 0;
    for (size_t at = 3; !served && at + 2 <= n;) {
        size_t length = (size_t)input[at] << 8 | input[at + 1];
        if (length > n - at - 2)
            length = n - at - 2;
        served = (size_t)octets == length && memcmp(out, input + at + 2, length) == 0;
        at += 2 + length;
    }
    FUZZ_CHECK(served, "a staple of %lld octets no one served", (long long)octets);
    int64_t shorter = httpasm_online_staple(online, &result, &store, chain, lengths, 2, ON_TIME, out, (size_t)octets - 1, NULL,
                                            work, room);
    FUZZ_CHECK(shorter == -EMSGSIZE, "a room one octet short: %lld", (long long)shorter);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t n)
{
    if (n < 3 || n > FUZZ_MAX)
        return 0;
    unsigned control = data[0];
    httpasm_online_options settings;
    memset(&settings, 0, sizeof settings);
    settings.fetch.flags = HTTPASM_FETCH_ALLOW_LOOPBACK;
    settings.fetch.timeout_ms = 2000;
    settings.fetch.total_ms = 4000;
    settings.flags = control & 3;
    settings.max_fetches = ((control >> 6) & 3) + 1;
    settings.max_octets = data[2] != 0 ? (uint64_t)data[2] << 10 : 0;
    settings.max_body = data[2] != 0 ? (uint32_t)data[2] << 10 : 0;
    httpasm_online *online = httpasm_online_create(&settings, NULL);
    FUZZ_CHECK(online != NULL, "the object");
    uint64_t max_octets = data[2] != 0 ? (uint64_t)data[2] << 10 : HTTPASM_ONLINE_MAX_OCTETS;

    pthread_mutex_lock(&lock);
    bodies = data + 3;
    bodies_length = n - 3;
    bodies_at = 0;
    genuine_mask = data[1];
    requests = 0;
    all_genuine = 0;
    pthread_mutex_unlock(&lock);
    httpasm_chain_result result;
    int first = verify(online, control, &result);
    httpasm_online_stats stats;
    httpasm_online_stats_get(online, &stats);
    FUZZ_CHECK(stats.fetches <= settings.max_fetches, "%llu fetches of %u", (unsigned long long)stats.fetches, settings.max_fetches);
    FUZZ_CHECK(stats.octets <= max_octets && stats.entries <= stats.fetches, "%llu octets, %llu entries, %llu fetches",
               (unsigned long long)stats.octets, (unsigned long long)stats.entries, (unsigned long long)stats.fetches);
    /* the store holds a CRL entry's CRLs alone (one more would be consulted with no entry to drop it), and a room only
       while it holds one */
    FUZZ_CHECK(stats.crls <= stats.entries && (stats.crls == 0) == (stats.room == 0), "%llu CRLs of %llu entries, a room of %llu",
               (unsigned long long)stats.crls, (unsigned long long)stats.entries, (unsigned long long)stats.room);
    /* every request genuine and nothing forbidden: valid (the bound fetches every answer a chain needs: the CA's and
       the leaf's responses, or their CRLs, or the CA itself and both responses - four) */
    int forbidden = (control & 3) == 3 || (data[2] != 0);
    if (data[1] == 0xFF && !forbidden && settings.max_fetches == 4)
        FUZZ_CHECK(first == 0, "every answer genuine, the verdict %d at %d", result.path.error, result.path.index);

    /* the same verification again, every answer genuine now: nothing the first kept may shut a genuine answer out */
    pthread_mutex_lock(&lock);
    all_genuine = 1;
    pthread_mutex_unlock(&lock);
    httpasm_online_stats before;
    httpasm_online_stats_get(online, &before);
    int second = verify(online, control, &result);
    httpasm_online_stats_get(online, &stats);
    FUZZ_CHECK(stats.fetches - before.fetches <= settings.max_fetches, "the second's fetches");
    FUZZ_CHECK(stats.octets <= max_octets, "%llu octets", (unsigned long long)stats.octets);
    FUZZ_CHECK(stats.crls <= stats.entries && (stats.crls == 0) == (stats.room == 0), "the second's store: %llu CRLs, a room of %llu",
               (unsigned long long)stats.crls, (unsigned long long)stats.room);
    if (!forbidden && settings.max_fetches == 4)
        FUZZ_CHECK(second == 0, "a genuine second verification, the verdict %d at %d", result.path.error, result.path.index);
    staple(online, data, n);
    httpasm_online_destroy(online);
    return 0;
}
