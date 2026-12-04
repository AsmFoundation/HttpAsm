/*
 * suite_rivals.c - the rivals suite: HttpAsm's parsers beside the ones others run, on the same
 * inputs, in the same process, on the same core (docs/DESIGN.md phase H step 2: "a
 * single-thread benchmark harness ... against picohttpparser, llhttp and nghttp2").
 *
 *   HTTP/1.1 request heads: httpasm_h1_parse_request; picohttpparser's phr_parse_request (h2o);
 *   llhttp (Node.js), with callbacks that keep every span, which is what a server needs and
 *   what the other two hand back anyway.
 *   HTTP/1.1 response heads (the client's side): httpasm_h1_parse_response; picohttpparser's
 *   phr_parse_response; llhttp in its response mode, every span kept the same way.
 *   HPACK header blocks: httpasm_hpack_decode; nghttp2's nghttp2_hd_inflate_hd3.
 *
 * HttpAsm runs at its best tier and at v1; the rivals are the sources tests/tools.sh pins (the
 * differential fuzzers' references), compiled by benchmarks/bench.sh with -O3 -march=native,
 * their best: picohttpparser's and llhttp's SSE4.2 paths need it. Mind what each one does:
 * picohttpparser splits a head into lines and checks almost nothing else; llhttp checks the
 * grammar; HttpAsm also applies RFC 9112's semantics (target and Host grammar, field names and
 * values, every framing rule, known-field ids).
 */
#include <arpa/inet.h>
#include <dlfcn.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include <llhttp.h>
#include <nghttp2/nghttp2.h>
#include <picohttpparser.h>

#include "bench.h"

#define MAX_FIELDS 64

/* ---- HTTP/1.1 request heads. */

/* bench_h1_request: httpasm_h1_parse_request on the case's head, `calls` times (bench.h: the
 * tiers suite runs it too). */
void bench_h1_request(const bench_build *b, const bench_case *c, long calls)
{
    static httpasm_field fields[MAX_FIELDS];
    httpasm_h1_limits limits = { .max_fields = MAX_FIELDS };
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        httpasm_request q;
        size_t scan = 0;
        total += (size_t)b->api.httpasm_h1_parse_request(c->data, c->length, &scan, &limits, &q, fields);
    }
    bench_sink = total;
}

/* pico_h1: picohttpparser's phr_parse_request on the case's head, `calls` times. */
static void pico_h1(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    struct phr_header headers[MAX_FIELDS];
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        const char *method, *path;
        size_t method_length, path_length, count = MAX_FIELDS;
        int minor;
        total += (size_t)phr_parse_request((const char *)c->data, c->length, &method, &method_length, &path, &path_length, &minor, headers,
                                           &count, 0);
    }
    bench_sink = total;
}

/* llhttp's spans, kept as a server would keep them. */
static struct {
    const char *at[2 * MAX_FIELDS + 2];
    size_t length[2 * MAX_FIELDS + 2];
    size_t count;
} spans;

/* keep: llhttp's span callback: records the span. Returns 0 (go on). */
static int keep(llhttp_t *p, const char *at, size_t n)
{
    (void)p;
    if (spans.count < sizeof spans.at / sizeof spans.at[0]) {
        spans.at[spans.count] = at;
        spans.length[spans.count++] = n;
    }
    return 0;
}

/* headers_done: llhttp's end-of-head callback: pauses, so the head is what is measured, as for
 * the others. Returns HPE_PAUSED. */
static int headers_done(llhttp_t *p)
{
    (void)p;
    return HPE_PAUSED;
}

/* llhttp_h1: llhttp on the case's head, `calls` times, every span kept. */
static void llhttp_h1(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    static llhttp_settings_t settings;
    static int ready;
    if (!ready) {
        llhttp_settings_init(&settings);
        settings.on_method = keep;
        settings.on_url = keep;
        settings.on_header_field = keep;
        settings.on_header_value = keep;
        settings.on_headers_complete = headers_done;
        ready = 1;
    }
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        llhttp_t parser;
        spans.count = 0;
        llhttp_init(&parser, HTTP_REQUEST, &settings);
        total += (size_t)llhttp_execute(&parser, (const char *)c->data, c->length) + spans.count;
    }
    bench_sink = total;
}

static const bench_rival h1_rivals[] = {
    { "picohttpparser dd573d8", pico_h1 },
    { "llhttp 9.4.4", llhttp_h1 },
};

/* The inputs: a minimal request, a browser's navigation request, an API call with a bearer
 * token. Realistic shapes, fixed octets. */
const char bench_small_request[] = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
const char bench_browser_request[] =
    "GET /articles/2026/11/assembly-http-parsers?ref=home&utm_source=feed HTTP/1.1\r\n"
    "Host: www.example.com\r\n"
    "Connection: keep-alive\r\n"
    "sec-ch-ua: \"Chromium\";v=\"142\", \"Google Chrome\";v=\"142\", \"Not_A Brand\";v=\"99\"\r\n"
    "sec-ch-ua-mobile: ?0\r\n"
    "sec-ch-ua-platform: \"Windows\"\r\n"
    "Upgrade-Insecure-Requests: 1\r\n"
    "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36\r\n"
    "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8\r\n"
    "Sec-Fetch-Site: same-origin\r\n"
    "Sec-Fetch-Mode: navigate\r\n"
    "Sec-Fetch-User: ?1\r\n"
    "Sec-Fetch-Dest: document\r\n"
    "Referer: https://www.example.com/\r\n"
    "Accept-Encoding: gzip, deflate, br, zstd\r\n"
    "Accept-Language: en-US,en;q=0.9,he;q=0.8\r\n"
    "Cookie: session=7f3a9c2e8b1d4f6a0e5c9b2d7a4f1e8c; theme=dark; consent=1; _ga=GA1.1.1234567890.1764115200\r\n"
    "\r\n";
const char bench_api_request[] =
    "POST /api/v2/orders/12345/items HTTP/1.1\r\n"
    "Host: api.example.com\r\n"
    "Authorization: Bearer eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNzY0MTE1MjAw"
    "LCJleHAiOjE3NjQxMTg4MDAsInNjb3BlIjoib3JkZXJzOndyaXRlIn0.c2lnbmF0dXJlLXBsYWNlaG9sZGVyLWZvci1iZW5jaG1hcmstb25seQ\r\n"
    "Content-Type: application/json; charset=utf-8\r\n"
    "Content-Length: 128\r\n"
    "Accept: application/json\r\n"
    "X-Request-Id: 4b8e2c6a-91f3-4d7e-b5a0-2f6c8d1e9a37\r\n"
    "Idempotency-Key: 0f9c1b2a-3d4e-5f60-7182-93a4b5c6d7e8\r\n"
    "\r\n";

/* ---- HTTP/1.1 response heads (the client's side). */

/* The response head (bench.h): a typical 200 for a page, twelve fields. Fixed octets. */
static const char response_head[] =
    "HTTP/1.1 200 OK\r\n"
    "Date: Thu, 26 Nov 2026 16:30:00 GMT\r\n"
    "Content-Type: text/html; charset=utf-8\r\n"
    "Content-Length: 48213\r\n"
    "Cache-Control: private, max-age=0, must-revalidate\r\n"
    "ETag: \"5f3a9c2e8b1d4f6a0e5c9b2d7a4f1e8c\"\r\n"
    "Last-Modified: Wed, 25 Nov 2026 09:12:44 GMT\r\n"
    "Vary: Accept-Encoding, Cookie\r\n"
    "Set-Cookie: session=7f3a9c2e8b1d4f6a0e5c9b2d7a4f1e8c; Path=/; Secure; HttpOnly; SameSite=Lax\r\n"
    "Strict-Transport-Security: max-age=63072000; includeSubDomains; preload\r\n"
    "X-Content-Type-Options: nosniff\r\n"
    "Server: example\r\n"
    "\r\n";

/* bench_response: the writable copy of the response head (bench.h), made on the first call: the
 * parser may write its buffer, and a string literal may sit in read-only memory.
 *   length  out: the head's length. Returns the copy. */
uint8_t *bench_response(size_t *length)
{
    static uint8_t copy[sizeof response_head];
    static int made;
    if (!made) {
        memcpy(copy, response_head, sizeof response_head);
        made = 1;
    }
    *length = sizeof response_head - 1;
    return copy;
}

/* bench_h1_response: httpasm_h1_parse_response on the case's head, `calls` times (bench.h: the
 * parsers and tiers suites run it too). The head holds no obs-fold, so no call writes it and
 * every call parses the same octets. */
void bench_h1_response(const bench_build *b, const bench_case *c, long calls)
{
    static httpasm_field fields[MAX_FIELDS];
    httpasm_h1_limits limits = { .max_fields = MAX_FIELDS };
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        httpasm_response_head head;
        size_t scan = 0;
        total += (size_t)b->api.httpasm_h1_parse_response((uint8_t *)c->data, c->length, &scan, &limits, HTTPASM_METHOD_GET, &head,
                                                          fields);
    }
    bench_sink = total;
}

/* pico_h1_response: picohttpparser's phr_parse_response on the case's head, `calls` times. */
static void pico_h1_response(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    struct phr_header headers[MAX_FIELDS];
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        const char *reason;
        size_t reason_length, count = MAX_FIELDS;
        int minor, status;
        total += (size_t)phr_parse_response((const char *)c->data, c->length, &minor, &status, &reason, &reason_length, headers, &count,
                                            0);
    }
    bench_sink = total;
}

/* llhttp_h1_response: llhttp in its response mode on the case's head, `calls` times, every span
 * (the reason, each name and value) kept; it pauses at the head's end (headers_done), before the
 * body the head announces. */
static void llhttp_h1_response(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    static llhttp_settings_t settings;
    static int ready;
    if (!ready) {
        llhttp_settings_init(&settings);
        settings.on_status = keep;
        settings.on_header_field = keep;
        settings.on_header_value = keep;
        settings.on_headers_complete = headers_done;
        ready = 1;
    }
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        llhttp_t parser;
        spans.count = 0;
        llhttp_init(&parser, HTTP_RESPONSE, &settings);
        total += (size_t)llhttp_execute(&parser, (const char *)c->data, c->length) + spans.count;
    }
    bench_sink = total;
}

static const bench_rival h1_response_rivals[] = {
    { "picohttpparser dd573d8", pico_h1_response },
    { "llhttp 9.4.4", llhttp_h1_response },
};

/* ---- Hashes: SHA-256, SHA-512 and SHA-384 against OpenSSL's, the reference M2 measures every
 * primitive by. */

/* bench_sha_input: the hash cases' octets (bench.h): 16 KiB from a fixed xorshift, made once. */
const uint8_t *bench_sha_input(void)
{
    static uint8_t input[16384];
    static int made;
    if (!made) {
        uint64_t x = 0x243F6A8885A308D3u;
        for (size_t i = 0; i < sizeof input; i++) {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            input[i] = (uint8_t)x;
        }
        made = 1;
    }
    return input;
}

/* bench_sha256: httpasm_sha256 of the case's message, `calls` times (bench.h). */
void bench_sha256(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t digest[32];
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        b->api.httpasm_sha256(c->data, c->length, digest);
        total += digest[0];
    }
    bench_sink = total;
}

/* OpenSSL's libcrypto, loaded at run time (the machine's own: the benchmark needs no headers
 * and builds no OpenSSL), and its one-shot SHA256, which picks the SHA extensions or its
 * AVX2/SSSE3 code by OPENSSL_ia32cap as it does for any application. */
typedef unsigned char *(*openssl_sha256_fn)(const unsigned char *data, size_t length, unsigned char *digest);
static openssl_sha256_fn openssl_sha256_call;
static char openssl_name[64];

/* openssl_load: loads libcrypto.so.3 and finds SHA256 and the version text, once. Returns 0, or
 * -1 (with the reason on stderr) when the machine has no OpenSSL 3: the cases then run without
 * this rival. */
static int openssl_load(void)
{
    static int state;                       /* 0 not tried, 1 loaded, -1 absent */
    if (state != 0)
        return state > 0 ? 0 : -1;
    state = -1;
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL);
    if (crypto == NULL) {
        fprintf(stderr, "bench: rivals: no libcrypto.so.3 (%s): the hash cases run without OpenSSL\n", dlerror());
        return -1;
    }
    openssl_sha256_call = (openssl_sha256_fn)dlsym(crypto, "SHA256");
    const char *(*version)(int) = (const char *(*)(int))dlsym(crypto, "OpenSSL_version");
    if (openssl_sha256_call == NULL || version == NULL) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks SHA256 or OpenSSL_version\n");
        return -1;
    }
    /* "OpenSSL 3.0.13 30 Jan 2024": the name and version, the date left out. */
    snprintf(openssl_name, sizeof openssl_name, "%s", version(0));
    char *space = strchr(openssl_name, ' ');
    if (space != NULL && (space = strchr(space + 1, ' ')) != NULL)
        *space = '\0';
    state = 1;
    return 0;
}

/* openssl_sha256: OpenSSL's SHA256 of the case's message, `calls` times. */
static void openssl_sha256(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    unsigned char digest[32];
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        openssl_sha256_call(c->data, c->length, digest);
        total += digest[0];
    }
    bench_sink = total;
}

static bench_rival sha256_rivals[] = {
    { openssl_name, openssl_sha256 },
};

/* bench_sha512: httpasm_sha512 of the case's message, `calls` times (bench.h). */
void bench_sha512(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t digest[64];
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        b->api.httpasm_sha512(c->data, c->length, digest);
        total += digest[0];
    }
    bench_sink = total;
}

/* bench_sha384: httpasm_sha384 of the case's message, `calls` times (bench.h). */
void bench_sha384(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t digest[48];
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        b->api.httpasm_sha384(c->data, c->length, digest);
        total += digest[0];
    }
    bench_sink = total;
}

/* OpenSSL's one-shot SHA512 and SHA384 (the same signature as SHA256's), found by
 * openssl_load_sha512: its compression picks AVX2 with BMI2, AVX or the scalar code by
 * OPENSSL_ia32cap, as for any application. */
static openssl_sha256_fn openssl_sha512_call;
static openssl_sha256_fn openssl_sha384_call;

/* openssl_load_sha512: SHA512 and SHA384 from the libcrypto openssl_load found. Returns 0, or -1
 * (with the reason on stderr) when either is missing: the cases then run without this rival. */
static int openssl_load_sha512(void)
{
    if (openssl_load() != 0)
        return -1;
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
    openssl_sha512_call = crypto ? (openssl_sha256_fn)dlsym(crypto, "SHA512") : NULL;
    openssl_sha384_call = crypto ? (openssl_sha256_fn)dlsym(crypto, "SHA384") : NULL;
    if (openssl_sha512_call == NULL || openssl_sha384_call == NULL) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks SHA512 or SHA384\n");
        return -1;
    }
    return 0;
}

/* bench_sha3_256: see bench.h. */
void bench_sha3_256(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t digest[32];
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        b->api.httpasm_sha3_256(c->data, c->length, digest);
        total += digest[0];
    }
    bench_sink = total;
}

/* bench_shake128: see bench.h. */
void bench_shake128(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t out[32];
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        b->api.httpasm_shake128(c->data, c->length, out, sizeof out);
        total += out[0];
    }
    bench_sink = total;
}

/* OpenSSL's SHA-3 (3.0.13: keccak1600-x86_64, its scalar code, on this CPU) has no one-call
 * function like SHA512: EVP with the algorithm fetched once (EVP_MD_fetch) and one EVP_MD_CTX
 * reused, so each call is EVP_DigestInit_ex, EVP_DigestUpdate and EVP_DigestFinal_ex (or
 * EVP_DigestFinalXOF): what a careful caller does, without the per-call fetch EVP_Digest makes. */
typedef void *(*openssl_md_fetch_fn)(void *libctx, const char *name, const char *properties);
typedef void *(*openssl_md_ctx_new_fn0)(void);
typedef int (*openssl_digest_init_ex_fn)(void *ctx, const void *md, void *engine);
typedef int (*openssl_digest_update_fn)(void *ctx, const void *data, size_t n);
typedef int (*openssl_digest_final_ex_fn)(void *ctx, unsigned char *md, unsigned int *size);
typedef int (*openssl_digest_final_xof_fn)(void *ctx, unsigned char *md, size_t size);
static openssl_digest_init_ex_fn openssl_sha3_init;
static openssl_digest_update_fn openssl_sha3_update;
static openssl_digest_final_ex_fn openssl_sha3_final;
static openssl_digest_final_xof_fn openssl_sha3_final_xof;
static void *openssl_sha3_ctx, *openssl_sha3_256_md, *openssl_shake128_md;

/* openssl_load_sha3: the EVP calls, SHA3-256 and SHAKE128 fetched, one context made (kept for
 * the process). Returns 0, or -1 (the cases then run without this rival). */
static int openssl_load_sha3(void)
{
    if (openssl_load() != 0)
        return -1;
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
    if (crypto == NULL)
        return -1;
    openssl_md_fetch_fn fetch = (openssl_md_fetch_fn)dlsym(crypto, "EVP_MD_fetch");
    openssl_md_ctx_new_fn0 ctx_new = (openssl_md_ctx_new_fn0)dlsym(crypto, "EVP_MD_CTX_new");
    openssl_sha3_init = (openssl_digest_init_ex_fn)dlsym(crypto, "EVP_DigestInit_ex");
    openssl_sha3_update = (openssl_digest_update_fn)dlsym(crypto, "EVP_DigestUpdate");
    openssl_sha3_final = (openssl_digest_final_ex_fn)dlsym(crypto, "EVP_DigestFinal_ex");
    openssl_sha3_final_xof = (openssl_digest_final_xof_fn)dlsym(crypto, "EVP_DigestFinalXOF");
    if (!fetch || !ctx_new || !openssl_sha3_init || !openssl_sha3_update || !openssl_sha3_final || !openssl_sha3_final_xof) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks the EVP digest functions\n");
        return -1;
    }
    openssl_sha3_256_md = fetch(NULL, "SHA3-256", NULL);
    openssl_shake128_md = fetch(NULL, "SHAKE128", NULL);
    openssl_sha3_ctx = ctx_new();
    if (!openssl_sha3_256_md || !openssl_shake128_md || !openssl_sha3_ctx) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 did not fetch SHA3-256 and SHAKE128\n");
        return -1;
    }
    return 0;
}

/* openssl_sha3_256: OpenSSL's SHA3-256 of the case's message, `calls` times. */
static void openssl_sha3_256(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    unsigned char digest[32];
    unsigned int size = 0;
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        openssl_sha3_init(openssl_sha3_ctx, openssl_sha3_256_md, NULL);
        openssl_sha3_update(openssl_sha3_ctx, c->data, c->length);
        openssl_sha3_final(openssl_sha3_ctx, digest, &size);
        total += digest[0];
    }
    bench_sink = total;
}

/* openssl_shake128: 32 octets of OpenSSL's SHAKE128 of the case's message, `calls` times. */
static void openssl_shake128(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    unsigned char out[32];
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        openssl_sha3_init(openssl_sha3_ctx, openssl_shake128_md, NULL);
        openssl_sha3_update(openssl_sha3_ctx, c->data, c->length);
        openssl_sha3_final_xof(openssl_sha3_ctx, out, sizeof out);
        total += out[0];
    }
    bench_sink = total;
}

static bench_rival sha3_256_rivals[] = {
    { openssl_name, openssl_sha3_256 },
};

static bench_rival shake128_rivals[] = {
    { openssl_name, openssl_shake128 },
};

/* openssl_sha512: OpenSSL's SHA512 of the case's message, `calls` times. */
static void openssl_sha512(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    unsigned char digest[64];
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        openssl_sha512_call(c->data, c->length, digest);
        total += digest[0];
    }
    bench_sink = total;
}

/* openssl_sha384: OpenSSL's SHA384 of the case's message, `calls` times. */
static void openssl_sha384(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    unsigned char digest[48];
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        openssl_sha384_call(c->data, c->length, digest);
        total += digest[0];
    }
    bench_sink = total;
}

static bench_rival sha512_rivals[] = {
    { openssl_name, openssl_sha512 },
};

static bench_rival sha384_rivals[] = {
    { openssl_name, openssl_sha384 },
};

/* The MAC cases' key: 32 octets, a TLS 1.3 traffic secret's size. */
static const uint8_t mac_key[32] = { 0x0b, 0x1c, 0x2d, 0x3e, 0x4f, 0x50, 0x61, 0x72, 0x83, 0x94, 0xa5, 0xb6, 0xc7, 0xd8, 0xe9, 0xfa,
                                     0x0b, 0x1c, 0x2d, 0x3e, 0x4f, 0x50, 0x61, 0x72, 0x83, 0x94, 0xa5, 0xb6, 0xc7, 0xd8, 0xe9, 0xfa };

/* bench_hmac_sha256: httpasm_hmac_sha256 of the case's message under mac_key (bench.h). */
void bench_hmac_sha256(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t mac[32];
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        b->api.httpasm_hmac_sha256(mac_key, sizeof mac_key, c->data, c->length, mac);
        total += mac[0];
    }
    bench_sink = total;
}

/* bench_hkdf_expand: httpasm_hkdf_sha256_expand of c->octets octets, info = the case's data
 * (bench.h). */
void bench_hkdf_expand(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t okm[64];
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        total += (size_t)b->api.httpasm_hkdf_sha256_expand(mac_key, sizeof mac_key, c->data, c->length, okm, c->octets);
        total += okm[0];
    }
    bench_sink = total;
}

/* OpenSSL's one-shot HMAC() with EVP_sha256(), found by openssl_load_hmac. */
typedef const void *(*openssl_md_fn)(void);
typedef unsigned char *(*openssl_hmac_fn)(const void *md, const void *key, int key_length, const unsigned char *data, size_t n,
                                          unsigned char *mac, unsigned int *mac_length);
static openssl_hmac_fn openssl_hmac_call;
static const void *openssl_sha256_md;

/* openssl_load_hmac: HMAC and EVP_sha256 from the libcrypto openssl_load found. Returns 0, or -1
 * (the HMAC case then runs without this rival). */
static int openssl_load_hmac(void)
{
    if (openssl_load() != 0)
        return -1;
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
    openssl_hmac_call = crypto ? (openssl_hmac_fn)dlsym(crypto, "HMAC") : NULL;
    openssl_md_fn md = crypto ? (openssl_md_fn)dlsym(crypto, "EVP_sha256") : NULL;
    if (openssl_hmac_call == NULL || md == NULL) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks HMAC or EVP_sha256\n");
        return -1;
    }
    openssl_sha256_md = md();
    return 0;
}

/* openssl_hmac_sha256: OpenSSL's HMAC-SHA256 of the case's message under mac_key, `calls` times. */
static void openssl_hmac_sha256(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    unsigned char mac[32];
    unsigned int length = 0;
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        openssl_hmac_call(openssl_sha256_md, mac_key, (int)sizeof mac_key, c->data, c->length, mac, &length);
        total += mac[0];
    }
    bench_sink = total;
}

static bench_rival hmac_rivals[] = {
    { openssl_name, openssl_hmac_sha256 },
};

/* ---- SHA-1 and HMAC-SHA-1 (M3 step 2: PKCS #12's MAC and key derivation, PBKDF2's default PRF,
 * OCSP's CertID). */

/* bench_sha1: httpasm_sha1 of the case's message, `calls` times (bench.h). */
void bench_sha1(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t digest[20];
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        b->api.httpasm_sha1(c->data, c->length, digest);
        total += digest[0];
    }
    bench_sink = total;
}

/* bench_hmac_sha1: httpasm_hmac_sha1 of the case's message under mac_key (bench.h). */
void bench_hmac_sha1(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t mac[20];
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        b->api.httpasm_hmac_sha1(mac_key, sizeof mac_key, c->data, c->length, mac);
        total += mac[0];
    }
    bench_sink = total;
}

/* OpenSSL's one-shot SHA1 (SHA256's signature: its compression picks the SHA extensions, AVX2
 * or SSSE3 by OPENSSL_ia32cap) and HMAC() with EVP_sha1(), found by openssl_load_sha1. */
static openssl_sha256_fn openssl_sha1_call;
static const void *openssl_sha1_md;

/* openssl_load_sha1: SHA1, and HMAC with EVP_sha1, from the libcrypto openssl_load found.
 * Returns 0, or -1 (with the reason on stderr) when one is missing: the cases then run without
 * this rival. */
static int openssl_load_sha1(void)
{
    if (openssl_load() != 0 || openssl_load_hmac() != 0)
        return -1;
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
    openssl_sha1_call = crypto ? (openssl_sha256_fn)dlsym(crypto, "SHA1") : NULL;
    openssl_md_fn md = crypto ? (openssl_md_fn)dlsym(crypto, "EVP_sha1") : NULL;
    if (openssl_sha1_call == NULL || md == NULL) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks SHA1 or EVP_sha1\n");
        return -1;
    }
    openssl_sha1_md = md();
    return 0;
}

/* openssl_sha1: OpenSSL's SHA1 of the case's message, `calls` times. */
static void openssl_sha1(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    unsigned char digest[20];
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        openssl_sha1_call(c->data, c->length, digest);
        total += digest[0];
    }
    bench_sink = total;
}

/* openssl_hmac_sha1: OpenSSL's HMAC-SHA1 of the case's message under mac_key, `calls` times. */
static void openssl_hmac_sha1(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    unsigned char mac[20];
    unsigned int length = 0;
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        openssl_hmac_call(openssl_sha1_md, mac_key, (int)sizeof mac_key, c->data, c->length, mac, &length);
        total += mac[0];
    }
    bench_sink = total;
}

static bench_rival sha1_rivals[] = {
    { openssl_name, openssl_sha1 },
};

static bench_rival hmac_sha1_rivals[] = {
    { openssl_name, openssl_hmac_sha1 },
};

/* ---- The block cipher: one AES block, as QUIC's header protection asks for it. */

/* bench_aes_block: httpasm_aes_encrypt_block, `calls` times, the key made first (bench.h). */
void bench_aes_block(const bench_build *b, const bench_case *c, long calls)
{
    httpasm_aes_key key;
    uint8_t block[16];
    if (b->api.httpasm_aes_init(&key, c->data, c->length) != 0)
        return;
    memcpy(block, c->data, 16);
    for (long i = 0; i < calls; i++)
        b->api.httpasm_aes_encrypt_block(&key, block, block);   /* chained: each block the last one's output */
    bench_sink = block[0];
}

/* OpenSSL's EVP for one ECB block: a context set up once per batch (AES-NI on this CPU, as any
 * application gets it), then EVP_EncryptUpdate of 16 octets per call. */
typedef void *(*openssl_ctx_new_fn)(void);
typedef void (*openssl_ctx_free_fn)(void *ctx);
typedef int (*openssl_init_fn)(void *ctx, const void *cipher, void *engine, const unsigned char *key, const unsigned char *iv);
typedef int (*openssl_padding_fn)(void *ctx, int pad);
typedef int (*openssl_update_fn)(void *ctx, unsigned char *out, int *out_length, const unsigned char *in, int in_length);
static openssl_ctx_new_fn openssl_ctx_new;
static openssl_ctx_free_fn openssl_ctx_free;
static openssl_init_fn openssl_encrypt_init;
static openssl_padding_fn openssl_set_padding;
static openssl_update_fn openssl_encrypt_update;
static const void *openssl_aes128_ecb;
static const void *openssl_aes256_ecb;

/* openssl_load_aes: the EVP functions and the two ECB ciphers. Returns 0, or -1 (with the reason
 * on stderr): the AES cases then run without this rival. */
static int openssl_load_aes(void)
{
    if (openssl_load() != 0)
        return -1;
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
    if (crypto == NULL)
        return -1;
    openssl_ctx_new = (openssl_ctx_new_fn)dlsym(crypto, "EVP_CIPHER_CTX_new");
    openssl_ctx_free = (openssl_ctx_free_fn)dlsym(crypto, "EVP_CIPHER_CTX_free");
    openssl_encrypt_init = (openssl_init_fn)dlsym(crypto, "EVP_EncryptInit_ex");
    openssl_set_padding = (openssl_padding_fn)dlsym(crypto, "EVP_CIPHER_CTX_set_padding");
    openssl_encrypt_update = (openssl_update_fn)dlsym(crypto, "EVP_EncryptUpdate");
    openssl_md_fn ecb128 = (openssl_md_fn)dlsym(crypto, "EVP_aes_128_ecb");
    openssl_md_fn ecb256 = (openssl_md_fn)dlsym(crypto, "EVP_aes_256_ecb");
    if (openssl_ctx_new == NULL || openssl_ctx_free == NULL || openssl_encrypt_init == NULL || openssl_set_padding == NULL ||
        openssl_encrypt_update == NULL || ecb128 == NULL || ecb256 == NULL) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks the EVP cipher functions\n");
        return -1;
    }
    openssl_aes128_ecb = ecb128();
    openssl_aes256_ecb = ecb256();
    return 0;
}

/* openssl_aes_block: OpenSSL's one ECB block, `calls` times, chained like bench_aes_block. */
static void openssl_aes_block(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    void *ctx = openssl_ctx_new();
    unsigned char block[16];
    int length = 0;
    if (ctx == NULL || openssl_encrypt_init(ctx, c->length == 16 ? openssl_aes128_ecb : openssl_aes256_ecb, NULL, c->data, NULL) != 1) {
        openssl_ctx_free(ctx);
        return;
    }
    openssl_set_padding(ctx, 0);
    memcpy(block, c->data, 16);
    for (long i = 0; i < calls; i++)
        openssl_encrypt_update(ctx, block, &length, block, 16);
    openssl_ctx_free(ctx);
    bench_sink = block[0];
}

static bench_rival aes_rivals[] = {
    { openssl_name, openssl_aes_block },
};

/* ---- CBC (M3 step 2: PBES2, PKCS #12's encryption): raw CBC of the case's message, the key the
 * case's first 16 or 32 octets, a fixed IV. Decryption runs eight blocks side by side (AES-NI) or
 * a bitsliced pass of eight (v1); encryption is a chain, one block after another. */

static uint8_t cbc_out[16384];              /* the output (contenders run one at a time) */
static const uint8_t cbc_iv[16] = { 0xc0, 0xb1, 0xa2, 0x93, 0x84, 0x75, 0x66, 0x57, 0x48, 0x39, 0x2a, 0x1b, 0x0c, 0xfd, 0xee, 0xdf };

/* cbc_run: httpasm_aes_cbc_decrypt (or _encrypt) of the case's message `calls` times under a key
 * of key_length octets, made once per batch, as a .pfx's decryption makes it once. */
static void cbc_run(const bench_build *b, const bench_case *c, long calls, size_t key_length, int decrypt)
{
    httpasm_aes_key key;
    if (b->api.httpasm_aes_init(&key, c->data, key_length) != 0)
        return;
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        if (decrypt)
            b->api.httpasm_aes_cbc_decrypt(&key, cbc_iv, c->data, c->length, cbc_out);
        else
            b->api.httpasm_aes_cbc_encrypt(&key, cbc_iv, c->data, c->length, cbc_out);
        total += cbc_out[0];
    }
    bench_sink = total;
}

/* bench_aes128_cbc_decrypt, bench_aes256_cbc_decrypt, bench_aes128_cbc_encrypt: see bench.h. */
void bench_aes128_cbc_decrypt(const bench_build *b, const bench_case *c, long calls) { cbc_run(b, c, calls, 16, 1); }
void bench_aes256_cbc_decrypt(const bench_build *b, const bench_case *c, long calls) { cbc_run(b, c, calls, 32, 1); }
void bench_aes128_cbc_encrypt(const bench_build *b, const bench_case *c, long calls) { cbc_run(b, c, calls, 16, 0); }

/* OpenSSL's EVP for raw CBC: the context made and keyed once per batch, then per call the IV set
 * (EVP_*Init_ex with the IV alone) and one EVP_*Update over the message - what a caller of
 * libcrypto decrypting PBES2 content runs. */
static openssl_init_fn openssl_decrypt_init;
static openssl_update_fn openssl_decrypt_update;
static const void *openssl_aes128_cbc, *openssl_aes256_cbc;

/* openssl_load_cbc: the decryption's EVP functions and the two CBC ciphers, beside
 * openssl_load_aes's. Returns 0, or -1 (the CBC cases then run without this rival). */
static int openssl_load_cbc(void)
{
    if (openssl_load_aes() != 0)
        return -1;
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
    openssl_decrypt_init = crypto ? (openssl_init_fn)dlsym(crypto, "EVP_DecryptInit_ex") : NULL;
    openssl_decrypt_update = crypto ? (openssl_update_fn)dlsym(crypto, "EVP_DecryptUpdate") : NULL;
    openssl_md_fn cbc128 = crypto ? (openssl_md_fn)dlsym(crypto, "EVP_aes_128_cbc") : NULL;
    openssl_md_fn cbc256 = crypto ? (openssl_md_fn)dlsym(crypto, "EVP_aes_256_cbc") : NULL;
    if (openssl_decrypt_init == NULL || openssl_decrypt_update == NULL || cbc128 == NULL || cbc256 == NULL) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks EVP's CBC decryption\n");
        return -1;
    }
    openssl_aes128_cbc = cbc128();
    openssl_aes256_cbc = cbc256();
    return 0;
}

/* openssl_cbc_run: OpenSSL's raw CBC of the case's message `calls` times, as cbc_run. */
static void openssl_cbc_run(const bench_case *c, long calls, size_t key_length, int decrypt)
{
    void *ctx = openssl_ctx_new();
    const void *cipher = key_length == 16 ? openssl_aes128_cbc : openssl_aes256_cbc;
    openssl_init_fn init = decrypt ? openssl_decrypt_init : openssl_encrypt_init;
    openssl_update_fn update = decrypt ? openssl_decrypt_update : openssl_encrypt_update;
    if (ctx == NULL || init(ctx, cipher, NULL, c->data, cbc_iv) != 1) {
        openssl_ctx_free(ctx);
        return;
    }
    openssl_set_padding(ctx, 0);
    size_t total = 0;
    int length = 0;
    for (long i = 0; i < calls; i++) {
        init(ctx, NULL, NULL, NULL, cbc_iv);
        update(ctx, cbc_out, &length, c->data, (int)c->length);
        total += cbc_out[0];
    }
    openssl_ctx_free(ctx);
    bench_sink = total;
}

/* The three rivals, one per case kind. */
static void openssl_aes128_cbc_decrypt(const bench_build *b, const bench_case *c, long calls) { (void)b; openssl_cbc_run(c, calls, 16, 1); }
static void openssl_aes256_cbc_decrypt(const bench_build *b, const bench_case *c, long calls) { (void)b; openssl_cbc_run(c, calls, 32, 1); }
static void openssl_aes128_cbc_encrypt(const bench_build *b, const bench_case *c, long calls) { (void)b; openssl_cbc_run(c, calls, 16, 0); }

static bench_rival aes128_cbc_decrypt_rivals[] = { { openssl_name, openssl_aes128_cbc_decrypt } };
static bench_rival aes256_cbc_decrypt_rivals[] = { { openssl_name, openssl_aes256_cbc_decrypt } };
static bench_rival aes128_cbc_encrypt_rivals[] = { { openssl_name, openssl_aes128_cbc_encrypt } };

/* ---- RC2-CBC decryption (M3 step 2): an old .pfx's certificate bag under RC2-40 (PKCS #12's
 * pbeWithSHAAnd40BitRC2-CBC: 5 octets, 40 effective bits) and under a 128-bit RC2 key, the key
 * the case's first octets, a fixed IV. httpasm_rc2_cbc_decrypt takes the key, so every call
 * expands it - as a .pfx's every bag has a key of its own (its own salt) - and the rival keys its
 * context every call too. */

/* rc2_run: httpasm_rc2_cbc_decrypt of the case's message `calls` times under a key of key_length
 * octets at key_length * 8 effective bits. */
static void rc2_run(const bench_build *b, const bench_case *c, long calls, size_t key_length)
{
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        b->api.httpasm_rc2_cbc_decrypt(c->data, key_length, key_length * 8, cbc_iv, c->data, c->length, cbc_out);
        total += cbc_out[0];
    }
    bench_sink = total;
}

/* bench_rc2_40_cbc_decrypt, bench_rc2_128_cbc_decrypt: see bench.h. */
void bench_rc2_40_cbc_decrypt(const bench_build *b, const bench_case *c, long calls) { rc2_run(b, c, calls, 5); }
void bench_rc2_128_cbc_decrypt(const bench_build *b, const bench_case *c, long calls) { rc2_run(b, c, calls, 16); }

/* OpenSSL's RC2 lives in its legacy provider since 3.0: loaded here (with the default provider
 * named too, so that loading one explicitly never leaves the other out of the process's default
 * library context, whatever ran first). EVP_rc2_40_cbc and EVP_rc2_cbc (128-bit keys). */
typedef void *(*openssl_provider_load_fn)(void *libctx, const char *name);
static const void *openssl_rc2_40_cbc, *openssl_rc2_128_cbc;

/* openssl_load_rc2: the two RC2 ciphers, beside openssl_load_cbc's functions. Returns 0, or -1
 * (the RC2 cases then run without this rival: no legacy provider installed, say). */
static int openssl_load_rc2(void)
{
    if (openssl_load_cbc() != 0)
        return -1;
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
    openssl_provider_load_fn load = crypto ? (openssl_provider_load_fn)dlsym(crypto, "OSSL_PROVIDER_load") : NULL;
    openssl_md_fn rc2_40 = crypto ? (openssl_md_fn)dlsym(crypto, "EVP_rc2_40_cbc") : NULL;
    openssl_md_fn rc2_128 = crypto ? (openssl_md_fn)dlsym(crypto, "EVP_rc2_cbc") : NULL;
    if (load == NULL || rc2_40 == NULL || rc2_128 == NULL || load(NULL, "default") == NULL || load(NULL, "legacy") == NULL) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks RC2 or its legacy provider\n");
        return -1;
    }
    openssl_rc2_40_cbc = rc2_40();
    openssl_rc2_128_cbc = rc2_128();
    /* a probe: a cipher the provider cannot fetch fails its first init, and the cases then
     * run without the rival rather than time a failure */
    void *ctx = openssl_ctx_new();
    int ok = ctx != NULL && openssl_decrypt_init(ctx, openssl_rc2_40_cbc, NULL, cbc_iv, cbc_iv) == 1;
    openssl_ctx_free(ctx);
    if (!ok) {
        fprintf(stderr, "bench: rivals: OpenSSL's RC2 does not initialize (legacy provider)\n");
        return -1;
    }
    return 0;
}

/* openssl_rc2_run: OpenSSL's RC2-CBC decryption of the case's message `calls` times, as rc2_run:
 * a context made once per batch, keyed (key and IV) every call, padding off (raw blocks). */
static void openssl_rc2_run(const bench_case *c, long calls, const void *cipher)
{
    void *ctx = openssl_ctx_new();
    if (ctx == NULL || openssl_decrypt_init(ctx, cipher, NULL, c->data, cbc_iv) != 1) {
        openssl_ctx_free(ctx);
        return;
    }
    openssl_set_padding(ctx, 0);
    size_t total = 0;
    int length = 0;
    for (long i = 0; i < calls; i++) {
        openssl_decrypt_init(ctx, NULL, NULL, c->data, cbc_iv);
        openssl_decrypt_update(ctx, cbc_out, &length, c->data, (int)c->length);
        total += cbc_out[0];
    }
    openssl_ctx_free(ctx);
    bench_sink = total;
}

/* The two rivals. */
static void openssl_rc2_40_cbc_decrypt(const bench_build *b, const bench_case *c, long calls) { (void)b; openssl_rc2_run(c, calls, openssl_rc2_40_cbc); }
static void openssl_rc2_128_cbc_decrypt(const bench_build *b, const bench_case *c, long calls) { (void)b; openssl_rc2_run(c, calls, openssl_rc2_128_cbc); }

static bench_rival rc2_40_cbc_decrypt_rivals[] = { { openssl_name, openssl_rc2_40_cbc_decrypt } };
static bench_rival rc2_128_cbc_decrypt_rivals[] = { { openssl_name, openssl_rc2_128_cbc_decrypt } };

/* ---- 3DES-CBC decryption (M3 step 2): an old .pfx's key bag under three-key 3DES (PKCS #12's
 * pbeWithSHAAnd3-KeyTripleDES-CBC), the key the case's first 24 octets, a fixed IV; as RC2's, the
 * library takes the key every call (its round planes made each time) and the rival keys its
 * context every call. */

/* des_run: httpasm_des_ede3_cbc_decrypt of the case's message `calls` times. */
static void des_run(const bench_build *b, const bench_case *c, long calls)
{
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        b->api.httpasm_des_ede3_cbc_decrypt(c->data, cbc_iv, c->data, c->length, cbc_out);
        total += cbc_out[0];
    }
    bench_sink = total;
}

/* bench_des_ede3_cbc_decrypt: see bench.h. */
void bench_des_ede3_cbc_decrypt(const bench_build *b, const bench_case *c, long calls) { des_run(b, c, calls); }

static const void *openssl_des_ede3_cbc;

/* openssl_load_des: EVP_des_ede3_cbc (the default provider has it). Returns 0, or -1. */
static int openssl_load_des(void)
{
    if (openssl_load_cbc() != 0)
        return -1;
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
    openssl_md_fn des = crypto ? (openssl_md_fn)dlsym(crypto, "EVP_des_ede3_cbc") : NULL;
    if (des == NULL) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks EVP_des_ede3_cbc\n");
        return -1;
    }
    openssl_des_ede3_cbc = des();
    return 0;
}

/* openssl_des: OpenSSL's 3DES-CBC decryption as des_run's (openssl_rc2_run's way: keyed every call). */
static void openssl_des(const bench_build *b, const bench_case *c, long calls) { (void)b; openssl_rc2_run(c, calls, openssl_des_ede3_cbc); }

static bench_rival des_rivals[] = { { openssl_name, openssl_des } };

/* ---- PEM writing (M3 step 3): the case's message (a key's or a certificate's DER) as one
 * "PRIVATE KEY" block, RFC 7468's strict form. */

static uint8_t pem_out[24 * 1024];          /* the text (contenders run one at a time) */
static const uint8_t pem_label[] = "PRIVATE KEY";

/* pem_run: httpasm_pem_write of the case's message `calls` times. */
static void pem_run(const bench_build *b, const bench_case *c, long calls)
{
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        int64_t n = b->api.httpasm_pem_write(pem_out, sizeof pem_out, pem_label, sizeof pem_label - 1, c->data, c->length);
        total += (size_t)n + pem_out[100];
    }
    bench_sink = total;
}

/* bench_pem_write: see bench.h. */
void bench_pem_write(const bench_build *b, const bench_case *c, long calls) { pem_run(b, c, calls); }

/* OpenSSL's PEM_write_bio into a memory BIO made once per batch and reset every call (its buffer
 * kept: BIO_CTRL_RESET on a memory BIO empties it without freeing). */
typedef void *(*openssl_bio_method_fn)(void);
typedef void *(*openssl_bio_new_fn)(const void *method);
typedef long (*openssl_bio_ctrl_fn)(void *bio, int command, long larg, void *parg);
typedef int (*openssl_bio_free_fn)(void *bio);
typedef int (*openssl_pem_write_fn)(void *bio, const char *name, const char *header, const unsigned char *data, long length);
static openssl_bio_method_fn openssl_bio_s_mem;
static openssl_bio_new_fn openssl_bio_new;
static openssl_bio_ctrl_fn openssl_bio_ctrl;
static openssl_bio_free_fn openssl_bio_free;
static openssl_pem_write_fn openssl_pem_write;

/* openssl_load_pem: BIO_s_mem, BIO_new, BIO_ctrl, BIO_free and PEM_write_bio. Returns 0, or -1. */
static int openssl_load_pem(void)
{
    if (openssl_load_sha1() != 0)           /* (loads libcrypto) */
        return -1;
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
    openssl_bio_s_mem = crypto ? (openssl_bio_method_fn)dlsym(crypto, "BIO_s_mem") : NULL;
    openssl_bio_new = crypto ? (openssl_bio_new_fn)dlsym(crypto, "BIO_new") : NULL;
    openssl_bio_ctrl = crypto ? (openssl_bio_ctrl_fn)dlsym(crypto, "BIO_ctrl") : NULL;
    openssl_bio_free = crypto ? (openssl_bio_free_fn)dlsym(crypto, "BIO_free") : NULL;
    openssl_pem_write = crypto ? (openssl_pem_write_fn)dlsym(crypto, "PEM_write_bio") : NULL;
    if (openssl_bio_s_mem == NULL || openssl_bio_new == NULL || openssl_bio_ctrl == NULL || openssl_bio_free == NULL || openssl_pem_write == NULL) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks PEM_write_bio or the memory BIO\n");
        return -1;
    }
    return 0;
}

/* openssl_pem: OpenSSL's PEM block of the case's message, `calls` times. */
static void openssl_pem(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    void *bio = openssl_bio_new(openssl_bio_s_mem());
    if (bio == NULL)
        return;
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        openssl_bio_ctrl(bio, 1 /* BIO_CTRL_RESET */, 0, NULL);
        total += (size_t)openssl_pem_write(bio, "PRIVATE KEY", "", c->data, (long)c->length);
    }
    openssl_bio_free(bio);
    bench_sink = total;
}

static bench_rival pem_rivals[] = { { openssl_name, openssl_pem } };

/* ---- Name comparison (M3 step 4a): two Names' DER compared as RFC 5280 7.1 has, from the octets
 * to the verdict - what path building does for every candidate issuer. Ours: httpasm_name_equal
 * on the DER. OpenSSL's X509_NAME_cmp takes X509_NAME objects: d2i_X509_NAME decodes each and
 * canonicalizes it there (x509_name_canon: ASCII lower-cased, spaces collapsed - no Unicode
 * folding or NFKC), X509_NAME_cmp compares the canonical encodings, X509_NAME_free frees them:
 * the same work, octets to verdict. A case's data is its two names one after the other. Its four:
 * identical octets (a CA's subject as its children's issuer), case and spaces (another encoder),
 * different names (a candidate that is not the issuer), non-ASCII (ours matches them through NFKC
 * and Unicode case folding; OpenSSL, folding ASCII alone, does not - the times are of the same
 * decode-and-compare work). */

static uint8_t name_cases[4][512];
static size_t name_case_lengths[4];
static const char *const name_labels[4] = { "identical names", "case and spaces", "different names", "non-ASCII" };

/* name_put: tag, DER's length (below 256 here) and n octets of content at out; returns the length. */
static size_t name_put(uint8_t *out, uint8_t tag, const void *content, size_t n)
{
    size_t h = 0;
    out[h++] = tag;
    if (n >= 128)
        out[h++] = 0x81;
    out[h++] = (uint8_t)n;
    memmove(out + h, content, n);
    return h + n;
}

/* name_build: a Name of countryName, organizationName and commonName, each value in the string
 * type given (0x13 PrintableString, 0x0C UTF8String) with the UTF-8 text given, into out; returns
 * its length. */
static size_t name_build(uint8_t *out, uint8_t ct, const char *c, uint8_t ot, const char *o, uint8_t nt, const char *n)
{
    static const uint8_t types[3][5] = { { 0x06, 0x03, 0x55, 0x04, 0x06 }, { 0x06, 0x03, 0x55, 0x04, 0x0A }, { 0x06, 0x03, 0x55, 0x04, 0x03 } };
    const uint8_t tags[3] = { ct, ot, nt };
    const char *texts[3] = { c, o, n };
    uint8_t rdns[480], attribute[160], sequence[170];
    size_t r = 0;
    for (int i = 0; i < 3; i++) {
        memcpy(attribute, types[i], 5);
        size_t a = 5 + name_put(attribute + 5, tags[i], texts[i], strlen(texts[i]));
        size_t s = name_put(sequence, 0x30, attribute, a);
        r += name_put(rdns + r, 0x31, sequence, s);
    }
    return name_put(out, 0x30, rdns, r);
}

/* names_make: the four cases' data. */
static void names_make(void)
{
    static const struct { uint8_t ct; const char *c; uint8_t ot; const char *o; uint8_t nt; const char *n; } pairs[4][2] = {
        { { 0x13, "US", 0x0C, "Example Inc.", 0x0C, "Example Root CA" }, { 0x13, "US", 0x0C, "Example Inc.", 0x0C, "Example Root CA" } },
        { { 0x13, "US", 0x0C, "Example Inc.", 0x0C, "Example Root CA" }, { 0x0C, "us", 0x0C, "EXAMPLE  INC.", 0x13, "example root ca" } },
        { { 0x13, "US", 0x0C, "Example Inc.", 0x0C, "Example Root CA" }, { 0x13, "US", 0x0C, "Example Inc.", 0x0C, "Example Issuing CA 2" } },
        { { 0x13, "DE", 0x0C, "Gr\xc3\xbc\xc3\x9f" "e GmbH", 0x0C, "Caf\xc3\xa9 Z\xc3\xbcrich" },
          { 0x0C, "de", 0x0C, "GR\xc3\x9c" "SSE gmbh", 0x0C, "cafe\xcc\x81 zu\xcc\x88rich" } },
    };
    for (int i = 0; i < 4; i++) {
        size_t a = name_build(name_cases[i], pairs[i][0].ct, pairs[i][0].c, pairs[i][0].ot, pairs[i][0].o, pairs[i][0].nt, pairs[i][0].n);
        size_t b = name_build(name_cases[i] + a, pairs[i][1].ct, pairs[i][1].c, pairs[i][1].ot, pairs[i][1].o, pairs[i][1].nt, pairs[i][1].n);
        name_case_lengths[i] = a + b;
    }
}

/* name_first: the first name's length in a case's data (its SEQUENCE's header and contents). */
static size_t name_first(const uint8_t *data) { return data[1] & 0x80 ? 3 + (size_t)data[2] : 2 + (size_t)data[1]; }

/* bench_name_equal: see bench.h. */
void bench_name_equal(const bench_build *b, const bench_case *c, long calls)
{
    size_t a = name_first(c->data), total = 0;
    for (long i = 0; i < calls; i++)
        total += (size_t)b->api.httpasm_name_equal(c->data, a, c->data + a, c->length - a);
    bench_sink = total;
}

typedef void *(*openssl_d2i_name_fn)(void **out, const unsigned char **in, long length);
typedef int (*openssl_name_cmp_fn)(const void *a, const void *b);
typedef void (*openssl_name_free_fn)(void *name);
static openssl_d2i_name_fn openssl_d2i_name;
static openssl_name_cmp_fn openssl_name_cmp;
static openssl_name_free_fn openssl_name_free;

/* openssl_load_names: d2i_X509_NAME, X509_NAME_cmp and X509_NAME_free. Returns 0, or -1. */
static int openssl_load_names(void)
{
    if (openssl_load_sha1() != 0)           /* (loads libcrypto) */
        return -1;
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
    openssl_d2i_name = crypto ? (openssl_d2i_name_fn)dlsym(crypto, "d2i_X509_NAME") : NULL;
    openssl_name_cmp = crypto ? (openssl_name_cmp_fn)dlsym(crypto, "X509_NAME_cmp") : NULL;
    openssl_name_free = crypto ? (openssl_name_free_fn)dlsym(crypto, "X509_NAME_free") : NULL;
    if (openssl_d2i_name == NULL || openssl_name_cmp == NULL || openssl_name_free == NULL) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks d2i_X509_NAME, X509_NAME_cmp or X509_NAME_free\n");
        return -1;
    }
    return 0;
}

/* openssl_names: OpenSSL's verdict on the case's two names, octets to verdict, `calls` times. */
static void openssl_names(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    size_t a = name_first(c->data), total = 0;
    for (long i = 0; i < calls; i++) {
        const unsigned char *pa = c->data, *pb = c->data + a;
        void *x = openssl_d2i_name(NULL, &pa, (long)a), *y = openssl_d2i_name(NULL, &pb, (long)(c->length - a));
        total += (size_t)(x != NULL && y != NULL && openssl_name_cmp(x, y) == 0);
        openssl_name_free(x);
        openssl_name_free(y);
    }
    bench_sink = total;
}

static bench_rival name_rivals[] = { { openssl_name, openssl_names } };

/* ---- Certificate extensions (M3 step 4b): a peer's certificate from its octets to its extensions
 * known - what a TLS stack does with each certificate of a chain before it validates. OpenSSL:
 * d2i_X509 (which decodes the subject's public key as it reads it: in 3.0 through the provider
 * decoders, most of its time), then X509_get_extension_flags, whose first call fills the
 * certificate's extension cache (ossl_x509v3_cache_extensions: the certificate's SHA-1
 * fingerprint; basicConstraints, keyUsage, extKeyUsage, both key identifiers, subjectAltName,
 * nameConstraints and the CRL distribution points decoded; subject and issuer compared for a
 * self-issued certificate; the critical extensions it does not support found), then X509_free.
 * Ours does the same work: httpasm_certificate_read, httpasm_public_key_read of its key,
 * httpasm_certificate_extensions - every extension read, the policies, access descriptions and
 * SCT list too, which OpenSSL leaves for later - httpasm_sha1 of the DER and httpasm_name_equal of
 * subject and issuer. The four cases: a TLS server's leaf as a public
 * CA issues one (two DNS names, key usage, EKU, AIA, a policy, two SCTs), an intermediate CA, a
 * leaf of 100 DNS names, a root of three extensions. They are built here, P-256's generator their
 * key (a valid point) and a signature of fixed octets (neither side verifies one). */

static uint8_t cx_cases[4][8192];
static size_t cx_lengths[4];
static const char *const cx_labels[4] = { "TLS leaf", "intermediate CA", "leaf, 100 DNS names", "root" };

/* cx_tlv: tag, DER's length (below 65,536) and n octets of content at out (content may overlap
 * out: it is moved); returns the element's length. */
static size_t cx_tlv(uint8_t *out, uint8_t tag, const uint8_t *content, size_t n)
{
    uint8_t head[4];
    size_t h = 0;
    head[h++] = tag;
    if (n < 128) {
        head[h++] = (uint8_t)n;
    } else if (n < 256) {
        head[h++] = 0x81;
        head[h++] = (uint8_t)n;
    } else {
        head[h++] = 0x82;
        head[h++] = (uint8_t)(n >> 8);
        head[h++] = (uint8_t)n;
    }
    memmove(out + h, content, n);
    memcpy(out, head, h);
    return h + n;
}

/* cx_put: n octets at out + *at, *at moved past them. */
static void cx_put(uint8_t *out, size_t *at, const void *octets, size_t n)
{
    memcpy(out + *at, octets, n);
    *at += n;
}

/* cx_text: an element of tag around a C string's characters at out + *at, *at moved past it. */
static void cx_text(uint8_t *out, size_t *at, uint8_t tag, const char *text)
{
    *at += cx_tlv(out + *at, tag, (const uint8_t *)text, strlen(text));
}

/* cx_extension: an Extension { the extnID element given, critical TRUE when asked, extnValue an
 * OCTET STRING of value[0..n) } at out + *at, *at moved past it. */
static void cx_extension(uint8_t *out, size_t *at, const uint8_t *oid, size_t oid_n, int critical, const uint8_t *value, size_t n)
{
    static const uint8_t yes[3] = { 0x01, 0x01, 0xFF };
    uint8_t body[4096];
    size_t b = 0;
    cx_put(body, &b, oid, oid_n);
    if (critical)
        cx_put(body, &b, yes, 3);
    b += cx_tlv(body + b, 0x04, value, n);
    *at += cx_tlv(out + *at, 0x30, body, b);
}

/* cx_make: case `which`'s certificate into cx_cases[which]: 0 a TLS leaf, 1 an intermediate CA, 2 a
 * leaf of 100 DNS names, 3 a root. */
static void cx_make(int which)
{
    static const uint8_t ku[5] = { 0x06, 0x03, 0x55, 0x1D, 0x0F }, eku[5] = { 0x06, 0x03, 0x55, 0x1D, 0x25 };
    static const uint8_t bc[5] = { 0x06, 0x03, 0x55, 0x1D, 0x13 }, ski[5] = { 0x06, 0x03, 0x55, 0x1D, 0x0E };
    static const uint8_t aki[5] = { 0x06, 0x03, 0x55, 0x1D, 0x23 }, san[5] = { 0x06, 0x03, 0x55, 0x1D, 0x11 };
    static const uint8_t cp[5] = { 0x06, 0x03, 0x55, 0x1D, 0x20 }, crldp[5] = { 0x06, 0x03, 0x55, 0x1D, 0x1F };
    static const uint8_t aia[10] = { 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01 };
    static const uint8_t sct[12] = { 0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0xD6, 0x79, 0x02, 0x04, 0x02 };
    static const uint8_t ocsp[10] = { 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01 };
    static const uint8_t ca_issuers[10] = { 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02 };
    static const uint8_t purposes[22] = { 0x30, 0x14, 0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01,
                                          0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02 };
    static const uint8_t policy[12] = { 0x30, 0x0A, 0x30, 0x08, 0x06, 0x06, 0x67, 0x81, 0x0C, 0x01, 0x02, 0x01 };  /* 2.23.140.1.2.1 */
    static const uint8_t usage_leaf[4] = { 0x03, 0x02, 0x07, 0x80 }, usage_ca[4] = { 0x03, 0x02, 0x01, 0x06 };
    static const uint8_t leaf_bc[2] = { 0x30, 0x00 }, ca_bc[8] = { 0x30, 0x06, 0x01, 0x01, 0xFF, 0x02, 0x01, 0x00 };
    static const uint8_t root_bc[5] = { 0x30, 0x03, 0x01, 0x01, 0xFF };
    static const uint8_t version[5] = { 0xA0, 0x03, 0x02, 0x01, 0x02 };
    static const uint8_t algorithm[12] = { 0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
    static const uint8_t validity[32] = { 0x30, 0x1E, 0x17, 0x0D, '2', '6', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z',
                                          0x17, 0x0D, '2', '7', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z' };
    static const uint8_t spki[91] = {
        0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03,
        0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
        0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40, 0xF2, 0x77, 0x03, 0x7D, 0x81,
        0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98, 0xC2, 0x96,
        0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B, 0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E, 0x16, 0x2B, 0xCE, 0x33, 0x57,
        0x6B, 0x31, 0x5E, 0xCE, 0xCB, 0xB6, 0x40, 0x68, 0x37, 0xBF, 0x51, 0xF5 };
    uint8_t exts[6144], value[4096], tbs[8192], issuer[256], subject[256];
    size_t e = 0, v, t = 0;
    uint8_t id[22] = { 0x04, 0x14 };
    for (int i = 0; i < 20; i++)
        id[2 + i] = (uint8_t)(0xA1 + i);
    int ca = which == 1 || which == 3;
    size_t issuer_n = name_build(issuer, 0x13, "US", 0x0C, "Example Inc.", 0x0C, which == 3 ? "Example Root CA" : "Example Issuing CA");
    size_t subject_n = which == 3 ? name_build(subject, 0x13, "US", 0x0C, "Example Inc.", 0x0C, "Example Root CA")
                     : which == 1 ? name_build(subject, 0x13, "US", 0x0C, "Example Inc.", 0x0C, "Example Issuing CA")
                                  : name_build(subject, 0x13, "US", 0x0C, "Example Inc.", 0x0C, "www.example.com");
    cx_extension(exts, &e, ku, 5, 1, ca ? usage_ca : usage_leaf, 4);
    cx_extension(exts, &e, bc, 5, 1, which == 3 ? root_bc : which == 1 ? ca_bc : leaf_bc, which == 3 ? 5 : which == 1 ? 8 : 2);
    cx_extension(exts, &e, ski, 5, 0, id, 22);
    if (which != 3) {
        uint8_t key_id[24] = { 0x30, 0x16, 0x80, 0x14 };
        for (int i = 0; i < 20; i++)
            key_id[4 + i] = (uint8_t)(0xB2 + i);
        cx_extension(exts, &e, aki, 5, 0, key_id, 24);
        cx_extension(exts, &e, eku, 5, 0, purposes, 22);
        /* authorityInfoAccess: an OCSP responder on a leaf, the issuer's certificate on both */
        uint8_t descriptions[512];
        size_t d = 0;
        if (which != 1) {
            uint8_t one[128];
            size_t o = 0;
            cx_put(one, &o, ocsp, 10);
            cx_text(one, &o, 0x86, "http://ocsp.example.com");
            d += cx_tlv(descriptions + d, 0x30, one, o);
        }
        uint8_t two[128];
        size_t w = 0;
        cx_put(two, &w, ca_issuers, 10);
        cx_text(two, &w, 0x86, "http://ca.example.com/issuer.der");
        d += cx_tlv(descriptions + d, 0x30, two, w);
        v = cx_tlv(value, 0x30, descriptions, d);
        cx_extension(exts, &e, aia, 10, 0, value, v);
        cx_extension(exts, &e, cp, 5, 0, policy, 12);
    }
    if (which == 1) {
        /* cRLDistributionPoints: one point, a full name of one URI */
        uint8_t uri[64], full[72], point[80], points[88];
        size_t u = 0;
        cx_text(uri, &u, 0x86, "http://crl.example.com/ca.crl");
        size_t f = cx_tlv(full, 0xA0, uri, u);
        size_t p = cx_tlv(point, 0xA0, full, f);
        p = cx_tlv(points, 0x30, point, p);
        v = cx_tlv(value, 0x30, points, p);
        cx_extension(exts, &e, crldp, 5, 0, value, v);
    }
    if (which == 0 || which == 2) {
        uint8_t names[3072];
        size_t n = 0;
        if (which == 0) {
            cx_text(names, &n, 0x82, "www.example.com");
            cx_text(names, &n, 0x82, "example.com");
        } else {
            for (int i = 0; i < 100; i++) {
                char host[40];
                snprintf(host, sizeof host, "host-%03d.example.com", i);
                cx_text(names, &n, 0x82, host);
            }
        }
        v = cx_tlv(value, 0x30, names, n);
        cx_extension(exts, &e, san, 5, 0, value, v);
        /* two SCTs of 118 octets in their TLS list: what a public CA's leaf carries */
        uint8_t list[256];
        size_t l = 0;
        list[l++] = 0x00;
        list[l++] = 0xF0;                   /* 240: the two SCTs with their lengths */
        for (int s = 0; s < 2; s++) {
            list[l++] = 0x00;
            list[l++] = 0x76;
            memset(list + l, 0x5A + s, 118);
            l += 118;
        }
        v = cx_tlv(value, 0x04, list, l);
        cx_extension(exts, &e, sct, 12, 0, value, v);
    }
    /* the TBSCertificate, then the certificate around it */
    uint8_t serial[18] = { 0x02, 0x10, 0x04 };
    for (int i = 3; i < 18; i++)
        serial[i] = (uint8_t)(0x30 + i);
    cx_put(tbs, &t, version, 5);
    cx_put(tbs, &t, serial, 18);
    cx_put(tbs, &t, algorithm, 12);
    cx_put(tbs, &t, issuer, issuer_n);
    cx_put(tbs, &t, validity, 32);
    cx_put(tbs, &t, subject, subject_n);
    cx_put(tbs, &t, spki, 91);
    uint8_t wrapped[6200];
    size_t x = cx_tlv(wrapped, 0x30, exts, e);
    t += cx_tlv(tbs + t, 0xA3, wrapped, x);
    size_t whole = cx_tlv(tbs, 0x30, tbs, t);
    uint8_t *out = cx_cases[which];
    memcpy(out, tbs, whole);
    size_t c = whole;
    cx_put(out, &c, algorithm, 12);
    uint8_t signature[71] = { 0x00, 0x30, 0x44, 0x02, 0x20 };
    memset(signature + 5, 0x11, 32);
    signature[37] = 0x02;
    signature[38] = 0x20;
    memset(signature + 39, 0x22, 32);
    c += cx_tlv(out + c, 0x03, signature, 71);
    cx_lengths[which] = cx_tlv(out, 0x30, out, c);
}

/* bench_certificate_extensions: see bench.h. A call that fails (a build that refuses the case)
 * aborts the run: the row would otherwise time a refusal. */
void bench_certificate_extensions(const bench_build *b, const bench_case *c, long calls)
{
    httpasm_certificate certificate;
    httpasm_x509_extensions x;
    httpasm_public_key key;
    uint8_t digest[20];
    size_t total = 0;
    int failed = 0;
    for (long i = 0; i < calls; i++) {
        int r = b->api.httpasm_certificate_read(&certificate, c->data, c->length);
        failed |= b->api.httpasm_public_key_read(&key, certificate.spki, certificate.spki_length) < 0;
        r |= b->api.httpasm_certificate_extensions(&x, &certificate);
        b->api.httpasm_sha1(c->data, c->length, digest);
        int self = b->api.httpasm_name_equal(certificate.subject, certificate.subject_length, certificate.issuer, certificate.issuer_length);
        failed |= r | (self < 0);
        total += x.present + digest[0] + (size_t)(uint32_t)self;
    }
    if (failed) {
        fprintf(stderr, "bench: rivals: certificate case \"%s\" does not read in this build\n", c->input);
        abort();
    }
    bench_sink = total;
}

typedef void *(*openssl_d2i_x509_fn)(void **out, const unsigned char **in, long length);
typedef uint32_t (*openssl_extension_flags_fn)(void *x);
typedef void (*openssl_x509_free_fn)(void *x);
static openssl_d2i_x509_fn openssl_d2i_x509;
static openssl_extension_flags_fn openssl_extension_flags;
static openssl_x509_free_fn openssl_x509_free;

/* openssl_load_certificates: d2i_X509, X509_get_extension_flags and X509_free. Returns 0, or -1. */
static int openssl_load_certificates(void)
{
    if (openssl_load_sha1() != 0)           /* (loads libcrypto) */
        return -1;
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
    openssl_d2i_x509 = crypto ? (openssl_d2i_x509_fn)dlsym(crypto, "d2i_X509") : NULL;
    openssl_extension_flags = crypto ? (openssl_extension_flags_fn)dlsym(crypto, "X509_get_extension_flags") : NULL;
    openssl_x509_free = crypto ? (openssl_x509_free_fn)dlsym(crypto, "X509_free") : NULL;
    if (openssl_d2i_x509 == NULL || openssl_extension_flags == NULL || openssl_x509_free == NULL) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks d2i_X509, X509_get_extension_flags or X509_free\n");
        return -1;
    }
    return 0;
}

/* openssl_certificate_extensions: OpenSSL's certificate, octets to extension flags, `calls` times. */
static void openssl_certificate_extensions(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        const unsigned char *p = c->data;
        void *x = openssl_d2i_x509(NULL, &p, (long)c->length);
        total += x != NULL ? openssl_extension_flags(x) : 0;
        openssl_x509_free(x);
    }
    bench_sink = total;
}

/* cx_check_openssl: that OpenSSL reads case `which` without EXFLAG_INVALID (0x80), so its row
 * times the work, not a refusal (ours is checked by every timed call). Returns 0, or -1 (printed:
 * the case then runs without its rival). */
static int cx_check_openssl(int which)
{
    const unsigned char *p = cx_cases[which];
    void *o = openssl_d2i_x509(NULL, &p, (long)cx_lengths[which]);
    uint32_t flags = o != NULL ? openssl_extension_flags(o) : 0x80;
    openssl_x509_free(o);
    if (flags & 0x80) {
        fprintf(stderr, "bench: rivals: certificate case \"%s\" does not read in OpenSSL\n", cx_labels[which]);
        return -1;
    }
    return 0;
}

static bench_rival cx_rivals[] = { { openssl_name, openssl_certificate_extensions } };

/* ---- CRLs (M3 step 4c): a CRL from its octets to the answer for one serial - what revocation
 * checking does with a CRL it fetched. OpenSSL: d2i_X509_CRL (every entry decoded into a stack,
 * its extensions cached), X509_CRL_get0_by_serial (the first lookup sorts the entries, then a
 * binary search), X509_CRL_free. Ours: httpasm_crl_read (the whole CRL checked: every entry and
 * entry extension), httpasm_crl_extensions, and a cursor walk to the serial. The serial looked
 * for is the last entry's: ours walks the whole list (its worst case), OpenSSL's sort does not
 * care. Two lists: 1,000 entries and 100,000 (a large CA's), each entry a 16-octet serial, a
 * UTCTime and a reasonCode; the CRL carries an authority key identifier and a CRL number. Built
 * here, the signature of fixed octets (neither side verifies one). */

static uint8_t *cl_cases[2];
static size_t cl_lengths[2];
static const char *const cl_labels[2] = { "1,000 entries", "100,000 entries" };
static const size_t cl_counts[2] = { 1000, 100000 };

/* cl_head: tag and DER's length (up to 2^32 - 1) at out; returns the header's length. */
static size_t cl_head(uint8_t *out, uint8_t tag, size_t n)
{
    size_t h = 0;
    out[h++] = tag;
    if (n < 128) {
        out[h++] = (uint8_t)n;
    } else {
        int octets = n < 0x100 ? 1 : n < 0x10000 ? 2 : n < 0x1000000 ? 3 : 4;
        out[h++] = (uint8_t)(0x80 | octets);
        for (int i = octets - 1; i >= 0; i--)
            out[h++] = (uint8_t)(n >> (8 * i));
    }
    return h;
}

/* cl_serial: entry i's 16-octet serial into out (positive: its top bit clear). */
static void cl_serial(uint8_t *out, size_t i)
{
    for (int k = 0; k < 16; k++)
        out[k] = (uint8_t)((i * 2654435761u + (size_t)k * 40503u) >> (k % 8));
    out[0] = (uint8_t)(0x10 | (i & 0x0F));
    out[12] = (uint8_t)(i >> 24);
    out[13] = (uint8_t)(i >> 16);
    out[14] = (uint8_t)(i >> 8);
    out[15] = (uint8_t)i;
}

/* cl_make: case `which`'s CRL into a new buffer. Returns 0, or -1 (no memory). */
static int cl_make(int which)
{
    static const uint8_t algorithm[12] = { 0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
    static const uint8_t version[3] = { 0x02, 0x01, 0x01 };
    static const uint8_t times[30] = { 0x17, 0x0D, '2', '6', '0', '6', '0', '1', '0', '0', '0', '0', '0', '0', 'Z',
                                       0x17, 0x0D, '2', '6', '0', '6', '0', '8', '0', '0', '0', '0', '0', '0', 'Z' };
    /* an entry after its serial: revocationDate, then Extensions { reasonCode: keyCompromise } */
    static const uint8_t entry_tail[29] = { 0x17, 0x0D, '2', '6', '0', '5', '0', '1', '1', '2', '0', '0', '0', '0', 'Z',
                                            0x30, 0x0C, 0x30, 0x0A, 0x06, 0x03, 0x55, 0x1D, 0x15, 0x04, 0x03, 0x0A, 0x01, 0x01 };
    /* crlExtensions [0] { SEQUENCE { authorityKeyIdentifier { [0] 11 octets }, cRLNumber 42 } } */
    static const uint8_t ext[40] = { 0xA0, 0x26, 0x30, 0x24,
                                     0x30, 0x16, 0x06, 0x03, 0x55, 0x1D, 0x23, 0x04, 0x0F, 0x30, 0x0D, 0x80, 0x0B,
                                     1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
                                     0x30, 0x0A, 0x06, 0x03, 0x55, 0x1D, 0x14, 0x04, 0x03, 0x02, 0x01, 0x2A };
    size_t count = cl_counts[which];
    size_t entry = 2 + 18 + sizeof entry_tail;  /* SEQUENCE { INTEGER (16 octets), UTCTime, Extensions } */
    size_t entries = entry * count;
    size_t capacity = entries + 4096;
    uint8_t *tbs = malloc(capacity), *out = malloc(capacity + 256);
    if (tbs == NULL || out == NULL) {
        free(tbs);
        free(out);
        return -1;
    }
    /* the TBSCertList's contents after its header: version, algorithm, issuer, times, entries, [0] */
    uint8_t issuer[256];
    size_t issuer_n = name_build(issuer, 0x13, "US", 0x0C, "Example Inc.", 0x0C, "Example Issuing CA");
    size_t e = sizeof ext;
    size_t body = sizeof version + sizeof algorithm + issuer_n + sizeof times;
    size_t revoked_head = cl_head(tbs, 0x30, entries);   /* (its length only: written again below) */
    body += revoked_head + entries + e;
    size_t t = cl_head(tbs, 0x30, body);
    memcpy(tbs + t, version, sizeof version);
    t += sizeof version;
    memcpy(tbs + t, algorithm, sizeof algorithm);
    t += sizeof algorithm;
    memcpy(tbs + t, issuer, issuer_n);
    t += issuer_n;
    memcpy(tbs + t, times, sizeof times);
    t += sizeof times;
    t += cl_head(tbs + t, 0x30, entries);
    for (size_t i = 0; i < count; i++) {
        tbs[t++] = 0x30;
        tbs[t++] = (uint8_t)(entry - 2);
        tbs[t++] = 0x02;
        tbs[t++] = 16;
        cl_serial(tbs + t, i);
        t += 16;
        memcpy(tbs + t, entry_tail, sizeof entry_tail);
        t += sizeof entry_tail;
    }
    memcpy(tbs + t, ext, e);
    t += e;
    /* the CertificateList around it */
    static const uint8_t signature[73] = { 0x03, 0x47, 0x00, 0x30, 0x44, 0x02, 0x20, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
                                           0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
                                           0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x02, 0x20, 0x22, 0x22, 0x22, 0x22,
                                           0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
                                           0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22 };
    size_t whole = t + sizeof algorithm + sizeof signature;
    size_t o = cl_head(out, 0x30, whole);
    memcpy(out + o, tbs, t);
    o += t;
    memcpy(out + o, algorithm, sizeof algorithm);
    o += sizeof algorithm;
    memcpy(out + o, signature, sizeof signature);
    o += sizeof signature;
    free(tbs);
    cl_cases[which] = out;
    cl_lengths[which] = o;
    return 0;
}

/* bench_crl_lookup: see bench.h. A call that fails, or that does not find the serial, aborts the
 * run: the row would otherwise time a refusal. */
void bench_crl_lookup(const bench_build *b, const bench_case *c, long calls)
{
    httpasm_crl crl;
    httpasm_x509_crl_extensions x;
    httpasm_crl_cursor cursor;
    httpasm_crl_entry entry;
    uint8_t serial[16];
    cl_serial(serial, (c->length == cl_lengths[0] ? cl_counts[0] : cl_counts[1]) - 1);    /* the last entry's */
    size_t total = 0;
    int failed = 0;
    for (long i = 0; i < calls; i++) {
        int found = 0;
        failed |= b->api.httpasm_crl_read(&crl, c->data, c->length) | b->api.httpasm_crl_extensions(&x, &crl);
        b->api.httpasm_crl_cursor_init(&cursor, &crl);
        while (b->api.httpasm_crl_next(&cursor, &entry) == 1) {
            if (entry.serial_length == 16 && memcmp(entry.serial, serial, 16) == 0) {
                found = 1;
                break;
            }
        }
        failed |= !found;
        total += entry.reason;
    }
    if (failed) {
        fprintf(stderr, "bench: rivals: CRL case \"%s\" does not read, or misses its serial, in this build\n", c->input);
        abort();
    }
    bench_sink = total;
}

typedef void *(*openssl_d2i_crl_fn)(void **out, const unsigned char **in, long length);
typedef int (*openssl_crl_by_serial_fn)(void *crl, void **revoked, const void *serial);
typedef void (*openssl_crl_free_fn)(void *crl);
typedef void *(*openssl_bn_bin2bn_fn)(const unsigned char *s, int len, void *ret);
typedef void *(*openssl_bn_to_integer_fn)(const void *bn, void *ai);
typedef void (*openssl_bn_free_fn)(void *bn);
static openssl_d2i_crl_fn openssl_d2i_crl;
static openssl_crl_by_serial_fn openssl_crl_by_serial;
static openssl_crl_free_fn openssl_crl_free;
static void *openssl_crl_serials[2];

/* openssl_load_crls: d2i_X509_CRL, X509_CRL_get0_by_serial, X509_CRL_free, and each case's last
 * serial as an ASN1_INTEGER (BN_bin2bn, BN_to_ASN1_INTEGER). Returns 0, or -1. */
static int openssl_load_crls(void)
{
    if (openssl_load_sha1() != 0)           /* (loads libcrypto) */
        return -1;
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
    openssl_d2i_crl = crypto ? (openssl_d2i_crl_fn)dlsym(crypto, "d2i_X509_CRL") : NULL;
    openssl_crl_by_serial = crypto ? (openssl_crl_by_serial_fn)dlsym(crypto, "X509_CRL_get0_by_serial") : NULL;
    openssl_crl_free = crypto ? (openssl_crl_free_fn)dlsym(crypto, "X509_CRL_free") : NULL;
    openssl_bn_bin2bn_fn bin2bn = crypto ? (openssl_bn_bin2bn_fn)dlsym(crypto, "BN_bin2bn") : NULL;
    openssl_bn_to_integer_fn to_integer = crypto ? (openssl_bn_to_integer_fn)dlsym(crypto, "BN_to_ASN1_INTEGER") : NULL;
    openssl_bn_free_fn bn_free = crypto ? (openssl_bn_free_fn)dlsym(crypto, "BN_free") : NULL;
    if (openssl_d2i_crl == NULL || openssl_crl_by_serial == NULL || openssl_crl_free == NULL || bin2bn == NULL || to_integer == NULL
        || bn_free == NULL) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks the CRL functions\n");
        return -1;
    }
    for (int k = 0; k < 2; k++) {
        uint8_t serial[16];
        cl_serial(serial, cl_counts[k] - 1);
        void *bn = bin2bn(serial, 16, NULL);
        openssl_crl_serials[k] = bn != NULL ? to_integer(bn, NULL) : NULL;
        bn_free(bn);
        if (openssl_crl_serials[k] == NULL)
            return -1;
    }
    return 0;
}

/* openssl_crl_lookup: OpenSSL's CRL, octets to the answer for the case's last serial, `calls`
 * times; a lookup that does not find it aborts (the row would time a miss). */
static void openssl_crl_lookup(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    void *serial = openssl_crl_serials[c->length == cl_lengths[0] ? 0 : 1];
    size_t total = 0;
    int missed = 0;
    for (long i = 0; i < calls; i++) {
        const unsigned char *p = c->data;
        void *crl = openssl_d2i_crl(NULL, &p, (long)c->length);
        void *revoked = NULL;
        int r = crl != NULL ? openssl_crl_by_serial(crl, &revoked, serial) : 0;
        missed |= r != 1;
        total += (size_t)r;
        openssl_crl_free(crl);
    }
    if (missed) {
        fprintf(stderr, "bench: rivals: OpenSSL misses the CRL case's serial\n");
        abort();
    }
    bench_sink = total;
}

static bench_rival cl_rivals[] = { { openssl_name, openssl_crl_lookup } };

/* ---- PBKDF2 (M3 step 2): a .pfx's key derivation as OpenSSL 3 writes it - HMAC-SHA256, 2,048
 * iterations, 32 octets for AES-256-CBC - and the older files' HMAC-SHA1 (two 20-octet blocks for
 * the same 32). The case's first 16 octets are the password, the next 16 the salt. */

#define PBKDF2_ITERATIONS 2048              /* OpenSSL's PKCS12_DEFAULT_ITER */

/* pbkdf2_run: httpasm_pbkdf2 under one PRF, `calls` times. */
static void pbkdf2_run(const bench_build *b, const bench_case *c, long calls, int prf)
{
    uint8_t key[32];
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        b->api.httpasm_pbkdf2(prf, c->data, 16, c->data + 16, 16, PBKDF2_ITERATIONS, key, sizeof key);
        total += key[0];
    }
    bench_sink = total;
}

/* bench_pbkdf2_sha256, bench_pbkdf2_sha1: see bench.h. */
void bench_pbkdf2_sha256(const bench_build *b, const bench_case *c, long calls) { pbkdf2_run(b, c, calls, HTTPASM_PRF_HMAC_SHA256); }
void bench_pbkdf2_sha1(const bench_build *b, const bench_case *c, long calls) { pbkdf2_run(b, c, calls, HTTPASM_PRF_HMAC_SHA1); }

/* OpenSSL's PKCS5_PBKDF2_HMAC with EVP_sha256() or EVP_sha1(). */
typedef int (*openssl_pbkdf2_fn)(const char *pass, int passlen, const unsigned char *salt, int saltlen, int iter, const void *digest,
                                 int keylen, unsigned char *out);
static openssl_pbkdf2_fn openssl_pbkdf2_call;
static const void *openssl_sha256_digest;

/* openssl_load_pbkdf2: PKCS5_PBKDF2_HMAC and EVP_sha256 (EVP_sha1 comes from openssl_load_sha1).
 * Returns 0, or -1 (the cases then run without this rival). */
static int openssl_load_pbkdf2(void)
{
    if (openssl_load_sha1() != 0)
        return -1;
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
    openssl_pbkdf2_call = crypto ? (openssl_pbkdf2_fn)dlsym(crypto, "PKCS5_PBKDF2_HMAC") : NULL;
    openssl_md_fn md = crypto ? (openssl_md_fn)dlsym(crypto, "EVP_sha256") : NULL;
    if (openssl_pbkdf2_call == NULL || md == NULL) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks PKCS5_PBKDF2_HMAC\n");
        return -1;
    }
    openssl_sha256_digest = md();
    return 0;
}

/* openssl_pbkdf2_run: OpenSSL's PBKDF2 as pbkdf2_run's. */
static void openssl_pbkdf2_run(const bench_case *c, long calls, const void *digest)
{
    unsigned char key[32];
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        openssl_pbkdf2_call((const char *)c->data, 16, c->data + 16, 16, PBKDF2_ITERATIONS, digest, (int)sizeof key, key);
        total += key[0];
    }
    bench_sink = total;
}

/* The two rivals. */
static void openssl_pbkdf2_sha256(const bench_build *b, const bench_case *c, long calls) { (void)b; openssl_pbkdf2_run(c, calls, openssl_sha256_digest); }
static void openssl_pbkdf2_sha1(const bench_build *b, const bench_case *c, long calls) { (void)b; openssl_pbkdf2_run(c, calls, openssl_sha1_md); }

static bench_rival pbkdf2_sha256_rivals[] = { { openssl_name, openssl_pbkdf2_sha256 } };
static bench_rival pbkdf2_sha1_rivals[] = { { openssl_name, openssl_pbkdf2_sha1 } };

/* ---- TLS 1.2's PRF (M3 step 2): the master secret's derivation, RFC 5246 8.1 - 48 octets from a
 * 48-octet pre-master secret (the case's first 48 octets), the label "master secret" and the two
 * 32-octet randoms (the next 64), every TLS 1.2 handshake's; the key block and the Finished
 * messages' verify_data are the same function over other lengths. */

static const uint8_t prf_label[13] = { 'm', 'a', 's', 't', 'e', 'r', ' ', 's', 'e', 'c', 'r', 'e', 't' };

/* prf_run: httpasm_tls12_prf_sha256 (or _sha384) of the master secret, `calls` times. */
static void prf_run(const bench_build *b, const bench_case *c, long calls, int sha384)
{
    uint8_t out[48];
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        if (sha384)
            b->api.httpasm_tls12_prf_sha384(c->data, 48, prf_label, sizeof prf_label, c->data + 48, 64, out, sizeof out);
        else
            b->api.httpasm_tls12_prf_sha256(c->data, 48, prf_label, sizeof prf_label, c->data + 48, 64, out, sizeof out);
        total += out[0];
    }
    bench_sink = total;
}

/* bench_tls12_prf_sha256, bench_tls12_prf_sha384: see bench.h. */
void bench_tls12_prf_sha256(const bench_build *b, const bench_case *c, long calls) { prf_run(b, c, calls, 0); }
void bench_tls12_prf_sha384(const bench_build *b, const bench_case *c, long calls) { prf_run(b, c, calls, 1); }

/* OpenSSL's TLS1-PRF KDF (EVP_KDF, OpenSSL 3), the most favorable way a caller can drive it: the
 * context made and its parameters set (digest, secret, the label and the randoms as two seeds,
 * which it joins) once per batch, then one EVP_KDF_derive with no parameters a call - each derive
 * keys its HMAC from the secret again, as httpasm_tls12_prf_* does a call. (libssl's own tls1_PRF
 * fetches the KDF and makes a context every call, which costs more.) OSSL_PARAM's layout and type
 * codes are written out here from openssl/core.h and core_names.h (the benchmark has no OpenSSL
 * headers: it loads libcrypto at run time). */
typedef struct openssl_param {
    const char *key;
    unsigned int data_type;
    void *data;
    size_t data_size;
    size_t return_size;
} openssl_param;
#define OPENSSL_PARAM_UTF8_STRING  4
#define OPENSSL_PARAM_OCTET_STRING 5
#define OPENSSL_PARAM_UNMODIFIED   ((size_t)-1)
typedef void *(*openssl_kdf_fetch_fn)(void *libctx, const char *algorithm, const char *properties);
typedef void *(*openssl_kdf_ctx_new_fn)(void *kdf);
typedef int (*openssl_kdf_set_fn)(void *ctx, const openssl_param params[]);
typedef int (*openssl_kdf_derive_fn)(void *ctx, unsigned char *key, size_t keylen, const openssl_param params[]);
typedef void (*openssl_kdf_free_fn)(void *p);
static openssl_kdf_ctx_new_fn openssl_kdf_ctx_new;
static openssl_kdf_set_fn openssl_kdf_set;
static openssl_kdf_derive_fn openssl_kdf_derive;
static openssl_kdf_free_fn openssl_kdf_ctx_free;
static void *openssl_tls1_prf;              /* the fetched EVP_KDF, kept for the process */

/* openssl_load_prf: the TLS1-PRF KDF and the EVP_KDF functions. Returns 0, or -1 (the cases then
 * run without this rival). */
static int openssl_load_prf(void)
{
    if (openssl_load_sha1() != 0)           /* (loads libcrypto, which RTLD_NOLOAD then finds) */
        return -1;
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
    openssl_kdf_fetch_fn fetch = crypto ? (openssl_kdf_fetch_fn)dlsym(crypto, "EVP_KDF_fetch") : NULL;
    openssl_kdf_ctx_new = crypto ? (openssl_kdf_ctx_new_fn)dlsym(crypto, "EVP_KDF_CTX_new") : NULL;
    openssl_kdf_set = crypto ? (openssl_kdf_set_fn)dlsym(crypto, "EVP_KDF_CTX_set_params") : NULL;
    openssl_kdf_derive = crypto ? (openssl_kdf_derive_fn)dlsym(crypto, "EVP_KDF_derive") : NULL;
    openssl_kdf_ctx_free = crypto ? (openssl_kdf_free_fn)dlsym(crypto, "EVP_KDF_CTX_free") : NULL;
    if (fetch == NULL || openssl_kdf_ctx_new == NULL || openssl_kdf_set == NULL || openssl_kdf_derive == NULL
        || openssl_kdf_ctx_free == NULL || (openssl_tls1_prf = fetch(NULL, "TLS1-PRF", NULL)) == NULL) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks EVP_KDF or its TLS1-PRF\n");
        return -1;
    }
    return 0;
}

/* openssl_prf_run: OpenSSL's PRF of the same master secret as prf_run's, `calls` times. A failed
 * setup or derive leaves the batch empty-handed (bench_sink unchanged), never a wrong timing:
 * openssl_load_prf proved the KDF there first. */
static void openssl_prf_run(const bench_case *c, long calls, const char *digest)
{
    void *ctx = openssl_kdf_ctx_new(openssl_tls1_prf);
    if (ctx == NULL)
        return;
    openssl_param params[] = {
        { "digest", OPENSSL_PARAM_UTF8_STRING, (void *)digest, strlen(digest), OPENSSL_PARAM_UNMODIFIED },
        { "secret", OPENSSL_PARAM_OCTET_STRING, (void *)c->data, 48, OPENSSL_PARAM_UNMODIFIED },
        { "seed", OPENSSL_PARAM_OCTET_STRING, (void *)prf_label, sizeof prf_label, OPENSSL_PARAM_UNMODIFIED },
        { "seed", OPENSSL_PARAM_OCTET_STRING, (void *)(c->data + 48), 64, OPENSSL_PARAM_UNMODIFIED },
        { NULL, 0, NULL, 0, 0 },
    };
    if (openssl_kdf_set(ctx, params) == 1) {
        unsigned char out[48];
        size_t total = 0;
        for (long i = 0; i < calls; i++) {
            openssl_kdf_derive(ctx, out, sizeof out, NULL);
            total += out[0];
        }
        bench_sink = total;
    }
    openssl_kdf_ctx_free(ctx);
}

/* The two rivals. */
static void openssl_prf_sha256(const bench_build *b, const bench_case *c, long calls) { (void)b; openssl_prf_run(c, calls, "SHA256"); }
static void openssl_prf_sha384(const bench_build *b, const bench_case *c, long calls) { (void)b; openssl_prf_run(c, calls, "SHA384"); }

static bench_rival prf_sha256_rivals[] = { { openssl_name, openssl_prf_sha256 } };
static bench_rival prf_sha384_rivals[] = { { openssl_name, openssl_prf_sha384 } };

/* ---- AES-GCM: seals the size of TLS records, the AAD a TLS 1.3 record header. */

static uint8_t gcm_out[16384 + 64];         /* the ciphertext (contenders run one at a time) */

/* gcm_seal: httpasm_aes_gcm_seal of the case's message `calls` times under a key of key_length
 * octets (the case's first octets), each call's nonce the last one's with its final word bumped. */
static void gcm_seal(const bench_build *b, const bench_case *c, long calls, size_t key_length)
{
    static httpasm_aes_gcm_key key;
    uint8_t nonce[12] = { 0 }, tag[16];
    static const uint8_t aad[5] = { 0x17, 0x03, 0x03, 0x40, 0x11 };
    if (b->api.httpasm_aes_gcm_init(&key, c->data, key_length) != 0)
        return;
    uint32_t sequence = 0;
    for (long i = 0; i < calls; i++) {
        sequence++;
        memcpy(nonce + 8, &sequence, 4);
        b->api.httpasm_aes_gcm_seal(&key, nonce, aad, sizeof aad, c->data, c->length, gcm_out, tag);
    }
    bench_sink = tag[0] + gcm_out[0];
}

/* bench_gcm128_seal, bench_gcm256_seal: gcm_seal under AES-128 and AES-256 keys (bench.h). */
void bench_gcm128_seal(const bench_build *b, const bench_case *c, long calls) { gcm_seal(b, c, calls, 16); }
void bench_gcm256_seal(const bench_build *b, const bench_case *c, long calls) { gcm_seal(b, c, calls, 32); }

static uint8_t gcm_sealed[16384 + 64];      /* an open case's ciphertext, sealed before its loop */

/* gcm_open: httpasm_aes_gcm_open of the case's message `calls` times under a key of key_length
 * octets (the case's first octets): sealed once under one nonce, then verified and decrypted each
 * call (bench.h's bench_gcm128_open). */
static void gcm_open(const bench_build *b, const bench_case *c, long calls, size_t key_length)
{
    static httpasm_aes_gcm_key key;
    uint8_t nonce[12] = { 0 }, tag[16];
    static const uint8_t aad[5] = { 0x17, 0x03, 0x03, 0x40, 0x11 };
    if (b->api.httpasm_aes_gcm_init(&key, c->data, key_length) != 0)
        return;
    b->api.httpasm_aes_gcm_seal(&key, nonce, aad, sizeof aad, c->data, c->length, gcm_sealed, tag);
    int failed = 0;
    for (long i = 0; i < calls; i++)
        failed |= b->api.httpasm_aes_gcm_open(&key, nonce, aad, sizeof aad, gcm_sealed, c->length, tag, gcm_out);
    bench_sink = (uint64_t)(failed != 0) + gcm_out[0];
}

/* bench_gcm128_open, bench_gcm256_open: gcm_open under AES-128 and AES-256 keys (bench.h). */
void bench_gcm128_open(const bench_build *b, const bench_case *c, long calls) { gcm_open(b, c, calls, 16); }
void bench_gcm256_open(const bench_build *b, const bench_case *c, long calls) { gcm_open(b, c, calls, 32); }

/* OpenSSL's EVP AES-GCM as a TLS library drives it per record: the key set once per batch, then
 * per call a new IV (EVP_EncryptInit_ex with only the IV), the AAD, the text, the final, the tag. */
typedef int (*openssl_final_fn)(void *ctx, unsigned char *out, int *out_length);
typedef int (*openssl_ctrl_fn)(void *ctx, int type, int arg, void *ptr);
static openssl_final_fn openssl_encrypt_final;
static openssl_ctrl_fn openssl_cipher_ctrl;
/* (M2 step 6g) the receiver's side: EVP_DecryptInit_ex, EVP_DecryptUpdate, EVP_DecryptFinal_ex,
 * whose final verifies the tag set by EVP_CTRL_AEAD_SET_TAG */
static openssl_init_fn openssl_decrypt_init;
static openssl_update_fn openssl_decrypt_update;
static openssl_final_fn openssl_decrypt_final;
static const void *openssl_aes128_gcm;
static const void *openssl_aes256_gcm;

/* openssl_load_gcm: the GCM ciphers and functions beside openssl_load_aes's, the decryption's
 * three among them. Returns 0, or -1 (the GCM cases then run without this rival). */
static int openssl_load_gcm(void)
{
    if (openssl_load_aes() != 0)
        return -1;
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
    openssl_encrypt_final = crypto ? (openssl_final_fn)dlsym(crypto, "EVP_EncryptFinal_ex") : NULL;
    openssl_cipher_ctrl = crypto ? (openssl_ctrl_fn)dlsym(crypto, "EVP_CIPHER_CTX_ctrl") : NULL;
    openssl_decrypt_init = crypto ? (openssl_init_fn)dlsym(crypto, "EVP_DecryptInit_ex") : NULL;
    openssl_decrypt_update = crypto ? (openssl_update_fn)dlsym(crypto, "EVP_DecryptUpdate") : NULL;
    openssl_decrypt_final = crypto ? (openssl_final_fn)dlsym(crypto, "EVP_DecryptFinal_ex") : NULL;
    openssl_md_fn gcm128 = crypto ? (openssl_md_fn)dlsym(crypto, "EVP_aes_128_gcm") : NULL;
    openssl_md_fn gcm256 = crypto ? (openssl_md_fn)dlsym(crypto, "EVP_aes_256_gcm") : NULL;
    if (openssl_encrypt_final == NULL || openssl_cipher_ctrl == NULL || openssl_decrypt_init == NULL || openssl_decrypt_update == NULL
        || openssl_decrypt_final == NULL || gcm128 == NULL || gcm256 == NULL) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks the EVP GCM functions\n");
        return -1;
    }
    openssl_aes128_gcm = gcm128();
    openssl_aes256_gcm = gcm256();
    return 0;
}

/* openssl_gcm_seal: OpenSSL's seal of the case's message, `calls` times, as gcm_seal. */
static void openssl_gcm_seal(const bench_build *b, const bench_case *c, long calls, int aes256)
{
    (void)b;
    void *ctx = openssl_ctx_new();
    unsigned char nonce[12] = { 0 }, tag[16];
    static const unsigned char aad[5] = { 0x17, 0x03, 0x03, 0x40, 0x11 };
    int length = 0;
    if (ctx == NULL || openssl_encrypt_init(ctx, aes256 ? openssl_aes256_gcm : openssl_aes128_gcm, NULL, c->data, NULL) != 1) {
        openssl_ctx_free(ctx);
        return;
    }
    uint32_t sequence = 0;
    for (long i = 0; i < calls; i++) {
        sequence++;
        memcpy(nonce + 8, &sequence, 4);
        openssl_encrypt_init(ctx, NULL, NULL, NULL, nonce);
        openssl_encrypt_update(ctx, NULL, &length, aad, (int)sizeof aad);
        openssl_encrypt_update(ctx, gcm_out, &length, c->data, (int)c->length);
        openssl_encrypt_final(ctx, gcm_out + length, &length);
        openssl_cipher_ctrl(ctx, 0x10, 16, tag);            /* EVP_CTRL_AEAD_GET_TAG */
    }
    openssl_ctx_free(ctx);
    bench_sink = tag[0] + gcm_out[0];
}

static void openssl_gcm128_seal(const bench_build *b, const bench_case *c, long calls) { openssl_gcm_seal(b, c, calls, 0); }
static void openssl_gcm256_seal(const bench_build *b, const bench_case *c, long calls) { openssl_gcm_seal(b, c, calls, 1); }

static bench_rival gcm128_rivals[] = {
    { openssl_name, openssl_gcm128_seal },
};

static bench_rival gcm256_rivals[] = {
    { openssl_name, openssl_gcm256_seal },
};

/* openssl_open: OpenSSL's open of the case's message under cipher, `calls` times, as a TLS
 * library drives EVP per record it receives: the message sealed once by OpenSSL itself (one
 * nonce, its tag), then per call the nonce (EVP_DecryptInit_ex with only the IV), the AAD, the
 * text, the expected tag (EVP_CTRL_AEAD_SET_TAG) and the final that verifies it - the work of
 * gcm_open and bench_chacha_open. Key: the case's first octets (16 or 32 by the cipher). */
static void openssl_open(const bench_case *c, long calls, const void *cipher)
{
    void *e = openssl_ctx_new(), *d = openssl_ctx_new();
    unsigned char nonce[12] = { 0 }, tag[16];
    static const unsigned char aad[5] = { 0x17, 0x03, 0x03, 0x40, 0x11 };
    int length = 0, failed = 0;
    if (e == NULL || d == NULL || openssl_encrypt_init(e, cipher, NULL, c->data, nonce) != 1
        || openssl_decrypt_init(d, cipher, NULL, c->data, NULL) != 1) {
        openssl_ctx_free(e);
        openssl_ctx_free(d);
        return;
    }
    openssl_encrypt_update(e, NULL, &length, aad, (int)sizeof aad);
    openssl_encrypt_update(e, gcm_sealed, &length, c->data, (int)c->length);
    openssl_encrypt_final(e, gcm_sealed + length, &length);
    openssl_cipher_ctrl(e, 0x10, 16, tag);                  /* EVP_CTRL_AEAD_GET_TAG */
    for (long i = 0; i < calls; i++) {
        openssl_decrypt_init(d, NULL, NULL, NULL, nonce);
        openssl_decrypt_update(d, NULL, &length, aad, (int)sizeof aad);
        openssl_decrypt_update(d, gcm_out, &length, gcm_sealed, (int)c->length);
        openssl_cipher_ctrl(d, 0x11, 16, tag);              /* EVP_CTRL_AEAD_SET_TAG */
        failed |= openssl_decrypt_final(d, gcm_out + length, &length) != 1;
    }
    openssl_ctx_free(e);
    openssl_ctx_free(d);
    bench_sink = (uint64_t)failed + gcm_out[0];
}

static void openssl_gcm128_open(const bench_build *b, const bench_case *c, long calls) { (void)b; openssl_open(c, calls, openssl_aes128_gcm); }
static void openssl_gcm256_open(const bench_build *b, const bench_case *c, long calls) { (void)b; openssl_open(c, calls, openssl_aes256_gcm); }

static bench_rival gcm128_open_rivals[] = {
    { openssl_name, openssl_gcm128_open },
};

static bench_rival gcm256_open_rivals[] = {
    { openssl_name, openssl_gcm256_open },
};

/* ---- ChaCha20-Poly1305: seals the size of TLS records, as AES-GCM's above. */

/* bench_chacha_seal: httpasm_chacha20_poly1305_seal of the case's message `calls` times under
 * the case's first 32 octets as the key, each call's nonce the last one's with its final word
 * bumped (bench.h). The key is raw octets: ChaCha20 has no schedule to make before the loop. */
void bench_chacha_seal(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t nonce[12] = { 0 }, tag[16];
    static const uint8_t aad[5] = { 0x17, 0x03, 0x03, 0x40, 0x11 };
    uint32_t sequence = 0;
    for (long i = 0; i < calls; i++) {
        sequence++;
        memcpy(nonce + 8, &sequence, 4);
        b->api.httpasm_chacha20_poly1305_seal(c->data, nonce, aad, sizeof aad, c->data, c->length, gcm_out, tag);
    }
    bench_sink = tag[0] + gcm_out[0];
}

/* bench_chacha_open: httpasm_chacha20_poly1305_open of the case's message `calls` times under the
 * case's first 32 octets as the key: sealed once under one nonce, then verified and decrypted each
 * call (bench.h). */
void bench_chacha_open(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t nonce[12] = { 0 }, tag[16];
    static const uint8_t aad[5] = { 0x17, 0x03, 0x03, 0x40, 0x11 };
    b->api.httpasm_chacha20_poly1305_seal(c->data, nonce, aad, sizeof aad, c->data, c->length, gcm_sealed, tag);
    int failed = 0;
    for (long i = 0; i < calls; i++)
        failed |= b->api.httpasm_chacha20_poly1305_open(c->data, nonce, aad, sizeof aad, gcm_sealed, c->length, tag, gcm_out);
    bench_sink = (uint64_t)(failed != 0) + gcm_out[0];
}

static const void *openssl_chacha_poly;

/* openssl_load_chacha: EVP_chacha20_poly1305 beside openssl_load_gcm's functions (the same
 * init, update, final and ctrl drive it). Returns 0, or -1 (the case then runs without this
 * rival). */
static int openssl_load_chacha(void)
{
    if (openssl_load_gcm() != 0)
        return -1;
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
    openssl_md_fn chacha = crypto ? (openssl_md_fn)dlsym(crypto, "EVP_chacha20_poly1305") : NULL;
    if (chacha == NULL) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks EVP_chacha20_poly1305\n");
        return -1;
    }
    openssl_chacha_poly = chacha();
    return 0;
}

/* openssl_chacha_seal: OpenSSL's seal of the case's message, `calls` times, as a TLS library
 * drives EVP per record: the key set once, then per call a new nonce, the AAD, the text, the
 * final and the tag (as bench_chacha_seal, the case's first 32 octets the key). */
static void openssl_chacha_seal(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    void *ctx = openssl_ctx_new();
    unsigned char nonce[12] = { 0 }, tag[16];
    static const unsigned char aad[5] = { 0x17, 0x03, 0x03, 0x40, 0x11 };
    int length = 0;
    if (ctx == NULL || openssl_encrypt_init(ctx, openssl_chacha_poly, NULL, c->data, NULL) != 1) {
        openssl_ctx_free(ctx);
        return;
    }
    uint32_t sequence = 0;
    for (long i = 0; i < calls; i++) {
        sequence++;
        memcpy(nonce + 8, &sequence, 4);
        openssl_encrypt_init(ctx, NULL, NULL, NULL, nonce);
        openssl_encrypt_update(ctx, NULL, &length, aad, (int)sizeof aad);
        openssl_encrypt_update(ctx, gcm_out, &length, c->data, (int)c->length);
        openssl_encrypt_final(ctx, gcm_out + length, &length);
        openssl_cipher_ctrl(ctx, 0x10, 16, tag);            /* EVP_CTRL_AEAD_GET_TAG */
    }
    openssl_ctx_free(ctx);
    bench_sink = tag[0] + gcm_out[0];
}

static bench_rival chacha_rivals[] = {
    { openssl_name, openssl_chacha_seal },
};

/* openssl_chacha_open: OpenSSL's open of the case's message, as openssl_open under
 * EVP_chacha20_poly1305 (its 32-octet key the case's first octets, as bench_chacha_open's). */
static void openssl_chacha_open(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    openssl_open(c, calls, openssl_chacha_poly);
}

static bench_rival chacha_open_rivals[] = {
    { openssl_name, openssl_chacha_open },
};

/* ---- X25519: the ladder alone, and a key share's whole X25519 work. */

/* bench_x25519: see bench.h. */
void bench_x25519(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t out[32];
    for (long i = 0; i < calls; i++)
        b->api.httpasm_x25519(out, c->data, c->data + 32);
    bench_sink = out[0];
}

/* bench_x25519_public_key: see bench.h. */
void bench_x25519_public_key(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t public_key[32];
    for (long i = 0; i < calls; i++)
        b->api.httpasm_x25519_public_key(public_key, c->data);
    bench_sink = public_key[0];
}

/* bench_x25519_share: see bench.h. */
void bench_x25519_share(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t public_key[32], out[32];
    for (long i = 0; i < calls; i++) {
        b->api.httpasm_x25519_public_key(public_key, c->data);
        b->api.httpasm_x25519(out, c->data, c->data + 32);
    }
    bench_sink = out[0] + public_key[0];
}

typedef void *(*openssl_new_raw_fn)(int type, void *engine, const unsigned char *key, size_t length);
typedef void *(*openssl_pkey_ctx_new_fn)(void *pkey, void *engine);
typedef int (*openssl_pkey_ctx_fn)(void *ctx);
typedef int (*openssl_set_peer_fn)(void *ctx, void *peer);
typedef int (*openssl_derive_fn)(void *ctx, unsigned char *key, size_t *length);
typedef void (*openssl_free_fn)(void *object);
typedef int (*openssl_get_raw_fn)(const void *pkey, unsigned char *out, size_t *length);
static openssl_new_raw_fn openssl_new_private, openssl_new_public;
static openssl_get_raw_fn openssl_get_raw_public;  /* (the X25519 and Ed25519 public keys) */
static openssl_pkey_ctx_new_fn openssl_pkey_ctx_new;
static openssl_pkey_ctx_fn openssl_derive_init;
static openssl_set_peer_fn openssl_set_peer;
static openssl_derive_fn openssl_derive;
static openssl_free_fn openssl_pkey_ctx_free, openssl_pkey_free;
enum { OPENSSL_PKEY_X25519 = 1034 };        /* EVP_PKEY_X25519 (NID_X25519) */

/* openssl_load_x25519: OpenSSL's EVP_PKEY functions for X25519. Returns 0, or -1 (the cases then
 * run without this rival). */
static int openssl_load_x25519(void)
{
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL);
    if (crypto == NULL)
        return -1;
    openssl_new_private = (openssl_new_raw_fn)dlsym(crypto, "EVP_PKEY_new_raw_private_key");
    openssl_new_public = (openssl_new_raw_fn)dlsym(crypto, "EVP_PKEY_new_raw_public_key");
    openssl_pkey_ctx_new = (openssl_pkey_ctx_new_fn)dlsym(crypto, "EVP_PKEY_CTX_new");
    openssl_derive_init = (openssl_pkey_ctx_fn)dlsym(crypto, "EVP_PKEY_derive_init");
    openssl_set_peer = (openssl_set_peer_fn)dlsym(crypto, "EVP_PKEY_derive_set_peer");
    openssl_derive = (openssl_derive_fn)dlsym(crypto, "EVP_PKEY_derive");
    openssl_pkey_ctx_free = (openssl_free_fn)dlsym(crypto, "EVP_PKEY_CTX_free");
    openssl_pkey_free = (openssl_free_fn)dlsym(crypto, "EVP_PKEY_free");
    openssl_get_raw_public = (openssl_get_raw_fn)dlsym(crypto, "EVP_PKEY_get_raw_public_key");
    if (!openssl_new_private || !openssl_new_public || !openssl_pkey_ctx_new || !openssl_derive_init || !openssl_set_peer ||
        !openssl_derive || !openssl_pkey_ctx_free || !openssl_pkey_free || !openssl_get_raw_public) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks the EVP_PKEY X25519 functions\n");
        return -1;
    }
    return 0;
}

/* openssl_x25519: OpenSSL's derive alone: the keys and the context made once, EVP_PKEY_derive
 * `calls` times (the ladder plus EVP's per-call cost). */
static void openssl_x25519(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    void *private_key = openssl_new_private(OPENSSL_PKEY_X25519, NULL, c->data, 32);
    void *peer = openssl_new_public(OPENSSL_PKEY_X25519, NULL, c->data + 32, 32);
    void *ctx = private_key && peer ? openssl_pkey_ctx_new(private_key, NULL) : NULL;
    unsigned char out[32] = { 0 };
    if (ctx != NULL && openssl_derive_init(ctx) == 1 && openssl_set_peer(ctx, peer) == 1) {
        for (long i = 0; i < calls; i++) {
            size_t length = 32;
            openssl_derive(ctx, out, &length);
        }
    }
    openssl_pkey_ctx_free(ctx);
    openssl_pkey_free(peer);
    openssl_pkey_free(private_key);
    bench_sink = out[0];
}

/* openssl_x25519_share: a key share as a TLS stack drives OpenSSL per handshake: the private key
 * from raw octets (which computes its public key), the peer's key, a context, the derive. */
static void openssl_x25519_share(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    unsigned char out[32] = { 0 };
    for (long i = 0; i < calls; i++) {
        void *private_key = openssl_new_private(OPENSSL_PKEY_X25519, NULL, c->data, 32);
        void *peer = openssl_new_public(OPENSSL_PKEY_X25519, NULL, c->data + 32, 32);
        void *ctx = openssl_pkey_ctx_new(private_key, NULL);
        size_t length = 32;
        if (openssl_derive_init(ctx) == 1 && openssl_set_peer(ctx, peer) == 1)
            openssl_derive(ctx, out, &length);
        openssl_pkey_ctx_free(ctx);
        openssl_pkey_free(peer);
        openssl_pkey_free(private_key);
    }
    bench_sink = out[0];
}

/* openssl_x25519_public_key: the private key from raw octets (OpenSSL derives its public key
 * then: the fixed-base work of a key share) and the public key taken, each call. */
static void openssl_x25519_public_key(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    unsigned char out[32] = { 0 };
    for (long i = 0; i < calls; i++) {
        void *private_key = openssl_new_private(OPENSSL_PKEY_X25519, NULL, c->data, 32);
        size_t length = sizeof out;
        openssl_get_raw_public(private_key, out, &length);
        openssl_pkey_free(private_key);
    }
    bench_sink = out[0];
}

static bench_rival x25519_rivals[] = {
    { openssl_name, openssl_x25519 },
};

static bench_rival x25519_public_key_rivals[] = {
    { openssl_name, openssl_x25519_public_key },
};

static bench_rival x25519_share_rivals[] = {
    { openssl_name, openssl_x25519_share },
};

/* ---- X448: the ladder alone, the public key, and a key share's whole X448 work. OpenSSL's
 * rivals go through the same EVP_PKEY functions as X25519's (openssl_load_x25519 loads them),
 * with EVP_PKEY_X448: its derive is curve448's own ladder (libdecaf's 56-bit limbs in C), its
 * public key (from EVP_PKEY_new_raw_private_key) the precomputed fixed-base comb. */

enum { OPENSSL_PKEY_X448 = 1035 };          /* EVP_PKEY_X448 (NID_X448) */

/* bench_x448: see bench.h. */
void bench_x448(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t out[56];
    for (long i = 0; i < calls; i++)
        b->api.httpasm_x448(out, c->data, c->data + 56);
    bench_sink = out[0];
}

/* bench_x448_public_key: see bench.h. */
void bench_x448_public_key(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t public_key[56];
    for (long i = 0; i < calls; i++)
        b->api.httpasm_x448_public_key(public_key, c->data);
    bench_sink = public_key[0];
}

/* bench_x448_share: see bench.h. */
void bench_x448_share(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t public_key[56], out[56];
    for (long i = 0; i < calls; i++) {
        b->api.httpasm_x448_public_key(public_key, c->data);
        b->api.httpasm_x448(out, c->data, c->data + 56);
    }
    bench_sink = out[0] + public_key[0];
}

/* openssl_x448: OpenSSL's derive alone: the keys and the context made once, EVP_PKEY_derive
 * `calls` times (the ladder plus EVP's per-call cost). */
static void openssl_x448(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    void *private_key = openssl_new_private(OPENSSL_PKEY_X448, NULL, c->data, 56);
    void *peer = openssl_new_public(OPENSSL_PKEY_X448, NULL, c->data + 56, 56);
    void *ctx = private_key && peer ? openssl_pkey_ctx_new(private_key, NULL) : NULL;
    unsigned char out[56] = { 0 };
    if (ctx != NULL && openssl_derive_init(ctx) == 1 && openssl_set_peer(ctx, peer) == 1) {
        for (long i = 0; i < calls; i++) {
            size_t length = 56;
            openssl_derive(ctx, out, &length);
        }
    }
    openssl_pkey_ctx_free(ctx);
    openssl_pkey_free(peer);
    openssl_pkey_free(private_key);
    bench_sink = out[0];
}

/* openssl_x448_share: a key share as a TLS stack drives OpenSSL per handshake: the private key
 * from raw octets (which computes its public key), the peer's key, a context, the derive. */
static void openssl_x448_share(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    unsigned char out[56] = { 0 };
    for (long i = 0; i < calls; i++) {
        void *private_key = openssl_new_private(OPENSSL_PKEY_X448, NULL, c->data, 56);
        void *peer = openssl_new_public(OPENSSL_PKEY_X448, NULL, c->data + 56, 56);
        void *ctx = openssl_pkey_ctx_new(private_key, NULL);
        size_t length = 56;
        if (openssl_derive_init(ctx) == 1 && openssl_set_peer(ctx, peer) == 1)
            openssl_derive(ctx, out, &length);
        openssl_pkey_ctx_free(ctx);
        openssl_pkey_free(peer);
        openssl_pkey_free(private_key);
    }
    bench_sink = out[0];
}

/* openssl_x448_public_key: the private key from raw octets (OpenSSL derives its public key then,
 * by its fixed-base comb) and the public key taken, each call. */
static void openssl_x448_public_key(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    unsigned char out[56] = { 0 };
    for (long i = 0; i < calls; i++) {
        void *private_key = openssl_new_private(OPENSSL_PKEY_X448, NULL, c->data, 56);
        size_t length = sizeof out;
        openssl_get_raw_public(private_key, out, &length);
        openssl_pkey_free(private_key);
    }
    bench_sink = out[0];
}

static bench_rival x448_rivals[] = {
    { openssl_name, openssl_x448 },
};

static bench_rival x448_public_key_rivals[] = {
    { openssl_name, openssl_x448_public_key },
};

static bench_rival x448_share_rivals[] = {
    { openssl_name, openssl_x448_share },
};

/* ---- P-256: ECDH, the public key, a key share, ECDSA's signature and verification. */

/* The P-256 cases' input: a private key, RFC 6979 A.2.5's public key as the peer's, a digest,
 * entropy (see bench.h). */
static const uint8_t p256_input[32 + 65 + 32 + 32] = {
    0x5A, 0x31, 0x08, 0xC2, 0x77, 0x19, 0x4E, 0x63, 0xA0, 0x2B, 0xD5, 0x6E, 0x91, 0x3C, 0x47, 0xF8,
    0x0D, 0xB6, 0x29, 0x84, 0x53, 0xE1, 0x7A, 0x9F, 0x36, 0xC4, 0x12, 0x5D, 0xE8, 0x70, 0xAB, 0x45,
    0x04,
    0x60, 0xFE, 0xD4, 0xBA, 0x25, 0x5A, 0x9D, 0x31, 0xC9, 0x61, 0xEB, 0x74, 0xC6, 0x35, 0x6D, 0x68,
    0xC0, 0x49, 0xB8, 0x92, 0x3B, 0x61, 0xFA, 0x6C, 0xE6, 0x69, 0x62, 0x2E, 0x60, 0xF2, 0x9F, 0xB6,
    0x79, 0x03, 0xFE, 0x10, 0x08, 0xB8, 0xBC, 0x99, 0xA4, 0x1A, 0xE9, 0xE9, 0x56, 0x28, 0xBC, 0x64,
    0xF2, 0xF1, 0xB2, 0x0C, 0x2D, 0x7E, 0x9F, 0x51, 0x77, 0xA3, 0xC2, 0x94, 0xD4, 0x46, 0x22, 0x99,
    0xAF, 0x2B, 0xDB, 0xE1, 0xAA, 0x9B, 0x6E, 0xC1, 0xE2, 0xAD, 0xE1, 0xD6, 0x94, 0xF4, 0x1F, 0xC7,
    0x1A, 0x83, 0x1D, 0x02, 0x68, 0xE9, 0x89, 0x15, 0x62, 0x11, 0x3D, 0x8A, 0x62, 0xAD, 0xD1, 0xBF,
    0x13, 0x57, 0x9B, 0xDF, 0x24, 0x68, 0xAC, 0xE0, 0x35, 0x79, 0xBD, 0xF1, 0x46, 0x8A, 0xCE, 0x02,
    0x57, 0x9B, 0xDF, 0x13, 0x68, 0xAC, 0xE0, 0x24, 0x79, 0xBD, 0xF1, 0x35, 0x8A, 0xCE, 0x02, 0x46,
};

/* bench_p256_input: see bench.h. */
const uint8_t *bench_p256_input(void)
{
    return p256_input;
}

/* bench_p256_ecdh: see bench.h. */
void bench_p256_ecdh(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t out[32];
    for (long i = 0; i < calls; i++)
        b->api.httpasm_p256_ecdh(out, c->data, c->data + 32);
    bench_sink = out[0];
}

/* bench_p256_public_key: see bench.h. */
void bench_p256_public_key(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t out[65];
    for (long i = 0; i < calls; i++)
        b->api.httpasm_p256_public_key(out, c->data);
    bench_sink = out[1];
}

/* bench_p256_share: see bench.h. */
void bench_p256_share(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t key[32], public_key[65], out[32];
    for (long i = 0; i < calls; i++) {
        do
            b->api.httpasm_random(key, sizeof key);
        while (b->api.httpasm_p256_public_key(public_key, key) != 0);
        b->api.httpasm_p256_ecdh(out, key, c->data + 32);
    }
    bench_sink = out[0] + public_key[1];
}

/* bench_p256_sign: see bench.h. */
void bench_p256_sign(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t signature[64];
    for (long i = 0; i < calls; i++)
        b->api.httpasm_p256_sign(signature, c->data, c->data + 97, 32, c->data + 129);
    bench_sink = signature[0];
}

/* bench_p256_verify: see bench.h. */
void bench_p256_verify(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t public_key[65], signature[64];
    b->api.httpasm_p256_public_key(public_key, c->data);
    b->api.httpasm_p256_sign(signature, c->data, c->data + 97, 32, NULL);
    int sum = 0;
    for (long i = 0; i < calls; i++)
        sum += b->api.httpasm_p256_verify(public_key, c->data + 97, 32, signature);
    bench_sink = (uint8_t)sum;
}

typedef void *(*openssl_q_keygen_fn)(void *libctx, const char *propq, const char *type, ...);
typedef void *(*openssl_pkey_new_fn)(void);
typedef int (*openssl_copy_parameters_fn)(void *to, const void *from);
typedef int (*openssl_set1_encoded_fn)(void *pkey, const unsigned char *pub, size_t length);
typedef size_t (*openssl_get1_encoded_fn)(void *pkey, unsigned char **pub);
typedef void (*openssl_crypto_free_fn)(void *pointer, const char *file, int line);
typedef int (*openssl_sign_fn)(void *ctx, unsigned char *sig, size_t *siglen, const unsigned char *tbs, size_t tbslen);
typedef int (*openssl_verify_fn)(void *ctx, const unsigned char *sig, size_t siglen, const unsigned char *tbs, size_t tbslen);
static openssl_q_keygen_fn openssl_q_keygen;
static openssl_pkey_new_fn openssl_pkey_new;
static openssl_copy_parameters_fn openssl_copy_parameters;
static openssl_set1_encoded_fn openssl_set1_encoded;
static openssl_get1_encoded_fn openssl_get1_encoded;
static openssl_crypto_free_fn openssl_crypto_free;
static openssl_pkey_ctx_fn openssl_sign_init, openssl_verify_init;
static openssl_sign_fn openssl_sign;
static openssl_verify_fn openssl_verify;

/* openssl_load_p256: OpenSSL's EVP_PKEY functions for EC keys on P-256 (the X25519 set loaded
 * first: the derive functions are shared). Returns 0, or -1 (the cases then run without this
 * rival). */
static int openssl_load_p256(void)
{
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL);
    if (crypto == NULL || openssl_load_x25519() != 0)
        return -1;
    openssl_q_keygen = (openssl_q_keygen_fn)dlsym(crypto, "EVP_PKEY_Q_keygen");
    openssl_pkey_new = (openssl_pkey_new_fn)dlsym(crypto, "EVP_PKEY_new");
    openssl_copy_parameters = (openssl_copy_parameters_fn)dlsym(crypto, "EVP_PKEY_copy_parameters");
    openssl_set1_encoded = (openssl_set1_encoded_fn)dlsym(crypto, "EVP_PKEY_set1_encoded_public_key");
    openssl_get1_encoded = (openssl_get1_encoded_fn)dlsym(crypto, "EVP_PKEY_get1_encoded_public_key");
    openssl_crypto_free = (openssl_crypto_free_fn)dlsym(crypto, "CRYPTO_free");
    openssl_sign_init = (openssl_pkey_ctx_fn)dlsym(crypto, "EVP_PKEY_sign_init");
    openssl_sign = (openssl_sign_fn)dlsym(crypto, "EVP_PKEY_sign");
    openssl_verify_init = (openssl_pkey_ctx_fn)dlsym(crypto, "EVP_PKEY_verify_init");
    openssl_verify = (openssl_verify_fn)dlsym(crypto, "EVP_PKEY_verify");
    if (!openssl_q_keygen || !openssl_pkey_new || !openssl_copy_parameters || !openssl_set1_encoded || !openssl_get1_encoded ||
        !openssl_crypto_free || !openssl_sign_init || !openssl_sign || !openssl_verify_init || !openssl_verify) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks the EVP_PKEY EC functions\n");
        return -1;
    }
    return 0;
}

/* openssl_p256_peer: an EVP_PKEY of the input's peer point, through the encoded form (the call a
 * TLS stack makes for a key share), on the parameters of `like`. */
static void *openssl_p256_peer(void *like, const uint8_t *point)
{
    void *peer = openssl_pkey_new();
    if (peer != NULL && (openssl_copy_parameters(peer, like) != 1 || openssl_set1_encoded(peer, point, 65) != 1)) {
        openssl_pkey_free(peer);
        return NULL;
    }
    return peer;
}

/* openssl_p256_ecdh: OpenSSL's derive alone: a key made once, the peer's key and the context
 * once, EVP_PKEY_derive `calls` times (the multiplication plus EVP's per-call cost; the peer's
 * point checked once, where ours checks it every call). */
static void openssl_p256_ecdh(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    void *key = openssl_q_keygen(NULL, NULL, "EC", "P-256");
    void *peer = key ? openssl_p256_peer(key, c->data + 32) : NULL;
    void *ctx = peer ? openssl_pkey_ctx_new(key, NULL) : NULL;
    unsigned char out[32] = { 0 };
    if (ctx != NULL && openssl_derive_init(ctx) == 1 && openssl_set_peer(ctx, peer) == 1) {
        for (long i = 0; i < calls; i++) {
            size_t length = 32;
            openssl_derive(ctx, out, &length);
        }
    }
    openssl_pkey_ctx_free(ctx);
    openssl_pkey_free(peer);
    openssl_pkey_free(key);
    bench_sink = out[0];
}

/* openssl_p256_public_key: a key generated and its encoded public key taken, `calls` times (the
 * fixed-base work OpenSSL does per handshake, with its random draw). */
static void openssl_p256_public_key(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    (void)c;
    unsigned char first = 0;
    for (long i = 0; i < calls; i++) {
        void *key = openssl_q_keygen(NULL, NULL, "EC", "P-256");
        unsigned char *encoded = NULL;
        if (key != NULL && openssl_get1_encoded(key, &encoded) == 65)
            first = encoded[1];
        openssl_crypto_free(encoded, "", 0);
        openssl_pkey_free(key);
    }
    bench_sink = first;
}

/* openssl_p256_share: a key share as OpenSSL's TLS 1.3 code makes one per handshake: a key
 * generated, its encoded public key, the peer's key from its encoding, a context, the derive. */
static void openssl_p256_share(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    unsigned char out[32] = { 0 };
    for (long i = 0; i < calls; i++) {
        void *key = openssl_q_keygen(NULL, NULL, "EC", "P-256");
        unsigned char *encoded = NULL;
        openssl_get1_encoded(key, &encoded);
        void *peer = openssl_p256_peer(key, c->data + 32);
        void *ctx = openssl_pkey_ctx_new(key, NULL);
        size_t length = 32;
        if (openssl_derive_init(ctx) == 1 && openssl_set_peer(ctx, peer) == 1)
            openssl_derive(ctx, out, &length);
        openssl_pkey_ctx_free(ctx);
        openssl_pkey_free(peer);
        openssl_crypto_free(encoded, "", 0);
        openssl_pkey_free(key);
    }
    bench_sink = out[0];
}

/* openssl_p256_sign: EVP_PKEY_sign of the input's digest under a key made once, the context
 * once (a random nonce from OpenSSL's generator each call, DER out). */
static void openssl_p256_sign(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    void *key = openssl_q_keygen(NULL, NULL, "EC", "P-256");
    void *ctx = key ? openssl_pkey_ctx_new(key, NULL) : NULL;
    unsigned char signature[80] = { 0 };
    if (ctx != NULL && openssl_sign_init(ctx) == 1) {
        for (long i = 0; i < calls; i++) {
            size_t length = sizeof signature;
            openssl_sign(ctx, signature, &length, c->data + 97, 32);
        }
    }
    openssl_pkey_ctx_free(ctx);
    openssl_pkey_free(key);
    bench_sink = signature[4];
}

/* openssl_p256_verify: EVP_PKEY_verify of a valid signature (made before the loop), the
 * context made once. */
static void openssl_p256_verify(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    void *key = openssl_q_keygen(NULL, NULL, "EC", "P-256");
    void *ctx = key ? openssl_pkey_ctx_new(key, NULL) : NULL;
    unsigned char signature[80] = { 0 };
    size_t length = sizeof signature;
    int sum = 0;
    if (ctx != NULL && openssl_sign_init(ctx) == 1 && openssl_sign(ctx, signature, &length, c->data + 97, 32) == 1 &&
        openssl_verify_init(ctx) == 1) {
        for (long i = 0; i < calls; i++)
            sum += openssl_verify(ctx, signature, length, c->data + 97, 32);
    }
    openssl_pkey_ctx_free(ctx);
    openssl_pkey_free(key);
    bench_sink = (uint8_t)sum;
}

static bench_rival p256_ecdh_rivals[] = { { openssl_name, openssl_p256_ecdh } };
static bench_rival p256_public_key_rivals[] = { { openssl_name, openssl_p256_public_key } };
static bench_rival p256_share_rivals[] = { { openssl_name, openssl_p256_share } };
static bench_rival p256_sign_rivals[] = { { openssl_name, openssl_p256_sign } };
static bench_rival p256_verify_rivals[] = { { openssl_name, openssl_p256_verify } };

/* ---- P-384: ECDH, the public key, a key share, ECDSA's signature and verification. */

/* The P-384 cases' input: a private key, RFC 6979 A.2.6's public key as the peer's, a SHA-384
 * digest (of "sample"), entropy (see bench.h). */
static const uint8_t p384_input[48 + 97 + 48 + 48] = {
    0x3A, 0x8C, 0x51, 0xF9, 0xD2, 0x7E, 0x60, 0x4B, 0x19, 0xC5, 0xEE, 0x73, 0x2A, 0xB4, 0x8D, 0x01,
    0xF7, 0x65, 0x3C, 0x9A, 0xE2, 0x14, 0x8B, 0xD6, 0x0F, 0x7A, 0x2C, 0x95, 0xE4, 0x31, 0x8B, 0x6D,
    0x72, 0xC0, 0x54, 0x9E, 0xA3, 0xB6, 0x1F, 0x78, 0xD2, 0x05, 0x4C, 0x93, 0xE1, 0xA8, 0x7B, 0x26,
    0x04, 0xEC, 0x3A, 0x4E, 0x41, 0x5B, 0x4E, 0x19, 0xA4, 0x56, 0x86, 0x18, 0x02, 0x9F, 0x42, 0x7F,
    0xA5, 0xDA, 0x9A, 0x8B, 0xC4, 0xAE, 0x92, 0xE0, 0x2E, 0x06, 0xAA, 0xE5, 0x28, 0x6B, 0x30, 0x0C,
    0x64, 0xDE, 0xF8, 0xF0, 0xEA, 0x90, 0x55, 0x86, 0x60, 0x64, 0xA2, 0x54, 0x51, 0x54, 0x80, 0xBC,
    0x13, 0x80, 0x15, 0xD9, 0xB7, 0x2D, 0x7D, 0x57, 0x24, 0x4E, 0xA8, 0xEF, 0x9A, 0xC0, 0xC6, 0x21,
    0x89, 0x67, 0x08, 0xA5, 0x93, 0x67, 0xF9, 0xDF, 0xB9, 0xF5, 0x4C, 0xA8, 0x4B, 0x3F, 0x1C, 0x9D,
    0xB1, 0x28, 0x8B, 0x23, 0x1C, 0x3A, 0xE0, 0xD4, 0xFE, 0x73, 0x44, 0xFD, 0x25, 0x33, 0x26, 0x47,
    0x20, 0x9A, 0x90, 0x83, 0x50, 0x5B, 0xC9, 0x22, 0x76, 0xAE, 0xC4, 0xBE, 0x31, 0x26, 0x96, 0xEF,
    0x7B, 0xF3, 0xBF, 0x60, 0x3F, 0x4B, 0xBD, 0x38, 0x11, 0x96, 0xA0, 0x29, 0xF3, 0x40, 0x58, 0x53,
    0x12, 0x31, 0x3B, 0xCA, 0x4A, 0x9B, 0x5B, 0x89, 0x0E, 0xFE, 0xE4, 0x2C, 0x77, 0xB1, 0xEE, 0x25,
    0xFE, 0x13, 0x37, 0x5B, 0x7F, 0xA3, 0xC7, 0xEB, 0x0F, 0x33, 0x57, 0x7B, 0x9F, 0xC3, 0xE7, 0x0B,
    0x2F, 0x53, 0x77, 0x9B, 0xBF, 0xE3, 0x07, 0x2B, 0x4F, 0x73, 0x97, 0xBB, 0xDF, 0x03, 0x27, 0x4B,
    0x6F, 0x93, 0xB7, 0xDB, 0xFF, 0x23, 0x47, 0x6B, 0x8F, 0xB3, 0xD7, 0xFB, 0x1F, 0x43, 0x67, 0x8B,
    0xAF,
};

/* bench_p384_input: see bench.h. */
const uint8_t *bench_p384_input(void)
{
    return p384_input;
}

/* bench_p384_ecdh: see bench.h. */
void bench_p384_ecdh(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t out[48];
    for (long i = 0; i < calls; i++)
        b->api.httpasm_p384_ecdh(out, c->data, c->data + 48);
    bench_sink = out[0];
}

/* bench_p384_public_key: see bench.h. */
void bench_p384_public_key(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t out[97];
    for (long i = 0; i < calls; i++)
        b->api.httpasm_p384_public_key(out, c->data);
    bench_sink = out[1];
}

/* bench_p384_share: see bench.h. */
void bench_p384_share(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t key[48], public_key[97], out[48];
    for (long i = 0; i < calls; i++) {
        do
            b->api.httpasm_random(key, sizeof key);
        while (b->api.httpasm_p384_public_key(public_key, key) != 0);
        b->api.httpasm_p384_ecdh(out, key, c->data + 48);
    }
    bench_sink = out[0] + public_key[1];
}

/* bench_p384_sign: see bench.h. */
void bench_p384_sign(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t signature[96];
    for (long i = 0; i < calls; i++)
        b->api.httpasm_p384_sign(signature, c->data, c->data + 145, 48, c->data + 193);
    bench_sink = signature[0];
}

/* bench_p384_verify: see bench.h. */
void bench_p384_verify(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t public_key[97], signature[96];
    b->api.httpasm_p384_public_key(public_key, c->data);
    b->api.httpasm_p384_sign(signature, c->data, c->data + 145, 48, NULL);
    int sum = 0;
    for (long i = 0; i < calls; i++)
        sum += b->api.httpasm_p384_verify(public_key, c->data + 145, 48, signature);
    bench_sink = (uint8_t)sum;
}

/* OpenSSL at P-384 (3.0.13 runs its generic EC_GFp_mont_method there: no assembly for this curve,
 * where P-256 has ecp_nistz256): the same calls as the P-256 rivals, the curve "P-384". */

/* openssl_p384_peer: an EVP_PKEY of the input's peer point, through the encoded form, on the
 * parameters of `like`. */
static void *openssl_p384_peer(void *like, const uint8_t *point)
{
    void *peer = openssl_pkey_new();
    if (peer != NULL && (openssl_copy_parameters(peer, like) != 1 || openssl_set1_encoded(peer, point, 97) != 1)) {
        openssl_pkey_free(peer);
        return NULL;
    }
    return peer;
}

/* openssl_p384_ecdh: the derive alone (key, peer and context made once). */
static void openssl_p384_ecdh(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    void *key = openssl_q_keygen(NULL, NULL, "EC", "P-384");
    void *peer = key ? openssl_p384_peer(key, c->data + 48) : NULL;
    void *ctx = peer ? openssl_pkey_ctx_new(key, NULL) : NULL;
    unsigned char out[48] = { 0 };
    if (ctx != NULL && openssl_derive_init(ctx) == 1 && openssl_set_peer(ctx, peer) == 1) {
        for (long i = 0; i < calls; i++) {
            size_t length = 48;
            openssl_derive(ctx, out, &length);
        }
    }
    openssl_pkey_ctx_free(ctx);
    openssl_pkey_free(peer);
    openssl_pkey_free(key);
    bench_sink = out[0];
}

/* openssl_p384_public_key: a key generated and its encoded public key taken, each call. */
static void openssl_p384_public_key(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    (void)c;
    unsigned char first = 0;
    for (long i = 0; i < calls; i++) {
        void *key = openssl_q_keygen(NULL, NULL, "EC", "P-384");
        unsigned char *encoded = NULL;
        if (key != NULL && openssl_get1_encoded(key, &encoded) == 97)
            first = encoded[1];
        openssl_crypto_free(encoded, "", 0);
        openssl_pkey_free(key);
    }
    bench_sink = first;
}

/* openssl_p384_share: a key share as OpenSSL's TLS 1.3 code makes one per handshake. */
static void openssl_p384_share(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    unsigned char out[48] = { 0 };
    for (long i = 0; i < calls; i++) {
        void *key = openssl_q_keygen(NULL, NULL, "EC", "P-384");
        unsigned char *encoded = NULL;
        openssl_get1_encoded(key, &encoded);
        void *peer = openssl_p384_peer(key, c->data + 48);
        void *ctx = openssl_pkey_ctx_new(key, NULL);
        size_t length = 48;
        if (openssl_derive_init(ctx) == 1 && openssl_set_peer(ctx, peer) == 1)
            openssl_derive(ctx, out, &length);
        openssl_pkey_ctx_free(ctx);
        openssl_pkey_free(peer);
        openssl_crypto_free(encoded, "", 0);
        openssl_pkey_free(key);
    }
    bench_sink = out[0];
}

/* openssl_p384_sign: EVP_PKEY_sign of the input's digest under a key made once (a random nonce
 * from OpenSSL's generator each call, DER out). */
static void openssl_p384_sign(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    void *key = openssl_q_keygen(NULL, NULL, "EC", "P-384");
    void *ctx = key ? openssl_pkey_ctx_new(key, NULL) : NULL;
    unsigned char signature[112] = { 0 };
    if (ctx != NULL && openssl_sign_init(ctx) == 1) {
        for (long i = 0; i < calls; i++) {
            size_t length = sizeof signature;
            openssl_sign(ctx, signature, &length, c->data + 145, 48);
        }
    }
    openssl_pkey_ctx_free(ctx);
    openssl_pkey_free(key);
    bench_sink = signature[4];
}

/* openssl_p384_verify: EVP_PKEY_verify of a valid signature (made before the loop). */
static void openssl_p384_verify(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    void *key = openssl_q_keygen(NULL, NULL, "EC", "P-384");
    void *ctx = key ? openssl_pkey_ctx_new(key, NULL) : NULL;
    unsigned char signature[112] = { 0 };
    size_t length = sizeof signature;
    int sum = 0;
    if (ctx != NULL && openssl_sign_init(ctx) == 1 && openssl_sign(ctx, signature, &length, c->data + 145, 48) == 1 &&
        openssl_verify_init(ctx) == 1) {
        for (long i = 0; i < calls; i++)
            sum += openssl_verify(ctx, signature, length, c->data + 145, 48);
    }
    openssl_pkey_ctx_free(ctx);
    openssl_pkey_free(key);
    bench_sink = (uint8_t)sum;
}

static bench_rival p384_ecdh_rivals[] = { { openssl_name, openssl_p384_ecdh } };
static bench_rival p384_public_key_rivals[] = { { openssl_name, openssl_p384_public_key } };
static bench_rival p384_share_rivals[] = { { openssl_name, openssl_p384_share } };
static bench_rival p384_sign_rivals[] = { { openssl_name, openssl_p384_sign } };
static bench_rival p384_verify_rivals[] = { { openssl_name, openssl_p384_verify } };

/* ---- P-521: ECDH, the public key, a key share, ECDSA's signature and verification. */

/* The P-521 cases' input: a private key, RFC 6979 A.2.7's public key as the peer's, a SHA-512
 * digest (of "sample"), entropy (see bench.h). */
static const uint8_t p521_input[66 + 133 + 64 + 66] = {
    0x01, 0x57, 0x74, 0x91, 0xAE, 0xCB, 0xE8, 0x05, 0x22, 0x3F, 0x5C, 0x79, 0x96, 0xB3, 0xD0, 0xED,
    0x0A, 0x27, 0x44, 0x61, 0x7E, 0x9B, 0xB8, 0xD5, 0xF2, 0x0F, 0x2C, 0x49, 0x66, 0x83, 0xA0, 0xBD,
    0xDA, 0xF7, 0x14, 0x31, 0x4E, 0x6B, 0x88, 0xA5, 0xC2, 0xDF, 0xFC, 0x19, 0x36, 0x53, 0x70, 0x8D,
    0xAA, 0xC7, 0xE4, 0x01, 0x1E, 0x3B, 0x58, 0x75, 0x92, 0xAF, 0xCC, 0xE9, 0x06, 0x23, 0x40, 0x5D,
    0x7A, 0x97, 0x04, 0x01, 0x89, 0x45, 0x50, 0xD0, 0x78, 0x59, 0x32, 0xE0, 0x0E, 0xAA, 0x23, 0xB6,
    0x94, 0xF2, 0x13, 0xF8, 0xC3, 0x12, 0x1F, 0x86, 0xDC, 0x97, 0xA0, 0x4E, 0x5A, 0x71, 0x67, 0xDB,
    0x4E, 0x5B, 0xCD, 0x37, 0x11, 0x23, 0xD4, 0x6E, 0x45, 0xDB, 0x6B, 0x5D, 0x53, 0x70, 0xA7, 0xF2,
    0x0F, 0xB6, 0x33, 0x15, 0x5D, 0x38, 0xFF, 0xA1, 0x6D, 0x2B, 0xD7, 0x61, 0xDC, 0xAC, 0x47, 0x4B,
    0x9A, 0x2F, 0x50, 0x23, 0xA4, 0x00, 0x49, 0x31, 0x01, 0xC9, 0x62, 0xCD, 0x4D, 0x2F, 0xDD, 0xF7,
    0x82, 0x28, 0x5E, 0x64, 0x58, 0x41, 0x39, 0xC2, 0xF9, 0x1B, 0x47, 0xF8, 0x7F, 0xF8, 0x23, 0x54,
    0xD6, 0x63, 0x0F, 0x74, 0x6A, 0x28, 0xA0, 0xDB, 0x25, 0x74, 0x1B, 0x5B, 0x34, 0xA8, 0x28, 0x00,
    0x8B, 0x22, 0xAC, 0xC2, 0x3F, 0x92, 0x4F, 0xAA, 0xFB, 0xD4, 0xD3, 0x3F, 0x81, 0xEA, 0x66, 0x95,
    0x6D, 0xFE, 0xAA, 0x2B, 0xFD, 0xFC, 0xF5, 0x39, 0xA5, 0xE0, 0x4A, 0xAF, 0xF7, 0x45, 0x5D, 0x98,
    0x50, 0xC6, 0x05, 0x36, 0x4F, 0x51, 0x4C, 0x11, 0x32, 0x4C, 0xE6, 0x40, 0x16, 0x96, 0x0D, 0x23,
    0xD5, 0xDC, 0x57, 0xD3, 0xFF, 0xD8, 0xF4, 0x9A, 0x73, 0x94, 0x68, 0xAB, 0x80, 0x49, 0xBF, 0x18,
    0xEE, 0xF8, 0x20, 0xCD, 0xB1, 0xAD, 0x6C, 0x90, 0x15, 0xF8, 0x38, 0x55, 0x6B, 0xC7, 0xFA, 0xD4,
    0x13, 0x8B, 0x23, 0xFD, 0xF9, 0x86, 0xC7, 0x5C, 0x5B, 0x52, 0x49, 0x40, 0x7F, 0x76, 0x6D, 0x64,
    0x63, 0x1A, 0x11, 0x08, 0x07, 0x3E, 0x35, 0x2C, 0x2B, 0x22, 0xD9, 0xD0, 0xCF, 0xC6, 0xFD, 0xF4,
    0xF3, 0xEA, 0xE1, 0x98, 0x97, 0x8E, 0x85, 0xBC, 0xBB, 0xB2, 0xA9, 0xA0, 0x5F, 0x56, 0x4D, 0x44,
    0x43, 0x7A, 0x71, 0x68, 0x67, 0x1E, 0x15, 0x0C, 0x0B, 0x02, 0x39, 0x30, 0x2F, 0x26, 0xDD, 0xD4,
    0xD3, 0xCA, 0xC1, 0xF8, 0xF7, 0xEE, 0xE5, 0x9C, 0x9B,
};

/* bench_p521_input: see bench.h. */
const uint8_t *bench_p521_input(void)
{
    return p521_input;
}

/* bench_p521_ecdh: see bench.h. */
void bench_p521_ecdh(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t out[66];
    for (long i = 0; i < calls; i++)
        b->api.httpasm_p521_ecdh(out, c->data, c->data + 66);
    bench_sink = out[0];
}

/* bench_p521_public_key: see bench.h. */
void bench_p521_public_key(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t out[133];
    for (long i = 0; i < calls; i++)
        b->api.httpasm_p521_public_key(out, c->data);
    bench_sink = out[1];
}

/* bench_p521_share: see bench.h. */
void bench_p521_share(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t key[66], public_key[133], out[66];
    for (long i = 0; i < calls; i++) {
        do {
            b->api.httpasm_random(key, sizeof key);
            key[0] &= 1;
        } while (b->api.httpasm_p521_public_key(public_key, key) != 0);
        b->api.httpasm_p521_ecdh(out, key, c->data + 66);
    }
    bench_sink = out[0] + public_key[1];
}

/* bench_p521_sign: see bench.h. */
void bench_p521_sign(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t signature[132];
    for (long i = 0; i < calls; i++)
        b->api.httpasm_p521_sign(signature, c->data, c->data + 199, 64, c->data + 263);
    bench_sink = signature[0];
}

/* bench_p521_verify: see bench.h. */
void bench_p521_verify(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t public_key[133], signature[132];
    b->api.httpasm_p521_public_key(public_key, c->data);
    b->api.httpasm_p521_sign(signature, c->data, c->data + 199, 64, NULL);
    int sum = 0;
    for (long i = 0; i < calls; i++)
        sum += b->api.httpasm_p521_verify(public_key, c->data + 199, 64, signature);
    bench_sink = (uint8_t)sum;
}

/* OpenSSL at P-521: the same calls as the P-384 rivals, the curve "P-521" (which method OpenSSL
 * runs for it, its 64-bit nistp521 code or the generic one, depends on how it was built:
 * benchmarks/README.md's entry says what this host's does). */

/* openssl_p521_peer: an EVP_PKEY of the input's peer point, through the encoded form, on the
 * parameters of `like`. */
static void *openssl_p521_peer(void *like, const uint8_t *point)
{
    void *peer = openssl_pkey_new();
    if (peer != NULL && (openssl_copy_parameters(peer, like) != 1 || openssl_set1_encoded(peer, point, 133) != 1)) {
        openssl_pkey_free(peer);
        return NULL;
    }
    return peer;
}

/* openssl_p521_ecdh: the derive alone (key, peer and context made once). */
static void openssl_p521_ecdh(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    void *key = openssl_q_keygen(NULL, NULL, "EC", "P-521");
    void *peer = key ? openssl_p521_peer(key, c->data + 66) : NULL;
    void *ctx = peer ? openssl_pkey_ctx_new(key, NULL) : NULL;
    unsigned char out[66] = { 0 };
    if (ctx != NULL && openssl_derive_init(ctx) == 1 && openssl_set_peer(ctx, peer) == 1) {
        for (long i = 0; i < calls; i++) {
            size_t length = 66;
            openssl_derive(ctx, out, &length);
        }
    }
    openssl_pkey_ctx_free(ctx);
    openssl_pkey_free(peer);
    openssl_pkey_free(key);
    bench_sink = out[0];
}

/* openssl_p521_public_key: a key generated and its encoded public key taken, each call. */
static void openssl_p521_public_key(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    (void)c;
    unsigned char first = 0;
    for (long i = 0; i < calls; i++) {
        void *key = openssl_q_keygen(NULL, NULL, "EC", "P-521");
        unsigned char *encoded = NULL;
        if (key != NULL && openssl_get1_encoded(key, &encoded) == 133)
            first = encoded[1];
        openssl_crypto_free(encoded, "", 0);
        openssl_pkey_free(key);
    }
    bench_sink = first;
}

/* openssl_p521_share: a key share as OpenSSL's TLS 1.3 code makes one per handshake. */
static void openssl_p521_share(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    unsigned char out[66] = { 0 };
    for (long i = 0; i < calls; i++) {
        void *key = openssl_q_keygen(NULL, NULL, "EC", "P-521");
        unsigned char *encoded = NULL;
        openssl_get1_encoded(key, &encoded);
        void *peer = openssl_p521_peer(key, c->data + 66);
        void *ctx = openssl_pkey_ctx_new(key, NULL);
        size_t length = 66;
        if (openssl_derive_init(ctx) == 1 && openssl_set_peer(ctx, peer) == 1)
            openssl_derive(ctx, out, &length);
        openssl_pkey_ctx_free(ctx);
        openssl_pkey_free(peer);
        openssl_crypto_free(encoded, "", 0);
        openssl_pkey_free(key);
    }
    bench_sink = out[0];
}

/* openssl_p521_sign: EVP_PKEY_sign of the input's digest under a key made once (a random nonce
 * from OpenSSL's generator each call, DER out). */
static void openssl_p521_sign(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    void *key = openssl_q_keygen(NULL, NULL, "EC", "P-521");
    void *ctx = key ? openssl_pkey_ctx_new(key, NULL) : NULL;
    unsigned char signature[160] = { 0 };
    if (ctx != NULL && openssl_sign_init(ctx) == 1) {
        for (long i = 0; i < calls; i++) {
            size_t length = sizeof signature;
            openssl_sign(ctx, signature, &length, c->data + 199, 64);
        }
    }
    openssl_pkey_ctx_free(ctx);
    openssl_pkey_free(key);
    bench_sink = signature[4];
}

/* openssl_p521_verify: EVP_PKEY_verify of a valid signature (made before the loop). */
static void openssl_p521_verify(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    void *key = openssl_q_keygen(NULL, NULL, "EC", "P-521");
    void *ctx = key ? openssl_pkey_ctx_new(key, NULL) : NULL;
    unsigned char signature[160] = { 0 };
    size_t length = sizeof signature;
    int sum = 0;
    if (ctx != NULL && openssl_sign_init(ctx) == 1 && openssl_sign(ctx, signature, &length, c->data + 199, 64) == 1 &&
        openssl_verify_init(ctx) == 1) {
        for (long i = 0; i < calls; i++)
            sum += openssl_verify(ctx, signature, length, c->data + 199, 64);
    }
    openssl_pkey_ctx_free(ctx);
    openssl_pkey_free(key);
    bench_sink = (uint8_t)sum;
}

static bench_rival p521_ecdh_rivals[] = { { openssl_name, openssl_p521_ecdh } };
static bench_rival p521_public_key_rivals[] = { { openssl_name, openssl_p521_public_key } };
static bench_rival p521_share_rivals[] = { { openssl_name, openssl_p521_share } };
static bench_rival p521_sign_rivals[] = { { openssl_name, openssl_p521_sign } };
static bench_rival p521_verify_rivals[] = { { openssl_name, openssl_p521_verify } };

/* ---- Ed25519: the public key, a signature, a verification. */

/* The Ed25519 cases' input (see bench.h): the seed, then the CertificateVerify content, built on
 * first use (the bench is single-threaded). */
static uint8_t ed25519_input[32 + BENCH_ED25519_MESSAGE];

/* bench_ed25519_input: see bench.h. */
const uint8_t *bench_ed25519_input(void)
{
    static const char context[] = "TLS 1.3, server CertificateVerify";
    if (ed25519_input[32] == 0) {
        for (size_t i = 0; i < 32; i++)
            ed25519_input[i] = (uint8_t)(0x9D + 37 * i);    /* the seed: any 32 octets are a key */
        memset(ed25519_input + 32, 0x20, 64);
        memcpy(ed25519_input + 32 + 64, context, sizeof context);    /* (its NUL is the separator) */
        for (size_t i = 0; i < 32; i++)
            ed25519_input[32 + 64 + sizeof context + i] = (uint8_t)(0x5A ^ (13 * i));   /* the hash */
    }
    return ed25519_input;
}

/* bench_ed25519_public_key: see bench.h. */
void bench_ed25519_public_key(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t out[32];
    for (long i = 0; i < calls; i++)
        b->api.httpasm_ed25519_public_key(out, c->data);
    bench_sink = out[0];
}

/* bench_ed25519_sign: see bench.h. */
void bench_ed25519_sign(const bench_build *b, const bench_case *c, long calls)
{
    httpasm_ed25519_private_key key;
    uint8_t signature[64];
    b->api.httpasm_ed25519_private_key_init(&key, c->data);
    for (long i = 0; i < calls; i++)
        b->api.httpasm_ed25519_sign(signature, &key, c->data + 32, BENCH_ED25519_MESSAGE);
    memset(&key, 0, sizeof key);
    bench_sink = signature[0];
}

/* bench_ed25519_verify: see bench.h. */
void bench_ed25519_verify(const bench_build *b, const bench_case *c, long calls)
{
    httpasm_ed25519_private_key key;
    uint8_t public_key[32], signature[64];
    b->api.httpasm_ed25519_public_key(public_key, c->data);
    b->api.httpasm_ed25519_private_key_init(&key, c->data);
    b->api.httpasm_ed25519_sign(signature, &key, c->data + 32, BENCH_ED25519_MESSAGE);
    int sum = 0;
    for (long i = 0; i < calls; i++)
        sum += b->api.httpasm_ed25519_verify(public_key, c->data + 32, BENCH_ED25519_MESSAGE, signature);
    bench_sink = (uint8_t)sum;
}

/* OpenSSL's Ed25519 (3.0.13: its own curve25519.c, 51-bit limbs in C on x86-64, with the
 * fixed-base table) through EVP: the key from raw octets (which derives the public key), the
 * message signed and verified whole with EVP_DigestSign and EVP_DigestVerify. OpenSSL 3.0.13
 * takes repeated one-shot calls on one context (checked: the same signature each time), so the
 * contexts are made before the loops and only the calls are timed - the strictest rival. */
typedef void *(*openssl_md_ctx_new_fn)(void);
typedef int (*openssl_digest_sign_init_fn)(void *ctx, void **pctx, const void *md, void *engine, void *pkey);
typedef int (*openssl_digest_sign_fn)(void *ctx, unsigned char *sig, size_t *siglen, const unsigned char *tbs, size_t tbslen);
typedef int (*openssl_digest_verify_fn)(void *ctx, const unsigned char *sig, size_t siglen, const unsigned char *tbs, size_t tbslen);
static openssl_md_ctx_new_fn openssl_md_ctx_new;
static openssl_free_fn openssl_md_ctx_free;
static openssl_digest_sign_init_fn openssl_digest_sign_init, openssl_digest_verify_init;
static openssl_digest_sign_fn openssl_digest_sign;
static openssl_digest_verify_fn openssl_digest_verify;
enum { OPENSSL_PKEY_ED25519 = 1087 };       /* EVP_PKEY_ED25519 (NID_ED25519) */

/* openssl_load_ed25519: OpenSSL's EVP functions for Ed25519 (the raw-key ones, the public key's
 * getter among them, come with X25519's). Returns 0, or -1 (the cases then run without this
 * rival). */
static int openssl_load_ed25519(void)
{
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL);
    if (crypto == NULL || openssl_load_x25519() != 0)
        return -1;
    openssl_md_ctx_new = (openssl_md_ctx_new_fn)dlsym(crypto, "EVP_MD_CTX_new");
    openssl_md_ctx_free = (openssl_free_fn)dlsym(crypto, "EVP_MD_CTX_free");
    openssl_digest_sign_init = (openssl_digest_sign_init_fn)dlsym(crypto, "EVP_DigestSignInit");
    openssl_digest_sign = (openssl_digest_sign_fn)dlsym(crypto, "EVP_DigestSign");
    openssl_digest_verify_init = (openssl_digest_sign_init_fn)dlsym(crypto, "EVP_DigestVerifyInit");
    openssl_digest_verify = (openssl_digest_verify_fn)dlsym(crypto, "EVP_DigestVerify");
    if (!openssl_md_ctx_new || !openssl_md_ctx_free || !openssl_digest_sign_init || !openssl_digest_sign ||
        !openssl_digest_verify_init || !openssl_digest_verify) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks the EVP Ed25519 functions\n");
        return -1;
    }
    return 0;
}

/* openssl_ed25519_public_key: the key made from the seed (OpenSSL derives its public key then)
 * and the public key taken, each call. */
static void openssl_ed25519_public_key(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    unsigned char out[32] = { 0 };
    for (long i = 0; i < calls; i++) {
        void *key = openssl_new_private(OPENSSL_PKEY_ED25519, NULL, c->data, 32);
        size_t length = sizeof out;
        openssl_get_raw_public(key, out, &length);
        openssl_pkey_free(key);
    }
    bench_sink = out[0];
}

/* openssl_ed25519_sign: EVP_DigestSign of the message, the key and the context made once. */
static void openssl_ed25519_sign(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    void *key = openssl_new_private(OPENSSL_PKEY_ED25519, NULL, c->data, 32);
    void *ctx = key ? openssl_md_ctx_new() : NULL;
    unsigned char signature[64] = { 0 };
    if (ctx != NULL && openssl_digest_sign_init(ctx, NULL, NULL, NULL, key) == 1) {
        for (long i = 0; i < calls; i++) {
            size_t length = sizeof signature;
            openssl_digest_sign(ctx, signature, &length, c->data + 32, BENCH_ED25519_MESSAGE);
        }
    }
    openssl_md_ctx_free(ctx);
    openssl_pkey_free(key);
    bench_sink = signature[0];
}

/* openssl_ed25519_verify: EVP_DigestVerify of a valid signature (made before the loop), the
 * public key and the context made once. */
static void openssl_ed25519_verify(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    void *key = openssl_new_private(OPENSSL_PKEY_ED25519, NULL, c->data, 32);
    unsigned char public_key[32], signature[64] = { 0 };
    size_t length = sizeof public_key;
    void *sign = key ? openssl_md_ctx_new() : NULL;
    void *verify = key ? openssl_md_ctx_new() : NULL;
    void *peer = NULL;
    int sum = 0;
    if (sign != NULL && verify != NULL && openssl_get_raw_public(key, public_key, &length) == 1 &&
        (peer = openssl_new_public(OPENSSL_PKEY_ED25519, NULL, public_key, 32)) != NULL &&
        openssl_digest_sign_init(sign, NULL, NULL, NULL, key) == 1) {
        length = sizeof signature;
        if (openssl_digest_sign(sign, signature, &length, c->data + 32, BENCH_ED25519_MESSAGE) == 1 &&
            openssl_digest_verify_init(verify, NULL, NULL, NULL, peer) == 1) {
            for (long i = 0; i < calls; i++)
                sum += openssl_digest_verify(verify, signature, 64, c->data + 32, BENCH_ED25519_MESSAGE);
        }
    }
    openssl_md_ctx_free(verify);
    openssl_md_ctx_free(sign);
    openssl_pkey_free(peer);
    openssl_pkey_free(key);
    bench_sink = (uint8_t)sum;
}

static bench_rival ed25519_public_key_rivals[] = { { openssl_name, openssl_ed25519_public_key } };
static bench_rival ed25519_sign_rivals[] = { { openssl_name, openssl_ed25519_sign } };
static bench_rival ed25519_verify_rivals[] = { { openssl_name, openssl_ed25519_verify } };

/* ---- Ed448: the public key, a signature, a verification. OpenSSL's rival goes through the same
 * EVP functions as Ed25519's (openssl_load_ed25519 loads them) with EVP_PKEY_ED448: its curve448
 * code (libdecaf's 56-bit limbs in C, a fixed-base comb), pure Ed448 with an empty context. */

enum { OPENSSL_PKEY_ED448 = 1088 };         /* EVP_PKEY_ED448 (NID_ED448) */

/* The Ed448 cases' input (see bench.h): the seed, then Ed25519's CertificateVerify content. */
static uint8_t ed448_input[57 + BENCH_ED25519_MESSAGE];

/* bench_ed448_input: see bench.h. */
const uint8_t *bench_ed448_input(void)
{
    if (ed448_input[57] == 0) {
        for (size_t i = 0; i < 57; i++)
            ed448_input[i] = (uint8_t)(0x4F + 41 * i);      /* the seed: any 57 octets are a key */
        memcpy(ed448_input + 57, bench_ed25519_input() + 32, BENCH_ED25519_MESSAGE);
    }
    return ed448_input;
}

/* bench_ed448_public_key: see bench.h. */
void bench_ed448_public_key(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t out[57];
    for (long i = 0; i < calls; i++)
        b->api.httpasm_ed448_public_key(out, c->data);
    bench_sink = out[0];
}

/* bench_ed448_sign: see bench.h. */
void bench_ed448_sign(const bench_build *b, const bench_case *c, long calls)
{
    httpasm_ed448_private_key key;
    uint8_t signature[114];
    b->api.httpasm_ed448_private_key_init(&key, c->data);
    for (long i = 0; i < calls; i++)
        b->api.httpasm_ed448_sign(signature, &key, c->data + 57, BENCH_ED25519_MESSAGE, NULL, 0);
    memset(&key, 0, sizeof key);
    bench_sink = signature[0];
}

/* bench_ed448_verify: see bench.h. */
void bench_ed448_verify(const bench_build *b, const bench_case *c, long calls)
{
    httpasm_ed448_private_key key;
    uint8_t public_key[57], signature[114];
    b->api.httpasm_ed448_public_key(public_key, c->data);
    b->api.httpasm_ed448_private_key_init(&key, c->data);
    b->api.httpasm_ed448_sign(signature, &key, c->data + 57, BENCH_ED25519_MESSAGE, NULL, 0);
    int sum = 0;
    for (long i = 0; i < calls; i++)
        sum += b->api.httpasm_ed448_verify(public_key, c->data + 57, BENCH_ED25519_MESSAGE, NULL, 0, signature);
    bench_sink = (uint8_t)sum;
}

/* openssl_ed448_public_key: the key made from the seed (OpenSSL derives its public key then) and
 * the public key taken, each call. */
static void openssl_ed448_public_key(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    unsigned char out[57] = { 0 };
    for (long i = 0; i < calls; i++) {
        void *key = openssl_new_private(OPENSSL_PKEY_ED448, NULL, c->data, 57);
        size_t length = sizeof out;
        openssl_get_raw_public(key, out, &length);
        openssl_pkey_free(key);
    }
    bench_sink = out[0];
}

/* openssl_ed448_sign: EVP_DigestSign of the message, the key and the context made once. */
static void openssl_ed448_sign(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    void *key = openssl_new_private(OPENSSL_PKEY_ED448, NULL, c->data, 57);
    void *ctx = key ? openssl_md_ctx_new() : NULL;
    unsigned char signature[114] = { 0 };
    if (ctx != NULL && openssl_digest_sign_init(ctx, NULL, NULL, NULL, key) == 1) {
        for (long i = 0; i < calls; i++) {
            size_t length = sizeof signature;
            openssl_digest_sign(ctx, signature, &length, c->data + 57, BENCH_ED25519_MESSAGE);
        }
    }
    openssl_md_ctx_free(ctx);
    openssl_pkey_free(key);
    bench_sink = signature[0];
}

/* openssl_ed448_verify: EVP_DigestVerify of a valid signature (made before the loop), the public
 * key and the context made once. */
static void openssl_ed448_verify(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    void *key = openssl_new_private(OPENSSL_PKEY_ED448, NULL, c->data, 57);
    unsigned char public_key[57], signature[114] = { 0 };
    size_t length = sizeof public_key;
    void *sign = key ? openssl_md_ctx_new() : NULL;
    void *verify = key ? openssl_md_ctx_new() : NULL;
    void *peer = NULL;
    int sum = 0;
    if (sign != NULL && verify != NULL && openssl_get_raw_public(key, public_key, &length) == 1 &&
        (peer = openssl_new_public(OPENSSL_PKEY_ED448, NULL, public_key, 57)) != NULL &&
        openssl_digest_sign_init(sign, NULL, NULL, NULL, key) == 1) {
        length = sizeof signature;
        if (openssl_digest_sign(sign, signature, &length, c->data + 57, BENCH_ED25519_MESSAGE) == 1 &&
            openssl_digest_verify_init(verify, NULL, NULL, NULL, peer) == 1) {
            for (long i = 0; i < calls; i++)
                sum += openssl_digest_verify(verify, signature, 114, c->data + 57, BENCH_ED25519_MESSAGE);
        }
    }
    openssl_md_ctx_free(verify);
    openssl_md_ctx_free(sign);
    openssl_pkey_free(peer);
    openssl_pkey_free(key);
    bench_sink = (uint8_t)sum;
}

static bench_rival ed448_public_key_rivals[] = { { openssl_name, openssl_ed448_public_key } };
static bench_rival ed448_sign_rivals[] = { { openssl_name, openssl_ed448_sign } };
static bench_rival ed448_verify_rivals[] = { { openssl_name, openssl_ed448_verify } };

/* ---- ML-KEM: a key pair, an encapsulation, a decapsulation, at 768 and 1024. OpenSSL 3.0.13 has
 * no ML-KEM (3.5 brought it): the rival is mlkem-native 2.1.0 (rival_mlkem.c), its AVX2 backend. */

/* The cases' 96 octets: the seed d || z, then m (fixed, made on first use: single-threaded). */
static uint8_t mlkem_input[96];
static int mlkem_input_made;

/* bench_mlkem_input: the cases' data (see bench.h). */
static const uint8_t *bench_mlkem_input(void)
{
    if (!mlkem_input_made) {
        for (size_t i = 0; i < sizeof mlkem_input; i++)
            mlkem_input[i] = (uint8_t)(0xA7 ^ (53 * i));
        mlkem_input_made = 1;
    }
    return mlkem_input;
}

/* The keys and ciphertexts the loops reuse (the largest set's sizes; the bench is single-threaded). */
static uint8_t mlkem_ek[1568], mlkem_dk[3168], mlkem_ct[1568], mlkem_ss[32];

/* mlkem_ours: one of HttpAsm's three functions of a case's set (op 0 key pair, 1 encapsulation,
 * 2 decapsulation) on the shared buffers. */
static void mlkem_ours(const bench_build *b, size_t set, int op, const uint8_t *data)
{
    if (op == 0) {
        if (set == 768)
            b->api.httpasm_mlkem768_keypair(mlkem_ek, mlkem_dk, data);
        else
            b->api.httpasm_mlkem1024_keypair(mlkem_ek, mlkem_dk, data);
    } else if (op == 1) {
        if (set == 768)
            b->api.httpasm_mlkem768_encaps(mlkem_ct, mlkem_ss, mlkem_ek, data + 64);
        else
            b->api.httpasm_mlkem1024_encaps(mlkem_ct, mlkem_ss, mlkem_ek, data + 64);
    } else {
        if (set == 768)
            b->api.httpasm_mlkem768_decaps(mlkem_ss, mlkem_dk, mlkem_ct);
        else
            b->api.httpasm_mlkem1024_decaps(mlkem_ss, mlkem_dk, mlkem_ct);
    }
}

/* bench_mlkem_keypair, bench_mlkem_encaps, bench_mlkem_decaps: see bench.h (each prepares what its
 * operation takes with HttpAsm's own functions, then times the operation alone). */
void bench_mlkem_keypair(const bench_build *b, const bench_case *c, long calls)
{
    for (long i = 0; i < calls; i++)
        mlkem_ours(b, c->length, 0, c->data);
    bench_sink = mlkem_ek[0];
}

void bench_mlkem_encaps(const bench_build *b, const bench_case *c, long calls)
{
    mlkem_ours(b, c->length, 0, c->data);
    for (long i = 0; i < calls; i++)
        mlkem_ours(b, c->length, 1, c->data);
    bench_sink = mlkem_ss[0];
}

void bench_mlkem_decaps(const bench_build *b, const bench_case *c, long calls)
{
    mlkem_ours(b, c->length, 0, c->data);
    mlkem_ours(b, c->length, 1, c->data);
    for (long i = 0; i < calls; i++)
        mlkem_ours(b, c->length, 2, c->data);
    bench_sink = mlkem_ss[0];
}

/* mlkem_rival: mlkem-native's function of the same operation on the same buffers. */
static void mlkem_rival(size_t set, int op, const uint8_t *data)
{
    if (op == 0) {
        if (set == 768)
            rival_mlkem768_keypair(mlkem_ek, mlkem_dk, data);
        else
            rival_mlkem1024_keypair(mlkem_ek, mlkem_dk, data);
    } else if (op == 1) {
        if (set == 768)
            rival_mlkem768_encaps(mlkem_ct, mlkem_ss, mlkem_ek, data + 64);
        else
            rival_mlkem1024_encaps(mlkem_ct, mlkem_ss, mlkem_ek, data + 64);
    } else {
        if (set == 768)
            rival_mlkem768_decaps(mlkem_ss, mlkem_ct, mlkem_dk);
        else
            rival_mlkem1024_decaps(mlkem_ss, mlkem_ct, mlkem_dk);
    }
}

/* rival_mlkem_keypair, rival_mlkem_encaps, rival_mlkem_decaps: the cases' mlkem-native contenders,
 * prepared and timed as ours are. */
static void rival_mlkem_keypair(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    for (long i = 0; i < calls; i++)
        mlkem_rival(c->length, 0, c->data);
    bench_sink = mlkem_ek[0];
}

static void rival_mlkem_encaps(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    mlkem_rival(c->length, 0, c->data);
    for (long i = 0; i < calls; i++)
        mlkem_rival(c->length, 1, c->data);
    bench_sink = mlkem_ss[0];
}

static void rival_mlkem_decaps(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    mlkem_rival(c->length, 0, c->data);
    mlkem_rival(c->length, 1, c->data);
    for (long i = 0; i < calls; i++)
        mlkem_rival(c->length, 2, c->data);
    bench_sink = mlkem_ss[0];
}

static const char mlkem_native_name[] = "mlkem-native 2.1.0";
static bench_rival mlkem_keypair_rivals[] = { { mlkem_native_name, rival_mlkem_keypair } };
static bench_rival mlkem_encaps_rivals[] = { { mlkem_native_name, rival_mlkem_encaps } };
static bench_rival mlkem_decaps_rivals[] = { { mlkem_native_name, rival_mlkem_decaps } };

/* ---- FFDHE: a public key and a shared secret at ffdhe2048, ffdhe3072 and ffdhe4096 (RFC 7919),
 * with exponents of the group's advised minimum length. OpenSSL 3.0.13's own path for these
 * groups: DH_new_by_nid (the named group, its Montgomery context cached on first use), our
 * exponent installed as the private key (DH_set0_key), then DH_generate_key (which, a private key
 * being set, computes the public key from it) or DH_compute_key_padded (the peer's key checked,
 * the secret left-padded to p's size: what TLS 1.3 takes). */

/* The cases' exponents: two of 50 octets (the largest advised minimum), fixed; a case uses each
 * one's first minimum-length octets. */
static uint8_t ffdhe_input[2 * 50];
static int ffdhe_input_made;

/* ffdhe_data: the cases' data (see bench.h). */
static const uint8_t *ffdhe_data(void)
{
    if (!ffdhe_input_made) {
        for (size_t i = 0; i < sizeof ffdhe_input; i++)
            ffdhe_input[i] = (uint8_t)(0x5C ^ (61 * i));
        ffdhe_input_made = 1;
    }
    return ffdhe_input;
}

/* ffdhe_case: a case's group code, p's size in octets and the exponents' length (the advised
 * minimum), from its length in bits. */
static void ffdhe_case(const bench_case *c, int *group, size_t *size, size_t *length)
{
    *group = c->length == 2048 ? 0x0100 : c->length == 3072 ? 0x0101 : 0x0102;
    *size = c->length / 8;
    *length = c->length == 2048 ? 29 : c->length == 3072 ? 35 : 41;
}

/* The outputs and the peer's key the loops reuse (ffdhe4096's sizes at most). */
static uint8_t ffdhe_out[512], ffdhe_peer[512];

/* bench_ffdhe_public_key, bench_ffdhe_shared: see bench.h. */
void bench_ffdhe_public_key(const bench_build *b, const bench_case *c, long calls)
{
    int group;
    size_t size, length;
    ffdhe_case(c, &group, &size, &length);
    for (long i = 0; i < calls; i++)
        b->api.httpasm_ffdhe_public_key(group, ffdhe_out, c->data, length);
    bench_sink = ffdhe_out[size - 1];
}

void bench_ffdhe_shared(const bench_build *b, const bench_case *c, long calls)
{
    int group;
    size_t size, length;
    ffdhe_case(c, &group, &size, &length);
    b->api.httpasm_ffdhe_public_key(group, ffdhe_peer, c->data + 50, length);
    for (long i = 0; i < calls; i++)
        b->api.httpasm_ffdhe_shared(group, ffdhe_out, c->data, length, ffdhe_peer);
    bench_sink = ffdhe_out[size - 1];
}

/* OpenSSL's DH and BIGNUM functions (the DH_* ones deprecated in 3.0, still exported: TLS's
 * named-group path runs them). */
typedef void *(*openssl_dh_new_by_nid_fn)(int);
typedef int (*openssl_dh_set0_key_fn)(void *, void *, void *);
typedef int (*openssl_dh_generate_key_fn)(void *);
typedef const void *(*openssl_dh_get0_pub_key_fn)(const void *);
typedef int (*openssl_dh_compute_key_padded_fn)(unsigned char *, const void *, void *);
typedef void *(*openssl_bn_bin2bn_fn)(const unsigned char *, int, void *);
typedef int (*openssl_bn_bn2binpad_fn)(const void *, unsigned char *, int);
static openssl_dh_new_by_nid_fn openssl_dh_new_by_nid;
static openssl_dh_set0_key_fn openssl_dh_set0_key;
static openssl_dh_generate_key_fn openssl_dh_generate_key;
static openssl_dh_get0_pub_key_fn openssl_dh_get0_pub_key;
static openssl_dh_compute_key_padded_fn openssl_dh_compute_key_padded;
static openssl_bn_bin2bn_fn openssl_bn_bin2bn;
static openssl_bn_bn2binpad_fn openssl_bn_bn2binpad;
static openssl_free_fn openssl_dh_free, openssl_bn_free;
enum { OPENSSL_NID_FFDHE2048 = 1126 };      /* NID_ffdhe2048; 3072, 4096 follow it */

/* openssl_load_ffdhe: those functions. Returns 0, or -1 (the cases then run without this rival). */
static int openssl_load_ffdhe(void)
{
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL);
    if (crypto == NULL)
        return -1;
    openssl_dh_new_by_nid = (openssl_dh_new_by_nid_fn)dlsym(crypto, "DH_new_by_nid");
    openssl_dh_set0_key = (openssl_dh_set0_key_fn)dlsym(crypto, "DH_set0_key");
    openssl_dh_generate_key = (openssl_dh_generate_key_fn)dlsym(crypto, "DH_generate_key");
    openssl_dh_get0_pub_key = (openssl_dh_get0_pub_key_fn)dlsym(crypto, "DH_get0_pub_key");
    openssl_dh_compute_key_padded = (openssl_dh_compute_key_padded_fn)dlsym(crypto, "DH_compute_key_padded");
    openssl_bn_bin2bn = (openssl_bn_bin2bn_fn)dlsym(crypto, "BN_bin2bn");
    openssl_bn_bn2binpad = (openssl_bn_bn2binpad_fn)dlsym(crypto, "BN_bn2binpad");
    openssl_dh_free = (openssl_free_fn)dlsym(crypto, "DH_free");
    openssl_bn_free = (openssl_free_fn)dlsym(crypto, "BN_free");
    if (!openssl_dh_new_by_nid || !openssl_dh_set0_key || !openssl_dh_generate_key || !openssl_dh_get0_pub_key ||
        !openssl_dh_compute_key_padded || !openssl_bn_bin2bn || !openssl_bn_bn2binpad || !openssl_dh_free || !openssl_bn_free) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks the DH functions\n");
        return -1;
    }
    return 0;
}

/* openssl_ffdhe_key: the case's named group with an exponent installed as its private key
 * (the first exponent, or the second's when `second`), or NULL. */
static void *openssl_ffdhe_key(const bench_case *c, int second)
{
    int group;
    size_t size, length;
    ffdhe_case(c, &group, &size, &length);
    void *dh = openssl_dh_new_by_nid(OPENSSL_NID_FFDHE2048 + (group - 0x0100));
    void *private_key = dh ? openssl_bn_bin2bn(c->data + (second ? 50 : 0), (int)length, NULL) : NULL;
    if (private_key == NULL || openssl_dh_set0_key(dh, NULL, private_key) != 1) {
        openssl_bn_free(private_key);
        openssl_dh_free(dh);
        return NULL;
    }
    return dh;
}

/* openssl_ffdhe_public_key: DH_generate_key on the key (its public key from the installed
 * exponent) and the public key's octets, each call. */
static void openssl_ffdhe_public_key(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    void *dh = openssl_ffdhe_key(c, 0);
    if (dh != NULL) {
        for (long i = 0; i < calls; i++) {
            openssl_dh_generate_key(dh);
            openssl_bn_bn2binpad(openssl_dh_get0_pub_key(dh), ffdhe_out, (int)(c->length / 8));
        }
    }
    openssl_dh_free(dh);
    bench_sink = ffdhe_out[0];
}

/* openssl_ffdhe_shared: the peer's key from its octets and DH_compute_key_padded, each call (the
 * key with its exponent made before the loop). */
static void openssl_ffdhe_shared(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    void *dh = openssl_ffdhe_key(c, 0), *peer_dh = openssl_ffdhe_key(c, 1);
    if (dh != NULL && peer_dh != NULL && openssl_dh_generate_key(peer_dh) == 1) {
        unsigned char peer_octets[512];
        int size = (int)(c->length / 8);
        openssl_bn_bn2binpad(openssl_dh_get0_pub_key(peer_dh), peer_octets, size);
        for (long i = 0; i < calls; i++) {
            void *peer = openssl_bn_bin2bn(peer_octets, size, NULL);
            openssl_dh_compute_key_padded(ffdhe_out, peer, dh);
            openssl_bn_free(peer);
        }
    }
    openssl_dh_free(peer_dh);
    openssl_dh_free(dh);
    bench_sink = ffdhe_out[0];
}

static bench_rival ffdhe_public_key_rivals[] = { { openssl_name, openssl_ffdhe_public_key } };
static bench_rival ffdhe_shared_rivals[] = { { openssl_name, openssl_ffdhe_shared } };

/* ---- RSA verification ------------------------------------------------------------------------
 * The vectors: a public key, a SHA-256 digest and its valid PKCS#1 v1.5 signature at each size,
 * Project Wycheproof's rsa_signature_{2048,3072,4096}_sha256_test.json, each one's first valid
 * test under e = 65537 (the exponent nearly every key has: 16 squares and one product; FIPS
 * 186-3's records have random exponents of 20-odd bits, half again the work). Hex, decoded on
 * first use. */
static const struct {
    const char *n, *e, *digest, *signature;
} rsa_hex[] = {
    {   /* 2048 bits: tcId 2 */
        "a2b451a07d0aa5f96e455671513550514a8a5b462ebef717094fa1fee82224e637f9746d3f7cafd31878d80325b6ef5a"
        "1700f65903b469429e89d6eac8845097b5ab393189db92512ed8a7711a1253facd20f79c15e8247f3d3e42e46e48c98e"
        "254a2fe9765313a03eff8f17e1a029397a1fa26a8dce26f490ed81299615d9814c22da610428e09c7d9658594266f5c0"
        "21d0fceca08d945a12be82de4d1ece6b4c03145b5d3495d4ed5411eb878daf05fd7afc3e09ada0f1126422f590975a19"
        "69816f48698bcbba1b4d9cae79d460d8f9f85e7975005d9bc22c4e5ac0f7c1a45d12569a62807d3b9a02e5a530e77306"
        "6f453d1f5b4c2e9cf7820283f742b9d5",
        "010001",
        "de47c9b27eb8d300dbb5f2c353e632c393262cf06340c4fa7f1b40c4cbd36f90",
        "8a1b220cb2ab415dc760eb7f5bb10335a3cca269d7dbbf7d0962ba79f9cf7b43a5fc09c99a1584f07403473d6c189a83"
        "6897a5b6f8ea9fa22d601e6ba5f7411fe27c638b81b1a22363583a80fce8c7df3e40fb51bd0e60d0a6653f79f3bcb7ec"
        "3e9dc14cfb5b31ab1735bca692d50ac03f979dda92747c6430f8045efa3513ba6e0ce3e9e35570e1c30c8ebe589b4419"
        "2e1344ca83dfa576fc6fdc7bf1cd7cee875b001c8c02ce8d602769e4bd9d241c4857182a0089a8b67644e73eef105c55"
        "0efa47a40874289395ac0c4e02fd4ba98e130a4c2d1b95521c6af4a002ac3bdc6e52122ae4c08cc3da1c896e059acbdd"
        "ec574ac0432f6103dd97273d8803c102",
    },
    {   /* 3072 bits: tcId 2 */
        "c6fe23792566023c265287c5ac6f71541c0994d11d059ee6403986efa21c24b51bd91d8862f9df79a4e328e3e27c83df"
        "260b25a9b43420affc44b51e8d7525b6f29c372a405104732007527a62ed82fac73f4892a80e09682a41a58cd347017f"
        "3be7d801334f92d9321aafd53b51bffabfc752cfccae0b1ee03bdaff9e428cc1c117f1ac96b4fe23f8c23e6381186a66"
        "fd59289339ae55c4bcdadbff84abdaa532240d4e1d28b2d0481dadd3b246557ca8fe18092817730b39e6ee378ffcc85b"
        "19ffdc916a9b991a6b66d4a9c7bab5f5e7a3722101142e7a4108c15d573b15289e07e46eaea07b42c2abcba330e99554"
        "b4656165bb4c0db2b6393a07eca575c51a93c4e15bdb0f747909447e3efe34c67ca8954b530e56a20a1b6d84d45ed1bc"
        "d3aa58ec06f184ee5857aaa819e1cca9a26f4e28d6b977d33916db9896d252d1afa762e287cb0d384cc75bfe53f4e922"
        "d02dd0a481c042e2d306b4b3c189371e575b25e0005a164cf69dd0976e4d5be476806ea6be6084e71ab4f5ac5c1b1203",
        "010001",
        "de47c9b27eb8d300dbb5f2c353e632c393262cf06340c4fa7f1b40c4cbd36f90",
        "631cb4bed6b79dcd3827879f6d64de3ae17e0fdb022be013e733bbfe0031cf204f0508ab87a2e2bbdfaa16cf24acc96b"
        "3fd2e72bc4a224428e515d6f1e0ea6927eba6ed7282a959e5df5e52eb3be9a39cfe139ea2fa45c21eb81b3197eff655b"
        "918f7c5fff6abab33945557a922063f9600a372ae7701db686f7e1fe4a6e804a0f624331fbb59536733bed3710dcacd2"
        "2ec74b1a1386d045372853cac91130703ecafad7f6f42ec1aade5cb865339743c83e882f248b0db0855f487a6d3b5544"
        "2f67773611a11813ff46a58c762b1bd70b5e870c3095507f23758e90b3c84526f47a825f0ae787acfd3ed349ca6786a2"
        "e84ec500c6042a9027a994c328c7a6868e6a81481b294383edda62773fd224af46e782ea3f00468515f6100486d94e81"
        "8afca1bdb81851e62b3bf4f9236f061afafb3e399b93e6f6a295ae200c9bba5ff5aabcac8361c84f2e69aff8a8a21720"
        "b900d52ea4bddcfbaba3a231bb9b0dd48f0a4ef1cdd255b3524ca0633d04907ab672314c5e3173108313ff4a97df3772",
    },
    {   /* 4096 bits: tcId 2 */
        "956353ecb7561945dc5544e4602466078c93f28507701ffd39e2a9813c8ac8740e6ad61c955d484e513b3dcea527e001"
        "a018ee2c207c1806a96763280236cd3c820dff79837c9b709cb4b522d3ddbc9192242259c43be75ea244d37ccfa8a4c7"
        "5024a2cf7cc76e842ea69cc7ca1227405b070047387a5068e4976e4b8ed5f9aadd7b4db024fbb8d7bd8a040d8f6610c1"
        "c6eb1d4b606dfd182235d0360880304d5a750603af0c424b8c8e6dbc12c3697d2d609c97547e774e2e362ea96d1690dc"
        "9432112c535258b3db2c4c32ad510d6c07ad0788357883869efb8b629298724847925cf42b34386be700f02903db5852"
        "276bee2370941f397bdc3905e30964a0b5e73602703340960c3ed6078263b611f197955fecce4b9a32e43cd1d2e5e87c"
        "4ceb65edc8853a7ee31d28e16e5adffb8ac7b760fbfc63d5f174f4d0936461dbb12c964a6b6d6cee752e5fca1ab4a9fd"
        "238dd3e8860a1d763d2019f9e7b99ed7666d4e038710f90e0093bc566987d6c0092f571376e705b342d066c54e6e2578"
        "927b92c1f0928de44e9a6e1f49b907c6aa4f605ec9c398d55df81c67373b03cc8110162fb417f96fd321048647dfcbb3"
        "92455115cd912ea83351853e6a185284648842adcbd25e67174a3b93b8a64ce2ce9de0e8577b8b662ce32e2565782665"
        "dd38e5bb5fcc4fe12e4320dab7773b545a09c6d39d9dbad459f21f3e624ee6ed",
        "010001",
        "de47c9b27eb8d300dbb5f2c353e632c393262cf06340c4fa7f1b40c4cbd36f90",
        "46a6c9cd78e38d5567795dbea71872ac16da06725975cee7d8839d2de665ec3b8411277f3e026fd2f9b836d788b48539"
        "755858bc8be0804147b59c09354b372713145e5a000ac15744ccd2db5795727e2f4d5f67bcab5e7cb1290824963ae885"
        "28aba0e6785989c8adb86084d26dd1faea3ae2a6175739fe978b576eff673832e513419806d206e0984d1ef0e1c8d898"
        "1084ee2ee569806b003fb7f08e775998eba1771f1efa070c00a769363c6101d5c5fc6140f102469574cd09746130ed80"
        "d14eabcd0a0418a752d5595b5f40ee0fb05f5f9860e600d75fbdd53461f5ea18be5bd807281f9e8fd6cf7eb31985206c"
        "9a5033cdea631512bffdd977fee5e692b3153a2ce9c7708a9c7d665d84762740cc9ea374bd32c18c2d76320e4893a2fa"
        "c374ca7122e01e08011c351bd33725a6adad96becd44e4ec1032fbfb0c8dcf13cae9556eaf419211d0149c574b8d12ff"
        "e5bc59468c7c549283be541697258af847e52a9aa8063557dfa40404adbaa95e38ad28eba053aec3c123e98ab1b947bb"
        "774841e9040dd5409068a2c8a84c530fc4273897ed845d76dbafbf45af1a8fd2767234fac1e852453d8b7eede02af228"
        "d8b5821238a50a321490dab74d687a3400c34f215b85823424c9d966b516cccac38fc7f08769f47d66c57b9b75ea67be"
        "82508a513946bcbc809436efc4ee85f139b143c5bc15ff69ad1f3667c3f69bcf",
    },
};

static bench_rsa_vector rsa_vectors[3];

/* rsa_hex_decode: the octets of a hex string into out (room for `room`); returns how many, or 0
 * when the string is odd, too long or not hex. */
static size_t rsa_hex_decode(const char *hex, uint8_t *out, size_t room)
{
    size_t length = strlen(hex);
    if (length % 2 != 0 || length / 2 > room)
        return 0;
    for (size_t i = 0; i < length / 2; i++) {
        unsigned value;
        if (sscanf(hex + 2 * i, "%2x", &value) != 1)
            return 0;
        out[i] = (uint8_t)value;
    }
    return length / 2;
}

/* bench_rsa_input: see bench.h. */
const bench_rsa_vector *bench_rsa_input(size_t which)
{
    if (which >= sizeof rsa_vectors / sizeof rsa_vectors[0])
        return NULL;
    bench_rsa_vector *v = &rsa_vectors[which];
    if (v->octets == 0) {
        v->octets = rsa_hex_decode(rsa_hex[which].n, v->n, sizeof v->n);
        v->e_length = rsa_hex_decode(rsa_hex[which].e, v->e, sizeof v->e);
        if (v->octets == 0 || v->e_length == 0 || rsa_hex_decode(rsa_hex[which].digest, v->digest, sizeof v->digest) != 32
            || rsa_hex_decode(rsa_hex[which].signature, v->signature, sizeof v->signature) != v->octets) {
            fprintf(stderr, "bench: the RSA vector %zu does not decode\n", which);
            exit(2);
        }
    }
    return v;
}

/* bench_rsa_verify: see bench.h. */
void bench_rsa_verify(const bench_build *b, const bench_case *c, long calls)
{
    const bench_rsa_vector *v = (const bench_rsa_vector *)c->data;
    httpasm_rsa_public_key key;
    b->api.httpasm_rsa_public_key_init(&key, v->n, v->octets, v->e, v->e_length);
    int sum = 0;
    for (long i = 0; i < calls; i++)
        sum += b->api.httpasm_rsa_verify_pkcs1(&key, HTTPASM_HASH_SHA256, v->digest, v->signature, v->octets);
    bench_sink = (uint8_t)sum;
}

/* bench_rsa_init_verify: see bench.h. */
void bench_rsa_init_verify(const bench_build *b, const bench_case *c, long calls)
{
    const bench_rsa_vector *v = (const bench_rsa_vector *)c->data;
    httpasm_rsa_public_key key;
    int sum = 0;
    for (long i = 0; i < calls; i++) {
        b->api.httpasm_rsa_public_key_init(&key, v->n, v->octets, v->e, v->e_length);
        sum += b->api.httpasm_rsa_verify_pkcs1(&key, HTTPASM_HASH_SHA256, v->digest, v->signature, v->octets);
    }
    bench_sink = (uint8_t)sum;
}

/* bench_rsa_init: see bench.h. */
void bench_rsa_init(const bench_build *b, const bench_case *c, long calls)
{
    const bench_rsa_vector *v = (const bench_rsa_vector *)c->data;
    httpasm_rsa_public_key key;
    int sum = 0;
    for (long i = 0; i < calls; i++)
        sum += b->api.httpasm_rsa_public_key_init(&key, v->n, v->octets, v->e, v->e_length);
    bench_sink = (uint8_t)(sum + (int)key.opaque[0]);
}

/* ---- RSA signing -----------------------------------------------------------------------------
 * The keys: Project Wycheproof's rsa_pkcs1_{2048,3072,4096}_sig_gen_test.json, at each size the
 * first SHA-256 group with e = 65537 (its PKCS#8 key's numbers: n, e, d, p, q, dp, dq, q^-1; the
 * 2048-bit n is the verification vector's) and the digest of its first valid test's message,
 * whose PKCS#1 v1.5 signature the vector holds (checked when the hex was made). Hex, decoded on
 * first use. */
static const struct {
    const char *n, *e, *d, *p, *q, *dp, *dq, *qinv, *digest;
} rsa_private_hex[] = {
    {   /* 2048 bits: tcId 81, the 0-octet message's digest */
        "a2b451a07d0aa5f96e455671513550514a8a5b462ebef717094fa1fee82224e637f9746d3f7cafd31878d80325b6ef5a"
        "1700f65903b469429e89d6eac8845097b5ab393189db92512ed8a7711a1253facd20f79c15e8247f3d3e42e46e48c98e"
        "254a2fe9765313a03eff8f17e1a029397a1fa26a8dce26f490ed81299615d9814c22da610428e09c7d9658594266f5c0"
        "21d0fceca08d945a12be82de4d1ece6b4c03145b5d3495d4ed5411eb878daf05fd7afc3e09ada0f1126422f590975a19"
        "69816f48698bcbba1b4d9cae79d460d8f9f85e7975005d9bc22c4e5ac0f7c1a45d12569a62807d3b9a02e5a530e77306"
        "6f453d1f5b4c2e9cf7820283f742b9d5",
        "010001",
        "7627eef3567b2a27268e52053ecd31c3a7172ccb9ddcee819b306a5b3c66b7573ca4fa88efc6f3c4a00bfa0ae7139f64"
        "543a4dac3d05823f6ff477cfcec84fe2ac7a68b17204b390232e110310c4e899c4e7c10967db4acde042dbbf19dbe00b"
        "4b4741de1020aaaaffb5054c797c9f136f7d93ac3fc8caff6654242d7821ebee517bf537f44366a0fdd45ae05b9909c2"
        "e6cc1ed9281eff4399f76c96b96233ec29ae0bbf0d752b234fc197389f51050aa1acd01c074c3ac8fbdb9ea8b651a959"
        "95e8db4ad5c43b6c8673e5a126e7ee94b8dff4c5afc01259bc8da76950bae6f8bae715f50985b0d6f66d04c6fef3b700"
        "720eecdcdf171bb7b1ecbe7289c467c1",
        "dc431050f782e894fb5248247d98cb7d58b8d1e24f3b55d041c56e4de086b0d5bb028bda42eeb5d234d5681e5809d415"
        "e6a289ad4cfbf78f978f6c35814f50eebff1c5b80a69f788e81e6bab5ddaa78369d659d143ec6f17e79813a575cfad9c"
        "569156b90113e2e9110ad9e7b48a1c9348a6e653321191290ea36cfb3a5b18f1",
        "bd1a81e7977f9898122273ae3222b598ea5fb19eb4eabc38308a5e32196603b2e500ffb79f5b886816611debc472fac4"
        "5544070beb057c941378a6868af3b7a03d3f9880ec47d5e089b94fbde542aba9ae8d72c57088d7abf5b131f39098f7bc"
        "160f90536abc9492fd4e06f3ed7299d4b97bb03677207d95669f140cfbc20f25",
        "a94b528b28f291599121d91952ffd1c7f21d7c1479d99d478885fb161870ee1218bf08472612dbe5497e8d9c650688e0"
        "9c786961ae3e2c354dc48ae34514759c4c23c4588488961dc06b414e61c0e1e7fbbd2923d31532fe289f96da220711e5"
        "8c14019808e00414276933bb07e4efb9b4a9b37656917205209f33f09515d7c1",
        "3af0e72a933aef09ff2503df78bafed531c02ff1a2bc437c540cdcbd4ad35435cf511763596543480629b114ca7f780f"
        "f7efa32ea0cb6e000d6d9ea1f2ef71fd9cf9948422a165557e37e755edfe70d90b920502eb478bc98a63f788ce3a0f85"
        "6d6ede7251a383bfa8fa480a81a925af7b3cc538c4bab8c9f7597ffb68011d8d",
        "2640fbfbcfefb163ee7a87b6483a66ee41f956d90fa8a7939bfc042ee0924b1b7993d0445f758d51933e85179c0320b0"
        "c968b48a91c38b5be923e1097c0c562f88d42294b6a2759bafa5428a74f1270874e45f6fcc60f21602de5eccd143cf31"
        "241f5921b5ad3983fb54ef17be3b285367e50c999c67247b552fe4bfce945f7b",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    },
    {   /* 3072 bits: tcId 105, the 0-octet message's digest */
        "c6fe23792566023c265287c5ac6f71541c0994d11d059ee6403986efa21c24b51bd91d8862f9df79a4e328e3e27c83df"
        "260b25a9b43420affc44b51e8d7525b6f29c372a405104732007527a62ed82fac73f4892a80e09682a41a58cd347017f"
        "3be7d801334f92d9321aafd53b51bffabfc752cfccae0b1ee03bdaff9e428cc1c117f1ac96b4fe23f8c23e6381186a66"
        "fd59289339ae55c4bcdadbff84abdaa532240d4e1d28b2d0481dadd3b246557ca8fe18092817730b39e6ee378ffcc85b"
        "19ffdc916a9b991a6b66d4a9c7bab5f5e7a3722101142e7a4108c15d573b15289e07e46eaea07b42c2abcba330e99554"
        "b4656165bb4c0db2b6393a07eca575c51a93c4e15bdb0f747909447e3efe34c67ca8954b530e56a20a1b6d84d45ed1bc"
        "d3aa58ec06f184ee5857aaa819e1cca9a26f4e28d6b977d33916db9896d252d1afa762e287cb0d384cc75bfe53f4e922"
        "d02dd0a481c042e2d306b4b3c189371e575b25e0005a164cf69dd0976e4d5be476806ea6be6084e71ab4f5ac5c1b1203",
        "010001",
        "72ac6bb6d9a5726e454b5430c71125c6e9ad5fd42e1c5a18a8343e9d83d72214386b2308c0b8ec5ec6759dcfcd6a21f8"
        "8b8ceaf46403923eb86ac3d14a8592e95de0462e14085c3f17db005dc4fac87b4a2d1ede5cf851d5745c8651a4438c0a"
        "4d746ad72e419207964728c301bf379a01c094e9693376f721137d3dc76ee47c9790fbd590b7d6a8d626e21b277ef17a"
        "4e4f7e0171c1146e1ec324fa97f30d3a1bae08f8d5f6e92cfc121665239c429167359e9650434b29d2015190356adfee"
        "12f25b341b08f12b7fec6379598af7d5cc24fe7f00de1d47133ce3ad8b6be1c9a854e33fb952e164ac6dd2a9052186ee"
        "144ee7dd986a8f03891d0da21ed78516dcdc2ac89cdddc8b544731d66f9d89bf17a50c6d987a598b02c938dc36521b88"
        "1ea994e4c8fb2ba8fd001f73335d4dd1bdbe177d3093cf3883657c9ff944e8f5c9cde548b7c1b0741929b0d74977ecda"
        "694d940aefd9d2fc75323e0b3a114b99feaf3e2518f5158d1fd9d953aa20af158e67d27e2ce2f18d97fd02f369981979",
        "f5eca16e0e83696b0ed9ac8a812545daba55f20a964c4e6343604a7f2be2860fce9fa16a1cc92120939deb88dff68550"
        "383ead851fac07ad1b2e8a9b2bb69525d96ceabb7ee83ce50f08d649107f449a14521a6893f3f3c5c5a703b2fc28bfcf"
        "e261a4f7f450558080deaeaab651c7a9ae586c1e7f5c52cda93e40aac908e4e3357984fc116af9cbe9539bc7a8d3b351"
        "a73ea5c2413d1da2e0b448b454670aca89ffe73b1401e9b8554fc3f23d6c904623251a1d29962ca9b26d973345bc4c5f",
        "cf25446f59cf512919ddbfcfa2d9670495ad92b6f295d61032057f9da6dbefc4510a623c2b47a5220082a3bc42af1a14"
        "4f98c9ee4fdae41be0ec501ccc94b2b0640191099b355611160deb327e8ace018b898025ef470e4373ec1d97f669e298"
        "e1d845c6553c0a546ccb168d5b510dbe6018fd4ed9a3545f9bdb81968f4a6d7c790e5c34729a8efb496086fa1300249a"
        "b8b28f38951d7bee1c127ac3c4d0bd596edee1e9d17781dbb8227d7b5d76ce8b8bce03c5d339b9757981610848c55cdd",
        "6357a59679d26801514c6940c20eb67b370e84e9f5f0f9316c0437d3cb7c843f5a6e6d9c19e8bdb3152e93f904cfe6e6"
        "92f1eed27a0ada46f95601b3d122be793dad9bdd05d4f6d469105ecfc11448381dc154ddadf6bc20c649435b483585d6"
        "8a527b7b967be52e35e0be9a437021c1cfa5f4771567cc233c1ce3ae99eb37daf8bd10156b4bd580a3ce9c7d391bdbb2"
        "3e67363a947405c6c812cbd3dccc8b356a2dafd0d3b23a21b684b458e4ab3854bcd9be04cdc9d65ceeb10a8531c470ed",
        "0004dadabfc15b1a8bdc0f566f876191088a7986f6c2b8c04ba0e0801d31cbf5d2a4139a39cec9df14ecee22e846a7d3"
        "f4a5e8eed2a70c7a4c2cf95ce74fe42c4bf60c135a264919bb4cc906ba283d1896f0ae48529b490f0c85ab03068cbfee"
        "8fa6bb6ae73b182d25cd66f5205b038b4eeaf1aafe2e1ba5de97c88d40fa1ac47626602fc90ae694734f44f3e4e88d18"
        "4e8805a755ac2904be8fe9def6b7a62cc9ebcf4d7c2d6c9f9e86b2483e9bf22ce51861bbb4e73e731a4dbeba87772d29",
        "214a1f73130e48b336fe01b950885ecdb3443d93e7e8ca62fb0da96bd423759d8be552c8be44f139fbee6ec24b75fbf0"
        "744fac4daabf5488fe6c3600d9b8e9a922481fc74a7a3d622662db8c85318de48ee8b716f19429fb594990da705ebdf7"
        "ef6613dd6bf885c16ad65e9fe6c280386bee976c25dbaff8fbf69baed9510be5eded3f90e0ba4a97e5c81a2189f11467"
        "0745ab95edda215bd05fdc78929fa0cfe8b01c83f2aec93e3ad1a334fd85aa8794eacf955ae5dacd45b268741fca195c",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    },
    {   /* 4096 bits: tcId 129, the 0-octet message's digest */
        "956353ecb7561945dc5544e4602466078c93f28507701ffd39e2a9813c8ac8740e6ad61c955d484e513b3dcea527e001"
        "a018ee2c207c1806a96763280236cd3c820dff79837c9b709cb4b522d3ddbc9192242259c43be75ea244d37ccfa8a4c7"
        "5024a2cf7cc76e842ea69cc7ca1227405b070047387a5068e4976e4b8ed5f9aadd7b4db024fbb8d7bd8a040d8f6610c1"
        "c6eb1d4b606dfd182235d0360880304d5a750603af0c424b8c8e6dbc12c3697d2d609c97547e774e2e362ea96d1690dc"
        "9432112c535258b3db2c4c32ad510d6c07ad0788357883869efb8b629298724847925cf42b34386be700f02903db5852"
        "276bee2370941f397bdc3905e30964a0b5e73602703340960c3ed6078263b611f197955fecce4b9a32e43cd1d2e5e87c"
        "4ceb65edc8853a7ee31d28e16e5adffb8ac7b760fbfc63d5f174f4d0936461dbb12c964a6b6d6cee752e5fca1ab4a9fd"
        "238dd3e8860a1d763d2019f9e7b99ed7666d4e038710f90e0093bc566987d6c0092f571376e705b342d066c54e6e2578"
        "927b92c1f0928de44e9a6e1f49b907c6aa4f605ec9c398d55df81c67373b03cc8110162fb417f96fd321048647dfcbb3"
        "92455115cd912ea83351853e6a185284648842adcbd25e67174a3b93b8a64ce2ce9de0e8577b8b662ce32e2565782665"
        "dd38e5bb5fcc4fe12e4320dab7773b545a09c6d39d9dbad459f21f3e624ee6ed",
        "010001",
        "097a59d2c4f70377793937bbbd95d19b5d01edfb1eb3b073e27e4cfed416820d4af4e04cc3f53d272ae43551ad0cd09b"
        "89cacb21a595f9f8423b3b0148d2ad46cf818fd9e7cbba18f4f84a1dc18f69ed5a764c6fa191a3664fa94a39bafb1a29"
        "431e6fedf61eb9164dd7684f0cb506248121fa948a32c8733f3d9453dae61c8708b2500582f32d91128775265f18bcab"
        "6eb170145e33dc40f1bab451194cf8c38f9fa91806bd225fa4b54ca50813b9d7a54f61e0000e5e0769cb2a3eb99b1ae9"
        "c3c5416dac83a6f91248c734d7e63291ce12de4d780703614128f878f29015801c7a5ec7670e531e1573ebc8ce63d640"
        "b01b9aea48b43d1eea8ad85b55423d4e142bcf73315f3e9e978b65f0556246066596013fad97b83ba552140c6957ef44"
        "3ccec4051b2a8c9cd9f25c4cf6bdc2e904f46063e319643283462a4047d49c38bdbb0ee3d87980ec08410d5d2dee8e53"
        "49958e4178aba065a55d79d89080570fd4af5678b1573e42f2e0f863b31bb4e19ba232c02ae5b8f948d1ce8145c4968d"
        "24b56ac930b4f67047257f3c0b86bce7a77b8d0d87124c4a4141409ac11377fb9fc805d60012386becc2ba8478e663be"
        "cc3d73239ce3036c2d2fc9e6e2e370c2c78053ee1bcef7a87872ef92b784638b84713a5d78ba8c3a868e3466f2275b25"
        "2e19766d2104ec60537bc1589b1558b76643751f6a60fd8a5102b6c788e0f049",
        "c3c677495c2bd56619e44e26140d2ede0037409b81f3a5b3886a0904eb486140f43b8626af13d14a33918eb72b786b3c"
        "9114f39017871528953c09104e1fd2d36b725388f54ffea30373077895a6934ab174e55ca6a12c21923a7b775b5ffaff"
        "bd813f9fb752805b016a5735b883c639fedd55ba2e233a6dc1673063d8487390d1676123544d3def177a91caeef98b13"
        "f38860474e44993d4c6060926d878a2059855d0de1c794ac8dbdad655fbbad20f152f15c73b95ac544cbb87b8bec8fd3"
        "c007ad09d76ae22a5e993302aa72f11deb265a7f28b88976af5d0c912d97b7284b1783c5bc91a6dcb7a9b97fe5371396"
        "5857742b7e4032dc5141acd4afd4771f",
        "c357cf685f9b8d4e59e96686f7b8752f0a982efbe6658e6bcdb615d921f5e7056882825347455782d7bc78d637e17e0e"
        "6810c2136ad81b16cc1c81750785924616f2bdf5964b26c7fc50fa98fb67b746b50812705b379f5deadbd11dcd2fec7b"
        "724d042aef25cea2eb37f85b7554d7ad49fe5f47737ff436bded418507f2f175c695e324fbb11beb0544a7a7cb3f0792"
        "4e291b5c8ddaa6a7dbb07e23bce1960cb52b9000d3a7aab1f58e3c750b6d978adf3d085ae7693b7e6a46cf6dbb6d2ad9"
        "81f4bca5d15e0962c39066a9fc27985b9ba1f51132355792796a5dd847400804f98671ee4899050bdc2e7872ce6fb2b7"
        "8b1050436d882425ee0745546a6a1c73",
        "a6bbb5460638d2b2f5242aa6657760cdf3731b1415d5f2ee77248f6fe00e31bdc70396da054ba47844791809c9fcf19f"
        "90943e671e928e23950d9f4e82aab9bc138b37b7b1ed2219a54b67367c8574762db237d0f39cda5ff110dbac286712f6"
        "9167ad4f122b3263cf4dc8de58b9e9ade4f08e1d5543ed74223e06c9521f4a45310291892c37e8a262e5a19b2a71decf"
        "ec1dde997c00125e5158d7867dbfec9466899d59c04b60c4a0a6c5314c1a2375a5f194dbbf37422635d426d719b12c41"
        "140fb5806735814ec268493861002977e8982e8493a2ae78251be32315a85b75f6961d44dfb7505c34135987a2288907"
        "074fdc015ab1c45f3cd8e91fee6bcdd3",
        "178cd58f72bf5118da141e6d351e42da69ff90e2839348c94c62a05dae0f744b9d9ee6515ded4930980bbbd1afa8fac6"
        "87db455a8bee03ce0acb80fbf7ed2d864fabf224d27abaf12f45200123860c7d74c3c55d5051f35fa239e00b24ba9b5b"
        "029bb05df0b8f12189141558095c32284d1c62a63d917682c700fc7e2a482abe1533eacf819c878e1cf37af6eab4ed97"
        "c0de89d2edb327966310f31421e85c6ba9c7d7b391d0cbee6a793c66abfb09630fa8cf020e960c3b205aeb15029c95a6"
        "e558f90950a572a23a8b852507264ae2f86f5d1936a161ae61fee5d3763b8cfbf48d35dd1159895735b350881ec52e99"
        "9c255a57d6b3ac0ffa935bd36284ea6b",
        "484ad86e79415ea3c78af5f6c807cc99decfb14ca1e80c8e6a1ef00ee582d3d180774236a54ec9dc8dbcca51f4da4379"
        "cf634f3a07cea4b7748d7b5d94cacd4d474111f92d19f3ab5eb4def8dba57b990844efd28d85344666e283f5d5fb0e6e"
        "8d96f07411c882bf280446e49b3b9b15218fc24da34ce8f01e02735920ef48a343b4de11f99b26547a251afa7aaa6908"
        "3c421e2447b1a989d50712bf8fc35882b63517c7c39843cf67b92645b68c6d8f90331600142e6cb97032a5af6ef7c20f"
        "87630c6b25dddeb57f2cc0cd8c8a0661b5f40ed6632989f5d40f33bbfd9be09374483606c2cd7ed8b5fcb8bf3df1f936"
        "8a13922b1240c0d25792505b857d3e8d",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    },
};

static bench_rsa_private_vector rsa_private_vectors[3];

/* bench_rsa_private_input: see bench.h. */
const bench_rsa_private_vector *bench_rsa_private_input(size_t which)
{
    if (which >= sizeof rsa_private_vectors / sizeof rsa_private_vectors[0])
        return NULL;
    bench_rsa_private_vector *v = &rsa_private_vectors[which];
    if (v->octets == 0) {
        v->octets = rsa_hex_decode(rsa_private_hex[which].n, v->n, sizeof v->n);
        v->half = rsa_hex_decode(rsa_private_hex[which].p, v->p, sizeof v->p);
        /* every number at its own size: e three octets, d n's, the CRT numbers the primes' */
        if (v->octets == 0 || v->half == 0 || rsa_hex_decode(rsa_private_hex[which].e, v->e, sizeof v->e) != sizeof v->e
            || rsa_hex_decode(rsa_private_hex[which].d, v->d, sizeof v->d) != v->octets
            || rsa_hex_decode(rsa_private_hex[which].q, v->q, sizeof v->q) != v->half
            || rsa_hex_decode(rsa_private_hex[which].dp, v->dp, sizeof v->dp) != v->half
            || rsa_hex_decode(rsa_private_hex[which].dq, v->dq, sizeof v->dq) != v->half
            || rsa_hex_decode(rsa_private_hex[which].qinv, v->qinv, sizeof v->qinv) != v->half
            || rsa_hex_decode(rsa_private_hex[which].digest, v->digest, sizeof v->digest) != 32) {
            fprintf(stderr, "bench: the RSA signing key %zu does not decode\n", which);
            exit(2);
        }
    }
    return v;
}

/* rsa_private_numbers: the vector's numbers as httpasm_rsa_private_key_init takes them (pointers
 * into the vector, which outlives every call). */
static httpasm_rsa_private_numbers rsa_private_numbers(const bench_rsa_private_vector *v)
{
    httpasm_rsa_private_numbers numbers = {
        v->n, v->octets, v->e, sizeof v->e, v->p, v->half, v->q, v->half, v->dp, v->half, v->dq, v->half, v->qinv, v->half,
    };
    return numbers;
}

/* rsa_private_key: the vector's key prepared by build b into key; a key the build refuses ends
 * the process (a case that signed with a zeroed key would time a refusal). */
static void rsa_private_key(const bench_build *b, const bench_rsa_private_vector *v, httpasm_rsa_private_key *key)
{
    httpasm_rsa_private_numbers numbers = rsa_private_numbers(v);
    if (b->api.httpasm_rsa_private_key_init(key, &numbers) != 0) {
        fprintf(stderr, "bench: build %s refuses the %zu-bit RSA signing key\n", b->name, v->octets * 8);
        exit(2);
    }
}

/* bench_rsa_sign_pkcs1: see bench.h. */
void bench_rsa_sign_pkcs1(const bench_build *b, const bench_case *c, long calls)
{
    const bench_rsa_private_vector *v = (const bench_rsa_private_vector *)c->data;
    static httpasm_rsa_private_key key;     /* (6.7 KB: static, off the stack the signing uses) */
    uint8_t signature[512];
    rsa_private_key(b, v, &key);
    int sum = 0;
    for (long i = 0; i < calls; i++)
        sum += b->api.httpasm_rsa_sign_pkcs1(&key, HTTPASM_HASH_SHA256, v->digest, signature, v->octets);
    bench_sink = (uint8_t)(sum + signature[0]);
}

/* bench_rsa_sign_pss: see bench.h. */
void bench_rsa_sign_pss(const bench_build *b, const bench_case *c, long calls)
{
    const bench_rsa_private_vector *v = (const bench_rsa_private_vector *)c->data;
    static httpasm_rsa_private_key key;
    uint8_t signature[512], salt[32];
    rsa_private_key(b, v, &key);
    int sum = 0;
    for (long i = 0; i < calls; i++) {
        sum += b->api.httpasm_random(salt, sizeof salt);
        sum += b->api.httpasm_rsa_sign_pss(&key, HTTPASM_HASH_SHA256, v->digest, salt, sizeof salt, signature, v->octets);
    }
    bench_sink = (uint8_t)(sum + signature[0]);
}

/* bench_rsa_private_init: see bench.h. */
void bench_rsa_private_init(const bench_build *b, const bench_case *c, long calls)
{
    const bench_rsa_private_vector *v = (const bench_rsa_private_vector *)c->data;
    static httpasm_rsa_private_key key;
    httpasm_rsa_private_numbers numbers = rsa_private_numbers(v);
    int sum = 0;
    for (long i = 0; i < calls; i++)
        sum += b->api.httpasm_rsa_private_key_init(&key, &numbers);
    bench_sink = (uint8_t)(sum + (int)key.opaque[0]);
}

typedef void *(*openssl_bld_new_fn)(void);
typedef int (*openssl_bld_push_bn_fn)(void *bld, const char *key, const void *bn);
typedef void *(*openssl_bld_to_param_fn)(void *bld);
typedef void *(*openssl_bin2bn_fn)(const unsigned char *s, int length, void *ret);
typedef void *(*openssl_ctx_new_from_name_fn)(void *libctx, const char *name, const char *propquery);
typedef int (*openssl_fromdata_fn)(void *ctx, void **pkey, int selection, void *params);
typedef int (*openssl_set_md_fn)(void *ctx, const void *md);
static openssl_bld_new_fn openssl_bld_new;
static openssl_bld_push_bn_fn openssl_bld_push_bn;
static openssl_bld_to_param_fn openssl_bld_to_param;
static openssl_bin2bn_fn openssl_bin2bn;
static openssl_ctx_new_from_name_fn openssl_ctx_new_from_name;
static openssl_pkey_ctx_fn openssl_fromdata_init;
static openssl_fromdata_fn openssl_fromdata;
static openssl_set_md_fn openssl_set_signature_md;
static const void *openssl_rsa_md;        /* EVP_sha256() */
static void *rsa_params[3];
static void *rsa_fromdata_ctx;

enum { OPENSSL_PUBLIC_KEY = 0x86 };         /* EVP_PKEY_PUBLIC_KEY: all parameters + the public key */

/* openssl_load_rsa: OpenSSL's functions for an RSA public key from n and e (OSSL_PARAM_BLD, BN,
 * EVP_PKEY_fromdata) and for a verification with SHA-256 (the P-256 set loaded first: it holds
 * the verify functions), then each vector's parameters, made once. Returns 0, or -1 (the cases
 * then run without this rival). */
static int openssl_load_rsa(void)
{
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL);
    if (crypto == NULL || openssl_load_p256() != 0)
        return -1;
    openssl_bld_new = (openssl_bld_new_fn)dlsym(crypto, "OSSL_PARAM_BLD_new");
    openssl_bld_push_bn = (openssl_bld_push_bn_fn)dlsym(crypto, "OSSL_PARAM_BLD_push_BN");
    openssl_bld_to_param = (openssl_bld_to_param_fn)dlsym(crypto, "OSSL_PARAM_BLD_to_param");
    openssl_bin2bn = (openssl_bin2bn_fn)dlsym(crypto, "BN_bin2bn");
    openssl_ctx_new_from_name = (openssl_ctx_new_from_name_fn)dlsym(crypto, "EVP_PKEY_CTX_new_from_name");
    openssl_fromdata_init = (openssl_pkey_ctx_fn)dlsym(crypto, "EVP_PKEY_fromdata_init");
    openssl_fromdata = (openssl_fromdata_fn)dlsym(crypto, "EVP_PKEY_fromdata");
    openssl_set_signature_md = (openssl_set_md_fn)dlsym(crypto, "EVP_PKEY_CTX_set_signature_md");
    openssl_md_fn sha256 = (openssl_md_fn)dlsym(crypto, "EVP_sha256");
    if (!openssl_bld_new || !openssl_bld_push_bn || !openssl_bld_to_param || !openssl_bin2bn || !openssl_ctx_new_from_name
        || !openssl_fromdata_init || !openssl_fromdata || !openssl_set_signature_md || !sha256) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks the RSA key functions\n");
        return -1;
    }
    openssl_rsa_md = sha256();
    rsa_fromdata_ctx = openssl_ctx_new_from_name(NULL, "RSA", NULL);
    for (size_t i = 0; i < sizeof rsa_params / sizeof rsa_params[0]; i++) {
        const bench_rsa_vector *v = bench_rsa_input(i);
        void *bld = openssl_bld_new();
        void *n = openssl_bin2bn(v->n, (int)v->octets, NULL), *e = openssl_bin2bn(v->e, (int)v->e_length, NULL);
        if (bld == NULL || n == NULL || e == NULL || openssl_bld_push_bn(bld, "n", n) != 1 || openssl_bld_push_bn(bld, "e", e) != 1
            || (rsa_params[i] = openssl_bld_to_param(bld)) == NULL || rsa_fromdata_ctx == NULL) {
            fprintf(stderr, "bench: rivals: OpenSSL refused an RSA vector's parameters\n");
            return -1;
        }
        /* (the builder and the numbers stay: a few hundred octets, once per process) */
    }
    return 0;
}

/* openssl_rsa_key: an EVP_PKEY of a vector's n and e through EVP_PKEY_fromdata (OpenSSL's way to
 * a key from its numbers, as a TLS stack gets one from a certificate's), or NULL. */
static void *openssl_rsa_key(const bench_case *c)
{
    size_t which = (size_t)((const bench_rsa_vector *)c->data - rsa_vectors);
    void *key = NULL;
    if (openssl_fromdata_init(rsa_fromdata_ctx) != 1 || openssl_fromdata(rsa_fromdata_ctx, &key, OPENSSL_PUBLIC_KEY, rsa_params[which]) != 1)
        return NULL;
    return key;
}

/* openssl_rsa_verify: EVP_PKEY_verify of the vector's signature, the key and the context made once
 * (OpenSSL caches the key's Montgomery constants on its first verification). */
static void openssl_rsa_verify(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    const bench_rsa_vector *v = (const bench_rsa_vector *)c->data;
    void *key = openssl_rsa_key(c);
    void *ctx = key ? openssl_pkey_ctx_new(key, NULL) : NULL;
    int sum = 0;
    if (ctx != NULL && openssl_verify_init(ctx) == 1 && openssl_set_signature_md(ctx, openssl_rsa_md) == 1) {
        for (long i = 0; i < calls; i++)
            sum += openssl_verify(ctx, v->signature, v->octets, v->digest, 32);
    }
    openssl_pkey_ctx_free(ctx);
    openssl_pkey_free(key);
    bench_sink = (uint8_t)sum;
}

/* openssl_rsa_fresh: OpenSSL's verification with the key made from n and e each call (fromdata, a
 * context, the digest set, verify, both freed): its work per certificate. */
static void openssl_rsa_fresh(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    const bench_rsa_vector *v = (const bench_rsa_vector *)c->data;
    int sum = 0;
    for (long i = 0; i < calls; i++) {
        void *key = openssl_rsa_key(c);
        void *ctx = key ? openssl_pkey_ctx_new(key, NULL) : NULL;
        if (ctx != NULL && openssl_verify_init(ctx) == 1 && openssl_set_signature_md(ctx, openssl_rsa_md) == 1)
            sum += openssl_verify(ctx, v->signature, v->octets, v->digest, 32);
        openssl_pkey_ctx_free(ctx);
        openssl_pkey_free(key);
    }
    bench_sink = (uint8_t)sum;
}

static bench_rival rsa_verify_rivals[] = { { openssl_name, openssl_rsa_verify } };
static bench_rival rsa_init_verify_rivals[] = { { openssl_name, openssl_rsa_fresh } };

typedef int (*openssl_set_int_fn)(void *ctx, int value);
static openssl_set_int_fn openssl_set_rsa_padding, openssl_set_rsa_pss_saltlen;
static void *rsa_private_params[3];

enum {
    OPENSSL_KEYPAIR = 0x87,                 /* EVP_PKEY_KEYPAIR: all parameters + both keys */
    OPENSSL_PKCS1_PSS_PADDING = 6,          /* RSA_PKCS1_PSS_PADDING */
};

/* openssl_load_rsa_sign: OpenSSL's functions for RSA signing (the padding and the PSS salt's
 * length; the rest come with openssl_load_rsa, which must have succeeded first) and each signing
 * key's parameters (n, e, d and the CRT's five numbers, OpenSSL's names), made once. Returns 0, or
 * -1 (the signing cases then run without this rival). */
static int openssl_load_rsa_sign(void)
{
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL);
    if (crypto == NULL)
        return -1;
    openssl_set_rsa_padding = (openssl_set_int_fn)dlsym(crypto, "EVP_PKEY_CTX_set_rsa_padding");
    openssl_set_rsa_pss_saltlen = (openssl_set_int_fn)dlsym(crypto, "EVP_PKEY_CTX_set_rsa_pss_saltlen");
    if (!openssl_set_rsa_padding || !openssl_set_rsa_pss_saltlen) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks the RSA padding functions\n");
        return -1;
    }
    for (size_t i = 0; i < sizeof rsa_private_params / sizeof rsa_private_params[0]; i++) {
        const bench_rsa_private_vector *v = bench_rsa_private_input(i);
        const struct {
            const char *name;
            const uint8_t *octets;
            size_t length;
        } numbers[] = {
            { "n", v->n, v->octets },           { "e", v->e, sizeof v->e },           { "d", v->d, v->octets },
            { "rsa-factor1", v->p, v->half },   { "rsa-factor2", v->q, v->half },     { "rsa-exponent1", v->dp, v->half },
            { "rsa-exponent2", v->dq, v->half }, { "rsa-coefficient1", v->qinv, v->half },
        };
        void *bld = openssl_bld_new();
        if (bld == NULL)
            return -1;
        for (size_t k = 0; k < sizeof numbers / sizeof numbers[0]; k++) {
            void *bn = openssl_bin2bn(numbers[k].octets, (int)numbers[k].length, NULL);
            if (bn == NULL || openssl_bld_push_bn(bld, numbers[k].name, bn) != 1) {
                fprintf(stderr, "bench: rivals: OpenSSL refused an RSA signing key's %s\n", numbers[k].name);
                return -1;
            }
        }
        if ((rsa_private_params[i] = openssl_bld_to_param(bld)) == NULL) {
            fprintf(stderr, "bench: rivals: OpenSSL refused an RSA signing key's parameters\n");
            return -1;
        }
        /* (the builder and the numbers stay, as openssl_load_rsa's: a few KB, once per process) */
    }
    return 0;
}

/* openssl_rsa_private_key: an EVP_PKEY of a signing vector's numbers through EVP_PKEY_fromdata
 * (as a server gets its key from a PKCS#8 file), or NULL. */
static void *openssl_rsa_private_key(const bench_case *c)
{
    size_t which = (size_t)((const bench_rsa_private_vector *)c->data - rsa_private_vectors);
    void *key = NULL;
    if (openssl_fromdata_init(rsa_fromdata_ctx) != 1 || openssl_fromdata(rsa_fromdata_ctx, &key, OPENSSL_KEYPAIR, rsa_private_params[which]) != 1)
        return NULL;
    return key;
}

/* openssl_rsa_signing: EVP_PKEY_sign of the vector's digest with SHA-256, `calls` times, the key
 * and the context made once (OpenSSL computes the key's Montgomery constants and its blinding on
 * the first signature, then keeps them); pss selects RSASSA-PSS with a 32-octet salt (drawn from
 * OpenSSL's DRBG each call; MGF1 takes the signature's digest), else PKCS#1 v1.5 (RSA's default).
 * Like ours, OpenSSL checks every CRT result under e against faults (rsa_ossl_mod_exp); unlike
 * ours, it blinds the base, where ours runs in constant time without. */
static void openssl_rsa_signing(const bench_case *c, long calls, int pss)
{
    const bench_rsa_private_vector *v = (const bench_rsa_private_vector *)c->data;
    void *key = openssl_rsa_private_key(c);
    void *ctx = key ? openssl_pkey_ctx_new(key, NULL) : NULL;
    uint8_t signature[512] = { 0 };
    int sum = 0;
    if (ctx != NULL && openssl_sign_init(ctx) == 1 && openssl_set_signature_md(ctx, openssl_rsa_md) == 1
        && (!pss || (openssl_set_rsa_padding(ctx, OPENSSL_PKCS1_PSS_PADDING) == 1 && openssl_set_rsa_pss_saltlen(ctx, 32) == 1))) {
        for (long i = 0; i < calls; i++) {
            size_t length = sizeof signature;
            sum += openssl_sign(ctx, signature, &length, v->digest, 32);
        }
    }
    openssl_pkey_ctx_free(ctx);
    openssl_pkey_free(key);
    bench_sink = (uint8_t)(sum + signature[0]);
}

/* openssl_rsa_sign: OpenSSL's PKCS#1 v1.5 signature (openssl_rsa_signing). */
static void openssl_rsa_sign(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    openssl_rsa_signing(c, calls, 0);
}

/* openssl_rsa_sign_pss: OpenSSL's PSS signature (openssl_rsa_signing). */
static void openssl_rsa_sign_pss(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    openssl_rsa_signing(c, calls, 1);
}

static bench_rival rsa_sign_rivals[] = { { openssl_name, openssl_rsa_sign } };
static bench_rival rsa_sign_pss_rivals[] = { { openssl_name, openssl_rsa_sign_pss } };

/* The SHA-384 MAC cases' key: 48 octets, a TLS_AES_256_GCM_SHA384 secret's size. */
static const uint8_t mac_key48[48] = { 0x0b, 0x1c, 0x2d, 0x3e, 0x4f, 0x50, 0x61, 0x72, 0x83, 0x94, 0xa5, 0xb6, 0xc7, 0xd8, 0xe9, 0xfa,
                                       0x0b, 0x1c, 0x2d, 0x3e, 0x4f, 0x50, 0x61, 0x72, 0x83, 0x94, 0xa5, 0xb6, 0xc7, 0xd8, 0xe9, 0xfa,
                                       0x0b, 0x1c, 0x2d, 0x3e, 0x4f, 0x50, 0x61, 0x72, 0x83, 0x94, 0xa5, 0xb6, 0xc7, 0xd8, 0xe9, 0xfa };

/* bench_hmac_sha384: httpasm_hmac_sha384 of the case's message under mac_key48 (bench.h). */
void bench_hmac_sha384(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t mac[48];
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        b->api.httpasm_hmac_sha384(mac_key48, sizeof mac_key48, c->data, c->length, mac);
        total += mac[0];
    }
    bench_sink = total;
}

/* bench_hkdf384_expand: httpasm_hkdf_sha384_expand of c->octets octets from mac_key48, info =
 * the case's data (bench.h). */
void bench_hkdf384_expand(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t okm[96];
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        total += (size_t)b->api.httpasm_hkdf_sha384_expand(mac_key48, sizeof mac_key48, c->data, c->length, okm, c->octets);
        total += okm[0];
    }
    bench_sink = total;
}

/* OpenSSL's EVP_sha384(), for its HMAC() over SHA-384; found by openssl_load_hmac384. */
static const void *openssl_sha384_md;

/* openssl_load_hmac384: EVP_sha384 beside the HMAC that openssl_load_hmac found. Returns 0, or
 * -1 (the SHA-384 MAC cases then run without this rival). */
static int openssl_load_hmac384(void)
{
    if (openssl_load_hmac() != 0)
        return -1;
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
    openssl_md_fn md = crypto ? (openssl_md_fn)dlsym(crypto, "EVP_sha384") : NULL;
    if (md == NULL) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks EVP_sha384\n");
        return -1;
    }
    openssl_sha384_md = md();
    return 0;
}

/* openssl_hmac_sha384: OpenSSL's HMAC-SHA384 of the case's message under mac_key48, `calls` times. */
static void openssl_hmac_sha384(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    unsigned char mac[48];
    unsigned int length = 0;
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        openssl_hmac_call(openssl_sha384_md, mac_key48, (int)sizeof mac_key48, c->data, c->length, mac, &length);
        total += mac[0];
    }
    bench_sink = total;
}

static bench_rival hmac384_rivals[] = {
    { openssl_name, openssl_hmac_sha384 },
};

/* The SHA-512 MAC case's key: 64 octets, RFC 6979's K at P-521 (HMAC_DRBG over HMAC-SHA512). */
static const uint8_t mac_key64[64] = { 0x0b, 0x1c, 0x2d, 0x3e, 0x4f, 0x50, 0x61, 0x72, 0x83, 0x94, 0xa5, 0xb6, 0xc7, 0xd8, 0xe9, 0xfa,
                                       0x0b, 0x1c, 0x2d, 0x3e, 0x4f, 0x50, 0x61, 0x72, 0x83, 0x94, 0xa5, 0xb6, 0xc7, 0xd8, 0xe9, 0xfa,
                                       0x0b, 0x1c, 0x2d, 0x3e, 0x4f, 0x50, 0x61, 0x72, 0x83, 0x94, 0xa5, 0xb6, 0xc7, 0xd8, 0xe9, 0xfa,
                                       0x0b, 0x1c, 0x2d, 0x3e, 0x4f, 0x50, 0x61, 0x72, 0x83, 0x94, 0xa5, 0xb6, 0xc7, 0xd8, 0xe9, 0xfa };

/* bench_hmac_sha512: httpasm_hmac_sha512 of the case's message under mac_key64 (bench.h). */
void bench_hmac_sha512(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t mac[64];
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        b->api.httpasm_hmac_sha512(mac_key64, sizeof mac_key64, c->data, c->length, mac);
        total += mac[0];
    }
    bench_sink = total;
}

/* OpenSSL's EVP_sha512(), for its HMAC() over SHA-512; found by openssl_load_hmac512. */
static const void *openssl_sha512_md;

/* openssl_load_hmac512: EVP_sha512 beside the HMAC that openssl_load_hmac found. Returns 0, or
 * -1 (the SHA-512 MAC case then runs without this rival). */
static int openssl_load_hmac512(void)
{
    if (openssl_load_hmac() != 0)
        return -1;
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
    openssl_md_fn md = crypto ? (openssl_md_fn)dlsym(crypto, "EVP_sha512") : NULL;
    if (md == NULL) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks EVP_sha512\n");
        return -1;
    }
    openssl_sha512_md = md();
    return 0;
}

/* openssl_hmac_sha512: OpenSSL's HMAC-SHA512 of the case's message under mac_key64, `calls` times. */
static void openssl_hmac_sha512(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    unsigned char mac[64];
    unsigned int length = 0;
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        openssl_hmac_call(openssl_sha512_md, mac_key64, (int)sizeof mac_key64, c->data, c->length, mac, &length);
        total += mac[0];
    }
    bench_sink = total;
}

static bench_rival hmac512_rivals[] = {
    { openssl_name, openssl_hmac_sha512 },
};

/* The hash cases' message lengths and their labels. */
static const size_t sha_lengths[] = { 64, 1024, 16384 };
static const char *const sha_labels[] = { "64 octets", "1 KiB", "16 KiB" };

/* ---- HPACK header blocks: each contender decodes the block `calls` times; the block indexes
 * nothing, so no table ever changes and every call does the same work. */

static uint8_t block[4096];
static size_t block_length;
static nghttp2_hd_inflater *theirs;

/* decoder_key: the per-build decoder table's key for bench_state (its address, nothing more). */
static const char decoder_key;

/* decoder_init: an HPACK decoder table through build b's own functions. Returns 0, or nonzero
 * when the build refuses it. */
static int decoder_init(const bench_build *b, void *memory, size_t size)
{
    return b->api.httpasm_hpack_init(memory, size, 4096, 0);
}

/* bench_hpack_decode: httpasm_hpack_decode of the case's block, `calls` times, with the build's
 * own decoder table (bench.h: the tiers suite runs it too, with bench_hpack_block's block). */
void bench_hpack_decode(const bench_build *b, const bench_case *c, long calls)
{
    static httpasm_field fields[MAX_FIELDS];
    static uint8_t space[16384];
    httpasm_hpack *table = bench_state(b, &decoder_key, b->api.httpasm_hpack_size(4096), decoder_init);
    if (table == NULL)
        return;
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        httpasm_hpack_output o = { .fields = fields, .space = space, .space_size = sizeof space, .max_fields = MAX_FIELDS };
        total += (size_t)b->api.httpasm_hpack_decode(table, c->data, c->length, &o) + o.count;
    }
    bench_sink = total;
}

/* nghttp2_hpack_decoder: nghttp2_hd_inflate_hd3 over the block, `calls` times, every field
 * emitted counted. Aborts on a decoding error (the block is HttpAsm's encoding of valid fields:
 * an error would mean the comparison is void). */
static void nghttp2_hpack_decoder(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        const uint8_t *in = c->data;
        size_t left = c->length;
        for (;;) {
            nghttp2_nv nv;
            int flags = 0;
            nghttp2_ssize used = nghttp2_hd_inflate_hd3(theirs, &nv, &flags, in, left, 1);
            if (used < 0)
                abort();
            in += used;
            left -= (size_t)used;
            if (flags & NGHTTP2_HD_INFLATE_EMIT)
                total += nv.namelen + nv.valuelen;
            if (flags & NGHTTP2_HD_INFLATE_FINAL) {
                nghttp2_hd_inflate_end_headers(theirs);
                break;
            }
        }
    }
    bench_sink = total;
}

static const bench_rival hpack_rivals[] = {
    { "nghttp2 1.71.0", nghttp2_hpack_decoder },
};

/* bench_hpack_block: the HPACK block (bench.h): the browser request's fields as HTTP/2 sends
 * them, encoded by the first build's encoder with Huffman, every field flagged NO_INDEX (so
 * decoding it never changes a table). Built on the first call; every suite shares it.
 *   data, length  out: the block. Returns 0, or -1 when there is no build or encoding fails. */
int bench_hpack_block(const uint8_t **data, size_t *length)
{
    if (block_length > 0) {
        *data = block;
        *length = block_length;
        return 0;
    }
    const bench_build *b = bench_first_build();
    if (b == NULL)
        return -1;
    static const char *const pairs[][2] = {
        { ":method", "GET" }, { ":scheme", "https" }, { ":authority", "www.example.com" },
        { ":path", "/articles/2026/11/assembly-http-parsers?ref=home&utm_source=feed" },
        { "sec-ch-ua", "\"Chromium\";v=\"142\", \"Google Chrome\";v=\"142\", \"Not_A Brand\";v=\"99\"" },
        { "sec-ch-ua-mobile", "?0" }, { "sec-ch-ua-platform", "\"Windows\"" }, { "upgrade-insecure-requests", "1" },
        { "user-agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36" },
        { "accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8" },
        { "sec-fetch-site", "same-origin" }, { "sec-fetch-mode", "navigate" }, { "sec-fetch-user", "?1" },
        { "sec-fetch-dest", "document" }, { "referer", "https://www.example.com/" }, { "accept-encoding", "gzip, deflate, br, zstd" },
        { "accept-language", "en-US,en;q=0.9,he;q=0.8" },
        { "cookie", "session=7f3a9c2e8b1d4f6a0e5c9b2d7a4f1e8c; theme=dark; consent=1; _ga=GA1.1.1234567890.1764115200" },
    };
    httpasm_field fields[sizeof pairs / sizeof pairs[0]];
    for (size_t i = 0; i < sizeof pairs / sizeof pairs[0]; i++) {
        memset(&fields[i], 0, sizeof fields[i]);
        fields[i].name = (const uint8_t *)pairs[i][0];
        fields[i].name_length = (uint32_t)strlen(pairs[i][0]);
        fields[i].value = (const uint8_t *)pairs[i][1];
        fields[i].value_length = (uint32_t)strlen(pairs[i][1]);
        fields[i].flags = HTTPASM_FIELD_FLAG_NO_INDEX;
    }
    size_t need = b->api.httpasm_hpack_size(4096);
    void *encoder = calloc(1, need);
    if (encoder == NULL || b->api.httpasm_hpack_init(encoder, need, 4096, HTTPASM_HPACK_HUFFMAN) != 0) {
        free(encoder);
        return -1;
    }
    int64_t n = b->api.httpasm_hpack_encode(encoder, fields, (uint32_t)(sizeof pairs / sizeof pairs[0]), block, sizeof block);
    free(encoder);
    if (n <= 0)
        return -1;
    block_length = (size_t)n;
    *data = block;
    *length = block_length;
    return 0;
}

/* ---- PKCS #12 (M3 step 5): a .pfx from its octets to its key and certificates, as each era's
 * writer made it - OpenSSL 3's default (PBES2 AES-256-CBC under HMAC-SHA256's PBKDF2, a SHA-256
 * MAC, 2,048 iterations, three certificates), OpenSSL 1.1's (3DES key, RC2-40 certificates, a
 * SHA-1 MAC), Windows' own (3DES, SHA-1, 2,000 iterations), RFC 9879's PBMAC1 (OpenSSL 3.5's
 * -pbmac1_pbkdf2) - read from the committed fixtures (BENCH_PKCS12_DIR: bench.sh points it at
 * tests/HttpAsm.Tests/data/pkcs12), the password "P12 pass"; Appendix B's KDF alone (SHA-1, 2,048
 * iterations, a 3DES key's 24 octets); and an encrypted PEM key (`pkcs8 -topk8 -v2 aes-256-cbc
 * -v2prf hmacWithSHA512`, "K8 pass"). OpenSSL: d2i_PKCS12 and PKCS12_parse (its MAC, its
 * decryptions, the key and certificates as objects), PKCS12_key_gen_uni, PEM_read_bio_PrivateKey
 * with the password - the legacy file under OpenSSL 3's legacy provider (RC2), the PBMAC1 file
 * only from OpenSSL 3.4 on. */

enum { P12_CASES = 4, P12_CERTIFICATES = 8 };

static void add(const char *name, const char *input, const void *data, size_t length, bench_batch run, const bench_rival *rivals,
                size_t count);

/* The files, their labels, the key kind each must open to (an abort otherwise: a row timing a
 * refusal would be meaningless), and whether OpenSSL needs its legacy provider or 3.4. */
static const char *const p12_files[P12_CASES] = { "ossl30-default.p12", "ossl30-legacy.p12", "windows-ecdsa.pfx", "ossl35-pbmac1-sha256.p12" };
static const char *const p12_labels[P12_CASES] = {
    "OpenSSL 3 default: AES-256, SHA-256 MAC, 2048 iterations", "OpenSSL 1.1 legacy: 3DES, RC2-40, SHA-1 MAC",
    "Windows: 3DES, SHA-1 MAC, 2000 iterations", "PBMAC1: HMAC-SHA256, 2048 iterations",
};
static uint8_t *p12_data[P12_CASES];
static size_t p12_lengths[P12_CASES];
static uint8_t *p12_key_pem;
static size_t p12_key_pem_length;
static uint8_t p12_room[3 * 65536 + 1];
static httpasm_private_key p12_key;

/* p12_read: a fixture file from BENCH_PKCS12_DIR into a fresh buffer. Returns its octets (and
 * the buffer in *out), or 0 when the directory is unset or the file cannot be read. */
static size_t p12_read(const char *name, uint8_t **out)
{
    const char *dir = getenv("BENCH_PKCS12_DIR");
    if (dir == NULL)
        return 0;
    char path[1024];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "rb");
    if (f == NULL)
        return 0;
    uint8_t *buffer = malloc(65536);
    size_t n = buffer ? fread(buffer, 1, 65536, f) : 0;
    fclose(f);
    if (n == 0 || n == 65536) {
        free(buffer);
        return 0;
    }
    *out = buffer;
    return n;
}

/* bench_pkcs12_load: see bench.h. A call that does not open the file to its P-256 key aborts the
 * run (the row would time a refusal). */
void bench_pkcs12_load(const bench_build *b, const bench_case *c, long calls)
{
    const uint8_t *certificates[P12_CERTIFICATES];
    size_t lengths[P12_CERTIFICATES], total = 0;
    int failed = 0;
    for (long i = 0; i < calls; i++) {
        httpasm_pkcs12 p12;
        memset(&p12, 0, sizeof p12);
        p12.room = p12_room;
        p12.capacity = sizeof p12_room;
        p12.certificates = certificates;
        p12.lengths = lengths;
        p12.count = P12_CERTIFICATES;
        int r = b->api.httpasm_pkcs12_load(&p12, &p12_key, c->data, c->length, (const uint8_t *)"P12 pass", 8);
        failed |= r != HTTPASM_KEY_P256;
        total += p12.count;
    }
    if (failed) {
        fprintf(stderr, "bench: rivals: PKCS #12 case \"%s\" does not open in this build\n", c->input);
        abort();
    }
    bench_sink = total;
}

/* bench_pkcs12_kdf: see bench.h: RFC 7292 Appendix B, SHA-1, ID 1, 2,048 iterations, 24 octets
 * (a 3DES key) from the case's octets (a BMPString password, then an 8-octet salt). */
void bench_pkcs12_kdf(const bench_build *b, const bench_case *c, long calls)
{
    uint8_t out[24];
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        b->api.httpasm_pkcs12_kdf(HTTPASM_HASH_SHA1, 1, c->data, c->length - 8, (const uint8_t *)c->data + c->length - 8, 8, 2048, out, 24);
        total += out[0];
    }
    bench_sink = total;
}

/* bench_private_key_load_encrypted: see bench.h; a call that does not load the P-256 key aborts. */
void bench_private_key_load_encrypted(const bench_build *b, const bench_case *c, long calls)
{
    int failed = 0;
    for (long i = 0; i < calls; i++)
        failed |= b->api.httpasm_private_key_load_encrypted(&p12_key, c->data, c->length, (const uint8_t *)"K8 pass", 7) != HTTPASM_KEY_P256;
    if (failed) {
        fprintf(stderr, "bench: rivals: the encrypted key does not load in this build\n");
        abort();
    }
    bench_sink = p12_key.kind;
}

typedef void *(*openssl_d2i_pkcs12_fn)(void **out, const unsigned char **in, long length);
typedef int (*openssl_pkcs12_parse_fn)(void *p12, const char *pass, void **pkey, void **cert, void **ca);
typedef void (*openssl_free_fn)(void *object);
typedef void (*openssl_stack_pop_free_fn)(void *stack, void (*free)(void *));
typedef int (*openssl_key_gen_uni_fn)(unsigned char *pass, int passlen, unsigned char *salt, int saltlen, int id, int iter, int n,
                                      unsigned char *out, const void *md_type);
typedef void *(*openssl_bio_mem_fn)(const void *buffer, int length);
typedef void *(*openssl_pem_key_fn)(void *bio, void **x, void *callback, void *u);
typedef void *(*openssl_provider_load_fn)(void *context, const char *name);
typedef unsigned long (*openssl_version_num_fn)(void);
static openssl_d2i_pkcs12_fn openssl_d2i_pkcs12;
static openssl_pkcs12_parse_fn openssl_pkcs12_parse;
static openssl_free_fn openssl_pkcs12_free, openssl_pkey_free, openssl_x509_free;
static openssl_bio_free_fn openssl_p12_bio_free;   /* (BIO_free: its own name here, the PEM writer's loader has one too) */
static openssl_stack_pop_free_fn openssl_stack_pop_free;
static openssl_key_gen_uni_fn openssl_key_gen_uni;
static openssl_bio_mem_fn openssl_bio_mem;
static openssl_pem_key_fn openssl_pem_key;
static int openssl_pkcs12_legacy, openssl_pkcs12_pbmac1;

/* openssl_load_pkcs12: OpenSSL's PKCS #12 functions, its legacy provider (with the default one
 * again: loading one provider explicitly unloads the implicit default), and whether it reads
 * PBMAC1 (3.4 on). Returns 0, or -1 (the cases then run without OpenSSL). */
static int openssl_load_pkcs12(void)
{
    if (openssl_load_sha1() != 0)           /* (loads libcrypto) */
        return -1;
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
    if (crypto == NULL)
        return -1;
    openssl_d2i_pkcs12 = (openssl_d2i_pkcs12_fn)dlsym(crypto, "d2i_PKCS12");
    openssl_pkcs12_parse = (openssl_pkcs12_parse_fn)dlsym(crypto, "PKCS12_parse");
    openssl_pkcs12_free = (openssl_free_fn)dlsym(crypto, "PKCS12_free");
    openssl_pkey_free = (openssl_free_fn)dlsym(crypto, "EVP_PKEY_free");
    openssl_x509_free = (openssl_free_fn)dlsym(crypto, "X509_free");
    openssl_p12_bio_free = (openssl_bio_free_fn)dlsym(crypto, "BIO_free");
    openssl_stack_pop_free = (openssl_stack_pop_free_fn)dlsym(crypto, "OPENSSL_sk_pop_free");
    openssl_key_gen_uni = (openssl_key_gen_uni_fn)dlsym(crypto, "PKCS12_key_gen_uni");
    openssl_bio_mem = (openssl_bio_mem_fn)dlsym(crypto, "BIO_new_mem_buf");
    openssl_pem_key = (openssl_pem_key_fn)dlsym(crypto, "PEM_read_bio_PrivateKey");
    openssl_provider_load_fn provider = (openssl_provider_load_fn)dlsym(crypto, "OSSL_PROVIDER_load");
    openssl_version_num_fn version = (openssl_version_num_fn)dlsym(crypto, "OpenSSL_version_num");
    if (openssl_d2i_pkcs12 == NULL || openssl_pkcs12_parse == NULL || openssl_pkcs12_free == NULL || openssl_pkey_free == NULL
        || openssl_x509_free == NULL || openssl_p12_bio_free == NULL || openssl_stack_pop_free == NULL || openssl_key_gen_uni == NULL
        || openssl_bio_mem == NULL || openssl_pem_key == NULL || provider == NULL || version == NULL) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks the PKCS #12 functions\n");
        return -1;
    }
    openssl_pkcs12_legacy = provider(NULL, "legacy") != NULL && provider(NULL, "default") != NULL;
    openssl_pkcs12_pbmac1 = version() >= 0x30400000UL;
    return 0;
}

/* openssl_pkcs12_load: OpenSSL from the file's octets to its key and certificates, `calls` times;
 * a parse that fails aborts. */
static void openssl_pkcs12_load(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    int failed = 0;
    for (long i = 0; i < calls; i++) {
        const unsigned char *p = c->data;
        void *p12 = openssl_d2i_pkcs12(NULL, &p, (long)c->length);
        void *key = NULL, *cert = NULL, *ca = NULL;
        failed |= p12 == NULL || openssl_pkcs12_parse(p12, "P12 pass", &key, &cert, &ca) != 1 || key == NULL;
        openssl_pkey_free(key);
        openssl_x509_free(cert);
        openssl_stack_pop_free(ca, openssl_x509_free);
        openssl_pkcs12_free(p12);
    }
    if (failed) {
        fprintf(stderr, "bench: rivals: OpenSSL does not open the PKCS #12 case \"%s\"\n", c->input);
        abort();
    }
    bench_sink = (size_t)calls;
}

/* openssl_pkcs12_kdf: PKCS12_key_gen_uni over the same password, salt and count. */
static void openssl_pkcs12_kdf(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    unsigned char out[24];
    size_t total = 0;
    for (long i = 0; i < calls; i++) {
        openssl_key_gen_uni((unsigned char *)c->data, (int)c->length - 8, (unsigned char *)c->data + c->length - 8, 8, 1, 2048, 24, out,
                            openssl_sha1_md);
        total += out[0];
    }
    bench_sink = total;
}

/* openssl_private_key_load_encrypted: PEM_read_bio_PrivateKey with the password, `calls` times. */
static void openssl_private_key_load_encrypted(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    int failed = 0;
    for (long i = 0; i < calls; i++) {
        void *bio = openssl_bio_mem(c->data, (int)c->length);
        void *key = bio != NULL ? openssl_pem_key(bio, NULL, NULL, (void *)"K8 pass") : NULL;
        failed |= key == NULL;
        openssl_pkey_free(key);
        openssl_p12_bio_free(bio);
    }
    if (failed) {
        fprintf(stderr, "bench: rivals: OpenSSL does not load the encrypted key\n");
        abort();
    }
    bench_sink = (size_t)calls;
}

static bench_rival p12_rivals[] = { { openssl_name, openssl_pkcs12_load } };
static bench_rival p12_kdf_rivals[] = { { openssl_name, openssl_pkcs12_kdf } };
static bench_rival p12_key_rivals[] = { { openssl_name, openssl_private_key_load_encrypted } };

/* The KDF case's octets: "P12 pass" as its BMPString with the terminator, then the salt. */
static const uint8_t p12_kdf_case[] = {
    0x00, 'P', 0x00, '1', 0x00, '2', 0x00, ' ', 0x00, 'p', 0x00, 'a', 0x00, 's', 0x00, 's', 0x00, 0x00,
    0x0A, 0x58, 0xCF, 0x64, 0x53, 0x0D, 0x82, 0x3F,
};

/* p12_add: the PKCS #12 cases, each with OpenSSL beside it where it reads the file. */
static void p12_add(void)
{
    int openssl = openssl_load_pkcs12() == 0;
    for (int i = 0; i < P12_CASES; i++) {
        p12_lengths[i] = p12_read(p12_files[i], &p12_data[i]);
        if (p12_lengths[i] == 0) {
            fprintf(stderr, "bench: rivals: PKCS #12: %s not found (BENCH_PKCS12_DIR): its case is skipped\n", p12_files[i]);
            continue;
        }
        int rival = openssl && (i != 1 || openssl_pkcs12_legacy) && (i != 3 || openssl_pkcs12_pbmac1);
        add("pkcs12_load", p12_labels[i], p12_data[i], p12_lengths[i], bench_pkcs12_load, rival ? p12_rivals : NULL, rival ? 1 : 0);
    }
    add("pkcs12_kdf", "SHA-1, 2048 iterations, 24 octets", p12_kdf_case, sizeof p12_kdf_case, bench_pkcs12_kdf, openssl ? p12_kdf_rivals : NULL,
        openssl ? 1 : 0);
    p12_key_pem_length = p12_read("k8-aes256-sha512.pem", &p12_key_pem);
    if (p12_key_pem_length != 0)
        add("private_key_load_encrypted", "PBES2 AES-256, HMAC-SHA512, 2048 iterations", p12_key_pem, p12_key_pem_length,
            bench_private_key_load_encrypted, openssl ? p12_key_rivals : NULL, openssl ? 1 : 0);
}

/* ---- certificate signatures (M3 step 6a): a certificate's signature verified by its issuer's key -
 * the committed fixtures (tests/HttpAsm.Tests/data/certsig, OpenSSL's self-signed certificates:
 * BENCH_CERTSIG_DIR, which bench.sh points there), each under its own key. Read once per batch
 * (the certificate and its key, a few microseconds over thousands of calls), then only the
 * verification timed. Ours: httpasm_certificate_verify (the AlgorithmIdentifier read, the TBS
 * hashed, the signature decoded and verified); OpenSSL: X509_verify on the X509 d2i_X509 made and
 * the EVP_PKEY X509_get0_pubkey returns (its cached TBS encoding hashed: the same work). */

enum { CS_CASES = 8 };

static const char *const cs_files[CS_CASES] = {
    "p256-sha256.crt", "p384-sha384.crt", "p521-sha512.crt", "rsa2048-sha256.crt",
    "rsa4096-sha512.crt", "rsa2048-pss-sha256.crt", "ed25519.crt", "ed448.crt",
};
static const char *const cs_labels[CS_CASES] = {
    "ECDSA P-256, SHA-256", "ECDSA P-384, SHA-384", "ECDSA P-521, SHA-512", "RSA-2048 PKCS #1, SHA-256",
    "RSA-4096 PKCS #1, SHA-512", "RSA-2048 PSS, SHA-256", "Ed25519", "Ed448",
};
static uint8_t *cs_data[CS_CASES];
static size_t cs_lengths[CS_CASES];

/* cs_read: a fixture's PEM certificate from BENCH_CERTSIG_DIR as DER in a fresh buffer (*out).
 * Returns its octets, or 0 when the directory is unset or the file cannot be read or decoded. */
static size_t cs_read(const char *name, uint8_t **out)
{
    const char *dir = getenv("BENCH_CERTSIG_DIR");
    if (dir == NULL)
        return 0;
    char path[1024];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "rb");
    if (f == NULL)
        return 0;
    static char text[32768];
    size_t n = fread(text, 1, sizeof text - 1, f);
    fclose(f);
    text[n] = 0;
    const char *begin = strstr(text, "-----BEGIN CERTIFICATE-----"), *end = strstr(text, "-----END CERTIFICATE-----");
    if (begin == NULL || end == NULL)
        return 0;
    /* base64 between the boundaries (RFC 7468: whitespace skipped, padding ends it) */
    uint8_t *der = malloc(n);
    size_t o = 0;
    uint32_t bits = 0;
    int count = 0;
    for (const char *p = begin + 27; p < end && der != NULL; p++) {
        int v = *p >= 'A' && *p <= 'Z' ? *p - 'A' : *p >= 'a' && *p <= 'z' ? *p - 'a' + 26
              : *p >= '0' && *p <= '9' ? *p - '0' + 52 : *p == '+' ? 62 : *p == '/' ? 63 : -1;
        if (v < 0)
            continue;
        bits = bits << 6 | (uint32_t)v;
        if (++count == 4) {
            der[o++] = (uint8_t)(bits >> 16);
            der[o++] = (uint8_t)(bits >> 8);
            der[o++] = (uint8_t)bits;
            bits = 0;
            count = 0;
        }
    }
    if (der != NULL && count == 3) {                    /* one '=': two octets */
        der[o++] = (uint8_t)(bits >> 10);
        der[o++] = (uint8_t)(bits >> 2);
    } else if (der != NULL && count == 2) {             /* two: one octet */
        der[o++] = (uint8_t)(bits >> 4);
    }
    *out = der;
    return der != NULL ? o : 0;
}

/* bench_certificate_verify: see bench.h. A certificate that does not read, or does not verify
 * under its own key, aborts the run (the row would time a refusal). */
void bench_certificate_verify(const bench_build *b, const bench_case *c, long calls)
{
    httpasm_certificate certificate;
    static httpasm_public_key key;                      /* (2,248 octets: off the stack) */
    if (b->api.httpasm_certificate_read(&certificate, c->data, c->length) != 0
        || b->api.httpasm_public_key_read(&key, certificate.spki, certificate.spki_length) <= 0) {
        fprintf(stderr, "bench: rivals: certificate signature case \"%s\" does not read in this build\n", c->input);
        abort();
    }
    int failed = 0;
    for (long i = 0; i < calls; i++)
        failed |= b->api.httpasm_certificate_verify(&certificate, &key);
    if (failed) {
        fprintf(stderr, "bench: rivals: certificate signature case \"%s\" does not verify in this build\n", c->input);
        abort();
    }
    bench_sink = (size_t)calls;
}

typedef void *(*openssl_get0_pubkey_fn)(const void *x);
typedef int (*openssl_x509_verify_fn)(void *x, void *pkey);
static openssl_get0_pubkey_fn openssl_x509_get0_pubkey;
static openssl_x509_verify_fn openssl_x509_verify;

/* openssl_load_certsig: d2i_X509 and X509_free (openssl_load_certificates'), X509_get0_pubkey and
 * X509_verify. Returns 0, or -1 (the cases then run without OpenSSL). */
static int openssl_load_certsig(void)
{
    if (openssl_load_certificates() != 0)
        return -1;
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
    openssl_x509_get0_pubkey = crypto ? (openssl_get0_pubkey_fn)dlsym(crypto, "X509_get0_pubkey") : NULL;
    openssl_x509_verify = crypto ? (openssl_x509_verify_fn)dlsym(crypto, "X509_verify") : NULL;
    if (openssl_x509_get0_pubkey == NULL || openssl_x509_verify == NULL) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks X509_get0_pubkey or X509_verify\n");
        return -1;
    }
    return 0;
}

/* openssl_certificate_verify: OpenSSL's X509_verify of the case's certificate under its own key,
 * `calls` times (the X509 and its key made once per batch, as ours are read once); a verification
 * that fails aborts. */
static void openssl_certificate_verify(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    const unsigned char *p = c->data;
    void *x = openssl_d2i_x509(NULL, &p, (long)c->length);
    void *pkey = x != NULL ? openssl_x509_get0_pubkey(x) : NULL;
    int failed = pkey == NULL;
    for (long i = 0; i < calls && !failed; i++)
        failed |= openssl_x509_verify(x, pkey) != 1;
    openssl_x509_free(x);
    if (failed) {
        fprintf(stderr, "bench: rivals: OpenSSL does not verify the certificate case \"%s\"\n", c->input);
        abort();
    }
    bench_sink = (size_t)calls;
}

static bench_rival cs_rivals[] = { { openssl_name, openssl_certificate_verify } };

/* cs_add: the certificate signature cases, OpenSSL beside each. */
static void cs_add(void)
{
    int openssl = openssl_load_certsig() == 0;
    for (int i = 0; i < CS_CASES; i++) {
        cs_lengths[i] = cs_read(cs_files[i], &cs_data[i]);
        if (cs_lengths[i] == 0) {
            fprintf(stderr, "bench: rivals: certificate signatures: %s not found (BENCH_CERTSIG_DIR): its case is skipped\n", cs_files[i]);
            continue;
        }
        add("certificate_verify", cs_labels[i], cs_data[i], cs_lengths[i], bench_certificate_verify, openssl ? cs_rivals : NULL, openssl ? 1 : 0);
    }
}

/* ---- trust stores (M3 step 6b): the machine's bundle (BENCH_TRUST_BUNDLE: bench.sh points it at
 * /etc/ssl/certs/ca-certificates.crt) loaded into a store, and a search of a loaded store for one
 * root's subject (the bundle's last certificate's). Ours: httpasm_trust_store_init over a room
 * httpasm_trust_store_room sized once, then httpasm_trust_store_add_pem over the text (each
 * certificate read, its extensions read, its key prepared, its subject's canonical form hashed and
 * indexed); the search httpasm_trust_store_query (the name's canonical form made and hashed) and
 * _next to the end. OpenSSL: X509_STORE_new, PEM_read_bio_X509 over a memory BIO and
 * X509_STORE_add_cert for each certificate (each X509 parsed and its key decoded; the store keeps
 * them sorted by name), X509_STORE_free; the search from the Name's DER, as ours: d2i_X509_NAME
 * (which makes the name's canonical encoding, OpenSSL's counterpart of our canonical form),
 * X509_STORE_CTX_get_obj_by_subject over a context set up once, X509_OBJECT_free, X509_NAME_free. */

enum { TS_BUILDS = 4 };                                 /* the builds whose loaded stores are kept */

static uint8_t *ts_text;                                /* the bundle's text */
static size_t ts_text_length;
static size_t ts_certificates;                          /* its CERTIFICATE blocks */
static uint8_t ts_name[2048];                           /* the subject searched (a Name's DER) */
static size_t ts_name_length;

/* ts_der_next: the DER element at *p (before end): its tag in *tag, its contents in *content and
 * *length; *p moves past it. Returns 0, or -1 when no element (definite length, at most four
 * length octets) is there. For the subject's walk alone: the bundle is the machine's own. */
static int ts_der_next(const uint8_t **p, const uint8_t *end, int *tag, const uint8_t **content, size_t *length)
{
    const uint8_t *q = *p;
    if (end - q < 2)
        return -1;
    *tag = *q++;
    size_t n = *q++;
    if (n & 0x80) {
        int octets = (int)(n & 0x7F);
        if (octets == 0 || octets > 4 || end - q < octets)
            return -1;
        n = 0;
        while (octets-- > 0)
            n = n << 8 | *q++;
    }
    if ((size_t)(end - q) < n)
        return -1;
    *content = q;
    *length = n;
    *p = q + n;
    return 0;
}

/* ts_subject: the subject (whole, tag and length included) of a certificate's DER into ts_name.
 * Returns 0, or -1 when the DER is no certificate's shape. */
static int ts_subject(const uint8_t *der, size_t length)
{
    const uint8_t *p = der, *end = der + length, *content, *tbs;
    size_t n, tbs_length;
    int tag;
    if (ts_der_next(&p, end, &tag, &content, &n) != 0 || tag != 0x30)
        return -1;
    p = content;
    end = content + n;
    if (ts_der_next(&p, end, &tag, &tbs, &tbs_length) != 0 || tag != 0x30)   /* tbsCertificate */
        return -1;
    p = tbs;
    end = tbs + tbs_length;
    const uint8_t *element = p;
    if (ts_der_next(&p, end, &tag, &content, &n) != 0)
        return -1;
    if (tag == 0xA0) {                                  /* version: then the serial */
        element = p;
        if (ts_der_next(&p, end, &tag, &content, &n) != 0)
            return -1;
    }
    for (int field = 0; field < 4; field++) {           /* signature, issuer, validity, subject */
        element = p;
        if (ts_der_next(&p, end, &tag, &content, &n) != 0)
            return -1;
    }
    if (tag != 0x30 || (size_t)(p - element) > sizeof ts_name)
        return -1;
    ts_name_length = (size_t)(p - element);
    memcpy(ts_name, element, ts_name_length);
    return 0;
}

/* ts_read: the bundle's text into ts_text, its CERTIFICATE blocks counted, and the last one's
 * subject into ts_name (its base64 decoded here: RFC 7468's lax text, whitespace skipped). Returns
 * 0, or -1 (printed: the cases are then skipped). */
static int ts_read(void)
{
    const char *path = getenv("BENCH_TRUST_BUNDLE");
    FILE *f = path != NULL ? fopen(path, "rb") : NULL;
    if (f == NULL) {
        fprintf(stderr, "bench: rivals: trust stores: no bundle (BENCH_TRUST_BUNDLE): their cases are skipped\n");
        return -1;
    }
    size_t capacity = 1 << 20;
    ts_text = malloc(capacity + 1);
    ts_text_length = ts_text != NULL ? fread(ts_text, 1, capacity, f) : 0;
    fclose(f);
    if (ts_text_length == 0 || ts_text_length == capacity) {
        fprintf(stderr, "bench: rivals: trust stores: %s is empty or past 1 MiB: their cases are skipped\n", path);
        return -1;
    }
    ts_text[ts_text_length] = 0;
    const char *begin = "-----BEGIN CERTIFICATE-----", *last = NULL;
    for (const char *s = strstr((const char *)ts_text, begin); s != NULL; s = strstr(s + 1, begin)) {
        ts_certificates++;
        last = s;
    }
    const char *stop = last != NULL ? strstr(last, "-----END CERTIFICATE-----") : NULL;
    if (stop == NULL)
        return -1;
    static uint8_t der[16384];
    size_t o = 0;
    uint32_t bits = 0;
    int count = 0;
    for (const char *p = last + strlen(begin); p < stop && o + 3 <= sizeof der; p++) {
        int v = *p >= 'A' && *p <= 'Z' ? *p - 'A' : *p >= 'a' && *p <= 'z' ? *p - 'a' + 26
              : *p >= '0' && *p <= '9' ? *p - '0' + 52 : *p == '+' ? 62 : *p == '/' ? 63 : -1;
        if (v < 0)
            continue;
        bits = bits << 6 | (uint32_t)v;
        if (++count == 4) {
            der[o++] = (uint8_t)(bits >> 16);
            der[o++] = (uint8_t)(bits >> 8);
            der[o++] = (uint8_t)bits;
            bits = 0;
            count = 0;
        }
    }
    if (count == 3 && o + 2 <= sizeof der) {            /* one '=': the last quantum's two octets */
        der[o++] = (uint8_t)(bits >> 10);
        der[o++] = (uint8_t)(bits >> 2);
    } else if (count == 2 && o + 1 <= sizeof der) {     /* two: its one octet */
        der[o++] = (uint8_t)(bits >> 4);
    }
    if (ts_subject(der, o) != 0) {
        fprintf(stderr, "bench: rivals: trust stores: the bundle's last certificate does not read: their cases are skipped\n");
        return -1;
    }
    return 0;
}

/* ts_room: the room for the bundle, sized by the build's httpasm_trust_store_room (the DER at most
 * three quarters of the text), allocated once per build's size. */
static uint8_t *ts_room(const bench_build *b, size_t *size)
{
    static uint8_t *room;
    static size_t room_size;
    size_t need = b->api.httpasm_trust_store_room(ts_certificates, ts_text_length / 4 * 3 + 3);
    if (room == NULL || room_size < need) {
        free(room);
        room = malloc(need);
        room_size = need;
        if (room == NULL) {
            fprintf(stderr, "bench: rivals: trust stores: no memory for the room\n");
            abort();
        }
    }
    *size = room_size;
    return room;
}

/* bench_trust_store_load: see bench.h. A load that refuses, or adds no anchor, aborts the run. */
void bench_trust_store_load(const bench_build *b, const bench_case *c, long calls)
{
    size_t size;
    uint8_t *room = ts_room(b, &size);
    httpasm_trust_store store;
    int64_t added = 0;
    for (long i = 0; i < calls; i++) {
        if (b->api.httpasm_trust_store_init(&store, room, size) != 0) {
            fprintf(stderr, "bench: rivals: trust store init refused its room\n");
            abort();
        }
        added = b->api.httpasm_trust_store_add_pem(&store, c->data, c->length);
    }
    if (added <= 0) {
        fprintf(stderr, "bench: rivals: the bundle loads %lld anchors in this build\n", (long long)added);
        abort();
    }
    bench_sink = (size_t)added;
}

/* bench_trust_store_find: see bench.h. Each build's store is loaded once, in a room of its own,
 * on its first batch (TS_BUILDS kept; a fifth build reloads the last slot); a search that finds
 * nothing aborts the run. */
void bench_trust_store_find(const bench_build *b, const bench_case *c, long calls)
{
    (void)c;
    static const bench_build *builds[TS_BUILDS];
    static httpasm_trust_store stores[TS_BUILDS];
    static uint8_t *rooms[TS_BUILDS];
    int slot = 0;
    while (slot < TS_BUILDS - 1 && builds[slot] != NULL && builds[slot] != b)
        slot++;
    if (builds[slot] != b) {
        size_t size = b->api.httpasm_trust_store_room(ts_certificates, ts_text_length / 4 * 3 + 3);
        free(rooms[slot]);
        rooms[slot] = malloc(size);
        if (rooms[slot] == NULL || b->api.httpasm_trust_store_init(&stores[slot], rooms[slot], size) != 0
            || b->api.httpasm_trust_store_add_pem(&stores[slot], ts_text, ts_text_length) <= 0) {
            fprintf(stderr, "bench: rivals: the bundle does not load for the search\n");
            abort();
        }
        builds[slot] = b;
    }
    size_t found = 0;
    for (long i = 0; i < calls; i++) {
        httpasm_trust_query query;
        b->api.httpasm_trust_store_query(&stores[slot], &query, ts_name, ts_name_length);
        while (b->api.httpasm_trust_store_next(&stores[slot], &query) != NULL)
            found++;
    }
    if (found < (size_t)calls) {
        fprintf(stderr, "bench: rivals: the search finds nothing in this build\n");
        abort();
    }
    bench_sink = found;
}

typedef void *(*openssl_store_new_fn)(void);
typedef int (*openssl_store_add_cert_fn)(void *store, void *x);
typedef void *(*openssl_pem_x509_fn)(void *bio, void **x, void *cb, void *u);
typedef int (*openssl_store_ctx_init_fn)(void *ctx, void *store, void *x, void *chain);
typedef void *(*openssl_get_obj_by_subject_fn)(void *ctx, int type, const void *name);
typedef void *(*openssl_d2i_name_fn)(void **a, const unsigned char **pp, long length);
static openssl_store_new_fn openssl_ts_store_new;
static openssl_free_fn openssl_ts_store_free;
static openssl_store_add_cert_fn openssl_ts_add_cert;
static openssl_pem_x509_fn openssl_ts_pem_x509;
static openssl_bio_mem_fn openssl_ts_bio_mem;
static openssl_bio_free_fn openssl_ts_bio_free;
static openssl_free_fn openssl_ts_x509_free;
static openssl_store_new_fn openssl_ts_ctx_new;
static openssl_store_ctx_init_fn openssl_ts_ctx_init;
static openssl_get_obj_by_subject_fn openssl_ts_get_by_subject;
static openssl_free_fn openssl_ts_object_free;
static openssl_d2i_name_fn openssl_ts_d2i_name;
static openssl_free_fn openssl_ts_name_free;
static void (*openssl_ts_err_clear)(void);

/* openssl_load_trust: OpenSSL's store functions. Returns 0, or -1 (the cases then run without it). */
static int openssl_load_trust(void)
{
    if (openssl_load_sha1() != 0)           /* (loads libcrypto) */
        return -1;
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
    if (crypto == NULL)
        return -1;
    openssl_ts_store_new = (openssl_store_new_fn)dlsym(crypto, "X509_STORE_new");
    openssl_ts_store_free = (openssl_free_fn)dlsym(crypto, "X509_STORE_free");
    openssl_ts_add_cert = (openssl_store_add_cert_fn)dlsym(crypto, "X509_STORE_add_cert");
    openssl_ts_pem_x509 = (openssl_pem_x509_fn)dlsym(crypto, "PEM_read_bio_X509");
    openssl_ts_bio_mem = (openssl_bio_mem_fn)dlsym(crypto, "BIO_new_mem_buf");
    openssl_ts_bio_free = (openssl_bio_free_fn)dlsym(crypto, "BIO_free");
    openssl_ts_x509_free = (openssl_free_fn)dlsym(crypto, "X509_free");
    openssl_ts_ctx_new = (openssl_store_new_fn)dlsym(crypto, "X509_STORE_CTX_new");
    openssl_ts_ctx_init = (openssl_store_ctx_init_fn)dlsym(crypto, "X509_STORE_CTX_init");
    openssl_ts_get_by_subject = (openssl_get_obj_by_subject_fn)dlsym(crypto, "X509_STORE_CTX_get_obj_by_subject");
    openssl_ts_object_free = (openssl_free_fn)dlsym(crypto, "X509_OBJECT_free");
    openssl_ts_d2i_name = (openssl_d2i_name_fn)dlsym(crypto, "d2i_X509_NAME");
    openssl_ts_name_free = (openssl_free_fn)dlsym(crypto, "X509_NAME_free");
    openssl_ts_err_clear = (void (*)(void))dlsym(crypto, "ERR_clear_error");
    if (openssl_ts_store_new == NULL || openssl_ts_store_free == NULL || openssl_ts_add_cert == NULL || openssl_ts_pem_x509 == NULL
        || openssl_ts_bio_mem == NULL || openssl_ts_bio_free == NULL || openssl_ts_x509_free == NULL || openssl_ts_ctx_new == NULL
        || openssl_ts_ctx_init == NULL || openssl_ts_get_by_subject == NULL || openssl_ts_object_free == NULL
        || openssl_ts_d2i_name == NULL || openssl_ts_name_free == NULL || openssl_ts_err_clear == NULL) {
        fprintf(stderr, "bench: rivals: libcrypto.so.3 lacks the X509_STORE functions\n");
        return -1;
    }
    return 0;
}

/* openssl_trust_load: the bundle into a new X509_STORE `calls` times, each freed (the text's end:
 * PEM_read_bio_X509's "no start line", cleared). Fewer certificates than blocks aborts. */
static void openssl_trust_load(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    size_t added = 0;
    for (long i = 0; i < calls; i++) {
        void *store = openssl_ts_store_new();
        void *bio = openssl_ts_bio_mem(c->data, (int)c->length);
        added = 0;
        for (void *x; (x = openssl_ts_pem_x509(bio, NULL, NULL, NULL)) != NULL; added++) {
            openssl_ts_add_cert(store, x);
            openssl_ts_x509_free(x);
        }
        openssl_ts_err_clear();
        openssl_ts_bio_free(bio);
        openssl_ts_store_free(store);
    }
    if (added < ts_certificates) {
        fprintf(stderr, "bench: rivals: OpenSSL reads %zu of the bundle's %zu certificates\n", added, ts_certificates);
        abort();
    }
    bench_sink = added;
}

/* openssl_trust_find: the subject's DER decoded (d2i_X509_NAME) and searched
 * (X509_STORE_CTX_get_obj_by_subject) `calls` times, over a store and context made once (and
 * kept: the process ends with the run). */
static void openssl_trust_find(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    (void)c;
    static void *store, *ctx;
    if (store == NULL) {
        store = openssl_ts_store_new();
        void *bio = openssl_ts_bio_mem(ts_text, (int)ts_text_length);
        for (void *x; (x = openssl_ts_pem_x509(bio, NULL, NULL, NULL)) != NULL;) {
            openssl_ts_add_cert(store, x);
            openssl_ts_x509_free(x);
        }
        openssl_ts_err_clear();
        openssl_ts_bio_free(bio);
        ctx = openssl_ts_ctx_new();
        if (ctx == NULL || openssl_ts_ctx_init(ctx, store, NULL, NULL) != 1) {
            fprintf(stderr, "bench: rivals: OpenSSL's store search could not be set up\n");
            abort();
        }
    }
    size_t found = 0;
    for (long i = 0; i < calls; i++) {
        const unsigned char *p = ts_name;
        void *name = openssl_ts_d2i_name(NULL, &p, (long)ts_name_length);
        void *object = openssl_ts_get_by_subject(ctx, 1 /* X509_LU_X509 */, name);
        found += object != NULL;
        openssl_ts_object_free(object);
        openssl_ts_name_free(name);
    }
    if (found != (size_t)calls) {
        fprintf(stderr, "bench: rivals: OpenSSL's search finds nothing\n");
        abort();
    }
    bench_sink = found;
}

static bench_rival ts_load_rivals[] = { { openssl_name, openssl_trust_load } };
static bench_rival ts_find_rivals[] = { { openssl_name, openssl_trust_find } };

/* ts_add: the trust store cases, OpenSSL beside each. */
static void ts_add(void)
{
    if (ts_read() != 0)
        return;
    int openssl = openssl_load_trust() == 0;
    static char load_label[96], find_label[96];
    snprintf(load_label, sizeof load_label, "the system bundle, %zu certificates", ts_certificates);
    snprintf(find_label, sizeof find_label, "one root's subject among %zu", ts_certificates);
    add("trust_store_load", load_label, ts_text, ts_text_length, bench_trust_store_load, openssl ? ts_load_rivals : NULL, openssl ? 1 : 0);
    add("trust_store_find", find_label, ts_name, ts_name_length, bench_trust_store_find, openssl ? ts_find_rivals : NULL, openssl ? 1 : 0);
}

/* ---- PEM reading (M3 step 6b's lever: the reader at v2): a block decoded from its text - a
 * certificate's (the system bundle's first: its PEM as the bundle holds it, the shape every
 * anchor of a trust store load has) and a 2048-bit RSA key's (BENCH_TLS_DIR's rsa2048.key, the
 * key the tls suite's server loads: PKCS #8 from openssl genpkey, about 1,700 characters in
 * 64-character lines). Ours: httpasm_pem_read into a 16 KiB room (the label found, every character
 * checked, then decoded, in constant time); OpenSSL: PEM_read_bio over a memory BIO (its name,
 * header and data allocated, then freed: the same octets out). */

static uint8_t *pr_cert, *pr_key;                       /* the two texts */
static size_t pr_cert_length, pr_key_length;

typedef int (*openssl_pem_read_bio_fn)(void *bio, char **name, char **header, unsigned char **data, long *length);
typedef void (*openssl_crypto_free_fn)(void *p, const char *file, int line);
static openssl_pem_read_bio_fn openssl_pr_read;
static openssl_crypto_free_fn openssl_pr_free;
static openssl_bio_mem_fn openssl_pr_bio_mem;
static openssl_bio_free_fn openssl_pr_bio_free;

/* bench_pem_read: see bench.h. A block that does not read aborts the run. */
void bench_pem_read(const bench_build *b, const bench_case *c, long calls)
{
    static uint8_t der[16384];
    httpasm_pem block;
    int r = 0;
    for (long i = 0; i < calls; i++)
        r |= b->api.httpasm_pem_read(&block, c->data, c->length, der, sizeof der);
    if (r != 0) {
        fprintf(stderr, "bench: rivals: the PEM case \"%s\" does not read in this build\n", c->input);
        abort();
    }
    bench_sink = block.der_length;
}

/* openssl_pem_read: PEM_read_bio over a memory BIO of the case's text `calls` times, the three
 * buffers it allocates freed (OPENSSL_free: CRYPTO_free). */
static void openssl_pem_read(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    long length = 0;
    for (long i = 0; i < calls; i++) {
        void *bio = openssl_pr_bio_mem(c->data, (int)c->length);
        char *name = NULL, *header = NULL;
        unsigned char *data = NULL;
        if (openssl_pr_read(bio, &name, &header, &data, &length) != 1) {
            fprintf(stderr, "bench: rivals: OpenSSL does not read the PEM case \"%s\"\n", c->input);
            abort();
        }
        openssl_pr_free(name, "", 0);
        openssl_pr_free(header, "", 0);
        openssl_pr_free(data, "", 0);
        openssl_pr_bio_free(bio);
    }
    bench_sink = (size_t)length;
}

static bench_rival pr_rivals[] = { { openssl_name, openssl_pem_read } };

/* pr_text: the first PEM block of a file (its BEGIN line to its END line's end), in a fresh
 * buffer. Returns its length, or 0 when the file or a block is not there. */
static size_t pr_text(const char *path, uint8_t **out)
{
    FILE *f = path != NULL ? fopen(path, "rb") : NULL;
    if (f == NULL)
        return 0;
    static char text[1 << 16];
    size_t n = fread(text, 1, sizeof text - 1, f);
    fclose(f);
    text[n] = 0;
    char *begin = strstr(text, "-----BEGIN "), *end = begin != NULL ? strstr(begin, "-----END ") : NULL;
    char *stop = end != NULL ? strchr(end + 9, '\n') : NULL;
    if (stop == NULL)
        return 0;
    size_t length = (size_t)(stop + 1 - begin);
    *out = malloc(length);
    if (*out == NULL)
        return 0;
    memcpy(*out, begin, length);
    return length;
}

/* pr_add: the PEM reading cases (the bundle's first certificate, the tls suite's RSA key), OpenSSL
 * beside each when it loads. */
static void pr_add(void)
{
    void *crypto = openssl_load_sha1() == 0 ? dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD) : NULL;
    if (crypto != NULL) {
        openssl_pr_read = (openssl_pem_read_bio_fn)dlsym(crypto, "PEM_read_bio");
        openssl_pr_free = (openssl_crypto_free_fn)dlsym(crypto, "CRYPTO_free");
        openssl_pr_bio_mem = (openssl_bio_mem_fn)dlsym(crypto, "BIO_new_mem_buf");
        openssl_pr_bio_free = (openssl_bio_free_fn)dlsym(crypto, "BIO_free");
    }
    int openssl = openssl_pr_read != NULL && openssl_pr_free != NULL && openssl_pr_bio_mem != NULL && openssl_pr_bio_free != NULL;
    pr_cert_length = pr_text(getenv("BENCH_TRUST_BUNDLE"), &pr_cert);
    char key[1024];
    const char *tls = getenv("BENCH_TLS_DIR");
    snprintf(key, sizeof key, "%s/rsa2048.key", tls != NULL ? tls : ".");
    pr_key_length = pr_text(tls != NULL ? key : NULL, &pr_key);
    if (pr_cert_length != 0)
        add("pem_read", "a certificate (the bundle's first)", pr_cert, pr_cert_length, bench_pem_read, openssl ? pr_rivals : NULL, openssl ? 1 : 0);
    if (pr_key_length != 0)
        add("pem_read", "an RSA-2048 private key (PKCS #8)", pr_key, pr_key_length, bench_pem_read, openssl ? pr_rivals : NULL, openssl ? 1 : 0);
}

/* ---- path validation (M3 step 6c): a TLS server's chain validated from its root - BENCH_PATH_DIR's
 * fixtures (tests/HttpAsm.Tests/data/path, PathTests.WritesTheBenchmarksChains: an ECDSA chain, a
 * P-384 root over a P-256 CA and leaf, and an RSA chain, a 4096-bit root over 2048-bit ones; each
 * with the extensions a web PKI chain carries - key identifiers, basicConstraints, keyUsage,
 * extKeyUsage, certificatePolicies, AIA, CRL distribution points, the leaf's subjectAltName). Ours:
 * the root added to a trust store once (a store prepares its anchors when it loads); each call
 * httpasm_path_validate from the leaf's and the CA's DER, serverAuth asked at a time inside the
 * validity - every certificate read, chained, its signature verified, every rule of RFC 5280 6.1
 * held. OpenSSL: the root in an X509_STORE once; each call the leaf and the CA decoded from their
 * DER (d2i_X509: a TLS client gets them so), an X509_STORE_CTX over them with purpose sslserver
 * and the same time, X509_verify_cert, everything freed. */

enum { PV_CHAINS = 2, PV_BUILDS = 4 };

/* One chain: its three certificates' DER (root, CA, leaf) and their names for the rows. */
typedef struct {
    const char *prefix;                                 /* the files' prefix: "ecdsa", "rsa" */
    const char *label;
    uint8_t *der[3];                                    /* root, ca, leaf */
    size_t length[3];
    void *x509_root;                                    /* OpenSSL's root, decoded once */
    void *store;                                        /* OpenSSL's store holding it */
} pv_chain;

static pv_chain pv_chains[PV_CHAINS] = {
    { "ecdsa", "an ECDSA chain (P-256 leaf and CA, P-384 root)", { 0 }, { 0 }, NULL, NULL },
    { "rsa", "an RSA chain (2048-bit leaf and CA, 4096-bit root)", { 0 }, { 0 }, NULL, NULL },
};
static const int64_t pv_time = 1780272000;              /* 2026-06-01T00:00:00Z: inside every fixture's validity */

typedef void *(*openssl_d2i_x509_fn)(void **a, const unsigned char **pp, long length);
typedef void *(*openssl_sk_new_null_fn)(void);
typedef int (*openssl_sk_push_fn)(void *sk, const void *p);
typedef int (*openssl_ctx_set_purpose_fn)(void *ctx, int purpose);
typedef void (*openssl_ctx_set_time_fn)(void *ctx, unsigned long flags, int64_t t);
typedef int (*openssl_verify_cert_fn)(void *ctx);
static openssl_d2i_x509_fn openssl_pv_d2i;
static openssl_sk_new_null_fn openssl_pv_sk_new;
static openssl_sk_push_fn openssl_pv_sk_push;
static openssl_free_fn openssl_pv_sk_free;
static openssl_store_new_fn openssl_pv_ctx_new;
static openssl_store_ctx_init_fn openssl_pv_ctx_init;
static openssl_ctx_set_purpose_fn openssl_pv_set_purpose;
static openssl_ctx_set_time_fn openssl_pv_set_time;
static openssl_verify_cert_fn openssl_pv_verify;
static openssl_free_fn openssl_pv_ctx_free;
static openssl_free_fn openssl_pv_x509_free;
static openssl_store_new_fn openssl_pv_store_new;
static openssl_store_add_cert_fn openssl_pv_add_cert;

/* bench_path_validate: see bench.h. Each build's anchor is prepared once, in a store of its own
 * (PV_BUILDS kept per chain; a fifth build reloads the last slot); a path that does not validate
 * aborts the run (a row timing a refusal would be meaningless). */
void bench_path_validate(const bench_build *b, const bench_case *c, long calls)
{
    const pv_chain *chain = (const pv_chain *)(const void *)c->data;
    static const bench_build *builds[PV_CHAINS][PV_BUILDS];
    static httpasm_trust_store stores[PV_CHAINS][PV_BUILDS];
    static uint8_t *rooms[PV_CHAINS][PV_BUILDS], *works[PV_CHAINS][PV_BUILDS];
    int which = chain == &pv_chains[0] ? 0 : 1, slot = 0;
    while (slot < PV_BUILDS - 1 && builds[which][slot] != NULL && builds[which][slot] != b)
        slot++;
    if (builds[which][slot] != b) {
        size_t size = b->api.httpasm_trust_store_room(1, chain->length[0]);
        free(rooms[which][slot]);
        free(works[which][slot]);
        rooms[which][slot] = malloc(size);
        works[which][slot] = malloc(b->api.httpasm_path_work(2));
        if (rooms[which][slot] == NULL || works[which][slot] == NULL
            || b->api.httpasm_trust_store_init(&stores[which][slot], rooms[which][slot], size) != 0
            || b->api.httpasm_trust_store_add(&stores[which][slot], chain->der[0], chain->length[0]) != 1) {
            fprintf(stderr, "bench: rivals: the %s root is no anchor in this build\n", chain->prefix);
            abort();
        }
        builds[which][slot] = b;
    }
    const httpasm_trust_anchor *anchor = b->api.httpasm_trust_store_anchor(&stores[which][slot], 0);
    const uint8_t *path[2] = { chain->der[2], chain->der[1] };
    size_t lengths[2] = { chain->length[2], chain->length[1] };
    httpasm_path_options options;
    memset(&options, 0, sizeof options);
    options.time = pv_time;
    options.purpose = 1u << 1;                          /* serverAuth */
    size_t room = b->api.httpasm_path_work(2);
    int status = 0;
    for (long i = 0; i < calls; i++) {
        httpasm_path_result result;
        status |= b->api.httpasm_path_validate(&result, anchor, path, lengths, 2, &options, works[which][slot], room);
    }
    if (status != 0) {
        fprintf(stderr, "bench: rivals: the %s chain does not validate in this build\n", chain->prefix);
        abort();
    }
    bench_sink = (size_t)calls;
}

/* openssl_path_validate: X509_verify_cert over the case's chain `calls` times, from the leaf's
 * and the CA's DER each time (the root's store made once). */
static void openssl_path_validate(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    const pv_chain *chain = (const pv_chain *)(const void *)c->data;
    int verified = 1;
    for (long i = 0; i < calls; i++) {
        const unsigned char *p = chain->der[2], *q = chain->der[1];
        void *leaf = openssl_pv_d2i(NULL, &p, (long)chain->length[2]);
        void *ca = openssl_pv_d2i(NULL, &q, (long)chain->length[1]);
        void *untrusted = openssl_pv_sk_new();
        openssl_pv_sk_push(untrusted, ca);
        void *ctx = openssl_pv_ctx_new();
        openssl_pv_ctx_init(ctx, chain->store, leaf, untrusted);
        openssl_pv_set_purpose(ctx, 2);                 /* X509_PURPOSE_SSL_SERVER */
        openssl_pv_set_time(ctx, 0, pv_time);
        verified &= openssl_pv_verify(ctx) == 1;
        openssl_pv_ctx_free(ctx);
        openssl_pv_sk_free(untrusted);
        openssl_pv_x509_free(ca);
        openssl_pv_x509_free(leaf);
    }
    if (!verified) {
        fprintf(stderr, "bench: rivals: OpenSSL does not verify the %s chain\n", chain->prefix);
        abort();
    }
    bench_sink = (size_t)calls;
}

static bench_rival pv_rivals[] = { { openssl_name, openssl_path_validate } };

/* ---- path building (M3 step 6d): the same chains received as a TLS client gets them - the
 * certificate_list [leaf, CA] - and the path built to the store's root, then validated. Ours: each
 * call httpasm_chain_verify over the list (the store made once, as path validation's): both
 * certificates read and their names hashed, the store searched by the CA's issuer, the path
 * validated as 6c's case validates it. OpenSSL: openssl_path_validate itself - X509_verify_cert
 * builds its chain from the untrusted stack the same way (the leaf and the CA decoded each call),
 * so this case and path_validate share their rival: the difference between the two rows of ours
 * is the search's own cost. */

/* bench_chain_verify: see bench.h. As bench_path_validate: each build's store made once, in a slot
 * of its own (PV_BUILDS a chain); a list that finds no valid path aborts the run. */
void bench_chain_verify(const bench_build *b, const bench_case *c, long calls)
{
    const pv_chain *chain = (const pv_chain *)(const void *)c->data;
    static const bench_build *builds[PV_CHAINS][PV_BUILDS];
    static httpasm_trust_store stores[PV_CHAINS][PV_BUILDS];
    static uint8_t *rooms[PV_CHAINS][PV_BUILDS], *works[PV_CHAINS][PV_BUILDS];
    int which = chain == &pv_chains[0] ? 0 : 1, slot = 0;
    while (slot < PV_BUILDS - 1 && builds[which][slot] != NULL && builds[which][slot] != b)
        slot++;
    if (builds[which][slot] != b) {
        size_t size = b->api.httpasm_trust_store_room(1, chain->length[0]);
        free(rooms[which][slot]);
        free(works[which][slot]);
        rooms[which][slot] = malloc(size);
        works[which][slot] = malloc(b->api.httpasm_chain_work(2));
        if (rooms[which][slot] == NULL || works[which][slot] == NULL
            || b->api.httpasm_trust_store_init(&stores[which][slot], rooms[which][slot], size) != 0
            || b->api.httpasm_trust_store_add(&stores[which][slot], chain->der[0], chain->length[0]) != 1) {
            fprintf(stderr, "bench: rivals: the %s root is no anchor in this build\n", chain->prefix);
            abort();
        }
        builds[which][slot] = b;
    }
    const uint8_t *list[2] = { chain->der[2], chain->der[1] };
    size_t lengths[2] = { chain->length[2], chain->length[1] };
    httpasm_path_options options;
    memset(&options, 0, sizeof options);
    options.time = pv_time;
    options.purpose = 1u << 1;                          /* serverAuth */
    size_t room = b->api.httpasm_chain_work(2);
    int status = 0;
    for (long i = 0; i < calls; i++) {
        httpasm_chain_result result;
        status |= b->api.httpasm_chain_verify(&result, &stores[which][slot], list, lengths, 2, &options, works[which][slot], room);
    }
    if (status != 0) {
        fprintf(stderr, "bench: rivals: no path is found for the %s list in this build\n", chain->prefix);
        abort();
    }
    bench_sink = (size_t)calls;
}

/* pv_read: a file's octets into a fresh buffer. Returns its length, or 0 when it does not read. */
static size_t pv_read(const char *dir, const char *prefix, const char *part, uint8_t **out)
{
    char path[1024];
    snprintf(path, sizeof path, "%s/%s-%s.der", dir, prefix, part);
    FILE *f = fopen(path, "rb");
    if (f == NULL)
        return 0;
    static uint8_t buffer[16384];
    size_t n = fread(buffer, 1, sizeof buffer, f);
    fclose(f);
    *out = malloc(n);
    if (*out == NULL)
        return 0;
    memcpy(*out, buffer, n);
    return n;
}

/* pv_add: the path validation cases (BENCH_PATH_DIR's two chains), OpenSSL beside each when its
 * store functions load and it verifies the chain. */
static void pv_add(void)
{
    const char *dir = getenv("BENCH_PATH_DIR");
    if (dir == NULL)
        return;
    void *crypto = openssl_load_sha1() == 0 ? dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD) : NULL;
    if (crypto != NULL) {
        openssl_pv_d2i = (openssl_d2i_x509_fn)dlsym(crypto, "d2i_X509");
        openssl_pv_sk_new = (openssl_sk_new_null_fn)dlsym(crypto, "OPENSSL_sk_new_null");
        openssl_pv_sk_push = (openssl_sk_push_fn)dlsym(crypto, "OPENSSL_sk_push");
        openssl_pv_sk_free = (openssl_free_fn)dlsym(crypto, "OPENSSL_sk_free");
        openssl_pv_ctx_new = (openssl_store_new_fn)dlsym(crypto, "X509_STORE_CTX_new");
        openssl_pv_ctx_init = (openssl_store_ctx_init_fn)dlsym(crypto, "X509_STORE_CTX_init");
        openssl_pv_set_purpose = (openssl_ctx_set_purpose_fn)dlsym(crypto, "X509_STORE_CTX_set_purpose");
        openssl_pv_set_time = (openssl_ctx_set_time_fn)dlsym(crypto, "X509_STORE_CTX_set_time");
        openssl_pv_verify = (openssl_verify_cert_fn)dlsym(crypto, "X509_verify_cert");
        openssl_pv_ctx_free = (openssl_free_fn)dlsym(crypto, "X509_STORE_CTX_free");
        openssl_pv_x509_free = (openssl_free_fn)dlsym(crypto, "X509_free");
        openssl_pv_store_new = (openssl_store_new_fn)dlsym(crypto, "X509_STORE_new");
        openssl_pv_add_cert = (openssl_store_add_cert_fn)dlsym(crypto, "X509_STORE_add_cert");
    }
    int openssl = openssl_pv_d2i != NULL && openssl_pv_sk_new != NULL && openssl_pv_sk_push != NULL && openssl_pv_sk_free != NULL
        && openssl_pv_ctx_new != NULL && openssl_pv_ctx_init != NULL && openssl_pv_set_purpose != NULL && openssl_pv_set_time != NULL
        && openssl_pv_verify != NULL && openssl_pv_ctx_free != NULL && openssl_pv_x509_free != NULL && openssl_pv_store_new != NULL
        && openssl_pv_add_cert != NULL;
    static const char *const parts[3] = { "root", "ca", "leaf" };
    for (int i = 0; i < PV_CHAINS; i++) {
        pv_chain *chain = &pv_chains[i];
        int complete = 1;
        for (int k = 0; k < 3; k++)
            complete &= (chain->length[k] = pv_read(dir, chain->prefix, parts[k], &chain->der[k])) != 0;
        if (!complete) {
            fprintf(stderr, "bench: rivals: %s/%s-*.der: the chain's files are not all there\n", dir, chain->prefix);
            continue;
        }
        int rival = openssl;
        if (rival) {
            const unsigned char *p = chain->der[0];
            chain->x509_root = openssl_pv_d2i(NULL, &p, (long)chain->length[0]);
            chain->store = openssl_pv_store_new();
            rival = chain->x509_root != NULL && chain->store != NULL && openssl_pv_add_cert(chain->store, chain->x509_root) == 1;
        }
        add("path_validate", chain->label, chain, chain->length[1] + chain->length[2], bench_path_validate, rival ? pv_rivals : NULL,
            rival ? 1 : 0);
        add("chain_verify", chain->label, chain, chain->length[1] + chain->length[2], bench_chain_verify, rival ? pv_rivals : NULL,
            rival ? 1 : 0);                             /* M3 step 6d: the same list, its path built first */
    }
}

/* ---- service identity (M3 step 6e): BENCH_PATH_DIR's ECDSA leaf (subjectAltName DNS:example.com,
 * DNS:www.example.com) asked for a host: a name it holds (its second dNSName), a name it does not
 * hold (every dNSName compared), an IPv6 literal (parsed; no iPAddress there). Ours:
 * httpasm_identity_host over the leaf's extensions, read once (an engine reads them for its
 * handshake anyway): each call walks the subjectAltName's GeneralNames. OpenSSL: X509_check_host
 * and X509_check_ip_asc over the leaf decoded once: each call decodes the subjectAltName
 * extension (X509_get_ext_d2i) and walks it. */

/* One identity case: its row's label, the host asked, and the answer both must give. */
typedef struct {
    const char *label;
    const char *host;
    int expected;
} id_case;

static id_case id_cases[] = {
    { "a name the leaf holds (www.example.com, its second dNSName)", "www.example.com", 1 },
    { "a name it does not hold (every dNSName compared)", "other.example.com", 0 },
    { "an IPv6 literal (parsed; no iPAddress to match)", "2001:db8::1", 0 },
};

typedef int (*openssl_check_host_fn)(void *x, const char *chk, size_t chklen, unsigned int flags, char **peername);
typedef int (*openssl_check_ip_asc_fn)(void *x, const char *address, unsigned int flags);
static openssl_check_host_fn openssl_id_check_host;
static openssl_check_ip_asc_fn openssl_id_check_ip;
static void *id_x509;                                   /* OpenSSL's leaf, decoded once */

/* bench_identity_host: see bench.h. Each build's reading of the leaf is made once, in a slot of its
 * own (PV_BUILDS); an answer other than the case's aborts the run (a row timing a wrong answer would
 * be meaningless). */
void bench_identity_host(const bench_build *b, const bench_case *c, long calls)
{
    const id_case *k = (const id_case *)(const void *)c->data;
    static const bench_build *builds[PV_BUILDS];
    static httpasm_certificate certificates[PV_BUILDS];
    static httpasm_x509_extensions extensions[PV_BUILDS];
    int slot = 0;
    while (slot < PV_BUILDS - 1 && builds[slot] != NULL && builds[slot] != b)
        slot++;
    if (builds[slot] != b) {
        if (b->api.httpasm_certificate_read(&certificates[slot], pv_chains[0].der[2], pv_chains[0].length[2]) != 0
            || b->api.httpasm_certificate_extensions(&extensions[slot], &certificates[slot]) != 0) {
            fprintf(stderr, "bench: rivals: the ECDSA leaf does not read in this build\n");
            abort();
        }
        builds[slot] = b;
    }
    const uint8_t *host = (const uint8_t *)k->host;
    size_t length = strlen(k->host);
    if (b->api.httpasm_identity_host(&extensions[slot], host, length) != k->expected) {
        fprintf(stderr, "bench: rivals: identity_host answers otherwise for %s in this build\n", k->host);
        abort();
    }
    int answer = 0;
    for (long i = 0; i < calls; i++)
        answer |= b->api.httpasm_identity_host(&extensions[slot], host, length);
    bench_sink = (size_t)calls + (size_t)answer;
}

/* openssl_identity_host: X509_check_host (a name) or X509_check_ip_asc (an address's text) `calls`
 * times over the leaf decoded once. */
static void openssl_identity_host(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    const id_case *k = (const id_case *)(const void *)c->data;
    int is_ip = strchr(k->host, ':') != NULL;
    size_t length = strlen(k->host);
    int answer = is_ip ? openssl_id_check_ip(id_x509, k->host, 0) : openssl_id_check_host(id_x509, k->host, length, 0, NULL);
    if (answer != k->expected) {
        fprintf(stderr, "bench: rivals: OpenSSL answers %d for %s\n", answer, k->host);
        abort();
    }
    int any = 0;
    if (is_ip)
        for (long i = 0; i < calls; i++)
            any |= openssl_id_check_ip(id_x509, k->host, 0);
    else
        for (long i = 0; i < calls; i++)
            any |= openssl_id_check_host(id_x509, k->host, length, 0, NULL);
    bench_sink = (size_t)calls + (size_t)any;
}

static bench_rival id_rivals[] = { { openssl_name, openssl_identity_host } };

/* id_add: the identity cases over BENCH_PATH_DIR's ECDSA leaf (pv_add read it), OpenSSL beside each
 * when its check functions load and it decodes the leaf. */
static void id_add(void)
{
    if (pv_chains[0].der[2] == NULL)
        return;                                         /* no BENCH_PATH_DIR: no leaf */
    void *crypto = dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD);
    int openssl = 0;
    if (crypto != NULL && openssl_pv_d2i != NULL) {
        openssl_id_check_host = (openssl_check_host_fn)dlsym(crypto, "X509_check_host");
        openssl_id_check_ip = (openssl_check_ip_asc_fn)dlsym(crypto, "X509_check_ip_asc");
        const unsigned char *p = pv_chains[0].der[2];
        id_x509 = openssl_pv_d2i(NULL, &p, (long)pv_chains[0].length[2]);
        openssl = openssl_id_check_host != NULL && openssl_id_check_ip != NULL && id_x509 != NULL;
    }
    for (size_t i = 0; i < sizeof id_cases / sizeof id_cases[0]; i++)
        add("identity_host", id_cases[i].label, &id_cases[i], strlen(id_cases[i].host), bench_identity_host,
            openssl ? id_rivals : NULL, openssl ? 1 : 0);
}

/* ---- x509-limbo (M3 step 6g): the pinned suite's 9,807 cases, each judged as LimboTests judges
 * it - benchmarks/bench/limbo.py packs them into the file BENCH_LIMBO names (bench.sh makes it
 * when HTTPASM_BENCH_LIMBO=1: these cases are opt-in, a pass over the suite taking seconds) - one
 * call a pass over a group of cases, the batch fixed at one call (bench_case.calls: the runner's
 * 16-call floor made a sample 16 passes, minutes), a row per group (every case, BetterTLS's path
 * building suite, the pathological cases built to exhaust a validator, and the rest; BetterTLS's
 * name constraint cases are nearly all of "every case"), every case's trust store made once
 * beforehand, as a client's store is made once, and
 * the received certificates read from their DER on every call, as a handshake reads them. Ours,
 * in the engines' order (6g): the end entity's name first (httpasm_identity_host: a DNS-ID or an
 * IP-ID by the name's form), then httpasm_chain_verify under HTTPASM_PATH_STRICT (and
 * HTTPASM_PATH_DEPTH with the case's max_chain_depth) at the case's time for its purpose, then
 * the end entity's keyUsage against the usages the case asks - as OpenSSL's verify_chain checks
 * the host before any signature. OpenSSL: the received certificates decoded (d2i_X509), an
 * X509_STORE_CTX over the case's X509_STORE with X509_V_FLAG_X509_STRICT |
 * X509_V_FLAG_PARTIAL_CHAIN, the time, the purpose, the
 * host, address or mailbox and the depth, X509_verify_cert, everything freed - as
 * tests/limbo/openssl.py's `openssl verify` runs each case. A case's CRLs (M3 step 7a: limbo.py's
 * format 2) go with it on both sides: ours in a CRL store made once per case, every certificate
 * judged by them (options.revocation, hard: LimboTests' judgment); OpenSSL's in the case's
 * X509_STORE with X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL (openssl.py's -crl_check_all).
 * Before anything is timed, each side's verdict on every case is checked: the tree's build must
 * give LimboTests' verdicts (an abort otherwise: its rows would time something else than the gate
 * validates), another build that does not (an older one, without CRL stores, or one that refuses
 * the options) has no rows; OpenSSL's differences from its recorded verdicts are counted on
 * stderr. */

enum { LB_GROUPS = 4, LB_FAMILIES = 4 };

/* One case as limbo.py packed it: pointers into the file's bytes, which stay loaded. */
typedef struct {
    const char *id;
    size_t id_length;
    uint8_t family, client, has_depth, ours, theirs, kind; /* kind: 0 none, 1 DNS, 2 IP, 3 RFC822 */
    uint32_t depth, our_purpose, their_purpose, usage;  /* usage bit 31: a usage no bit names */
    int64_t time;
    const uint8_t *peer;                                /* NUL-terminated (not counted) */
    size_t peer_length;
    size_t trusted, received, crls;                     /* how many of each */
    const uint8_t **der;                                /* the trusted certificates, the received list, the CRLs */
    size_t *length;
    void *store;                                        /* OpenSSL's X509_STORE of the trusted ones and the CRLs */
} lb_case;

/* One row: the families it covers (bit f: limbo.py's family f) and its label with its count. */
typedef struct {
    const char *name;
    unsigned families;
    char label[96];
    size_t count;
} lb_group;

/* A build's state (bench_state's memory): every case's trust store and CRL store (all zeros for a
 * case without CRLs), made by that build, and a work room for the longest list. */
typedef struct {
    httpasm_trust_store *stores;
    httpasm_crl_store *crl_stores;
    size_t room;
    uint8_t *work;
} lb_state;

/* A build's CRL store functions (M3 step 7a), found by name: a build before them has none, and runs
 * no case of CRLs - its verdicts there would not be LimboTests' (no rows for it). */
typedef size_t (*lb_crl_room_fn)(size_t crls, size_t entries, size_t der_octets);
typedef int (*lb_crl_init_fn)(httpasm_crl_store *store, void *room, size_t capacity);
typedef int (*lb_crl_add_fn)(httpasm_crl_store *store, const uint8_t *der, size_t length);

static lb_case *lb_cases;
static size_t lb_count, lb_most;                        /* the cases; the longest received list */
static lb_group lb_groups[LB_GROUPS] = {
    /* (no row of BetterTLS's name constraint cases alone: 9,491 of the 9,807 and nearly all of
       the time, they would double the run to say what "every case" says) */
    { "every case", 0xF, "", 0 },
    { "BetterTLS's path building cases", 1u << 1, "", 0 },
    { "the pathological cases (resource exhaustion)", 1u << 2, "", 0 },
    { "RFC 5280's, the Web PKI's, CRLs' and the rest", 1u << 3, "", 0 },
};

typedef void (*openssl_ctx_set_flags_fn)(void *ctx, unsigned long flags);
typedef void (*openssl_ctx_set_depth_fn)(void *ctx, int depth);
typedef void *(*openssl_ctx_param_fn)(void *ctx);
typedef int (*openssl_param_set1_host_fn)(void *param, const char *name, size_t length);
typedef int (*openssl_param_set1_ip_asc_fn)(void *param, const char *address);
typedef void (*openssl_sk_pop_free_fn)(void *sk, void (*free_one)(void *));
typedef int (*openssl_lb_add_crl_fn)(void *store, void *crl);
static openssl_d2i_crl_fn openssl_lb_d2i_crl;           /* (7a: the cases' CRLs into their stores) */
static openssl_lb_add_crl_fn openssl_lb_add_crl;
static openssl_free_fn openssl_lb_crl_free;
static openssl_ctx_set_flags_fn openssl_lb_set_flags;
static openssl_ctx_set_depth_fn openssl_lb_set_depth;
static openssl_ctx_param_fn openssl_lb_param;
static openssl_param_set1_host_fn openssl_lb_host, openssl_lb_email;    /* (set1_email has set1_host's shape) */
static openssl_param_set1_ip_asc_fn openssl_lb_ip;
static openssl_sk_pop_free_fn openssl_lb_pop_free;

/* lb_ours: one case through a build, as LimboTests' Run judges it - in the engines' order (6g):
 * the end entity's name first (a client judges it before any search), then the path (with the
 * case's CRLs, crls non-NULL: every certificate judged, hard - 7a), then the end entity's usages.
 * Returns 1 when the chain is taken, else 0. */
static int lb_ours(const bench_build *b, const httpasm_trust_store *store, const httpasm_crl_store *crls, const lb_case *k,
                   uint8_t *work, size_t room)
{
    httpasm_certificate certificate;
    httpasm_x509_extensions extensions;
    int read = b->api.httpasm_certificate_read(&certificate, k->der[k->trusted], k->length[k->trusted]) == 0
        && b->api.httpasm_certificate_extensions(&extensions, &certificate) == 0;
    if (k->kind == 1 || k->kind == 2) {             /* (an RFC822 name: TLS never asks one) */
        if (!read || b->api.httpasm_identity_host(&extensions, k->peer, k->peer_length) != 1)
            return 0;
    }
    httpasm_path_options options;
    memset(&options, 0, sizeof options);
    options.time = k->time;
    options.purpose = k->our_purpose;
    options.flags = HTTPASM_PATH_STRICT | (k->has_depth ? HTTPASM_PATH_DEPTH : 0);
    options.depth = k->depth;
    httpasm_revocation revocation;
    if (crls != NULL) {
        memset(&revocation, 0, sizeof revocation);      /* (flags 0: every certificate, hard) */
        revocation.crls = crls;
        options.revocation = &revocation;
    }
    httpasm_chain_result result;
    if (b->api.httpasm_chain_verify(&result, store, k->der + k->trusted, k->length + k->trusted, k->received, &options, work, room) != 0)
        return 0;
    /* each usage asked: allowed by keyUsage when the end entity has one (LimboTests' rule); the
       end entity read, as it must have for a path to hold it */
    if (!read || (k->usage >> 31) != 0 || (k->usage != 0 && extensions.key_usage != 0 && (extensions.key_usage & k->usage) != k->usage))
        return 0;
    return 1;
}

/* lb_theirs: one case through OpenSSL, as tests/limbo/openssl.py's verify judges it (the case's
 * CRLs in its store, checked for every certificate when it has any). Returns 1 when
 * X509_verify_cert takes the chain. */
static int lb_theirs(const lb_case *k)
{
    const unsigned char *p = k->der[k->trusted];
    void *leaf = openssl_pv_d2i(NULL, &p, (long)k->length[k->trusted]);
    void *untrusted = openssl_pv_sk_new();
    for (size_t i = 1; i < k->received; i++) {
        const unsigned char *q = k->der[k->trusted + i];
        void *x = openssl_pv_d2i(NULL, &q, (long)k->length[k->trusted + i]);
        if (x != NULL)
            openssl_pv_sk_push(untrusted, x);           /* (one that does not decode: passed over) */
    }
    int taken = 0;
    if (leaf != NULL) {
        void *ctx = openssl_pv_ctx_new();
        openssl_pv_ctx_init(ctx, k->store, leaf, untrusted);
        openssl_lb_set_flags(ctx, 0x20 | 0x80000);      /* X509_V_FLAG_X509_STRICT | X509_V_FLAG_PARTIAL_CHAIN */
        if (k->crls != 0)
            openssl_lb_set_flags(ctx, 0x4 | 0x8);       /* X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL (set_flags adds) */
        openssl_pv_set_time(ctx, 0, k->time);
        openssl_pv_set_purpose(ctx, (int)k->their_purpose);
        void *param = openssl_lb_param(ctx);
        if (k->kind == 1)
            openssl_lb_host(param, (const char *)k->peer, k->peer_length);
        else if (k->kind == 2)
            openssl_lb_ip(param, (const char *)k->peer);
        else if (k->kind == 3)
            openssl_lb_email(param, (const char *)k->peer, k->peer_length);
        if (k->has_depth)
            openssl_lb_set_depth(ctx, (int)k->depth);
        taken = openssl_pv_verify(ctx) == 1;
        openssl_pv_ctx_free(ctx);
        openssl_pv_x509_free(leaf);
    }
    openssl_lb_pop_free(untrusted, openssl_pv_x509_free);
    return taken;
}

/* lb_init: bench_state's init for a build - every case's trust store made by it (an anchor it
 * refuses left out, as LimboTests leaves it out), every case's CRL store (each CRL added, the ones
 * the store refuses left out, as LimboTests' store leaves them out), the work room, and every
 * verdict checked against LimboTests'. Returns 0, or 1 when the build cannot run the cases:
 * memory, CRLs without the build's CRL stores (one before M3 step 7a), or verdicts that are not
 * the gate's - an abort for the tree's own build, whose rows must time what the gate holds. */
static int lb_init(const bench_build *b, void *memory, size_t size)
{
    (void)size;
    lb_state *s = (lb_state *)memory;
    s->stores = calloc(lb_count, sizeof *s->stores);
    s->crl_stores = calloc(lb_count, sizeof *s->crl_stores);
    s->room = b->api.httpasm_chain_work(lb_most < HTTPASM_CHAIN_MAX ? lb_most : HTTPASM_CHAIN_MAX);
    s->work = malloc(s->room);
    if (s->stores == NULL || s->crl_stores == NULL || s->work == NULL)
        return 1;
    lb_crl_room_fn crl_room = (lb_crl_room_fn)dlsym(b->handle, "httpasm_crl_store_room");
    lb_crl_init_fn crl_init = (lb_crl_init_fn)dlsym(b->handle, "httpasm_crl_store_init");
    lb_crl_add_fn crl_add = (lb_crl_add_fn)dlsym(b->handle, "httpasm_crl_store_add");
    for (size_t i = 0; i < lb_count; i++) {
        const lb_case *k = &lb_cases[i];
        size_t octets = 0;
        for (size_t t = 0; t < k->trusted; t++)
            octets += k->length[t];
        size_t capacity = b->api.httpasm_trust_store_room(k->trusted ? k->trusted : 1, octets ? octets : 1);
        void *room = malloc(capacity);              /* (kept for the run: the store lives in it) */
        if (room == NULL || b->api.httpasm_trust_store_init(&s->stores[i], room, capacity) != 0)
            return 1;
        for (size_t t = 0; t < k->trusted; t++)
            (void)b->api.httpasm_trust_store_add(&s->stores[i], k->der[t], k->length[t]);
        if (k->crls == 0)
            continue;
        if (crl_room == NULL || crl_init == NULL || crl_add == NULL)
            return 1;                                   /* a build before CRL stores: no rows */
        /* the room for the case's CRLs: entries bounded by their octets (an entry is 20 at least) */
        const uint8_t *const *crl_der = k->der + k->trusted + k->received;
        const size_t *crl_length = k->length + k->trusted + k->received;
        size_t crl_octets = 0;
        for (size_t c = 0; c < k->crls; c++)
            crl_octets += crl_length[c];
        size_t crl_capacity = crl_room(k->crls, crl_octets / 20, crl_octets);
        void *crl_memory = malloc(crl_capacity);    /* (kept for the run, as the trust store's) */
        if (crl_memory == NULL || crl_init(&s->crl_stores[i], crl_memory, crl_capacity) != 0)
            return 1;
        for (size_t c = 0; c < k->crls; c++)
            (void)crl_add(&s->crl_stores[i], crl_der[c], crl_length[c]);
    }
    size_t differ = 0;
    for (size_t i = 0; i < lb_count; i++) {
        const httpasm_crl_store *crls = lb_cases[i].crls != 0 ? &s->crl_stores[i] : NULL;
        if (lb_ours(b, &s->stores[i], crls, &lb_cases[i], s->work, s->room) != lb_cases[i].ours) {
            if (differ++ < 5)
                fprintf(stderr, "bench: rivals: x509-limbo: build %s answers %s otherwise than LimboTests\n", b->name, lb_cases[i].id);
        }
    }
    if (differ != 0) {
        fprintf(stderr, "bench: rivals: x509-limbo: build %s gives %zu verdicts that are not LimboTests'\n", b->name, differ);
        if (b == bench_first_build())
            abort();                                    /* the tree's rows would time something else */
        return 1;                                       /* an older build: no rows */
    }
    return 0;
}

/* bench_x509_limbo: see bench.h. The state (every store, the room) is made per build by the probe
 * call make_contenders makes before any timing. */
void bench_x509_limbo(const bench_build *b, const bench_case *c, long calls)
{
    const lb_group *g = (const lb_group *)(const void *)c->data;
    lb_state *s = (lb_state *)bench_state(b, &lb_cases, sizeof(lb_state), lb_init);
    if (s == NULL)
        return;                                         /* this build cannot run the cases */
    size_t taken = 0;
    for (long call = 0; call < calls; call++)
        for (size_t i = 0; i < lb_count; i++)
            if ((g->families >> lb_cases[i].family) & 1u)
                taken += (size_t)lb_ours(b, &s->stores[i], lb_cases[i].crls != 0 ? &s->crl_stores[i] : NULL, &lb_cases[i], s->work,
                                         s->room);
    bench_sink = taken;
}

/* openssl_x509_limbo: the group's cases through X509_verify_cert, `calls` passes. */
static void openssl_x509_limbo(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    const lb_group *g = (const lb_group *)(const void *)c->data;
    size_t taken = 0;
    for (long call = 0; call < calls; call++)
        for (size_t i = 0; i < lb_count; i++)
            if ((g->families >> lb_cases[i].family) & 1u)
                taken += (size_t)lb_theirs(&lb_cases[i]);
    bench_sink = taken;
}

static bench_rival lb_rivals[] = { { openssl_name, openssl_x509_limbo } };

/* lb_load: limbo.py's file into lb_cases (the file's bytes kept: the cases point into them).
 * Returns 0, or -1 when it does not read as that format (said on stderr). */
static int lb_load(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        fprintf(stderr, "bench: rivals: x509-limbo: %s does not open\n", path);
        return -1;
    }
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint8_t *bytes = size > 12 ? malloc((size_t)size) : NULL;
    int ok = bytes != NULL && fread(bytes, 1, (size_t)size, f) == (size_t)size;
    fclose(f);
    if (!ok || memcmp(bytes, "HALB", 4) != 0) {
        fprintf(stderr, "bench: rivals: x509-limbo: %s is not limbo.py's file\n", path);
        return -1;
    }
    const uint8_t *at = bytes + 4, *end = bytes + size;
    /* the readers: each checks the octets are there (a short file is refused, never read past) */
#define LB_NEED(n) do { if ((size_t)(end - at) < (size_t)(n)) goto short_file; } while (0)
#define LB_U16(v) do { LB_NEED(2); uint16_t t_; memcpy(&t_, at, 2); (v) = t_; at += 2; } while (0)
#define LB_U32(v) do { LB_NEED(4); uint32_t t_; memcpy(&t_, at, 4); (v) = t_; at += 4; } while (0)
    uint32_t version, count;
    LB_U32(version);
    LB_U32(count);
    if (version != 2 || count == 0)
        goto short_file;                                /* (version 1 had no CRLs: bench.sh packs again) */
    lb_cases = calloc(count, sizeof *lb_cases);
    if (lb_cases == NULL)
        goto short_file;
    for (uint32_t i = 0; i < count; i++) {
        lb_case *k = &lb_cases[i];
        size_t n;
        LB_U16(n);
        LB_NEED(n);
        k->id = (const char *)at;
        k->id_length = n;
        at += n;
        LB_NEED(8);
        k->family = at[0], k->client = at[1], k->has_depth = at[2], k->ours = at[3], k->theirs = at[4], k->kind = at[5];
        at += 8;
        LB_U32(k->depth);
        LB_U32(k->our_purpose);
        LB_U32(k->their_purpose);
        LB_U32(k->usage);
        LB_NEED(8);
        memcpy(&k->time, at, 8);
        at += 8;
        LB_U16(n);
        LB_NEED(n + 1);
        k->peer = at;
        k->peer_length = n;
        at += n + 1;
        if (k->family >= LB_FAMILIES)
            goto short_file;
        /* the three lists - trusted, received, CRLs - each a u16 count of (u32 length, DER): a first
           walk checks them and counts, a second fills der[] and length[] in that order */
        size_t counts[3];
        const uint8_t *starts[3];
        for (int list = 0; list < 3; list++) {
            LB_U16(counts[list]);
            starts[list] = at;
            for (size_t e = 0; e < counts[list]; e++) {
                uint32_t length;
                LB_U32(length);
                LB_NEED(length);
                at += length;
            }
        }
        if (counts[1] == 0)
            goto short_file;                            /* no end entity */
        k->trusted = counts[0], k->received = counts[1], k->crls = counts[2];
        size_t all = counts[0] + counts[1] + counts[2];
        k->der = malloc(all * sizeof *k->der);
        k->length = malloc(all * sizeof *k->length);
        if (k->der == NULL || k->length == NULL)
            goto short_file;
        size_t slot = 0;
        for (int list = 0; list < 3; list++) {
            const uint8_t *walk = starts[list];
            for (size_t e = 0; e < counts[list]; e++, slot++) {
                uint32_t length;
                memcpy(&length, walk, 4);
                k->der[slot] = walk + 4, k->length[slot] = length;
                walk += 4 + length;
            }
        }
        if (k->received > lb_most)
            lb_most = k->received;
    }
#undef LB_U32
#undef LB_U16
#undef LB_NEED
    lb_count = count;
    return 0;
short_file:
    fprintf(stderr, "bench: rivals: x509-limbo: %s ends early or holds a value out of its range\n", path);
    return -1;
}

/* lb_add: the x509-limbo cases, when BENCH_LIMBO names limbo.py's file - OpenSSL beside each row when
 * its verify functions load (its stores made here, once, and its verdicts compared with the ones
 * its file recorded). */
static void lb_add(void)
{
    const char *path = getenv("BENCH_LIMBO");
    if (path == NULL || lb_load(path) != 0)
        return;
    void *crypto = openssl_load_sha1() == 0 ? dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD) : NULL;
    int openssl = 0;
    if (crypto != NULL) {
        openssl_pv_d2i = (openssl_d2i_x509_fn)dlsym(crypto, "d2i_X509");
        openssl_pv_sk_new = (openssl_sk_new_null_fn)dlsym(crypto, "OPENSSL_sk_new_null");
        openssl_pv_sk_push = (openssl_sk_push_fn)dlsym(crypto, "OPENSSL_sk_push");
        openssl_pv_ctx_new = (openssl_store_new_fn)dlsym(crypto, "X509_STORE_CTX_new");
        openssl_pv_ctx_init = (openssl_store_ctx_init_fn)dlsym(crypto, "X509_STORE_CTX_init");
        openssl_pv_set_purpose = (openssl_ctx_set_purpose_fn)dlsym(crypto, "X509_STORE_CTX_set_purpose");
        openssl_pv_set_time = (openssl_ctx_set_time_fn)dlsym(crypto, "X509_STORE_CTX_set_time");
        openssl_pv_verify = (openssl_verify_cert_fn)dlsym(crypto, "X509_verify_cert");
        openssl_pv_ctx_free = (openssl_free_fn)dlsym(crypto, "X509_STORE_CTX_free");
        openssl_pv_x509_free = (openssl_free_fn)dlsym(crypto, "X509_free");
        openssl_pv_store_new = (openssl_store_new_fn)dlsym(crypto, "X509_STORE_new");
        openssl_pv_add_cert = (openssl_store_add_cert_fn)dlsym(crypto, "X509_STORE_add_cert");
        openssl_lb_set_flags = (openssl_ctx_set_flags_fn)dlsym(crypto, "X509_STORE_CTX_set_flags");
        openssl_lb_set_depth = (openssl_ctx_set_depth_fn)dlsym(crypto, "X509_STORE_CTX_set_depth");
        openssl_lb_param = (openssl_ctx_param_fn)dlsym(crypto, "X509_STORE_CTX_get0_param");
        openssl_lb_host = (openssl_param_set1_host_fn)dlsym(crypto, "X509_VERIFY_PARAM_set1_host");
        openssl_lb_email = (openssl_param_set1_host_fn)dlsym(crypto, "X509_VERIFY_PARAM_set1_email");
        openssl_lb_ip = (openssl_param_set1_ip_asc_fn)dlsym(crypto, "X509_VERIFY_PARAM_set1_ip_asc");
        openssl_lb_pop_free = (openssl_sk_pop_free_fn)dlsym(crypto, "OPENSSL_sk_pop_free");
        openssl_lb_d2i_crl = (openssl_d2i_crl_fn)dlsym(crypto, "d2i_X509_CRL");
        openssl_lb_add_crl = (openssl_lb_add_crl_fn)dlsym(crypto, "X509_STORE_add_crl");
        openssl_lb_crl_free = (openssl_free_fn)dlsym(crypto, "X509_CRL_free");
        openssl = openssl_pv_d2i != NULL && openssl_pv_sk_new != NULL && openssl_pv_sk_push != NULL && openssl_pv_ctx_new != NULL
            && openssl_pv_ctx_init != NULL && openssl_pv_set_purpose != NULL && openssl_pv_set_time != NULL && openssl_pv_verify != NULL
            && openssl_pv_ctx_free != NULL && openssl_pv_x509_free != NULL && openssl_pv_store_new != NULL && openssl_pv_add_cert != NULL
            && openssl_lb_set_flags != NULL && openssl_lb_set_depth != NULL && openssl_lb_param != NULL && openssl_lb_host != NULL
            && openssl_lb_email != NULL && openssl_lb_ip != NULL && openssl_lb_pop_free != NULL && openssl_lb_d2i_crl != NULL
            && openssl_lb_add_crl != NULL && openssl_lb_crl_free != NULL;
    }
    if (openssl) {
        size_t differ = 0;
        for (size_t i = 0; i < lb_count && openssl; i++) {
            lb_case *k = &lb_cases[i];
            k->store = openssl_pv_store_new();
            openssl = k->store != NULL;
            for (size_t t = 0; openssl && t < k->trusted; t++) {
                const unsigned char *p = k->der[t];
                void *x = openssl_pv_d2i(NULL, &p, (long)k->length[t]);
                if (x != NULL) {
                    openssl_pv_add_cert(k->store, x);   /* (the store holds its own reference) */
                    openssl_pv_x509_free(x);
                }
            }
            for (size_t c = 0; openssl && c < k->crls; c++) {
                const unsigned char *p = k->der[k->trusted + k->received + c];
                void *crl = openssl_lb_d2i_crl(NULL, &p, (long)k->length[k->trusted + k->received + c]);
                if (crl != NULL) {
                    openssl_lb_add_crl(k->store, crl);  /* (-CRLfile's: a CRL that does not decode left out) */
                    openssl_lb_crl_free(crl);
                }
            }
            if (openssl && lb_theirs(k) != k->theirs)
                differ++;
        }
        if (openssl)
            fprintf(stderr, "bench: rivals: x509-limbo: OpenSSL gives %zu of %zu verdicts otherwise than its file recorded\n", differ,
                    lb_count);
    }
    for (int g = 0; g < LB_GROUPS; g++) {
        lb_group *group = &lb_groups[g];
        for (size_t i = 0; i < lb_count; i++)
            group->count += (group->families >> lb_cases[i].family) & 1u;
        snprintf(group->label, sizeof group->label, "%s (%zu)", group->name, group->count);
        bench_case c;                                   /* by hand: no octets per call to report */
        memset(&c, 0, sizeof c);
        c.suite = "rivals";
        c.name = "x509_limbo";
        c.input = group->label;
        c.data = (const uint8_t *)group;
        c.length = group->count;
        c.octets = 0;
        c.ours = bench_x509_limbo;
        c.tiers = BENCH_TIERS_BEST_V1;
        c.rivals = openssl ? lb_rivals : NULL;
        c.rival_count = openssl ? 1 : 0;
        c.calls = 1;                                    /* a call is a pass: seconds already */
        bench_add(&c);
    }
}

/* ---- revocation (M3 step 7a): BENCH_REVOCATION_DIR's fixtures (tests/HttpAsm.Tests/data/revocation,
 * RevocationTests.WritesTheBenchmarksCrls: a P-256 root, CA and leaf as a web PKI's, the root's CRL
 * for the CA - a few entries - and the CA's CRL for the leaf: 10,000 entries of 16-octet serials in
 * revocation order, the leaf's not among them; each CRL as a CA's tooling writes it, with its
 * authority key identifier and number). The cases:
 *   - crl_store_add: the CA's CRL added to an empty store - read whole, its extensions read, its
 *     10,000 entries indexed and sorted, its issuer's canonical form hashed. OpenSSL: d2i_X509_CRL
 *     (every entry decoded) and one X509_CRL_get0_by_serial (which sorts the entries the first
 *     time: OpenSSL's own index), then X509_CRL_free - what loading a CRL for lookups costs each;
 *   - crl_find, a hit and a miss: one serial sought in it. Ours: httpasm_crl_record_find (a binary
 *     search; the names compared). OpenSSL: X509_CRL_get0_by_serial on the CRL decoded and sorted
 *     once;
 *   - path_validate and chain_verify with revocation: the [leaf, CA] path validated with both CRLs
 *     consulted for every certificate (hard). Ours: httpasm_path_validate / httpasm_chain_verify with
 *     options.revocation over a store holding both. OpenSSL: X509_verify_cert with both CRLs in the
 *     X509_STORE and X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL, the leaf and the CA decoded
 *     each call (as openssl_path_validate does) - the CRLs' signatures verified each call by both.
 * The CRL functions are found by name in each build (not in BENCH_API: an A/B's older build without
 * them has no rows for these cases, and keeps its rows elsewhere). */

enum { RV_FILES = 5 };

/* The fixtures: root, ca, leaf (DER), root.crl, ca.crl (DER); the leaf's and a listed serial. */
typedef struct {
    uint8_t *der[RV_FILES];
    size_t length[RV_FILES];
    const uint8_t *leaf_serial, *listed_serial;          /* INTEGER contents, inside der[2] and der[4] */
    size_t leaf_serial_length, listed_serial_length;
    const uint8_t *leaf_issuer;                          /* the leaf's issuer Name (whole DER), inside der[2] */
    size_t leaf_issuer_length;
    void *x509_root, *store, *crl_ca;                    /* OpenSSL's root, its store with both CRLs, the CA's CRL (sorted) */
    void *leaf_serial_asn1, *listed_serial_asn1;         /* the two serials as ASN1_INTEGERs */
} rv_fixture;
static rv_fixture rv;

/* One build's revocation functions (found by name) and its prepared stores. */
typedef size_t (*rv_room_fn)(size_t crls, size_t entries, size_t der_octets);
typedef int (*rv_init_fn)(httpasm_crl_store *store, void *room, size_t capacity);
typedef int (*rv_add_fn)(httpasm_crl_store *store, const uint8_t *der, size_t length);
typedef const httpasm_crl_record *(*rv_record_fn)(const httpasm_crl_store *store, size_t i);
typedef int (*rv_find_fn)(const httpasm_crl_record *record, httpasm_crl_entry *entry, const uint8_t *serial, size_t serial_length,
                          const uint8_t *issuer, size_t issuer_length);
typedef struct {
    rv_room_fn room;
    rv_init_fn init;
    rv_add_fn add;
    rv_record_fn record;
    rv_find_fn find;
    httpasm_trust_store trust;                           /* the root */
    httpasm_crl_store crls;                              /* both CRLs */
    httpasm_revocation revocation;                       /* over them: every certificate, hard */
    uint8_t *add_room;                                   /* crl_store_add's room for the CA's CRL alone */
    size_t add_capacity;
    uint8_t *path_work, *chain_work;
} rv_state;

/* (d2i_X509_CRL's and X509_CRL_get0_by_serial's types are the CRL parsing cases' own, above:
 * openssl_d2i_crl_fn, openssl_crl_by_serial_fn; these rows find their own pointers, as a run may
 * select them alone) */
typedef int (*openssl_store_add_crl_fn)(void *store, void *crl);
typedef int (*openssl_store_set_flags_fn)(void *store, unsigned long flags);
typedef void *(*openssl_d2i_integer_fn)(void **a, const unsigned char **pp, long length);
static openssl_d2i_crl_fn openssl_rv_d2i_crl;
static openssl_crl_by_serial_fn openssl_rv_by_serial;
static openssl_free_fn openssl_rv_crl_free;
static openssl_store_add_crl_fn openssl_rv_add_crl;
static openssl_store_set_flags_fn openssl_rv_set_flags;
static openssl_d2i_integer_fn openssl_rv_d2i_integer;

/* rv_init: bench_state's init for a build - its revocation functions found by name (an older build
 * without them refuses: no rows), the root in a trust store, both CRLs in a CRL store, the rooms;
 * the path must validate with the CRLs (the tree's build aborts the run otherwise). */
static int rv_init(const bench_build *b, void *memory, size_t size)
{
    (void)size;
    rv_state *s = (rv_state *)memory;
    s->room = (rv_room_fn)dlsym(b->handle, "httpasm_crl_store_room");
    s->init = (rv_init_fn)dlsym(b->handle, "httpasm_crl_store_init");
    s->add = (rv_add_fn)dlsym(b->handle, "httpasm_crl_store_add");
    s->record = (rv_record_fn)dlsym(b->handle, "httpasm_crl_store_record");
    s->find = (rv_find_fn)dlsym(b->handle, "httpasm_crl_record_find");
    if (s->room == NULL || s->init == NULL || s->add == NULL || s->record == NULL || s->find == NULL)
        return 1;                                       /* a build before step 7a */
    size_t trust_size = b->api.httpasm_trust_store_room(1, rv.length[0]);
    void *trust_room = malloc(trust_size);              /* (kept for the run: the stores live in their rooms) */
    httpasm_crl crl;
    memset(&crl, 0, sizeof crl);
    size_t entries = 0;
    for (int k = 3; k < 5; k++) {
        httpasm_crl one;
        if (dlsym(b->handle, "httpasm_crl_read") != NULL
            && ((int (*)(httpasm_crl *, const uint8_t *, size_t))dlsym(b->handle, "httpasm_crl_read"))(&one, rv.der[k], rv.length[k]) == 0)
            entries += one.entries;
    }
    size_t crl_size = s->room(2, entries, rv.length[3] + rv.length[4]);
    void *crl_room = malloc(crl_size);
    s->add_capacity = s->room(1, entries, rv.length[4]);
    s->add_room = malloc(s->add_capacity);
    s->path_work = malloc(b->api.httpasm_path_work(2));
    s->chain_work = malloc(b->api.httpasm_chain_work(2));
    if (trust_room == NULL || crl_room == NULL || s->add_room == NULL || s->path_work == NULL || s->chain_work == NULL
        || b->api.httpasm_trust_store_init(&s->trust, trust_room, trust_size) != 0
        || b->api.httpasm_trust_store_add(&s->trust, rv.der[0], rv.length[0]) != 1 || s->init(&s->crls, crl_room, crl_size) != 0
        || s->add(&s->crls, rv.der[3], rv.length[3]) != 1 || s->add(&s->crls, rv.der[4], rv.length[4]) != 1)
        return 1;
    memset(&s->revocation, 0, sizeof s->revocation);
    s->revocation.crls = &s->crls;
    httpasm_path_options options;
    memset(&options, 0, sizeof options);
    options.time = pv_time;
    options.purpose = 1u << 1;
    options.revocation = &s->revocation;
    const uint8_t *path[2] = { rv.der[2], rv.der[1] };
    size_t lengths[2] = { rv.length[2], rv.length[1] };
    httpasm_path_result result;
    if (b->api.httpasm_path_validate(&result, b->api.httpasm_trust_store_anchor(&s->trust, 0), path, lengths, 2, &options, s->path_work,
                                     b->api.httpasm_path_work(2)) != 0) {
        fprintf(stderr, "bench: rivals: revocation: build %s refuses the fixtures' path (error %d)\n", b->name, result.error);
        if (b == bench_first_build())
            abort();                                    /* the tree's rows would time a refusal */
        return 1;
    }
    return 0;
}

/* bench_crl_store_add: see bench.h. */
void bench_crl_store_add(const bench_build *b, const bench_case *c, long calls)
{
    (void)c;
    rv_state *s = (rv_state *)bench_state(b, &rv, sizeof(rv_state), rv_init);
    if (s == NULL)
        return;
    int added = 1;
    for (long i = 0; i < calls; i++) {
        httpasm_crl_store store;
        s->init(&store, s->add_room, s->add_capacity);
        added &= s->add(&store, rv.der[4], rv.length[4]) == 1;
    }
    if (!added) {
        fprintf(stderr, "bench: rivals: revocation: build %s refuses the CA's CRL\n", b->name);
        abort();
    }
    bench_sink = (size_t)calls;
}

/* openssl_crl_store_add: d2i_X509_CRL of the CA's CRL, one lookup (OpenSSL sorts the entries at the
 * first), X509_CRL_free, `calls` times. */
static void openssl_crl_store_add(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    (void)c;
    int read = 1;
    for (long i = 0; i < calls; i++) {
        const unsigned char *p = rv.der[4];
        void *crl = openssl_rv_d2i_crl(NULL, &p, (long)rv.length[4]);
        void *revoked = NULL;
        read &= crl != NULL && openssl_rv_by_serial(crl, &revoked, rv.leaf_serial_asn1) == 0;
        openssl_rv_crl_free(crl);
    }
    if (!read) {
        fprintf(stderr, "bench: rivals: revocation: OpenSSL does not read the CA's CRL\n");
        abort();
    }
    bench_sink = (size_t)calls;
}

/* bench_crl_find: see bench.h. The case's data: 1 the listed serial (a hit), 0 the leaf's (a miss). */
void bench_crl_find(const bench_build *b, const bench_case *c, long calls)
{
    rv_state *s = (rv_state *)bench_state(b, &rv, sizeof(rv_state), rv_init);
    if (s == NULL)
        return;
    int hit = *(const int *)c->data;
    const httpasm_crl_record *record = s->record(&s->crls, 1);     /* the CA's CRL, added second */
    const uint8_t *serial = hit ? rv.listed_serial : rv.leaf_serial;
    size_t serial_length = hit ? rv.listed_serial_length : rv.leaf_serial_length;
    int found = 0;
    for (long i = 0; i < calls; i++) {
        httpasm_crl_entry entry;
        found += s->find(record, &entry, serial, serial_length, rv.leaf_issuer, rv.leaf_issuer_length);
    }
    if (found != (hit ? calls : 0)) {
        fprintf(stderr, "bench: rivals: revocation: build %s finds %d of %ld\n", b->name, found, calls);
        abort();
    }
    bench_sink = (size_t)calls;
}

/* openssl_crl_find: X509_CRL_get0_by_serial on the CA's CRL (decoded and sorted once), `calls` times. */
static void openssl_crl_find(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    int hit = *(const int *)c->data;
    void *serial = hit ? rv.listed_serial_asn1 : rv.leaf_serial_asn1;
    int found = 0;
    for (long i = 0; i < calls; i++) {
        void *revoked = NULL;
        found += openssl_rv_by_serial(rv.crl_ca, &revoked, serial) == 1;
    }
    if (found != (hit ? calls : 0)) {
        fprintf(stderr, "bench: rivals: revocation: OpenSSL finds %d of %ld\n", found, calls);
        abort();
    }
    bench_sink = (size_t)calls;
}

/* bench_path_revocation: see bench.h. */
void bench_path_revocation(const bench_build *b, const bench_case *c, long calls)
{
    (void)c;
    rv_state *s = (rv_state *)bench_state(b, &rv, sizeof(rv_state), rv_init);
    if (s == NULL)
        return;
    httpasm_path_options options;
    memset(&options, 0, sizeof options);
    options.time = pv_time;
    options.purpose = 1u << 1;
    options.revocation = &s->revocation;
    const uint8_t *path[2] = { rv.der[2], rv.der[1] };
    size_t lengths[2] = { rv.length[2], rv.length[1] };
    const httpasm_trust_anchor *anchor = b->api.httpasm_trust_store_anchor(&s->trust, 0);
    size_t room = b->api.httpasm_path_work(2);
    int status = 0;
    for (long i = 0; i < calls; i++) {
        httpasm_path_result result;
        status |= b->api.httpasm_path_validate(&result, anchor, path, lengths, 2, &options, s->path_work, room);
    }
    if (status != 0)
        abort();
    bench_sink = (size_t)calls;
}

/* bench_chain_revocation: see bench.h. */
void bench_chain_revocation(const bench_build *b, const bench_case *c, long calls)
{
    (void)c;
    rv_state *s = (rv_state *)bench_state(b, &rv, sizeof(rv_state), rv_init);
    if (s == NULL)
        return;
    httpasm_path_options options;
    memset(&options, 0, sizeof options);
    options.time = pv_time;
    options.purpose = 1u << 1;
    options.revocation = &s->revocation;
    const uint8_t *list[2] = { rv.der[2], rv.der[1] };
    size_t lengths[2] = { rv.length[2], rv.length[1] };
    size_t room = b->api.httpasm_chain_work(2);
    int status = 0;
    for (long i = 0; i < calls; i++) {
        httpasm_chain_result result;
        status |= b->api.httpasm_chain_verify(&result, &s->trust, list, lengths, 2, &options, s->chain_work, room);
    }
    if (status != 0)
        abort();
    bench_sink = (size_t)calls;
}

/* openssl_path_revocation: X509_verify_cert over [leaf, CA] with both CRLs consulted for every
 * certificate (the store's flags), the leaf and the CA decoded each call, `calls` times. */
static void openssl_path_revocation(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    (void)c;
    int verified = 1;
    for (long i = 0; i < calls; i++) {
        const unsigned char *p = rv.der[2], *q = rv.der[1];
        void *leaf = openssl_pv_d2i(NULL, &p, (long)rv.length[2]);
        void *ca = openssl_pv_d2i(NULL, &q, (long)rv.length[1]);
        void *untrusted = openssl_pv_sk_new();
        openssl_pv_sk_push(untrusted, ca);
        void *ctx = openssl_pv_ctx_new();
        openssl_pv_ctx_init(ctx, rv.store, leaf, untrusted);
        openssl_pv_set_purpose(ctx, 2);                 /* X509_PURPOSE_SSL_SERVER */
        openssl_pv_set_time(ctx, 0, pv_time);
        verified &= openssl_pv_verify(ctx) == 1;
        openssl_pv_ctx_free(ctx);
        openssl_pv_sk_free(untrusted);
        openssl_pv_x509_free(ca);
        openssl_pv_x509_free(leaf);
    }
    if (!verified) {
        fprintf(stderr, "bench: rivals: revocation: OpenSSL does not verify the chain with its CRLs\n");
        abort();
    }
    bench_sink = (size_t)calls;
}

static bench_rival rv_add_rivals[] = { { openssl_name, openssl_crl_store_add } };
static bench_rival rv_find_rivals[] = { { openssl_name, openssl_crl_find } };
static bench_rival rv_path_rivals[] = { { openssl_name, openssl_path_revocation } };

/* rv_element: the DER element at p (before end) - *contents and *length its contents - for a light
 * walk of the fixtures' fields (DER: definite lengths, short or up to three octets long). Returns
 * where the next element starts, or NULL when no element fits there. */
static const uint8_t *rv_element(const uint8_t *p, const uint8_t *end, const uint8_t **contents, size_t *length)
{
    if (p + 2 > end)
        return NULL;
    size_t l = p[1], h = 2;
    if (l & 0x80) {
        size_t n = l & 0x7F;
        if (n == 0 || n > 3 || p + 2 + n > end)
            return NULL;
        l = 0;
        for (size_t i = 0; i < n; i++)
            l = (l << 8) | p[2 + i];
        h += n;
    }
    if (p + h + l > end)
        return NULL;
    *contents = p + h;
    *length = l;
    return p + h + l;                                   /* the next element */
}

/* rv_add: the revocation cases (BENCH_REVOCATION_DIR's files), OpenSSL beside each when its CRL and
 * store functions load and it verifies the chain with the CRLs. */
static void rv_add(void)
{
    const char *dir = getenv("BENCH_REVOCATION_DIR");
    if (dir == NULL)
        return;
    static const char *const parts[RV_FILES] = { "root.der", "ca.der", "leaf.der", "root.crl", "ca.crl" };
    for (int k = 0; k < RV_FILES; k++) {
        char path[1024];
        snprintf(path, sizeof path, "%s/%s", dir, parts[k]);
        FILE *f = fopen(path, "rb");
        if (f == NULL) {
            fprintf(stderr, "bench: rivals: %s: the revocation fixtures are not all there\n", path);
            return;
        }
        fseek(f, 0, SEEK_END);
        long n = ftell(f);
        fseek(f, 0, SEEK_SET);
        rv.der[k] = malloc((size_t)n);
        rv.length[k] = rv.der[k] != NULL ? fread(rv.der[k], 1, (size_t)n, f) : 0;
        fclose(f);
        if (rv.length[k] != (size_t)n)
            return;
    }
    /* the leaf's serial and issuer: Certificate { TBSCertificate { [0] version, serial, sig, issuer ... } } */
    const uint8_t *cert, *tbs, *field, *end;
    size_t cert_length, tbs_length, field_length;
    if (rv_element(rv.der[2], rv.der[2] + rv.length[2], &cert, &cert_length) == NULL
        || rv_element(cert, cert + cert_length, &tbs, &tbs_length) == NULL)
        return;
    end = tbs + tbs_length;
    const uint8_t *next = rv_element(tbs, end, &field, &field_length);            /* [0] version */
    const uint8_t *serial_element = next;
    next = rv_element(next, end, &rv.leaf_serial, &rv.leaf_serial_length);      /* serialNumber */
    next = next != NULL ? rv_element(next, end, &field, &field_length) : NULL;  /* signature */
    const uint8_t *issuer = next;
    next = next != NULL ? rv_element(next, end, &field, &field_length) : NULL;  /* issuer */
    if (next == NULL)
        return;
    rv.leaf_issuer = issuer;
    rv.leaf_issuer_length = (size_t)(next - issuer);
    /* a listed serial: the CA's CRL's first entry - CertificateList { TBSCertList { version, sig,
       issuer, thisUpdate, nextUpdate, revokedCertificates { { serial, ... } ... } ... } } */
    const uint8_t *list, *tbl, *revoked, *entry;
    size_t list_length, tbl_length, revoked_length, entry_length;
    if (rv_element(rv.der[4], rv.der[4] + rv.length[4], &list, &list_length) == NULL
        || rv_element(list, list + list_length, &tbl, &tbl_length) == NULL)
        return;
    end = tbl + tbl_length;
    next = tbl;
    for (int i = 0; i < 5 && next != NULL; i++)                                 /* version .. nextUpdate */
        next = rv_element(next, end, &field, &field_length);
    if (next == NULL || rv_element(next, end, &revoked, &revoked_length) == NULL
        || rv_element(revoked, revoked + revoked_length, &entry, &entry_length) == NULL
        || rv_element(entry, entry + entry_length, &rv.listed_serial, &rv.listed_serial_length) == NULL)
        return;
    void *crypto = openssl_load_sha1() == 0 ? dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD) : NULL;
    int openssl = crypto != NULL && openssl_pv_d2i != NULL && openssl_pv_store_new != NULL;     /* (pv_add loaded these) */
    if (openssl) {
        openssl_rv_d2i_crl = (openssl_d2i_crl_fn)dlsym(crypto, "d2i_X509_CRL");
        openssl_rv_by_serial = (openssl_crl_by_serial_fn)dlsym(crypto, "X509_CRL_get0_by_serial");
        openssl_rv_crl_free = (openssl_free_fn)dlsym(crypto, "X509_CRL_free");
        openssl_rv_add_crl = (openssl_store_add_crl_fn)dlsym(crypto, "X509_STORE_add_crl");
        openssl_rv_set_flags = (openssl_store_set_flags_fn)dlsym(crypto, "X509_STORE_set_flags");
        openssl_rv_d2i_integer = (openssl_d2i_integer_fn)dlsym(crypto, "d2i_ASN1_INTEGER");
        openssl = openssl_rv_d2i_crl != NULL && openssl_rv_by_serial != NULL && openssl_rv_crl_free != NULL && openssl_rv_add_crl != NULL
            && openssl_rv_set_flags != NULL && openssl_rv_d2i_integer != NULL;
    }
    if (openssl) {
        const unsigned char *p = rv.der[0];
        rv.x509_root = openssl_pv_d2i(NULL, &p, (long)rv.length[0]);
        rv.store = openssl_pv_store_new();
        const unsigned char *r = rv.der[3], *a = rv.der[4], *a2 = rv.der[4];
        void *root_crl = openssl_rv_d2i_crl(NULL, &r, (long)rv.length[3]);
        void *ca_crl = openssl_rv_d2i_crl(NULL, &a, (long)rv.length[4]);
        rv.crl_ca = openssl_rv_d2i_crl(NULL, &a2, (long)rv.length[4]);
        const unsigned char *s1 = serial_element, *s2 = rv.listed_serial - 2;  /* the INTEGERs whole (short lengths) */
        rv.leaf_serial_asn1 = openssl_rv_d2i_integer(NULL, &s1, (long)(rv.leaf_serial_length + 2));
        rv.listed_serial_asn1 = openssl_rv_d2i_integer(NULL, &s2, (long)(rv.listed_serial_length + 2));
        openssl = rv.x509_root != NULL && rv.store != NULL && root_crl != NULL && ca_crl != NULL && rv.crl_ca != NULL
            && rv.leaf_serial_asn1 != NULL && rv.listed_serial_asn1 != NULL && openssl_pv_add_cert(rv.store, rv.x509_root) == 1
            && openssl_rv_add_crl(rv.store, root_crl) == 1 && openssl_rv_add_crl(rv.store, ca_crl) == 1
            && openssl_rv_set_flags(rv.store, 0x4 | 0x8) == 1;  /* X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL */
        void *revoked = NULL;
        openssl = openssl && openssl_rv_by_serial(rv.crl_ca, &revoked, rv.leaf_serial_asn1) == 0;   /* (sorted now) */
    }
    static const int miss = 0, hit = 1;
    size_t ca_crl_octets = rv.length[4];
    add("crl_store_add", "a CA's CRL of 10,000 entries (read, indexed and sorted)", &rv, ca_crl_octets, bench_crl_store_add,
        openssl ? rv_add_rivals : NULL, openssl ? 1 : 0);
    add("crl_find", "a serial it lists (of 10,000)", &hit, 0, bench_crl_find, openssl ? rv_find_rivals : NULL, openssl ? 1 : 0);
    add("crl_find", "a serial it does not list (of 10,000)", &miss, 0, bench_crl_find, openssl ? rv_find_rivals : NULL, openssl ? 1 : 0);
    add("path_validate", "the ECDSA chain, both CRLs consulted (every certificate, hard)", &rv, rv.length[1] + rv.length[2],
        bench_path_revocation, openssl ? rv_path_rivals : NULL, openssl ? 1 : 0);
    add("chain_verify", "the ECDSA chain, both CRLs consulted (every certificate, hard)", &rv, rv.length[1] + rv.length[2],
        bench_chain_revocation, openssl ? rv_path_rivals : NULL, openssl ? 1 : 0);
}

/* ---- OCSP (M3 step 7b): BENCH_OCSP_DIR's fixtures (tests/HttpAsm.Tests/data/ocsp,
 * OcspValidationTests.WritesTheBenchmarksOcsp: a P-256 root, CA and leaf as a web PKI's; leaf.ocsp,
 * the CA's own response for the leaf - one SingleResponse, byKey, a SHA-256 CertID, good -, ca.ocsp,
 * the root's for the CA, and delegated.ocsp, the leaf's from a delegated responder of the CA
 * (id-kp-OCSPSigning, id-pkix-ocsp-nocheck) carried in its certs; each current from 2026 to 2126).
 * The cases:
 *   - ocsp_response_read: leaf.ocsp read whole. Ours: httpasm_ocsp_response_read (every field, the
 *     single response checked). OpenSSL: d2i_OCSP_RESPONSE and OCSP_response_get1_basic, then the
 *     frees - what reading a stapled response costs each;
 *   - path_validate with OCSP: the [leaf, CA] path validated with its responses judged - the leaf's
 *     alone (END_ENTITY: the stapled response a TLS client gets), both (every certificate), or the
 *     delegated responder's for the leaf. Ours: httpasm_path_validate with options.revocation's ocsp
 *     (no CRL store). OpenSSL - a stapling client's flow (s_client's status callback, nginx's
 *     ssl_stapling_verify): X509_verify_cert of the chain (no CRLs), then for each certificate judged
 *     d2i_OCSP_RESPONSE, OCSP_response_get1_basic, OCSP_basic_verify (the signer found among the
 *     chain or the response's certs, its own chain verified to the root), OCSP_cert_to_id under
 *     SHA-256, OCSP_resp_find_status and OCSP_check_validity - the leaf and the CA decoded each call,
 *     as openssl_path_revocation does.
 * The OCSP functions are found by name in each build (an A/B's older build without them has no rows). */

enum { OC_FILES = 6 };

/* The fixtures: root, ca, leaf (DER), leaf.ocsp, ca.ocsp, delegated.ocsp. */
typedef struct {
    uint8_t *der[OC_FILES];
    size_t length[OC_FILES];
    void *store;                                         /* OpenSSL's store: the root alone (no CRL flags) */
    void *x509_root;
} oc_fixture;
static oc_fixture oc;

/* One build's OCSP functions (found by name) and its prepared trust store. */
typedef int (*oc_read_fn)(httpasm_ocsp_response *response, const uint8_t *der, size_t length);
typedef struct {
    oc_read_fn read;
    httpasm_trust_store trust;                           /* the root */
    uint8_t *path_work;
} oc_state;

/* The case of a path_validate row: which responses, and the flags. */
typedef struct {
    int files[2];                                        /* der[] indices of the responses (0: none) */
    size_t count;
    uint32_t flags;                                      /* HTTPASM_REVOCATION_* */
} oc_case;

typedef void *(*openssl_d2i_ocsp_fn)(void **a, const unsigned char **pp, long length);
typedef void *(*openssl_get1_basic_fn)(void *response);
typedef int (*openssl_basic_verify_fn)(void *basic, void *certs, void *store, unsigned long flags);
typedef void *(*openssl_cert_to_id_fn)(const void *digest, const void *subject, const void *issuer);
typedef const void *(*openssl_evp_md_fn)(void);
typedef int (*openssl_find_status_fn)(void *basic, void *id, int *status, int *reason, void **revoked, void **this_update,
                                      void **next_update);
typedef int (*openssl_check_validity_fn)(void *this_update, void *next_update, long seconds, long max_age);
static openssl_d2i_ocsp_fn openssl_oc_d2i;
static openssl_get1_basic_fn openssl_oc_get1_basic;
static openssl_basic_verify_fn openssl_oc_basic_verify;
static openssl_cert_to_id_fn openssl_oc_cert_to_id;
static openssl_evp_md_fn openssl_oc_sha256;
static openssl_find_status_fn openssl_oc_find_status;
static openssl_check_validity_fn openssl_oc_check_validity;
static openssl_free_fn openssl_oc_response_free, openssl_oc_basic_free, openssl_oc_id_free;

/* oc_init: bench_state's init for a build - its OCSP reader found by name (an older build without it
 * refuses: no rows), the root in a trust store, the path room; the path must validate with both
 * responses (the tree's build aborts the run otherwise). */
static int oc_init(const bench_build *b, void *memory, size_t size)
{
    (void)size;
    oc_state *s = (oc_state *)memory;
    s->read = (oc_read_fn)dlsym(b->handle, "httpasm_ocsp_response_read");
    if (s->read == NULL)
        return 1;                                       /* a build before step 7b */
    size_t trust_size = b->api.httpasm_trust_store_room(1, oc.length[0]);
    void *trust_room = malloc(trust_size);              /* (kept for the run: the store lives in its room) */
    s->path_work = malloc(b->api.httpasm_path_work(2));
    if (trust_room == NULL || s->path_work == NULL || b->api.httpasm_trust_store_init(&s->trust, trust_room, trust_size) != 0
        || b->api.httpasm_trust_store_add(&s->trust, oc.der[0], oc.length[0]) != 1)
        return 1;
    httpasm_revocation revocation;
    memset(&revocation, 0, sizeof revocation);
    const uint8_t *responses[2] = { oc.der[3], oc.der[4] };
    size_t response_lengths[2] = { oc.length[3], oc.length[4] };
    revocation.ocsp = responses;
    revocation.ocsp_lengths = response_lengths;
    revocation.ocsp_count = 2;
    httpasm_path_options options;
    memset(&options, 0, sizeof options);
    options.time = pv_time;
    options.purpose = 1u << 1;
    options.revocation = &revocation;
    const uint8_t *path[2] = { oc.der[2], oc.der[1] };
    size_t lengths[2] = { oc.length[2], oc.length[1] };
    httpasm_path_result result;
    if (b->api.httpasm_path_validate(&result, b->api.httpasm_trust_store_anchor(&s->trust, 0), path, lengths, 2, &options, s->path_work,
                                     b->api.httpasm_path_work(2)) != 0) {
        fprintf(stderr, "bench: rivals: ocsp: build %s refuses the fixtures' path (error %d, reason %u)\n", b->name, result.error,
                result.reason);
        if (b == bench_first_build())
            abort();                                    /* the tree's rows would time a refusal */
        return 1;
    }
    return 0;
}

/* bench_ocsp_response_read: see bench.h. */
void bench_ocsp_response_read(const bench_build *b, const bench_case *c, long calls)
{
    (void)c;
    oc_state *s = (oc_state *)bench_state(b, &oc, sizeof(oc_state), oc_init);
    if (s == NULL)
        return;
    int status = 0;
    for (long i = 0; i < calls; i++) {
        httpasm_ocsp_response response;
        status |= s->read(&response, oc.der[3], oc.length[3]);
    }
    if (status != 0) {
        fprintf(stderr, "bench: rivals: ocsp: build %s does not read the leaf's response\n", b->name);
        abort();
    }
    bench_sink = (size_t)calls;
}

/* openssl_ocsp_response_read: d2i_OCSP_RESPONSE and OCSP_response_get1_basic of the leaf's response,
 * then the frees, `calls` times. */
static void openssl_ocsp_response_read(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    (void)c;
    int read = 1;
    for (long i = 0; i < calls; i++) {
        const unsigned char *p = oc.der[3];
        void *response = openssl_oc_d2i(NULL, &p, (long)oc.length[3]);
        void *basic = response != NULL ? openssl_oc_get1_basic(response) : NULL;
        read &= basic != NULL;
        openssl_oc_basic_free(basic);
        openssl_oc_response_free(response);
    }
    if (!read) {
        fprintf(stderr, "bench: rivals: ocsp: OpenSSL does not read the leaf's response\n");
        abort();
    }
    bench_sink = (size_t)calls;
}

/* bench_path_ocsp: see bench.h. The case's data: an oc_case. */
void bench_path_ocsp(const bench_build *b, const bench_case *c, long calls)
{
    oc_state *s = (oc_state *)bench_state(b, &oc, sizeof(oc_state), oc_init);
    if (s == NULL)
        return;
    const oc_case *k = (const oc_case *)c->data;
    const uint8_t *responses[2];
    size_t response_lengths[2];
    for (size_t i = 0; i < k->count; i++) {
        responses[i] = oc.der[k->files[i]];
        response_lengths[i] = oc.length[k->files[i]];
    }
    httpasm_revocation revocation;
    memset(&revocation, 0, sizeof revocation);
    revocation.flags = k->flags;
    revocation.ocsp = responses;
    revocation.ocsp_lengths = response_lengths;
    revocation.ocsp_count = k->count;
    httpasm_path_options options;
    memset(&options, 0, sizeof options);
    options.time = pv_time;
    options.purpose = 1u << 1;
    options.revocation = &revocation;
    const uint8_t *path[2] = { oc.der[2], oc.der[1] };
    size_t lengths[2] = { oc.length[2], oc.length[1] };
    const httpasm_trust_anchor *anchor = b->api.httpasm_trust_store_anchor(&s->trust, 0);
    size_t room = b->api.httpasm_path_work(2);
    int status = 0;
    for (long i = 0; i < calls; i++) {
        httpasm_path_result result;
        status |= b->api.httpasm_path_validate(&result, anchor, path, lengths, 2, &options, s->path_work, room);
    }
    if (status != 0) {
        fprintf(stderr, "bench: rivals: ocsp: build %s refuses the path with its responses\n", b->name);
        abort();
    }
    bench_sink = (size_t)calls;
}

/* openssl_ocsp_status: one certificate judged by one response as a stapling client judges it - the
 * response read, its signature and signer verified (the signer among `untrusted` or its certs, its
 * chain to the store's root), the certificate's status found under a SHA-256 CertID and its times
 * checked (300 s of leeway, no maximum age: OpenSSL's s_client's). Returns 1 when good. */
static int openssl_ocsp_status(const uint8_t *der, size_t length, void *subject, void *issuer, void *untrusted)
{
    const unsigned char *p = der;
    void *response = openssl_oc_d2i(NULL, &p, (long)length);
    void *basic = response != NULL ? openssl_oc_get1_basic(response) : NULL;
    int good = 0;
    if (basic != NULL && openssl_oc_basic_verify(basic, untrusted, oc.store, 0) == 1) {
        void *id = openssl_oc_cert_to_id(openssl_oc_sha256(), subject, issuer);
        int status = -1, reason = -1;
        void *revoked = NULL, *this_update = NULL, *next_update = NULL;
        good = id != NULL && openssl_oc_find_status(basic, id, &status, &reason, &revoked, &this_update, &next_update) == 1
            && status == 0 && openssl_oc_check_validity(this_update, next_update, 300, -1) == 1;
        openssl_oc_id_free(id);
    }
    openssl_oc_basic_free(basic);
    openssl_oc_response_free(response);
    return good;
}

/* openssl_path_ocsp: X509_verify_cert over [leaf, CA] (no CRLs), then each certificate the case
 * judges by its response (openssl_ocsp_status), the leaf and the CA decoded each call, `calls` times. */
static void openssl_path_ocsp(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    const oc_case *k = (const oc_case *)c->data;
    int verified = 1;
    for (long i = 0; i < calls; i++) {
        const unsigned char *p = oc.der[2], *q = oc.der[1];
        void *leaf = openssl_pv_d2i(NULL, &p, (long)oc.length[2]);
        void *ca = openssl_pv_d2i(NULL, &q, (long)oc.length[1]);
        void *untrusted = openssl_pv_sk_new();
        openssl_pv_sk_push(untrusted, ca);
        void *ctx = openssl_pv_ctx_new();
        openssl_pv_ctx_init(ctx, oc.store, leaf, untrusted);
        openssl_pv_set_purpose(ctx, 2);                 /* X509_PURPOSE_SSL_SERVER */
        openssl_pv_set_time(ctx, 0, pv_time);
        verified &= openssl_pv_verify(ctx) == 1;
        openssl_pv_ctx_free(ctx);
        /* the leaf's response (its issuer the CA), and the CA's when every certificate is judged
           (its issuer the root, the signer found among the untrusted chain's then) */
        verified &= openssl_ocsp_status(oc.der[k->files[0]], oc.length[k->files[0]], leaf, ca, untrusted);
        if (k->count > 1) {
            openssl_pv_sk_push(untrusted, oc.x509_root);
            verified &= openssl_ocsp_status(oc.der[k->files[1]], oc.length[k->files[1]], ca, oc.x509_root, untrusted);
        }
        openssl_pv_sk_free(untrusted);
        openssl_pv_x509_free(ca);
        openssl_pv_x509_free(leaf);
    }
    if (!verified) {
        fprintf(stderr, "bench: rivals: ocsp: OpenSSL does not verify the chain with its responses\n");
        abort();
    }
    bench_sink = (size_t)calls;
}

static bench_rival oc_read_rivals[] = { { openssl_name, openssl_ocsp_response_read } };
static bench_rival oc_path_rivals[] = { { openssl_name, openssl_path_ocsp } };

/* oc_add: the OCSP cases (BENCH_OCSP_DIR's files), OpenSSL beside each when its OCSP functions load
 * and it judges the chain good by the responses. */
static void oc_add(void)
{
    const char *dir = getenv("BENCH_OCSP_DIR");
    if (dir == NULL)
        return;
    static const char *const parts[OC_FILES] = { "root.der", "ca.der", "leaf.der", "leaf.ocsp", "ca.ocsp", "delegated.ocsp" };
    for (int k = 0; k < OC_FILES; k++) {
        char path[1024];
        snprintf(path, sizeof path, "%s/%s", dir, parts[k]);
        FILE *f = fopen(path, "rb");
        if (f == NULL) {
            fprintf(stderr, "bench: rivals: %s: the OCSP fixtures are not all there\n", path);
            return;
        }
        fseek(f, 0, SEEK_END);
        long n = ftell(f);
        fseek(f, 0, SEEK_SET);
        oc.der[k] = malloc((size_t)n);
        oc.length[k] = oc.der[k] != NULL ? fread(oc.der[k], 1, (size_t)n, f) : 0;
        fclose(f);
        if (oc.length[k] != (size_t)n)
            return;
    }
    void *crypto = openssl_load_sha1() == 0 ? dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD) : NULL;
    int openssl = crypto != NULL && openssl_pv_d2i != NULL && openssl_pv_store_new != NULL;     /* (pv_add loaded these) */
    if (openssl) {
        openssl_oc_d2i = (openssl_d2i_ocsp_fn)dlsym(crypto, "d2i_OCSP_RESPONSE");
        openssl_oc_get1_basic = (openssl_get1_basic_fn)dlsym(crypto, "OCSP_response_get1_basic");
        openssl_oc_basic_verify = (openssl_basic_verify_fn)dlsym(crypto, "OCSP_basic_verify");
        openssl_oc_cert_to_id = (openssl_cert_to_id_fn)dlsym(crypto, "OCSP_cert_to_id");
        openssl_oc_sha256 = (openssl_evp_md_fn)dlsym(crypto, "EVP_sha256");
        openssl_oc_find_status = (openssl_find_status_fn)dlsym(crypto, "OCSP_resp_find_status");
        openssl_oc_check_validity = (openssl_check_validity_fn)dlsym(crypto, "OCSP_check_validity");
        openssl_oc_response_free = (openssl_free_fn)dlsym(crypto, "OCSP_RESPONSE_free");
        openssl_oc_basic_free = (openssl_free_fn)dlsym(crypto, "OCSP_BASICRESP_free");
        openssl_oc_id_free = (openssl_free_fn)dlsym(crypto, "OCSP_CERTID_free");
        openssl = openssl_oc_d2i != NULL && openssl_oc_get1_basic != NULL && openssl_oc_basic_verify != NULL && openssl_oc_cert_to_id != NULL
            && openssl_oc_sha256 != NULL && openssl_oc_find_status != NULL && openssl_oc_check_validity != NULL
            && openssl_oc_response_free != NULL && openssl_oc_basic_free != NULL && openssl_oc_id_free != NULL;
    }
    if (openssl) {
        const unsigned char *p = oc.der[0];
        oc.x509_root = openssl_pv_d2i(NULL, &p, (long)oc.length[0]);
        oc.store = openssl_pv_store_new();
        openssl = oc.x509_root != NULL && oc.store != NULL && openssl_pv_add_cert(oc.store, oc.x509_root) == 1;
    }
    static const oc_case leaf_only = { { 3, 0 }, 1, HTTPASM_REVOCATION_END_ENTITY };
    static const oc_case both = { { 3, 4 }, 2, 0 };
    static const oc_case delegated = { { 5, 0 }, 1, HTTPASM_REVOCATION_END_ENTITY };
    if (openssl) {
        /* OpenSSL must judge every case's leaf response good, or its rows would time a refusal (the
           CA's response is judged in the rows themselves, which abort on a refusal) */
        const oc_case *cases[3] = { &leaf_only, &both, &delegated };
        for (int i = 0; i < 3 && openssl; i++) {
            const unsigned char *pl = oc.der[2], *pc = oc.der[1];
            void *leaf = openssl_pv_d2i(NULL, &pl, (long)oc.length[2]);
            void *ca = openssl_pv_d2i(NULL, &pc, (long)oc.length[1]);
            void *untrusted = openssl_pv_sk_new();
            openssl_pv_sk_push(untrusted, ca);
            openssl = openssl_ocsp_status(oc.der[cases[i]->files[0]], oc.length[cases[i]->files[0]], leaf, ca, untrusted) == 1;
            openssl_pv_sk_free(untrusted);
            openssl_pv_x509_free(ca);
            openssl_pv_x509_free(leaf);
        }
        if (!openssl)
            fprintf(stderr, "bench: rivals: ocsp: OpenSSL does not judge the fixtures' responses good: no OpenSSL rows\n");
    }
    add("ocsp_response_read", "a CA's response for one certificate (ECDSA P-256, a SHA-256 CertID)", &oc, oc.length[3],
        bench_ocsp_response_read, openssl ? oc_read_rivals : NULL, openssl ? 1 : 0);
    add("path_validate", "the ECDSA chain, the leaf's stapled OCSP response (the end entity, hard)", &leaf_only,
        oc.length[1] + oc.length[2], bench_path_ocsp, openssl ? oc_path_rivals : NULL, openssl ? 1 : 0);
    add("path_validate", "the ECDSA chain, OCSP responses for both (every certificate, hard)", &both, oc.length[1] + oc.length[2],
        bench_path_ocsp, openssl ? oc_path_rivals : NULL, openssl ? 1 : 0);
    add("path_validate", "the ECDSA chain, the leaf's response from a delegated responder (end entity)", &delegated,
        oc.length[1] + oc.length[2], bench_path_ocsp, openssl ? oc_path_rivals : NULL, openssl ? 1 : 0);
}

/* ---- fetching (M3 step 7d): what certificates name, read and fetched.
 *   - url_read: a URI a certificate names, read into its parts. Ours: httpasm_url_read (the host, port and
 *     target pointed at in the URI: nothing copied). OpenSSL's: OSSL_HTTP_parse_url (the parts each copied
 *     into memory it allocates, then freed) - what OSSL_HTTP_get reads its URL with.
 *   - fetch: a 2 KiB body fetched by GET from a server thread of this process on loopback, one connection
 *     each call (as a CRL distribution point's or a caIssuers' fetch is). Ours: httpasm_fetch (the policy
 *     opening loopback; the body copied out). OpenSSL's: OSSL_HTTP_get (no proxy; the body read out of the
 *     memory BIO it returns). Both rows are mostly the kernel's: a TCP connect, two sends, the reads, the
 *     closes - what the row shows is the rest, each side's own work around them. */

/* The URIs: a CRL distribution point's and an OCSP responder's as a public CA writes them, and one with a
 * port, a deeper path and a query. */
static const char *const fe_uris[3] = {
    "http://crl3.digicert.com/DigiCertGlobalRootG2.crl",
    "http://ocsp.digicert.com",
    "http://pki.example.com:8080/repository/issuing/2026/intermediate.p7c?format=der",
};
static const char *const fe_labels[3] = { "a CRL distribution point", "an OCSP responder", "a port, a path and a query" };

typedef int (*fe_url_read_fn)(httpasm_url *url, const uint8_t *uri, size_t length);
typedef int64_t (*fe_fetch_fn)(const httpasm_fetch_options *options, const uint8_t *uri, size_t length, uint8_t *out,
                               size_t capacity, httpasm_fetch_result *result);
typedef int (*openssl_parse_url_fn)(const char *url, int *ssl, char **user, char **host, char **port, int *port_number,
                                    char **path, char **query, char **fragment);
typedef void (*openssl_crypto_free_fn)(void *pointer, const char *file, int line);
typedef void *(*openssl_http_get_fn)(const char *url, const char *proxy, const char *no_proxy, void *bio, void *rbio,
                                     void *bio_update, void *arg, int buf_size, const void *headers,
                                     const char *expected_content_type, int expect_asn1, size_t max_response, int timeout);
typedef int (*openssl_bio_read_fn)(void *bio, void *data, int length);
typedef int (*openssl_bio_free_fn)(void *bio);
static openssl_parse_url_fn openssl_fe_parse_url;
static openssl_crypto_free_fn openssl_fe_free;
static openssl_http_get_fn openssl_fe_get;
static openssl_bio_read_fn openssl_fe_bio_read;
static openssl_bio_free_fn openssl_fe_bio_free;

/* One build's fetch functions, found by name (a build before step 7d has none: no rows). */
typedef struct {
    fe_url_read_fn url_read;
    fe_fetch_fn fetch;
} fe_state;

/* The loopback server: its port and the URL it answers at; the body it sends. */
static uint16_t fe_port;
static char fe_url[64];
static uint8_t fe_body[2048];
static uint8_t fe_room[4096];                           /* where a fetch's body lands */

/* fe_serve: the server thread: each connection's request read to its head's end, the canned answer sent
 * (Content-Length, Connection: close), the connection closed. */
static void *fe_serve(void *listener)
{
    int fd0 = (int)(intptr_t)listener;
    static uint8_t answer[sizeof fe_body + 128];
    int head = snprintf((char *)answer, sizeof answer, "HTTP/1.1 200 OK\r\nContent-Type: application/pkix-crl\r\n"
                                                       "Content-Length: %zu\r\nConnection: close\r\n\r\n", sizeof fe_body);
    memcpy(answer + head, fe_body, sizeof fe_body);
    size_t length = (size_t)head + sizeof fe_body;
    for (;;) {
        int fd = accept(fd0, NULL, NULL);
        if (fd < 0)
            continue;
        char request[4096];
        size_t got = 0;
        while (got < sizeof request) {
            ssize_t r = recv(fd, request + got, sizeof request - got, 0);
            if (r <= 0)
                break;
            got += (size_t)r;
            if (got >= 4 && memcmp(request + got - 4, "\r\n\r\n", 4) == 0)
                break;                                  /* (a fetch's head comes whole: its end ends it) */
        }
        for (size_t sent = 0; sent < length;) {
            ssize_t w = send(fd, answer + sent, length - sent, MSG_NOSIGNAL);
            if (w <= 0)
                break;
            sent += (size_t)w;
        }
        close(fd);
    }
    return NULL;
}

/* fe_init: bench_state's init for a build - its fetch functions found by name; the tree's build must fetch
 * the body whole (the run aborts otherwise: its rows would time a failure). */
static int fe_init(const bench_build *b, void *memory, size_t size)
{
    (void)size;
    fe_state *s = (fe_state *)memory;
    s->url_read = (fe_url_read_fn)dlsym(b->handle, "httpasm_url_read");
    s->fetch = (fe_fetch_fn)dlsym(b->handle, "httpasm_fetch");
    if (s->url_read == NULL || s->fetch == NULL)
        return 1;                                       /* a build before step 7d */
    httpasm_fetch_options options = { .flags = HTTPASM_FETCH_ALLOW_LOOPBACK, .timeout_ms = 5000, .total_ms = 10000 };
    httpasm_fetch_result result;
    int64_t got = s->fetch(&options, (const uint8_t *)fe_url, strlen(fe_url), fe_room, sizeof fe_room, &result);
    if (got != (int64_t)sizeof fe_body || memcmp(fe_room, fe_body, sizeof fe_body) != 0) {
        fprintf(stderr, "bench: rivals: fetch: build %s does not fetch the body (%lld)\n", b->name, (long long)got);
        if (b == bench_first_build())
            abort();
        return 1;
    }
    return 0;
}

/* bench_url_read: see bench.h. The case's data: the URI, NUL-terminated. */
void bench_url_read(const bench_build *b, const bench_case *c, long calls)
{
    fe_state *s = (fe_state *)bench_state(b, fe_uris, sizeof(fe_state), fe_init);
    if (s == NULL)
        return;
    const uint8_t *uri = (const uint8_t *)c->data;
    int status = 0;
    size_t sum = 0;
    for (long i = 0; i < calls; i++) {
        httpasm_url url;
        status |= s->url_read(&url, uri, c->length);
        sum += url.target_length;
    }
    if (status != 0) {
        fprintf(stderr, "bench: rivals: fetch: build %s does not read %s\n", b->name, (const char *)uri);
        abort();
    }
    bench_sink = sum;
}

/* openssl_url_read: OSSL_HTTP_parse_url of the URI, each part it allocated freed, `calls` times. */
static void openssl_url_read(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    int read = 1;
    size_t sum = 0;
    for (long i = 0; i < calls; i++) {
        int ssl = 0, port_number = 0;
        char *user = NULL, *host = NULL, *port = NULL, *path = NULL, *query = NULL, *fragment = NULL;
        read &= openssl_fe_parse_url((const char *)c->data, &ssl, &user, &host, &port, &port_number, &path, &query, &fragment);
        sum += (size_t)port_number;
        openssl_fe_free(user, "", 0);
        openssl_fe_free(host, "", 0);
        openssl_fe_free(port, "", 0);
        openssl_fe_free(path, "", 0);
        openssl_fe_free(query, "", 0);
        openssl_fe_free(fragment, "", 0);
    }
    if (!read) {
        fprintf(stderr, "bench: rivals: fetch: OpenSSL does not read %s\n", (const char *)c->data);
        abort();
    }
    bench_sink = sum;
}

/* bench_fetch: see bench.h. */
void bench_fetch(const bench_build *b, const bench_case *c, long calls)
{
    (void)c;
    fe_state *s = (fe_state *)bench_state(b, fe_uris, sizeof(fe_state), fe_init);
    if (s == NULL)
        return;
    httpasm_fetch_options options = { .flags = HTTPASM_FETCH_ALLOW_LOOPBACK, .timeout_ms = 5000, .total_ms = 10000 };
    size_t length = strlen(fe_url);
    int whole = 1;
    for (long i = 0; i < calls; i++) {
        httpasm_fetch_result result;
        whole &= s->fetch(&options, (const uint8_t *)fe_url, length, fe_room, sizeof fe_room, &result) == (int64_t)sizeof fe_body;
    }
    if (!whole) {
        fprintf(stderr, "bench: rivals: fetch: build %s failed a fetch\n", b->name);
        abort();
    }
    bench_sink = (size_t)calls;
}

/* openssl_fetch: OSSL_HTTP_get of the URL (no proxy, a 5 s timeout), the body read out of its BIO, the BIO
 * freed, `calls` times. */
static void openssl_fetch(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    (void)c;
    int whole = 1;
    for (long i = 0; i < calls; i++) {
        void *bio = openssl_fe_get(fe_url, NULL, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL, 0, sizeof fe_room, 5);
        whole &= bio != NULL && openssl_fe_bio_read(bio, fe_room, (int)sizeof fe_room) == (int)sizeof fe_body;
        if (bio != NULL)
            openssl_fe_bio_free(bio);
    }
    if (!whole) {
        fprintf(stderr, "bench: rivals: fetch: OpenSSL failed a fetch\n");
        abort();
    }
    bench_sink = (size_t)calls;
}

static const bench_rival fe_url_rivals[] = { { "openssl", openssl_url_read } };
static const bench_rival fe_fetch_rivals[] = { { "openssl", openssl_fetch } };

/* fe_add: the fetch cases - the server thread started, OpenSSL's HTTP functions found (3.0's: a rival row
 * beside each case when they load and do the job). */
static void fe_add(void)
{
    int listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in at = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t length = sizeof at;
    pthread_t thread;
    for (size_t i = 0; i < sizeof fe_body; i++)
        fe_body[i] = (uint8_t)(i * 7 + 3);
    if (listener < 0 || bind(listener, (struct sockaddr *)&at, sizeof at) != 0 || listen(listener, 128) != 0
        || getsockname(listener, (struct sockaddr *)&at, &length) != 0
        || pthread_create(&thread, NULL, fe_serve, (void *)(intptr_t)listener) != 0) {
        fprintf(stderr, "bench: rivals: fetch: no loopback server: no fetch cases\n");
        return;
    }
    pthread_detach(thread);
    fe_port = ntohs(at.sin_port);
    snprintf(fe_url, sizeof fe_url, "http://127.0.0.1:%u/root.crl", fe_port);
    void *crypto = openssl_load() == 0 ? dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD) : NULL;
    int openssl = 0;
    if (crypto != NULL) {
        openssl_fe_parse_url = (openssl_parse_url_fn)dlsym(crypto, "OSSL_HTTP_parse_url");
        openssl_fe_free = (openssl_crypto_free_fn)dlsym(crypto, "CRYPTO_free");
        openssl_fe_get = (openssl_http_get_fn)dlsym(crypto, "OSSL_HTTP_get");
        openssl_fe_bio_read = (openssl_bio_read_fn)dlsym(crypto, "BIO_read");
        openssl_fe_bio_free = (openssl_bio_free_fn)dlsym(crypto, "BIO_free");
        openssl = openssl_fe_parse_url != NULL && openssl_fe_free != NULL && openssl_fe_get != NULL && openssl_fe_bio_read != NULL
            && openssl_fe_bio_free != NULL;
    }
    int fetching = openssl;
    if (openssl) {
        /* OpenSSL must fetch the body whole, or its rows would time a failure */
        void *bio = openssl_fe_get(fe_url, NULL, NULL, NULL, NULL, NULL, NULL, 0, NULL, NULL, 0, sizeof fe_room, 5);
        fetching = bio != NULL && openssl_fe_bio_read(bio, fe_room, (int)sizeof fe_room) == (int)sizeof fe_body
            && memcmp(fe_room, fe_body, sizeof fe_body) == 0;
        if (bio != NULL)
            openssl_fe_bio_free(bio);
        if (!fetching)
            fprintf(stderr, "bench: rivals: fetch: OpenSSL does not fetch the body: no OpenSSL fetch row\n");
    }
    for (int i = 0; i < 3; i++)
        add("url_read", fe_labels[i], fe_uris[i], strlen(fe_uris[i]), bench_url_read, openssl ? fe_url_rivals : NULL, openssl ? 1 : 0);
    add("fetch", "a 2 KiB body by GET on loopback, one connection a call", fe_url, sizeof fe_body, bench_fetch,
        fetching ? fe_fetch_rivals : NULL, fetching ? 1 : 0);
}

/* ---- a certs-only CMS message (M3 step 7d): what an AIA's caIssuers may hold besides one certificate (RFC
 * 5280 4.2.2.1: the ".p7c" a CA publishes) - built here around the revocation fixtures' CA and root (rv_add
 * read them), DER as `openssl crl2pkcs7 -nocrl` writes it: ContentInfo { id-signedData, [0] SignedData {
 * version 1, digestAlgorithms {}, encapContentInfo { id-data }, certificates [0] { CA, root }, signerInfos {}
 * } }. The case:
 *   - pkcs7_certificates: the message read into its certificates. Ours: httpasm_pkcs7_certificates (the
 *     structure read under BER, each member read whole as a DER certificate - httpasm_certificate_read -
 *     and pointed at in the message: nothing copied, nothing allocated). OpenSSL's: d2i_PKCS7 (every
 *     field decoded, each certificate into an X509 object it allocates), then PKCS7_free - what reading a
 *     .p7c's certificates costs in it (`openssl pkcs7 -print_certs` reads so).
 * httpasm_pkcs7_certificates is found by name in each build (an A/B's older build without it has no row). */

typedef int64_t (*p7_certificates_fn)(const uint8_t *in, size_t length, const uint8_t **certificates, size_t *lengths,
                                      size_t capacity);
typedef void *(*openssl_d2i_pkcs7_fn)(void **out, const unsigned char **in, long length);
typedef void (*openssl_pkcs7_free_fn)(void *p7);
static openssl_d2i_pkcs7_fn openssl_p7_d2i;
static openssl_pkcs7_free_fn openssl_p7_free;

/* The message (CA and root: about 1 KiB of the 4 KiB) and its length. */
static uint8_t p7_message[4096];
static size_t p7_length;

/* p7_head: an element's identifier and length octets at out - DER's: the short form below 128, else 0x82
 * and two octets (the message is far below 64 KiB). Returns how many it wrote (2 or 4). */
static size_t p7_head(uint8_t *out, uint8_t tag, size_t length)
{
    out[0] = tag;
    if (length < 0x80) {
        out[1] = (uint8_t)length;
        return 2;
    }
    out[1] = 0x82;
    out[2] = (uint8_t)(length >> 8);
    out[3] = (uint8_t)length;
    return 4;
}

/* p7_size: an element's whole size, its contents length octets long (p7_head's header and the contents). */
static size_t p7_size(size_t length)
{
    return (length < 0x80 ? 2 : 4) + length;
}

/* p7_build: the message around ca and root, written to p7_message from the outside in (each element's
 * length known from its contents' before any octet is written). Returns 0, or 1 when it would not fit. */
static int p7_build(const uint8_t *ca, size_t ca_length, const uint8_t *root, size_t root_length)
{
    static const uint8_t signed_data_oid[] = { 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02 };
    static const uint8_t fixed_fields[] = { 0x02, 0x01, 0x01,                                      /* version 1 */
                                            0x31, 0x00,                                            /* digestAlgorithms */
                                            0x30, 0x0B, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01 };
    static const uint8_t signer_infos[] = { 0x31, 0x00 };
    size_t certificates = ca_length + root_length;
    size_t signed_data = sizeof fixed_fields + p7_size(certificates) + sizeof signer_infos;
    size_t content = p7_size(signed_data);
    size_t info = sizeof signed_data_oid + p7_size(content);
    if (p7_size(info) > sizeof p7_message || info > 0xFFFF)
        return 1;
    uint8_t *p = p7_message;
    p += p7_head(p, 0x30, info);                        /* ContentInfo */
    memcpy(p, signed_data_oid, sizeof signed_data_oid);
    p += sizeof signed_data_oid;
    p += p7_head(p, 0xA0, content);                     /* content [0] EXPLICIT */
    p += p7_head(p, 0x30, signed_data);                 /* SignedData */
    memcpy(p, fixed_fields, sizeof fixed_fields);
    p += sizeof fixed_fields;
    p += p7_head(p, 0xA0, certificates);                /* certificates [0] IMPLICIT */
    memcpy(p, ca, ca_length);
    p += ca_length;
    memcpy(p, root, root_length);
    p += root_length;
    memcpy(p, signer_infos, sizeof signer_infos);
    p += sizeof signer_infos;
    p7_length = (size_t)(p - p7_message);
    return 0;
}

/* p7_init: bench_state's init for a build - its reader found by name; the tree's build must read both
 * certificates (the run aborts otherwise: its rows would time a refusal). */
static int p7_init(const bench_build *b, void *memory, size_t size)
{
    (void)size;
    p7_certificates_fn *read = (p7_certificates_fn *)memory;
    *read = (p7_certificates_fn)dlsym(b->handle, "httpasm_pkcs7_certificates");
    if (*read == NULL)
        return 1;                                       /* a build before step 7d's second part */
    const uint8_t *certificates[2];
    size_t lengths[2];
    if ((*read)(p7_message, p7_length, certificates, lengths, 2) != 2 || lengths[0] != rv.length[1]
        || memcmp(certificates[0], rv.der[1], rv.length[1]) != 0 || lengths[1] != rv.length[0]
        || memcmp(certificates[1], rv.der[0], rv.length[0]) != 0) {
        fprintf(stderr, "bench: rivals: pkcs7: build %s does not read the message's two certificates\n", b->name);
        if (b == bench_first_build())
            abort();
        return 1;
    }
    return 0;
}

/* bench_pkcs7_certificates: see bench.h. */
void bench_pkcs7_certificates(const bench_build *b, const bench_case *c, long calls)
{
    (void)c;
    p7_certificates_fn *read = (p7_certificates_fn *)bench_state(b, p7_message, sizeof(p7_certificates_fn), p7_init);
    if (read == NULL)
        return;
    int64_t sum = 0;
    for (long i = 0; i < calls; i++) {
        const uint8_t *certificates[2];
        size_t lengths[2];
        sum += (*read)(p7_message, p7_length, certificates, lengths, 2);
    }
    if (sum != 2 * (int64_t)calls) {
        fprintf(stderr, "bench: rivals: pkcs7: build %s refused the message\n", b->name);
        abort();
    }
    bench_sink = (size_t)sum;
}

/* openssl_pkcs7_certificates: d2i_PKCS7 of the message (consumed whole), then PKCS7_free, `calls` times. */
static void openssl_pkcs7_certificates(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    (void)c;
    int whole = 1;
    for (long i = 0; i < calls; i++) {
        const unsigned char *in = p7_message;
        void *p7 = openssl_p7_d2i(NULL, &in, (long)p7_length);
        whole &= p7 != NULL && in == p7_message + p7_length;
        openssl_p7_free(p7);                            /* (NULL: nothing) */
    }
    if (!whole) {
        fprintf(stderr, "bench: rivals: pkcs7: OpenSSL refused the message\n");
        abort();
    }
    bench_sink = (size_t)calls;
}

static const bench_rival p7_rivals[] = { { "openssl", openssl_pkcs7_certificates } };

/* p7_add: the certs-only case, when rv_add read the revocation fixtures - OpenSSL beside it when its PKCS#7
 * functions load and it reads the message whole. */
static void p7_add(void)
{
    if (rv.length[0] == 0 || rv.length[1] == 0 || p7_build(rv.der[1], rv.length[1], rv.der[0], rv.length[0]) != 0)
        return;                                         /* (rv_add said why on stderr) */
    void *crypto = openssl_load() == 0 ? dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD) : NULL;
    int openssl = 0;
    if (crypto != NULL) {
        openssl_p7_d2i = (openssl_d2i_pkcs7_fn)dlsym(crypto, "d2i_PKCS7");
        openssl_p7_free = (openssl_pkcs7_free_fn)dlsym(crypto, "PKCS7_free");
        openssl = openssl_p7_d2i != NULL && openssl_p7_free != NULL;
    }
    if (openssl) {
        /* OpenSSL must read the message whole, or its row would time a refusal */
        const unsigned char *in = p7_message;
        void *p7 = openssl_p7_d2i(NULL, &in, (long)p7_length);
        openssl = p7 != NULL && in == p7_message + p7_length;
        openssl_p7_free(p7);
        if (!openssl)
            fprintf(stderr, "bench: rivals: pkcs7: OpenSSL does not read the message: no OpenSSL row\n");
    }
    add("pkcs7_certificates", "a CA's certs-only .p7c: its CA and root (P-256)", p7_message, p7_length, bench_pkcs7_certificates,
        openssl ? p7_rivals : NULL, openssl ? 1 : 0);
}

/* ---- the online verification (M3 step 7d): httpasm_chain_verify_online over tests/native/online_pki.h's PKI - an
 * Ed25519 root, CA and leaf (one key, the fuzzers' fixed seed) whose authority information access and CRL distribution
 * points name a server thread of this process on loopback - once its object's cache holds what the chain needs: what
 * a verification costs after the first one fetched. The cases, every certificate's status judged hard:
 *   - chain_verify of [leaf, CA] with the PKI's two CRLs given (a store of the caller's) - the baseline;
 *   - chain_verify_online over an object made with NO_OCSP whose cache holds the two CRLs (one verification fetched
 *     them first): one search, the cache's store its more_crls, under the object's read lock;
 *   - chain_verify with the two OCSP responses given (the root's about the CA, the CA's about the leaf);
 *   - chain_verify_online over an object made with NO_CRLS whose cache holds the two responses: a response joins a
 *     search only once its certificate's status is the verdict (its request built for the issuer the kept path names,
 *     its SHA-256 the key), so this takes a search a certificate and a last one - three.
 * OpenSSL: X509_verify_cert of the chain with both CRLs in its store (CRL_CHECK | CRL_CHECK_ALL), the leaf and the CA
 * decoded each call, beside the two CRL rows. online_pki.h signs the PKI by calling the library by name: the two
 * macros below point those names at the first build's table while it is included. */
static const bench_build *ol_maker;                     /* the build whose Ed25519 signs the PKI (ol_add's) */
#define httpasm_ed25519_private_key_init ol_maker->api.httpasm_ed25519_private_key_init
#define httpasm_ed25519_sign ol_maker->api.httpasm_ed25519_sign
#include "../../tests/native/online_pki.h"
#undef httpasm_ed25519_private_key_init
#undef httpasm_ed25519_sign

/* The variants (each case's data). */
enum { OL_CRLS_GIVEN = 0, OL_CRLS_CACHED = 1, OL_RESPONSES_GIVEN = 2, OL_RESPONSES_CACHED = 3 };
static const int ol_variants[4] = { OL_CRLS_GIVEN, OL_CRLS_CACHED, OL_RESPONSES_GIVEN, OL_RESPONSES_CACHED };

static on_pki ol_pki;                                   /* the PKI, made for the server's port */
static on_server ol_server;                             /* its server (a detached thread for the run) */
static void *ol_openssl_store;                          /* OpenSSL's: the root and both CRLs, CRL_CHECK_ALL */

typedef httpasm_online *(*ol_create_fn)(const httpasm_online_options *options, int *error);
typedef void (*ol_stats_fn)(httpasm_online *online, httpasm_online_stats *stats);
typedef size_t (*ol_work_fn)(size_t count);
typedef int (*ol_verify_fn)(httpasm_chain_result *result, httpasm_online *online, const httpasm_trust_store *store,
                            const uint8_t *const *certificates, const size_t *lengths, size_t count,
                            const httpasm_path_options *options, void *work, size_t work_size);

/* One build's online functions (found by name), its two filled objects, the baseline's stores and blocks, the rooms.
 * The objects live for the run (their caches are the rows' state); nothing here is freed. */
typedef struct {
    ol_verify_fn verify;
    ol_stats_fn stats;
    httpasm_online *crls_cached, *responses_cached;    /* NO_OCSP's and NO_CRLS's */
    uint64_t crls_fetches, responses_fetches;           /* each one's fetches once filled: no batch may add any */
    httpasm_trust_store trust;                          /* the root */
    httpasm_crl_store crls;                             /* both CRLs: the baseline's */
    httpasm_revocation given_crls, given_responses;     /* the baseline's blocks */
    httpasm_revocation cached;                          /* the online rows': empty (the cache's beside it) */
    const uint8_t *responses[2];
    size_t response_lengths[2];
    httpasm_path_options options[4];                    /* each variant's */
    const uint8_t *list[2];                             /* [leaf, CA] */
    size_t lengths[2];
    uint8_t *chain_work, *online_work;
    size_t chain_room, online_room;
} ol_state;

/* ol_run: one verification of the variant on the build; returns its answer (0: valid). */
static int ol_run(const bench_build *b, ol_state *s, int variant)
{
    httpasm_chain_result result;
    switch (variant) {
    case OL_CRLS_CACHED:
        return s->verify(&result, s->crls_cached, &s->trust, s->list, s->lengths, 2, &s->options[variant], s->online_work, s->online_room);
    case OL_RESPONSES_CACHED:
        return s->verify(&result, s->responses_cached, &s->trust, s->list, s->lengths, 2, &s->options[variant], s->online_work,
                         s->online_room);
    default:
        return b->api.httpasm_chain_verify(&result, &s->trust, s->list, s->lengths, 2, &s->options[variant], s->chain_work, s->chain_room);
    }
}

/* ol_init: bench_state's init for a build - its online functions found by name (a build before them refuses: no
 * rows), the root in a trust store, both CRLs in a store, the two objects made and filled by one verification each
 * (fetching from the server); every variant must answer valid (the tree's build aborts the run otherwise). */
static int ol_init(const bench_build *b, void *memory, size_t size)
{
    (void)size;
    ol_state *s = (ol_state *)memory;
    ol_create_fn create = (ol_create_fn)dlsym(b->handle, "httpasm_online_create");
    ol_work_fn work = (ol_work_fn)dlsym(b->handle, "httpasm_online_work");
    rv_room_fn room = (rv_room_fn)dlsym(b->handle, "httpasm_crl_store_room");
    rv_init_fn init = (rv_init_fn)dlsym(b->handle, "httpasm_crl_store_init");
    rv_add_fn crl_add = (rv_add_fn)dlsym(b->handle, "httpasm_crl_store_add");
    s->verify = (ol_verify_fn)dlsym(b->handle, "httpasm_chain_verify_online");
    s->stats = (ol_stats_fn)dlsym(b->handle, "httpasm_online_stats_get");
    if (create == NULL || work == NULL || room == NULL || init == NULL || crl_add == NULL || s->verify == NULL || s->stats == NULL)
        return 1;                                       /* a build before step 7d's online verification */
    size_t trust_size = b->api.httpasm_trust_store_room(1, ol_pki.root_length);
    size_t der = ol_pki.root_crl_length + ol_pki.ca_crl_length;
    size_t crl_size = room(2, der / 20, der);           /* (an entry is 20 octets at least: der / 20 bounds them) */
    void *trust_room = malloc(trust_size);
    void *crl_room = malloc(crl_size);
    s->chain_room = b->api.httpasm_chain_work(2);
    s->online_room = work(2);
    s->chain_work = malloc(s->chain_room);
    s->online_work = malloc(s->online_room);
    if (trust_room == NULL || crl_room == NULL || s->chain_work == NULL || s->online_work == NULL
        || b->api.httpasm_trust_store_init(&s->trust, trust_room, trust_size) != 0
        || b->api.httpasm_trust_store_add(&s->trust, ol_pki.root, ol_pki.root_length) != 1 || init(&s->crls, crl_room, crl_size) != 0
        || crl_add(&s->crls, ol_pki.root_crl, ol_pki.root_crl_length) != 1 || crl_add(&s->crls, ol_pki.ca_crl, ol_pki.ca_crl_length) != 1)
        return 1;
    s->list[0] = ol_pki.leaf;
    s->list[1] = ol_pki.ca;
    s->lengths[0] = ol_pki.leaf_length;
    s->lengths[1] = ol_pki.ca_length;
    memset(&s->given_crls, 0, sizeof s->given_crls);
    s->given_crls.crls = &s->crls;
    s->responses[0] = ol_pki.leaf_ocsp;
    s->responses[1] = ol_pki.ca_ocsp;
    s->response_lengths[0] = ol_pki.leaf_ocsp_length;
    s->response_lengths[1] = ol_pki.ca_ocsp_length;
    memset(&s->given_responses, 0, sizeof s->given_responses);
    s->given_responses.ocsp = s->responses;
    s->given_responses.ocsp_lengths = s->response_lengths;
    s->given_responses.ocsp_count = 2;
    memset(&s->cached, 0, sizeof s->cached);
    const httpasm_revocation *blocks[4] = { &s->given_crls, &s->cached, &s->given_responses, &s->cached };
    for (int v = 0; v < 4; v++) {
        memset(&s->options[v], 0, sizeof s->options[v]);
        s->options[v].time = pv_time;                   /* (ON_TIME: inside every object's validity) */
        s->options[v].revocation = blocks[v];
    }
    /* the two objects, each filled by one verification - a fetch for each certificate's status */
    httpasm_online_options settings;
    memset(&settings, 0, sizeof settings);
    settings.fetch.flags = HTTPASM_FETCH_ALLOW_LOOPBACK;
    settings.fetch.timeout_ms = 5000;
    settings.fetch.total_ms = 10000;
    settings.flags = HTTPASM_ONLINE_NO_OCSP;
    s->crls_cached = create(&settings, NULL);
    settings.flags = HTTPASM_ONLINE_NO_CRLS;
    s->responses_cached = create(&settings, NULL);
    if (s->crls_cached == NULL || s->responses_cached == NULL)
        return 1;
    int valid = 1;
    for (int v = 0; v < 4; v++)
        valid &= ol_run(b, s, v) == 0;
    httpasm_online_stats stats;
    s->stats(s->crls_cached, &stats);
    s->crls_fetches = stats.fetches;
    valid &= stats.entries == 2 && stats.fetches == 2;
    s->stats(s->responses_cached, &stats);
    s->responses_fetches = stats.fetches;
    valid &= stats.entries == 2 && stats.fetches == 2;
    if (!valid) {
        fprintf(stderr, "bench: rivals: online: build %s does not verify the online PKI (or did not cache its two answers)\n", b->name);
        if (b == bench_first_build())
            abort();                                    /* the tree's rows would time a refusal or a fetch */
        return 1;
    }
    return 0;
}

/* bench_chain_online: see bench.h. */
void bench_chain_online(const bench_build *b, const bench_case *c, long calls)
{
    ol_state *s = (ol_state *)bench_state(b, &ol_pki, sizeof(ol_state), ol_init);
    if (s == NULL)
        return;
    int variant = *(const int *)c->data;
    int status = 0;
    for (long i = 0; i < calls; i++)
        status |= ol_run(b, s, variant);
    httpasm_online_stats crls, responses;
    s->stats(s->crls_cached, &crls);
    s->stats(s->responses_cached, &responses);
    if (status != 0 || crls.fetches != s->crls_fetches || responses.fetches != s->responses_fetches) {
        fprintf(stderr, "bench: rivals: online: build %s answered %d, or fetched in a batch (%llu, %llu)\n", b->name, status,
                (unsigned long long)crls.fetches, (unsigned long long)responses.fetches);
        abort();
    }
    bench_sink = (size_t)calls;
}

/* openssl_chain_online: X509_verify_cert over the online PKI's [leaf, CA] with both CRLs consulted for every
 * certificate (the store's flags), the leaf and the CA decoded each call, `calls` times. */
static void openssl_chain_online(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    (void)c;
    int verified = 1;
    for (long i = 0; i < calls; i++) {
        const unsigned char *p = ol_pki.leaf, *q = ol_pki.ca;
        void *leaf = openssl_pv_d2i(NULL, &p, (long)ol_pki.leaf_length);
        void *ca = openssl_pv_d2i(NULL, &q, (long)ol_pki.ca_length);
        void *untrusted = openssl_pv_sk_new();
        openssl_pv_sk_push(untrusted, ca);
        void *ctx = openssl_pv_ctx_new();
        openssl_pv_ctx_init(ctx, ol_openssl_store, leaf, untrusted);
        openssl_pv_set_time(ctx, 0, pv_time);
        verified &= openssl_pv_verify(ctx) == 1;
        openssl_pv_ctx_free(ctx);
        openssl_pv_sk_free(untrusted);
        openssl_pv_x509_free(ca);
        openssl_pv_x509_free(leaf);
    }
    if (!verified) {
        fprintf(stderr, "bench: rivals: online: OpenSSL does not verify the online PKI with its CRLs\n");
        abort();
    }
    bench_sink = (size_t)calls;
}

static const bench_rival ol_rivals[] = { { "openssl", openssl_chain_online } };

/* ol_add: the online cases - the server started and the PKI made for its port (signed by the first build), OpenSSL
 * beside the CRL rows when pv_add and rv_add loaded its functions and it verifies the chain with the CRLs. */
static void ol_add(void)
{
    ol_maker = bench_first_build();
    if (ol_maker == NULL || on_serve_start(&ol_server, &ol_pki) != 0) {
        fprintf(stderr, "bench: rivals: online: no build, or no loopback server: no online cases\n");
        return;
    }
    int openssl = openssl_pv_d2i != NULL && openssl_pv_store_new != NULL && openssl_rv_d2i_crl != NULL && openssl_rv_add_crl != NULL
        && openssl_rv_set_flags != NULL;                /* (pv_add and rv_add loaded these) */
    if (openssl) {
        const unsigned char *p = ol_pki.root, *r = ol_pki.root_crl, *a = ol_pki.ca_crl;
        void *root = openssl_pv_d2i(NULL, &p, (long)ol_pki.root_length);
        void *root_crl = openssl_rv_d2i_crl(NULL, &r, (long)ol_pki.root_crl_length);
        void *ca_crl = openssl_rv_d2i_crl(NULL, &a, (long)ol_pki.ca_crl_length);
        ol_openssl_store = openssl_pv_store_new();
        openssl = root != NULL && root_crl != NULL && ca_crl != NULL && ol_openssl_store != NULL
            && openssl_pv_add_cert(ol_openssl_store, root) == 1 && openssl_rv_add_crl(ol_openssl_store, root_crl) == 1
            && openssl_rv_add_crl(ol_openssl_store, ca_crl) == 1
            && openssl_rv_set_flags(ol_openssl_store, 0x4 | 0x8) == 1;  /* X509_V_FLAG_CRL_CHECK | X509_V_FLAG_CRL_CHECK_ALL */
    }
    if (openssl) {
        /* OpenSSL must verify the chain with its CRLs, or its rows would time a refusal */
        const unsigned char *p = ol_pki.leaf, *q = ol_pki.ca;
        void *leaf = openssl_pv_d2i(NULL, &p, (long)ol_pki.leaf_length);
        void *ca = openssl_pv_d2i(NULL, &q, (long)ol_pki.ca_length);
        void *untrusted = openssl_pv_sk_new();
        openssl_pv_sk_push(untrusted, ca);
        void *ctx = openssl_pv_ctx_new();
        openssl_pv_ctx_init(ctx, ol_openssl_store, leaf, untrusted);
        openssl_pv_set_time(ctx, 0, pv_time);
        openssl = openssl_pv_verify(ctx) == 1;
        openssl_pv_ctx_free(ctx);
        openssl_pv_sk_free(untrusted);
        openssl_pv_x509_free(ca);
        openssl_pv_x509_free(leaf);
        if (!openssl)
            fprintf(stderr, "bench: rivals: online: OpenSSL does not verify the online PKI with its CRLs: no OpenSSL rows\n");
    }
    size_t octets = ol_pki.leaf_length + ol_pki.ca_length;
    add("chain_verify", "the online PKI's Ed25519 chain, its two CRLs given", &ol_variants[OL_CRLS_GIVEN], octets, bench_chain_online,
        openssl ? ol_rivals : NULL, openssl ? 1 : 0);
    add("chain_verify_online", "the same chain, its two CRLs in the cache (NO_OCSP)", &ol_variants[OL_CRLS_CACHED], octets,
        bench_chain_online, openssl ? ol_rivals : NULL, openssl ? 1 : 0);
    add("chain_verify", "the online PKI's Ed25519 chain, its two OCSP responses given", &ol_variants[OL_RESPONSES_GIVEN], octets,
        bench_chain_online, NULL, 0);
    add("chain_verify_online", "the same chain, its two OCSP responses in the cache (NO_CRLS)", &ol_variants[OL_RESPONSES_CACHED], octets,
        bench_chain_online, NULL, 0);
}

/* ---- Certificate Transparency (M3 step 8a): httpasm_ct_check over tests/native/transparency.h's end entity - Let's
 * Encrypt's, its two embedded SCTs (Cloudflare Nimbus2027's and DigiCert Sphinx2027h1's: P-256) - judged against those
 * logs and the header's RSA-2048 test log at the time it was captured, the policy's defaults: compliant. Each call
 * starts from the certificate's DER: it is read with its extensions, each SCT's log found by its id, the entry it stands
 * for rebuilt as parts (the precertificate's TBSCertificate re-encoded around the SCT list it leaves out) and its
 * signature verified, the policy counted. The cases:
 *   - ct_check: the two embedded SCTs (two P-256 verifications);
 *   - ct_check with the RSA log's SCT delivered by TLS too (an x509 entry over the whole certificate: and one RSA-2048
 *     verification).
 * OpenSSL's (crypto/ct): the certificate decoded (d2i_X509) and its SCT list (X509_get_ext_d2i of ct_precert_scts), a
 * CT_POLICY_EVAL_CTX given the certificate, the issuer (an X509 holding only the issuer's key: OpenSSL hashes its
 * SubjectPublicKeyInfo for the precertificate's entry), the store of the three logs and the time, then SCT_LIST_validate
 * - what its client does per handshake with CT on (ssl_validate_ct), its policy callback aside; the TLS case decodes the
 * TLS list too (o2i_SCT_LIST, each SCT's source set to the TLS extension, as its client does) and validates it.
 * OpenSSL's store has no call that adds a log: the three logs are written in its log list's format to a file under
 * /tmp, loaded once (CTLOG_STORE_load_file) and the file removed. httpasm_ct_check and httpasm_ct_log_init are found by
 * name in each build (one before step 8a has no rows). */
#include "../../tests/native/transparency.h"

typedef int (*ct_log_init_fn)(httpasm_ct_log *log);
typedef int (*ct_check_fn)(httpasm_ct_result *result, const httpasm_ct_input *input, const httpasm_ct_log *logs, size_t count,
                           const httpasm_ct_policy *policy);

/* The variants (each case's data). */
enum { CT_EMBEDDED = 0, CT_WITH_TLS = 1 };
static const int ct_variants[2] = { CT_EMBEDDED, CT_WITH_TLS };

/* One build's check (found by name) and the three logs it initialized (A, B, the RSA log). */
typedef struct {
    ct_check_fn check;
    httpasm_ct_log logs[3];
} ct_state;

/* ct_run: one check of the variant; returns its answer (0: compliant). */
static int ct_run(const ct_state *s, int variant)
{
    httpasm_ct_result result;
    httpasm_ct_input input;
    memset(&input, 0, sizeof input);
    input.certificate = tr_leaf;
    input.certificate_length = sizeof tr_leaf;
    input.issuer_key = tr_issuer;
    input.issuer_key_length = sizeof tr_issuer;
    input.time = TR_TIME;
    if (variant == CT_WITH_TLS) {
        input.tls = tr_rsa_tls;
        input.tls_length = sizeof tr_rsa_tls;
    }
    return s->check(&result, &input, s->logs, 3, NULL);
}

/* ct_init: bench_state's init for a build - its functions found by name (a build before step 8a refuses: no rows), the
 * three logs initialized (operators 1, 2, 3, usable); both variants must comply (the tree's build aborts the run
 * otherwise: its rows would time a refusal). */
static int ct_init(const bench_build *b, void *memory, size_t size)
{
    (void)size;
    ct_state *s = (ct_state *)memory;
    ct_log_init_fn init = (ct_log_init_fn)dlsym(b->handle, "httpasm_ct_log_init");
    s->check = (ct_check_fn)dlsym(b->handle, "httpasm_ct_check");
    if (init == NULL || s->check == NULL)
        return 1;                                       /* a build before step 8a */
    const uint8_t *keys[3] = { tr_log_a, tr_log_b, tr_rsa_log };
    const size_t lengths[3] = { sizeof tr_log_a, sizeof tr_log_b, sizeof tr_rsa_log };
    int failed = 0;
    for (int i = 0; i < 3; i++) {
        memset(&s->logs[i], 0, sizeof s->logs[i]);
        s->logs[i].key = keys[i];
        s->logs[i].key_length = lengths[i];
        s->logs[i].operator_id = (uint32_t)i + 1;
        s->logs[i].state = HTTPASM_CT_LOG_USABLE;
        failed |= init(&s->logs[i]) != 0;
    }
    for (int v = 0; v < 2 && !failed; v++)
        failed |= ct_run(s, v) != 0;
    if (failed) {
        fprintf(stderr, "bench: rivals: ct: build %s does not find the end entity compliant\n", b->name);
        if (b == bench_first_build())
            abort();
        return 1;
    }
    return 0;
}

/* bench_ct_check: see bench.h. */
void bench_ct_check(const bench_build *b, const bench_case *c, long calls)
{
    int variant = *(const int *)c->data;
    const ct_state *s = (const ct_state *)bench_state(b, ct_variants, sizeof(ct_state), ct_init);
    if (s == NULL)
        return;
    int any = 0;
    for (long i = 0; i < calls; i++)
        any |= ct_run(s, variant);
    if (any != 0) {
        fprintf(stderr, "bench: rivals: ct: build %s found the end entity not compliant\n", b->name);
        abort();
    }
    bench_sink = (size_t)calls;
}

/* OpenSSL's CT functions (libcrypto.so.3), and what its rows share: the logs' store, the issuer as an X509, the NID of
 * the precertificate SCT list extension. */
typedef void *(*ossl_d2i_fn)(void **out, const unsigned char **in, long length);
typedef void (*ossl_free_fn)(void *object);
typedef void *(*ossl_new_fn)(void);
typedef int (*ossl_set_pubkey_fn)(void *x509, void *pkey);
typedef void *(*ossl_ext_d2i_fn)(const void *x509, int nid, int *critical, int *index);
typedef int (*ossl_txt2nid_fn)(const char *text);
typedef int (*ossl_store_load_fn)(void *store, const char *file);
typedef int (*ossl_set1_fn)(void *ctx, void *x509);
typedef void (*ossl_set_store_fn)(void *ctx, void *store);
typedef void (*ossl_set_time_fn)(void *ctx, uint64_t milliseconds);
typedef int (*ossl_validate_fn)(const void *scts, void *ctx);
typedef void *(*ossl_o2i_list_fn)(void **out, const unsigned char **in, size_t length);
typedef int (*ossl_sk_num_fn)(const void *stack);
typedef void *(*ossl_sk_value_fn)(const void *stack, int index);
typedef int (*ossl_sct_set_source_fn)(void *sct, int source);

static struct {
    ossl_d2i_fn d2i_x509;
    ossl_free_fn x509_free, sct_list_free, policy_free;
    ossl_ext_d2i_fn ext_d2i;
    ossl_new_fn policy_new;
    ossl_set1_fn set1_cert, set1_issuer;
    ossl_set_store_fn set_store;
    ossl_set_time_fn set_time;
    ossl_validate_fn validate;
    ossl_o2i_list_fn o2i_list;
    ossl_sk_num_fn sk_num;
    ossl_sk_value_fn sk_value;
    ossl_sct_set_source_fn set_source;
    int nid;                                            /* ct_precert_scts: 1.3.6.1.4.1.11129.2.4.2 */
    void *store;                                        /* the three logs */
    void *issuer;                                       /* an X509 holding tr_issuer's key */
} ct_ossl;

/* ct_base64: data's base64 (RFC 4648 4, padded) at out, NUL-terminated (out: 4 * ceil(n / 3) + 1 octets). */
static void ct_base64(char *out, const uint8_t *data, size_t n)
{
    static const char digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t k = 0;
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)data[i] << 16 | (i + 1 < n ? (uint32_t)data[i + 1] << 8 : 0) | (i + 2 < n ? data[i + 2] : 0);
        out[k++] = digits[v >> 18];
        out[k++] = digits[(v >> 12) & 63];
        out[k++] = i + 1 < n ? digits[(v >> 6) & 63] : '=';
        out[k++] = i + 2 < n ? digits[v & 63] : '=';
    }
    out[k] = '\0';
}

/* ct_openssl_once: OpenSSL's validation of the variant's lists from the certificate's DER, once (see the section's
 * comment). Returns 1 when every SCT validated, else 0. */
static int ct_openssl_once(int variant)
{
    const unsigned char *in = tr_leaf;
    void *x509 = ct_ossl.d2i_x509(NULL, &in, (long)sizeof tr_leaf);
    void *scts = x509 != NULL ? ct_ossl.ext_d2i(x509, ct_ossl.nid, NULL, NULL) : NULL;
    void *ctx = ct_ossl.policy_new();
    int all = scts != NULL && ctx != NULL && ct_ossl.set1_cert(ctx, x509) == 1 && ct_ossl.set1_issuer(ctx, ct_ossl.issuer) == 1;
    if (all) {
        ct_ossl.set_store(ctx, ct_ossl.store);
        ct_ossl.set_time(ctx, (uint64_t)TR_TIME * 1000u);
        all = ct_ossl.validate(scts, ctx) == 1;
        if (variant == CT_WITH_TLS) {
            const unsigned char *list = tr_rsa_tls;
            void *tls = ct_ossl.o2i_list(NULL, &list, sizeof tr_rsa_tls);
            for (int k = 0; tls != NULL && k < ct_ossl.sk_num(tls); k++)
                ct_ossl.set_source(ct_ossl.sk_value(tls, k), 1);    /* SCT_SOURCE_TLS_EXTENSION (ct.h's sct_source_t:
                                                                       1; 2 is the X.509 extension's, a precert
                                                                       entry): an x509 entry */
            all &= tls != NULL && ct_ossl.validate(tls, ctx) == 1;
            ct_ossl.sct_list_free(tls);
        }
    }
    ct_ossl.policy_free(ctx);                           /* (each free takes NULL: nothing) */
    ct_ossl.sct_list_free(scts);
    ct_ossl.x509_free(x509);
    return all;
}

/* openssl_ct_check: ct_openssl_once of the case's variant, `calls` times; a refusal aborts (ct_add probed both). */
static void openssl_ct_check(const bench_build *b, const bench_case *c, long calls)
{
    (void)b;
    int variant = *(const int *)c->data, all = 1;
    for (long i = 0; i < calls; i++)
        all &= ct_openssl_once(variant);
    if (!all) {
        fprintf(stderr, "bench: rivals: ct: OpenSSL did not validate the SCTs\n");
        abort();
    }
    bench_sink = (size_t)calls;
}

static const bench_rival ct_rivals[] = { { "openssl", openssl_ct_check } };

/* ct_openssl: OpenSSL's CT functions found, its store loaded with the three logs, the issuer made; 0, or -1 (the reason
 * on stderr: the rows run without OpenSSL). */
static int ct_openssl(void)
{
    void *crypto = openssl_load() == 0 ? dlopen("libcrypto.so.3", RTLD_NOW | RTLD_LOCAL | RTLD_NOLOAD) : NULL;
    if (crypto == NULL)
        return -1;
    ossl_d2i_fn d2i_pubkey = (ossl_d2i_fn)dlsym(crypto, "d2i_PUBKEY");
    ossl_free_fn pkey_free = (ossl_free_fn)dlsym(crypto, "EVP_PKEY_free");
    ossl_new_fn x509_new = (ossl_new_fn)dlsym(crypto, "X509_new"), store_new = (ossl_new_fn)dlsym(crypto, "CTLOG_STORE_new");
    ossl_set_pubkey_fn set_pubkey = (ossl_set_pubkey_fn)dlsym(crypto, "X509_set_pubkey");
    ossl_txt2nid_fn txt2nid = (ossl_txt2nid_fn)dlsym(crypto, "OBJ_txt2nid");
    ossl_store_load_fn store_load = (ossl_store_load_fn)dlsym(crypto, "CTLOG_STORE_load_file");
    ct_ossl.d2i_x509 = (ossl_d2i_fn)dlsym(crypto, "d2i_X509");
    ct_ossl.x509_free = (ossl_free_fn)dlsym(crypto, "X509_free");
    ct_ossl.sct_list_free = (ossl_free_fn)dlsym(crypto, "SCT_LIST_free");
    ct_ossl.policy_free = (ossl_free_fn)dlsym(crypto, "CT_POLICY_EVAL_CTX_free");
    ct_ossl.ext_d2i = (ossl_ext_d2i_fn)dlsym(crypto, "X509_get_ext_d2i");
    ct_ossl.policy_new = (ossl_new_fn)dlsym(crypto, "CT_POLICY_EVAL_CTX_new");
    ct_ossl.set1_cert = (ossl_set1_fn)dlsym(crypto, "CT_POLICY_EVAL_CTX_set1_cert");
    ct_ossl.set1_issuer = (ossl_set1_fn)dlsym(crypto, "CT_POLICY_EVAL_CTX_set1_issuer");
    ct_ossl.set_store = (ossl_set_store_fn)dlsym(crypto, "CT_POLICY_EVAL_CTX_set_shared_CTLOG_STORE");
    ct_ossl.set_time = (ossl_set_time_fn)dlsym(crypto, "CT_POLICY_EVAL_CTX_set_time");
    ct_ossl.validate = (ossl_validate_fn)dlsym(crypto, "SCT_LIST_validate");
    ct_ossl.o2i_list = (ossl_o2i_list_fn)dlsym(crypto, "o2i_SCT_LIST");
    ct_ossl.sk_num = (ossl_sk_num_fn)dlsym(crypto, "OPENSSL_sk_num");
    ct_ossl.sk_value = (ossl_sk_value_fn)dlsym(crypto, "OPENSSL_sk_value");
    ct_ossl.set_source = (ossl_sct_set_source_fn)dlsym(crypto, "SCT_set_source");
    if (d2i_pubkey == NULL || pkey_free == NULL || x509_new == NULL || store_new == NULL || set_pubkey == NULL || txt2nid == NULL
        || store_load == NULL || ct_ossl.d2i_x509 == NULL || ct_ossl.x509_free == NULL || ct_ossl.sct_list_free == NULL
        || ct_ossl.policy_free == NULL || ct_ossl.ext_d2i == NULL || ct_ossl.policy_new == NULL || ct_ossl.set1_cert == NULL
        || ct_ossl.set1_issuer == NULL || ct_ossl.set_store == NULL || ct_ossl.set_time == NULL || ct_ossl.validate == NULL
        || ct_ossl.o2i_list == NULL || ct_ossl.sk_num == NULL || ct_ossl.sk_value == NULL || ct_ossl.set_source == NULL) {
        fprintf(stderr, "bench: rivals: ct: libcrypto.so.3 lacks a CT function: no OpenSSL row\n");
        return -1;
    }
    ct_ossl.nid = txt2nid("1.3.6.1.4.1.11129.2.4.2");
    /* the issuer: an X509 holding its key alone (all OpenSSL takes of it for a precertificate's entry) */
    const unsigned char *in = tr_issuer;
    void *pkey = d2i_pubkey(NULL, &in, (long)sizeof tr_issuer);
    ct_ossl.issuer = x509_new();
    int ready = ct_ossl.nid > 0 && pkey != NULL && ct_ossl.issuer != NULL && set_pubkey(ct_ossl.issuer, pkey) == 1;
    pkey_free(pkey);                                    /* (X509_set_pubkey kept its own reference) */
    /* the store: the three logs in OpenSSL's log list format, loaded from a file of this process's */
    char path[64], key[512];
    snprintf(path, sizeof path, "/tmp/httpasm-bench-ct-%ld.cnf", (long)getpid());
    FILE *f = ready ? fopen(path, "w") : NULL;
    if (f != NULL) {
        const uint8_t *keys[3] = { tr_log_a, tr_log_b, tr_rsa_log };
        const size_t lengths[3] = { sizeof tr_log_a, sizeof tr_log_b, sizeof tr_rsa_log };
        fputs("enabled_logs = a,b,rsa\n", f);
        for (int i = 0; i < 3; i++) {
            ct_base64(key, keys[i], lengths[i]);
            fprintf(f, "\n[%s]\ndescription = %s\nkey = %s\n", i == 0 ? "a" : i == 1 ? "b" : "rsa", i == 0 ? "a" : i == 1 ? "b" : "rsa", key);
        }
        ready = fclose(f) == 0;
        ct_ossl.store = ready ? store_new() : NULL;
        ready = ct_ossl.store != NULL && store_load(ct_ossl.store, path) == 1;
        remove(path);
    } else {
        ready = 0;
    }
    if (!ready) {
        fprintf(stderr, "bench: rivals: ct: OpenSSL's issuer or log store could not be made: no OpenSSL row\n");
        return -1;
    }
    return 0;
}

/* ct_add: the two CT cases - OpenSSL beside them when its CT functions load and it validates both variants' SCTs (or
 * its rows would time a refusal). */
static void ct_add(void)
{
    int openssl = ct_openssl() == 0;
    if (openssl && !(ct_openssl_once(CT_EMBEDDED) && ct_openssl_once(CT_WITH_TLS))) {
        fprintf(stderr, "bench: rivals: ct: OpenSSL does not validate the end entity's SCTs: no OpenSSL row\n");
        openssl = 0;
    }
    add("ct_check", "Let's Encrypt's end entity: its two embedded SCTs (P-256), the default policy", &ct_variants[CT_EMBEDDED],
        sizeof tr_leaf, bench_ct_check, openssl ? ct_rivals : NULL, openssl ? 1 : 0);
    add("ct_check", "the same, and an RSA-2048 log's SCT by TLS (three signatures)", &ct_variants[CT_WITH_TLS], sizeof tr_leaf,
        bench_ct_check, openssl ? ct_rivals : NULL, openssl ? 1 : 0);
}

/* add: registers one rivals case. name, input, data, length: as bench_case's (the octets are the
 * length); run: HttpAsm's batch; rivals, count: the rivals beside it. */
static void add(const char *name, const char *input, const void *data, size_t length, bench_batch run, const bench_rival *rivals,
                size_t count)
{
    bench_case c;
    memset(&c, 0, sizeof c);
    c.suite = "rivals";
    c.name = name;
    c.input = input;
    c.data = data;
    c.length = length;
    c.octets = length;
    c.ours = run;
    c.tiers = BENCH_TIERS_BEST_V1;
    c.rivals = rivals;
    c.rival_count = count;
    bench_add(&c);
}

/* bench_suite_rivals: registers the suite's cases (bench.h); the HPACK case only when the block
 * and nghttp2's decoder could be made (it says why on stderr when not). */
void bench_suite_rivals(void)
{
    size_t n = sizeof h1_rivals / sizeof h1_rivals[0];
    add("h1_request", "small GET", bench_small_request, sizeof bench_small_request - 1, bench_h1_request, h1_rivals, n);
    add("h1_request", "browser GET", bench_browser_request, sizeof bench_browser_request - 1, bench_h1_request, h1_rivals, n);
    add("h1_request", "API POST", bench_api_request, sizeof bench_api_request - 1, bench_h1_request, h1_rivals, n);
    size_t response_length;
    const uint8_t *response = bench_response(&response_length);
    add("h1_response", "typical response head", response, response_length, bench_h1_response, h1_response_rivals,
        sizeof h1_response_rivals / sizeof h1_response_rivals[0]);
    const uint8_t *sha = bench_sha_input();
    int openssl = openssl_load() == 0;      /* without libcrypto the cases run with no rival */
    for (size_t i = 0; i < sizeof sha_lengths / sizeof sha_lengths[0]; i++)
        add("sha256", sha_labels[i], sha, sha_lengths[i], bench_sha256, openssl ? sha256_rivals : NULL,
            openssl ? sizeof sha256_rivals / sizeof sha256_rivals[0] : 0);
    int sha3 = openssl_load_sha3() == 0;
    for (size_t i = 0; i < sizeof sha_lengths / sizeof sha_lengths[0]; i++) {
        add("sha3_256", sha_labels[i], sha, sha_lengths[i], bench_sha3_256, sha3 ? sha3_256_rivals : NULL, sha3 ? 1 : 0);
        add("shake128", sha_labels[i], sha, sha_lengths[i], bench_shake128, sha3 ? shake128_rivals : NULL, sha3 ? 1 : 0);
    }
    int sha512 = openssl_load_sha512() == 0;
    for (size_t i = 0; i < sizeof sha_lengths / sizeof sha_lengths[0]; i++)
        add("sha512", sha_labels[i], sha, sha_lengths[i], bench_sha512, sha512 ? sha512_rivals : NULL,
            sha512 ? sizeof sha512_rivals / sizeof sha512_rivals[0] : 0);
    for (size_t i = 0; i < 2; i++)          /* 64 octets and 1 KiB: a transcript's and a record's sizes */
        add("sha384", sha_labels[i], sha, sha_lengths[i], bench_sha384, sha512 ? sha384_rivals : NULL,
            sha512 ? sizeof sha384_rivals / sizeof sha384_rivals[0] : 0);
    int hmac = openssl_load_hmac() == 0;
    for (size_t i = 0; i < 2; i++)          /* 64 octets and 1 KiB: a record's MAC-sized inputs */
        add("hmac_sha256", sha_labels[i], sha, sha_lengths[i], bench_hmac_sha256, hmac ? hmac_rivals : NULL,
            hmac ? sizeof hmac_rivals / sizeof hmac_rivals[0] : 0);
    int sha1 = openssl_load_sha1() == 0;    /* M3 step 2 */
    for (size_t i = 0; i < sizeof sha_lengths / sizeof sha_lengths[0]; i++)
        add("sha1", sha_labels[i], sha, sha_lengths[i], bench_sha1, sha1 ? sha1_rivals : NULL, sha1 ? 1 : 0);
    for (size_t i = 0; i < 2; i++)          /* 64 octets and 1 KiB: PBKDF2's blocks are 20-octet MACs */
        add("hmac_sha1", sha_labels[i], sha, sha_lengths[i], bench_hmac_sha1, sha1 ? hmac_sha1_rivals : NULL, sha1 ? 1 : 0);
    int cbc = openssl_load_cbc() == 0;      /* M3 step 2: 1 KiB (a key bag's size) and 16 KiB */
    for (size_t i = 1; i < 3; i++) {
        add("aes128_cbc_decrypt", sha_labels[i], sha, sha_lengths[i], bench_aes128_cbc_decrypt, cbc ? aes128_cbc_decrypt_rivals : NULL,
            cbc ? 1 : 0);
        add("aes256_cbc_decrypt", sha_labels[i], sha, sha_lengths[i], bench_aes256_cbc_decrypt, cbc ? aes256_cbc_decrypt_rivals : NULL,
            cbc ? 1 : 0);
    }
    add("aes128_cbc_encrypt", sha_labels[1], sha, sha_lengths[1], bench_aes128_cbc_encrypt, cbc ? aes128_cbc_encrypt_rivals : NULL,
        cbc ? 1 : 0);
    int rc2 = openssl_load_rc2() == 0;      /* M3 step 2: an old .pfx's bag (1 KiB), and 16 KiB */
    for (size_t i = 1; i < 3; i++) {
        add("rc2_40_cbc_decrypt", sha_labels[i], sha, sha_lengths[i], bench_rc2_40_cbc_decrypt, rc2 ? rc2_40_cbc_decrypt_rivals : NULL,
            rc2 ? 1 : 0);
        add("rc2_128_cbc_decrypt", sha_labels[i], sha, sha_lengths[i], bench_rc2_128_cbc_decrypt, rc2 ? rc2_128_cbc_decrypt_rivals : NULL,
            rc2 ? 1 : 0);
    }
    int des = openssl_load_des() == 0;      /* M3 step 2: a key bag (1 KiB: one 128-block pass), 16 KiB */
    for (size_t i = 1; i < 3; i++)
        add("des_ede3_cbc_decrypt", sha_labels[i], sha, sha_lengths[i], bench_des_ede3_cbc_decrypt, des ? des_rivals : NULL, des ? 1 : 0);
    int pem = openssl_load_pem() == 0;      /* M3 step 3: a key's DER (1 KiB), a chain's (16 KiB) */
    for (size_t i = 1; i < 3; i++)
        add("pem_write", sha_labels[i], sha, sha_lengths[i], bench_pem_write, pem ? pem_rivals : NULL, pem ? 1 : 0);
    int names = openssl_load_names() == 0;  /* M3 step 4a: two names, octets to verdict */
    names_make();
    for (size_t i = 0; i < 4; i++)
        add("name_equal", name_labels[i], name_cases[i], name_case_lengths[i], bench_name_equal, names ? name_rivals : NULL, names ? 1 : 0);
    int certificates = openssl_load_certificates() == 0;    /* M3 step 4b: a certificate's octets to its extensions */
    for (int i = 0; i < 4; i++) {
        cx_make(i);
        int both = certificates && cx_check_openssl(i) == 0;
        add("certificate_extensions", cx_labels[i], cx_cases[i], cx_lengths[i], bench_certificate_extensions, both ? cx_rivals : NULL, both ? 1 : 0);
    }
    int crls = openssl_load_crls() == 0;    /* M3 step 4c: a CRL's octets to one serial's answer */
    for (int i = 0; i < 2; i++) {
        if (cl_make(i) == 0)
            add("crl_lookup", cl_labels[i], cl_cases[i], cl_lengths[i], bench_crl_lookup, crls ? cl_rivals : NULL, crls ? 1 : 0);
    }
    p12_add();                              /* M3 step 5: .pfx files, the KDF, an encrypted key */
    cs_add();                               /* M3 step 6a: a certificate's signature under each algorithm */
    ts_add();                               /* M3 step 6b: the system bundle into a store, and a search of it */
    pr_add();                               /* the PEM reader (v2: sixteen characters a step) */
    pv_add();                               /* M3 step 6c: a server's chain validated from its root */
    rv_add();                               /* M3 step 7a: CRLs - their store, lookups, a path with them */
    oc_add();                               /* M3 step 7b: OCSP - a response read, a path judged by responses */
    fe_add();                               /* M3 step 7d: a URI read, a fetch on loopback */
    p7_add();                               /* M3 step 7d: a certs-only .p7c read (rv_add read its certificates) */
    ol_add();                               /* M3 step 7d: the online verification, its cache filled first */
    ct_add();                               /* M3 step 8a: Certificate Transparency, an end entity's SCTs judged */
    id_add();                               /* M3 step 6e: its leaf's service identity (pv_add read the leaf) */
    lb_add();                               /* M3 step 6g: x509-limbo's suite, when BENCH_LIMBO names it */
    int pbkdf2 = openssl_load_pbkdf2() == 0;
    add("pbkdf2_hmac_sha256", "2048 iterations, 32 octets", sha, 32, bench_pbkdf2_sha256, pbkdf2 ? pbkdf2_sha256_rivals : NULL, pbkdf2 ? 1 : 0);
    add("pbkdf2_hmac_sha1", "2048 iterations, 32 octets", sha, 32, bench_pbkdf2_sha1, pbkdf2 ? pbkdf2_sha1_rivals : NULL, pbkdf2 ? 1 : 0);
    int prf = openssl_load_prf() == 0;      /* M3 step 2: TLS 1.2's master secret, 48 octets */
    add("tls12_prf_sha256", "master secret, 48 octets", sha, 48, bench_tls12_prf_sha256, prf ? prf_sha256_rivals : NULL, prf ? 1 : 0);
    add("tls12_prf_sha384", "master secret, 48 octets", sha, 48, bench_tls12_prf_sha384, prf ? prf_sha384_rivals : NULL, prf ? 1 : 0);
    int aes = openssl_load_aes() == 0;
    for (size_t key = 16; key <= 32; key += 16) {
        bench_case c;                       /* by hand: the key's length is c.length, a call's octets 16 */
        memset(&c, 0, sizeof c);
        c.suite = "rivals";
        c.name = "aes_encrypt_block";
        c.input = key == 16 ? "AES-128 block" : "AES-256 block";
        c.data = sha;
        c.length = key;
        c.octets = 16;
        c.ours = bench_aes_block;
        c.tiers = BENCH_TIERS_BEST_V1;
        c.rivals = aes ? aes_rivals : NULL;
        c.rival_count = aes ? sizeof aes_rivals / sizeof aes_rivals[0] : 0;
        bench_add(&c);
    }
    int gcm = openssl_load_gcm() == 0;
    for (size_t i = 0; i < sizeof sha_lengths / sizeof sha_lengths[0]; i++)
        add("aes_128_gcm_seal", sha_labels[i], sha, sha_lengths[i], bench_gcm128_seal, gcm ? gcm128_rivals : NULL,
            gcm ? sizeof gcm128_rivals / sizeof gcm128_rivals[0] : 0);
    for (size_t i = 1; i < sizeof sha_lengths / sizeof sha_lengths[0]; i++)
        add("aes_256_gcm_seal", sha_labels[i], sha, sha_lengths[i], bench_gcm256_seal, gcm ? gcm256_rivals : NULL,
            gcm ? sizeof gcm256_rivals / sizeof gcm256_rivals[0] : 0);
    /* (M2 step 6g) the receiver's side: what every record a TLS connection takes costs */
    for (size_t i = 0; i < sizeof sha_lengths / sizeof sha_lengths[0]; i++)
        add("aes_128_gcm_open", sha_labels[i], sha, sha_lengths[i], bench_gcm128_open, gcm ? gcm128_open_rivals : NULL,
            gcm ? sizeof gcm128_open_rivals / sizeof gcm128_open_rivals[0] : 0);
    for (size_t i = 1; i < sizeof sha_lengths / sizeof sha_lengths[0]; i++)
        add("aes_256_gcm_open", sha_labels[i], sha, sha_lengths[i], bench_gcm256_open, gcm ? gcm256_open_rivals : NULL,
            gcm ? sizeof gcm256_open_rivals / sizeof gcm256_open_rivals[0] : 0);
    int chacha = openssl_load_chacha() == 0;
    for (size_t i = 0; i < sizeof sha_lengths / sizeof sha_lengths[0]; i++)
        add("chacha20_poly1305_seal", sha_labels[i], sha, sha_lengths[i], bench_chacha_seal, chacha ? chacha_rivals : NULL,
            chacha ? sizeof chacha_rivals / sizeof chacha_rivals[0] : 0);
    for (size_t i = 0; i < sizeof sha_lengths / sizeof sha_lengths[0]; i++)
        add("chacha20_poly1305_open", sha_labels[i], sha, sha_lengths[i], bench_chacha_open, chacha ? chacha_open_rivals : NULL,
            chacha ? sizeof chacha_open_rivals / sizeof chacha_open_rivals[0] : 0);
    int x25519 = openssl_load_x25519() == 0;
    static const struct {
        const char *name, *input;
        bench_batch ours;
        const bench_rival *rivals;
    } x25519_cases[] = {
        { "x25519", "shared secret", bench_x25519, x25519_rivals },
        { "x25519_public_key", "public key", bench_x25519_public_key, x25519_public_key_rivals },
        { "x25519_key_share", "public key + shared secret", bench_x25519_share, x25519_share_rivals },
    };
    for (size_t i = 0; i < sizeof x25519_cases / sizeof x25519_cases[0]; i++) {
        bench_case c;                       /* by hand: one operation a call, no octets to rate */
        memset(&c, 0, sizeof c);
        c.suite = "rivals";
        c.name = x25519_cases[i].name;
        c.input = x25519_cases[i].input;
        c.data = sha;
        c.length = 64;
        c.octets = 0;
        c.ours = x25519_cases[i].ours;
        c.tiers = BENCH_TIERS_BEST_V1;
        c.rivals = x25519 ? x25519_cases[i].rivals : NULL;
        c.rival_count = x25519 ? 1 : 0;
        bench_add(&c);
    }
    static const struct {
        const char *name, *input;
        bench_batch ours;
        const bench_rival *rivals;
    } x448_cases[] = {
        { "x448", "shared secret", bench_x448, x448_rivals },
        { "x448_public_key", "public key", bench_x448_public_key, x448_public_key_rivals },
        { "x448_key_share", "public key + shared secret", bench_x448_share, x448_share_rivals },
    };
    for (size_t i = 0; i < sizeof x448_cases / sizeof x448_cases[0]; i++) {
        bench_case c;                       /* by hand: one operation a call, no octets to rate */
        memset(&c, 0, sizeof c);
        c.suite = "rivals";
        c.name = x448_cases[i].name;
        c.input = x448_cases[i].input;
        c.data = sha;                       /* the scalar (56 octets), then the peer's u (any 56 are one) */
        c.length = 112;
        c.octets = 0;
        c.ours = x448_cases[i].ours;
        c.tiers = BENCH_TIERS_BEST_V1;
        c.rivals = x25519 ? x448_cases[i].rivals : NULL;   /* (openssl_load_x25519 loaded the EVP functions) */
        c.rival_count = x25519 ? 1 : 0;
        bench_add(&c);
    }
    int p256 = openssl_load_p256() == 0;
    static const struct {
        const char *name, *input;
        bench_batch ours;
        const bench_rival *rivals;
    } p256_cases[] = {
        { "p256_ecdh", "shared secret", bench_p256_ecdh, p256_ecdh_rivals },
        { "p256_public_key", "public key", bench_p256_public_key, p256_public_key_rivals },
        { "p256_key_share", "key drawn + public key + shared secret", bench_p256_share, p256_share_rivals },
        { "p256_sign", "ECDSA signature (SHA-256 digest)", bench_p256_sign, p256_sign_rivals },
        { "p256_verify", "ECDSA verification", bench_p256_verify, p256_verify_rivals },
    };
    for (size_t i = 0; i < sizeof p256_cases / sizeof p256_cases[0]; i++) {
        bench_case c;                       /* by hand: one operation a call, no octets to rate */
        memset(&c, 0, sizeof c);
        c.suite = "rivals";
        c.name = p256_cases[i].name;
        c.input = p256_cases[i].input;
        c.data = p256_input;
        c.length = sizeof p256_input;
        c.octets = 0;
        c.ours = p256_cases[i].ours;
        c.tiers = BENCH_TIERS_BEST_V1;
        c.rivals = p256 ? p256_cases[i].rivals : NULL;
        c.rival_count = p256 ? 1 : 0;
        bench_add(&c);
    }
    static const struct {
        const char *name, *input;
        bench_batch ours;
        const bench_rival *rivals;
    } p384_cases[] = {
        { "p384_ecdh", "shared secret", bench_p384_ecdh, p384_ecdh_rivals },
        { "p384_public_key", "public key", bench_p384_public_key, p384_public_key_rivals },
        { "p384_key_share", "key drawn + public key + shared secret", bench_p384_share, p384_share_rivals },
        { "p384_sign", "ECDSA signature (SHA-384 digest)", bench_p384_sign, p384_sign_rivals },
        { "p384_verify", "ECDSA verification", bench_p384_verify, p384_verify_rivals },
    };
    for (size_t i = 0; i < sizeof p384_cases / sizeof p384_cases[0]; i++) {
        bench_case c;                       /* by hand: one operation a call, no octets to rate */
        memset(&c, 0, sizeof c);
        c.suite = "rivals";
        c.name = p384_cases[i].name;
        c.input = p384_cases[i].input;
        c.data = p384_input;
        c.length = sizeof p384_input;
        c.octets = 0;
        c.ours = p384_cases[i].ours;
        c.tiers = BENCH_TIERS_BEST_V1;
        c.rivals = p256 ? p384_cases[i].rivals : NULL;  /* (P-256's loading brought the functions) */
        c.rival_count = p256 ? 1 : 0;
        bench_add(&c);
    }
    static const struct {
        const char *name, *input;
        bench_batch ours;
        const bench_rival *rivals;
    } p521_cases[] = {
        { "p521_ecdh", "shared secret", bench_p521_ecdh, p521_ecdh_rivals },
        { "p521_public_key", "public key", bench_p521_public_key, p521_public_key_rivals },
        { "p521_key_share", "key drawn + public key + shared secret", bench_p521_share, p521_share_rivals },
        { "p521_sign", "ECDSA signature (SHA-512 digest)", bench_p521_sign, p521_sign_rivals },
        { "p521_verify", "ECDSA verification", bench_p521_verify, p521_verify_rivals },
    };
    for (size_t i = 0; i < sizeof p521_cases / sizeof p521_cases[0]; i++) {
        bench_case c;                       /* by hand: one operation a call, no octets to rate */
        memset(&c, 0, sizeof c);
        c.suite = "rivals";
        c.name = p521_cases[i].name;
        c.input = p521_cases[i].input;
        c.data = p521_input;
        c.length = sizeof p521_input;
        c.octets = 0;
        c.ours = p521_cases[i].ours;
        c.tiers = BENCH_TIERS_BEST_V1;
        c.rivals = p256 ? p521_cases[i].rivals : NULL;  /* (P-256's loading brought the functions) */
        c.rival_count = p256 ? 1 : 0;
        bench_add(&c);
    }
    static const struct {
        const char *name, *input;
        size_t set;
        bench_batch ours;
        const bench_rival *rivals;
    } mlkem_cases[] = {
        { "mlkem768_keypair", "key pair from a seed", 768, bench_mlkem_keypair, mlkem_keypair_rivals },
        { "mlkem768_encaps", "encapsulation", 768, bench_mlkem_encaps, mlkem_encaps_rivals },
        { "mlkem768_decaps", "decapsulation", 768, bench_mlkem_decaps, mlkem_decaps_rivals },
        { "mlkem1024_keypair", "key pair from a seed", 1024, bench_mlkem_keypair, mlkem_keypair_rivals },
        { "mlkem1024_encaps", "encapsulation", 1024, bench_mlkem_encaps, mlkem_encaps_rivals },
        { "mlkem1024_decaps", "decapsulation", 1024, bench_mlkem_decaps, mlkem_decaps_rivals },
    };
    for (size_t i = 0; i < sizeof mlkem_cases / sizeof mlkem_cases[0]; i++) {
        bench_case c;                       /* by hand: one operation a call; the length is the set */
        memset(&c, 0, sizeof c);
        c.suite = "rivals";
        c.name = mlkem_cases[i].name;
        c.input = mlkem_cases[i].input;
        c.data = bench_mlkem_input();
        c.length = mlkem_cases[i].set;
        c.octets = 0;
        c.ours = mlkem_cases[i].ours;
        c.tiers = BENCH_TIERS_BEST_V1;
        c.rivals = mlkem_cases[i].rivals;
        c.rival_count = 1;
        bench_add(&c);
    }
    int ffdhe = openssl_load_ffdhe() == 0;
    static const struct {
        const char *name, *input;
        size_t bits;
        bench_batch ours;
        const bench_rival *rivals;
    } ffdhe_cases[] = {
        { "ffdhe2048_public_key", "public key (225-bit exponent)", 2048, bench_ffdhe_public_key, ffdhe_public_key_rivals },
        { "ffdhe2048_shared", "shared secret (225-bit exponent)", 2048, bench_ffdhe_shared, ffdhe_shared_rivals },
        { "ffdhe3072_public_key", "public key (275-bit exponent)", 3072, bench_ffdhe_public_key, ffdhe_public_key_rivals },
        { "ffdhe3072_shared", "shared secret (275-bit exponent)", 3072, bench_ffdhe_shared, ffdhe_shared_rivals },
        { "ffdhe4096_public_key", "public key (325-bit exponent)", 4096, bench_ffdhe_public_key, ffdhe_public_key_rivals },
        { "ffdhe4096_shared", "shared secret (325-bit exponent)", 4096, bench_ffdhe_shared, ffdhe_shared_rivals },
    };
    for (size_t i = 0; i < sizeof ffdhe_cases / sizeof ffdhe_cases[0]; i++) {
        bench_case c;                       /* by hand: one operation a call; the length is the group */
        memset(&c, 0, sizeof c);
        c.suite = "rivals";
        c.name = ffdhe_cases[i].name;
        c.input = ffdhe_cases[i].input;
        c.data = ffdhe_data();
        c.length = ffdhe_cases[i].bits;
        c.octets = 0;
        c.ours = ffdhe_cases[i].ours;
        c.tiers = BENCH_TIERS_BEST_V1;
        c.rivals = ffdhe ? ffdhe_cases[i].rivals : NULL;
        c.rival_count = ffdhe ? 1 : 0;
        bench_add(&c);
    }
    int ed25519 = openssl_load_ed25519() == 0;
    static const struct {
        const char *name, *input;
        bench_batch ours;
        const bench_rival *rivals;
    } ed25519_cases[] = {
        { "ed25519_public_key", "public key", bench_ed25519_public_key, ed25519_public_key_rivals },
        { "ed25519_sign", "signature (130-octet CertificateVerify content)", bench_ed25519_sign, ed25519_sign_rivals },
        { "ed25519_verify", "verification (130-octet CertificateVerify content)", bench_ed25519_verify, ed25519_verify_rivals },
    };
    for (size_t i = 0; i < sizeof ed25519_cases / sizeof ed25519_cases[0]; i++) {
        bench_case c;                       /* by hand: one operation a call, no octets to rate */
        memset(&c, 0, sizeof c);
        c.suite = "rivals";
        c.name = ed25519_cases[i].name;
        c.input = ed25519_cases[i].input;
        c.data = bench_ed25519_input();
        c.length = 32 + BENCH_ED25519_MESSAGE;
        c.octets = 0;
        c.ours = ed25519_cases[i].ours;
        c.tiers = BENCH_TIERS_BEST_V1;
        c.rivals = ed25519 ? ed25519_cases[i].rivals : NULL;
        c.rival_count = ed25519 ? 1 : 0;
        bench_add(&c);
    }
    static const struct {
        const char *name, *input;
        bench_batch ours;
        const bench_rival *rivals;
    } ed448_cases[] = {
        { "ed448_public_key", "public key", bench_ed448_public_key, ed448_public_key_rivals },
        { "ed448_sign", "signature (130-octet CertificateVerify content)", bench_ed448_sign, ed448_sign_rivals },
        { "ed448_verify", "verification (130-octet CertificateVerify content)", bench_ed448_verify, ed448_verify_rivals },
    };
    for (size_t i = 0; i < sizeof ed448_cases / sizeof ed448_cases[0]; i++) {
        bench_case c;                       /* by hand: one operation a call, no octets to rate */
        memset(&c, 0, sizeof c);
        c.suite = "rivals";
        c.name = ed448_cases[i].name;
        c.input = ed448_cases[i].input;
        c.data = bench_ed448_input();
        c.length = 57 + BENCH_ED25519_MESSAGE;
        c.octets = 0;
        c.ours = ed448_cases[i].ours;
        c.tiers = BENCH_TIERS_BEST_V1;
        c.rivals = ed25519 ? ed448_cases[i].rivals : NULL;   /* (openssl_load_ed25519 loaded the EVP functions) */
        c.rival_count = ed25519 ? 1 : 0;
        bench_add(&c);
    }
    int rsa = openssl_load_rsa() == 0;
    static const char *const rsa_labels[] = { "2048-bit, PKCS#1 v1.5 SHA-256", "3072-bit, PKCS#1 v1.5 SHA-256",
                                              "4096-bit, PKCS#1 v1.5 SHA-256" };
    static const struct {
        const char *name;
        bench_batch ours;
        const bench_rival *rivals;
    } rsa_cases[] = {
        { "rsa_verify", bench_rsa_verify, rsa_verify_rivals },
        { "rsa_init_verify", bench_rsa_init_verify, rsa_init_verify_rivals },
        { "rsa_key_init", bench_rsa_init, NULL },
    };
    for (size_t i = 0; i < sizeof rsa_cases / sizeof rsa_cases[0]; i++) {
        for (size_t size = 0; size < 3; size++) {
            bench_case c;                   /* by hand: one operation a call, no octets to rate */
            memset(&c, 0, sizeof c);
            c.suite = "rivals";
            c.name = rsa_cases[i].name;
            c.input = rsa_labels[size];
            c.data = (const uint8_t *)bench_rsa_input(size);
            c.length = sizeof(bench_rsa_vector);
            c.octets = 0;
            c.ours = rsa_cases[i].ours;
            c.tiers = BENCH_TIERS_BEST_V1;
            c.rivals = rsa && rsa_cases[i].rivals ? rsa_cases[i].rivals : NULL;
            c.rival_count = c.rivals ? 1 : 0;
            bench_add(&c);
        }
    }
    int rsa_sign = rsa && openssl_load_rsa_sign() == 0;
    static const char *const rsa_pss_labels[] = { "2048-bit, PSS SHA-256, 32-octet salt", "3072-bit, PSS SHA-256, 32-octet salt",
                                                  "4096-bit, PSS SHA-256, 32-octet salt" };
    static const char *const rsa_key_labels[] = { "2048-bit key (CRT numbers)", "3072-bit key (CRT numbers)",
                                                  "4096-bit key (CRT numbers)" };
    static const struct {
        const char *name;
        bench_batch ours;
        const bench_rival *rivals;
        const char *const *labels;
    } rsa_sign_cases[] = {
        { "rsa_sign", bench_rsa_sign_pkcs1, rsa_sign_rivals, rsa_labels },
        { "rsa_sign_pss", bench_rsa_sign_pss, rsa_sign_pss_rivals, rsa_pss_labels },
        { "rsa_private_key_init", bench_rsa_private_init, NULL, rsa_key_labels },
    };
    for (size_t i = 0; i < sizeof rsa_sign_cases / sizeof rsa_sign_cases[0]; i++) {
        for (size_t size = 0; size < 3; size++) {
            bench_case c;                   /* by hand: one operation a call, no octets to rate */
            memset(&c, 0, sizeof c);
            c.suite = "rivals";
            c.name = rsa_sign_cases[i].name;
            c.input = rsa_sign_cases[i].labels[size];
            c.data = (const uint8_t *)bench_rsa_private_input(size);
            c.length = sizeof(bench_rsa_private_vector);
            c.octets = 0;
            c.ours = rsa_sign_cases[i].ours;
            c.tiers = BENCH_TIERS_BEST_V1;
            c.rivals = rsa_sign && rsa_sign_cases[i].rivals ? rsa_sign_cases[i].rivals : NULL;
            c.rival_count = c.rivals ? 1 : 0;
            bench_add(&c);
        }
    }
    int hmac384 = openssl_load_hmac384() == 0;
    for (size_t i = 0; i < 2; i++)
        add("hmac_sha384", sha_labels[i], sha, sha_lengths[i], bench_hmac_sha384, hmac384 ? hmac384_rivals : NULL,
            hmac384 ? sizeof hmac384_rivals / sizeof hmac384_rivals[0] : 0);
    int hmac512 = openssl_load_hmac512() == 0;
    for (size_t i = 0; i < 2; i++)
        add("hmac_sha512", sha_labels[i], sha, sha_lengths[i], bench_hmac_sha512, hmac512 ? hmac512_rivals : NULL,
            hmac512 ? sizeof hmac512_rivals / sizeof hmac512_rivals[0] : 0);
    const uint8_t *hpack_block;
    size_t hpack_length;
    if (bench_hpack_block(&hpack_block, &hpack_length) != 0 || nghttp2_hd_inflate_new(&theirs) != 0) {
        fprintf(stderr, "bench: rivals: no HPACK block or nghttp2 decoder: the HPACK case is left out\n");
        return;
    }
    add("hpack_decode", "browser request's block", hpack_block, hpack_length, bench_hpack_decode, hpack_rivals,
        sizeof hpack_rivals / sizeof hpack_rivals[0]);
}
