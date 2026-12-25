/*
 * fetch.c - fuzzes fetch.asm (M3 step 7d) end to end: httpasm_fetch and httpasm_ocsp_fetch to a server thread in this
 * process, which reads the fetch's request, keeps it, answers with the input's octets and closes. A fetcher that reads a
 * response otherwise than the client and the parsers, misjudges a body against its room, reads Cache-Control otherwise
 * than RFC 9111 has it, or sends an OCSP request otherwise than RFC 9919 6 says, is caught here.
 *
 * The input: octet 0 is the control - bits 0-1 the room (the whole input, none, 8 octets, half the answer), bit 2 an
 * OCSP fetch (else a GET), bit 3 HTTPASM_FETCH_NO_CACHE, bits 4-7 the responder URI's path length (16 octets a step);
 * octet 1 the OCSP request's length (1 to 64), whose octets follow; the rest is the server's whole answer.
 *
 * For every input it requires:
 *   - the request as the rules say: a GET's "GET /x"; an OCSP request as GET to the path, a "/" (unless the path ends
 *     in one) and its base64 with "+", "/" and "=" percent-encoded when that whole URL is 255 octets or fewer, else as
 *     POST to the path with Content-Type: application/ocsp-request and the request as its body - the result's POST
 *     flag saying which; Host 127.0.0.1 and the port; Connection: close; Cache-Control and Pragma no-cache exactly
 *     when asked;
 *   - the answer as the parsers read it (client.c's oracle, the same code): a valid final response with status 200
 *     gives its body when it fits the room (its octets, the result's length, max_age and flags as this file's own
 *     reading of Cache-Control and Age says), -EMSGSIZE when it does not; another status -HTTPASM_ERROR_FETCH_STATUS
 *     with the status in the result; an answer the parsers find incomplete or invalid a failure (never a body, never
 *     a status verdict, never a timeout: the server always ends);
 *   - the result whole: its address loopback, its port the server's, its reserved 0.
 */
#include "fuzz.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

enum { MAX_FIELDS = 128, REQUEST_HEAD = 16384 };

static int listener;
static uint16_t port;
/* The handshake between an input and the server thread (as client.c's): the answer is the harness's own copy, and an
 * input waits for its connection to be served to the end before it returns. The server keeps the request it read. */
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t ready = PTHREAD_COND_INITIALIZER, done = PTHREAD_COND_INITIALIZER;
static uint8_t answer[FUZZ_MAX];
static size_t answer_length;
static int answer_pending, served;
static char request_head[REQUEST_HEAD + 1];
static size_t request_head_length;
static uint8_t request_body[4096];
static size_t request_body_length;

/* serve: the server thread: per connection, reads the request (its head, then the body its Content-Length names),
 * keeps it, sends the current answer, half-closes, and drains until the client closes. */
static void *serve(void *unused)
{
    (void)unused;
    for (;;) {
        int fd = accept(listener, NULL, NULL);
        if (fd < 0)
            continue;
        pthread_mutex_lock(&lock);
        while (!answer_pending)
            pthread_cond_wait(&ready, &lock);
        size_t n = answer_length;
        answer_pending = 0;
        pthread_mutex_unlock(&lock);
        static uint8_t in[REQUEST_HEAD + sizeof request_body];
        size_t got = 0, head_end = 0;
        while (got < sizeof in) {
            ssize_t r = recv(fd, in + got, sizeof in - got, 0);
            if (r <= 0)
                break;
            got += (size_t)r;
            uint8_t *end = memmem(in, got, "\r\n\r\n", 4);
            if (end != NULL) {
                head_end = (size_t)(end - in) + 4;
                /* the body: Content-Length's octets after the head */
                size_t length = 0;
                const char *cl = memmem(in, head_end, "Content-Length: ", 16);
                if (cl != NULL)
                    length = strtoul(cl + 16, NULL, 10);
                if (got >= head_end + length || length > sizeof request_body)
                    break;
            }
        }
        request_head_length = head_end > REQUEST_HEAD ? REQUEST_HEAD : head_end;
        memcpy(request_head, in, request_head_length);
        request_head[request_head_length] = 0;
        request_body_length = got > head_end && head_end > 0 ? got - head_end : 0;
        if (request_body_length > sizeof request_body)
            request_body_length = sizeof request_body;
        memcpy(request_body, in + head_end, request_body_length);
        for (size_t sent = 0; sent < n;) {
            ssize_t w = send(fd, answer + sent, n - sent, MSG_NOSIGNAL);
            if (w <= 0)
                break;
            sent += (size_t)w;
        }
        shutdown(fd, SHUT_WR);
        char drain[4096];
        while (recv(fd, drain, sizeof drain, 0) > 0)
            ;
        close(fd);
        pthread_mutex_lock(&lock);
        served = 1;
        pthread_cond_signal(&done);
        pthread_mutex_unlock(&lock);
    }
    return NULL;
}

/* LLVMFuzzerInitialize: the listening socket and the server thread. Aborts if they fail. */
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
    pthread_t t;
    FUZZ_CHECK(pthread_create(&t, NULL, serve, NULL) == 0, "the server thread");
    return 0;
}

/* expected: what the parsers say the answer is (client.c's oracle, the same rules): 1 with the final head, its fields
 * and the body's octets (decoded) when the answer holds a complete valid final response; 0 when it does not. Either
 * way *head_length is the final head's octets when one parsed (0 when none did): the client judges a Content-Length
 * against its bound at the head, before the body comes. buf is writable (obs-fold is rewritten). */
static int expected(uint8_t *buf, size_t n, httpasm_response_head *h, httpasm_field *fields, uint8_t **body, size_t *body_length,
                    size_t *head_length)
{
    size_t at = 0;
    httpasm_h1_limits limits = { .max_fields = MAX_FIELDS };
    *head_length = 0;
    for (;;) {
        memset(h, 0, sizeof *h);
        size_t scan = 0;
        int64_t r = httpasm_h1_parse_response(buf + at, n - at, &scan, &limits, HTTPASM_METHOD_GET, h, fields);
        if (r <= 0)
            return 0;
        at += (size_t)r;
        if (h->status < 100 || h->status >= 200) {
            *head_length = (size_t)r;
            break;
        }
        if (h->status == 101)
            return 0;
    }
    *body = buf + at;
    *body_length = 0;
    if (h->flags & HTTPASM_RESPONSE_HEAD_NO_BODY)
        return 1;
    if (h->flags & HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH) {
        if (h->content_length > n - at)
            return 0;
        *body_length = (size_t)h->content_length;
        return 1;
    }
    if (h->flags & HTTPASM_RESPONSE_HEAD_UNTIL_CLOSE) {
        *body_length = n - at;
        return 1;
    }
    httpasm_h1_chunked state;
    memset(&state, 0, sizeof state);
    state.flags = HTTPASM_CHUNKED_PADDED;       /* (M5's client, C5) as the client reads an answer's */
    size_t produced = 0;
    int64_t used = httpasm_h1_chunked_decode(&state, buf + at, n - at, &produced);
    if (used < 0 || state.state != HTTPASM_CHUNKED_TRAILERS)
        return 0;
    *body_length = produced;
    static httpasm_field trailers[HTTPASM_CLIENT_FIELDS];
    uint32_t count = 0;
    httpasm_h1_limits trailer_limits = { .max_fields = HTTPASM_CLIENT_FIELDS - h->field_count, .flags = HTTPASM_H1_JOIN_FOLDS };
    size_t scan = 0;
    return httpasm_h1_parse_trailers(buf + at + used, n - at - (size_t)used, &scan, &trailer_limits, trailers, &count) > 0;
}

/* RFC 9110 5.6.2's tchar. */
static int tchar(uint8_t c)
{
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c != 0 && strchr("!#$%&'*+-.^_`|~", c) != NULL);
}

/* named: whether a field's name is the lower-case word, case-insensitively. */
static int named(const httpasm_field *f, const char *word)
{
    size_t n = strlen(word);
    if (f->name_length != n)
        return 0;
    for (size_t i = 0; i < n; i++)
        if ((f->name[i] | 0x20) != word[i] && f->name[i] != word[i])
            return 0;
    return 1;
}

/* seconds: delta-seconds (RFC 9111 1.2.2) in [p, p + n): its value, 2^31 at most, or -1 unless it is 1*DIGIT whole. */
static int64_t seconds(const uint8_t *p, size_t n)
{
    if (n == 0)
        return -1;
    int64_t v = 0;
    for (size_t i = 0; i < n; i++) {
        if (p[i] < '0' || p[i] > '9')
            return -1;
        v = v * 10 + (p[i] - '0');
        if (v > 0x80000000)
            v = 0x80000000;
    }
    return v;
}

/* skip_quoted: from just past an opening quote, past its closing one (a "\" takes the octet after it); n at the end. */
static size_t skip_quoted(const uint8_t *v, size_t n, size_t i)
{
    while (i < n) {
        uint8_t c = v[i++];
        if (c == '"')
            return i;
        if (c == '\\' && i < n)
            i++;
    }
    return n;
}

/* to_comma: from i, past the member's rest to just past the next "," outside a quoted-string (n at the end). */
static size_t to_comma(const uint8_t *v, size_t n, size_t i)
{
    while (i < n) {
        uint8_t c = v[i++];
        if (c == ',')
            return i;
        if (c == '"')
            i = skip_quoted(v, n, i);
    }
    return n;
}

/* reference_cache: Cache-Control and Age as the fetch documents reading them (httpasm.h, httpasm_fetch_result):
 * the first max-age (an invalid one 0), less the first valid Age, 0 at least, -1 without max-age; no-store and
 * no-cache as flags; list members empty or unknown passed over, quoted-strings whole. */
static void reference_cache(const httpasm_field *f, uint32_t count, int64_t *max_age, uint32_t *flags)
{
    int64_t ma = -1, age = -1;
    *flags = 0;
    for (uint32_t k = 0; k < count; k++) {
        const uint8_t *v = f[k].value;
        size_t n = f[k].value_length;
        if (named(&f[k], "age")) {
            if (age < 0)
                age = seconds(v, n);
            continue;
        }
        if (!named(&f[k], "cache-control"))
            continue;
        size_t i = 0;
        while (i < n) {
            if (v[i] == ',' || v[i] == ' ' || v[i] == '\t') {
                i++;
                continue;
            }
            if (!tchar(v[i])) {
                i = to_comma(v, n, i);
                continue;
            }
            size_t name = i;
            while (i < n && tchar(v[i]))
                i++;
            size_t name_length = i - name;
            const uint8_t *arg = NULL;
            size_t arg_length = 0;
            if (i < n && v[i] == '=') {
                i++;
                if (i < n && v[i] == '"') {
                    size_t start = ++i, end = start;
                    int closed = 0;
                    while (end < n) {
                        if (v[end] == '"') {
                            closed = 1;
                            break;
                        }
                        end += v[end] == '\\' && end + 1 < n ? 2 : 1;
                        if (end > n)
                            end = n;
                    }
                    if (closed) {
                        arg = v + start;
                        arg_length = end - start;
                        i = end + 1;
                    } else {
                        arg = v + n;                    /* a broken argument: empty */
                        i = n;
                    }
                } else {
                    size_t start = i;
                    while (i < n && tchar(v[i]))
                        i++;
                    arg = v + start;
                    arg_length = i - start;
                }
            }
            uint8_t lower[8];
            for (size_t j = 0; j < name_length && j < sizeof lower; j++)
                lower[j] = v[name + j] | 0x20;
            if (name_length == 7 && memcmp(lower, "max-age", 7) == 0) {
                if (ma < 0) {
                    int64_t s = arg == NULL ? -1 : seconds(arg, arg_length);
                    ma = s < 0 ? 0 : s;
                }
            } else if (name_length == 8 && memcmp(lower, "no-store", 8) == 0) {
                *flags |= HTTPASM_FETCH_RESULT_NO_STORE;
            } else if (name_length == 8 && memcmp(lower, "no-cache", 8) == 0) {
                *flags |= HTTPASM_FETCH_RESULT_NO_CACHE;
            }
            i = to_comma(v, n, i);
        }
    }
    if (ma >= 0 && age >= 0)
        ma = ma > age ? ma - age : 0;
    *max_age = ma;
}

/* field_value: a request field's value (the first line named so, its OWS trimmed), or NULL. */
static const char *field_value(const char *head, const char *name, size_t *length)
{
    size_t n = strlen(name);
    for (const char *line = strstr(head, "\r\n"); line != NULL && line[2] != '\r'; line = strstr(line + 2, "\r\n")) {
        const char *p = line + 2;
        if (strncasecmp(p, name, n) == 0 && p[n] == ':') {
            p += n + 1;
            while (*p == ' ')
                p++;
            const char *end = strstr(p, "\r\n");
            *length = (size_t)(end - p);
            return p;
        }
    }
    return NULL;
}

/* check_value: a request field's value is the text given (NULL: the field absent). */
static void check_value(const char *name, const char *want)
{
    size_t n = 0;
    const char *v = field_value(request_head, name, &n);
    if (want == NULL)
        FUZZ_CHECK(v == NULL, "%s sent: %.*s", name, (int)n, v);
    else
        FUZZ_CHECK(v != NULL && n == strlen(want) && memcmp(v, want, n) == 0, "%s: %.*s, not %s", name, v ? (int)n : 0, v ? v : "", want);
}

/* LLVMFuzzerTestOneInput: libFuzzer's entry, once per input. Always returns 0. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static uint8_t copy[FUZZ_MAX], uri[400], line[1024];
    static httpasm_field fields[MAX_FIELDS];
    if (size < 2 || size > FUZZ_MAX)
        return 0;
    uint8_t control = data[0];
    int ocsp = (control >> 2) & 1, no_cache = (control >> 3) & 1;
    size_t request_length = ocsp ? 1 + data[1] % 64 : 0;
    if (2 + request_length > size)
        return 0;
    const uint8_t *request = data + 2;
    const uint8_t *a = data + 2 + request_length;
    size_t n = size - 2 - request_length;
    size_t room = (control & 3) == 0 ? FUZZ_MAX : (control & 3) == 1 ? 0 : (control & 3) == 2 ? 8 : n / 2;
    size_t path = ocsp ? (size_t)(control >> 4) * 16 : 1;

    /* the URI: the server's address, then "/x" (a GET), or "/" and path - 1 "p"s (an OCSP responder, 0: no path) */
    int at = snprintf((char *)uri, sizeof uri, "http://127.0.0.1:%u", port);
    if (ocsp) {
        if (path > 0) {
            uri[at++] = '/';
            memset(uri + at, 'p', path - 1);
            at += (int)path - 1;
        }
    } else {
        memcpy(uri + at, "/x", 2);
        at += 2;
    }
    uri[at] = 0;                                    /* (for the oracle's POST line: the fetch reads at octets) */

    pthread_mutex_lock(&lock);
    memcpy(answer, a, n);
    answer_length = n;
    answer_pending = 1;
    served = 0;
    pthread_cond_signal(&ready);
    pthread_mutex_unlock(&lock);

    httpasm_fetch_options options = { .timeout_ms = 2000, .total_ms = 3000,
                                      .flags = HTTPASM_FETCH_ALLOW_LOOPBACK | (no_cache ? HTTPASM_FETCH_NO_CACHE : 0) };
    httpasm_fetch_result result;
    memset(&result, 0xA5, sizeof result);
    uint8_t *out = room == 0 ? NULL : fuzz_out(room);
    int64_t r = ocsp ? httpasm_ocsp_fetch(&options, uri, (size_t)at, request, request_length, out, room, &result)
                     : httpasm_fetch(&options, uri, (size_t)at, out, room, &result);
    /* Every input connects (a valid URI, loopback allowed): one that did not would leave the server waiting for a
     * connection, and the next input's answer for this one's. */
    FUZZ_CHECK(result.address == htonl(INADDR_LOOPBACK), "no connection was made (%lld)", (long long)r);

    pthread_mutex_lock(&lock);
    while (!served)
        pthread_cond_wait(&done, &lock);
    pthread_mutex_unlock(&lock);

    /* ---- the request */
    char want_line[1024];
    int post = 0;
    if (!ocsp) {
        snprintf(want_line, sizeof want_line, "GET /x HTTP/1.1\r\n");
    } else {
        /* RFC 9919 6: the whole GET URL - the URI, a "/" unless its path ends in one, the encoding - within 255 */
        static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        size_t t = 0;
        line[t++] = '/';
        if (path > 1) {
            memset(line + t, 'p', path - 1);
            t += path - 1;
            line[t++] = '/';
        }
        for (size_t i = 0; i < request_length; i += 3) {
            uint32_t x = (uint32_t)request[i] << 16 | (i + 1 < request_length ? (uint32_t)request[i + 1] << 8 : 0)
                       | (i + 2 < request_length ? request[i + 2] : 0);
            char c[4] = { alphabet[x >> 18], alphabet[(x >> 12) & 63], i + 1 < request_length ? alphabet[(x >> 6) & 63] : '=',
                          i + 2 < request_length ? alphabet[x & 63] : '=' };
            for (int k = 0; k < 4; k++) {
                const char *e = c[k] == '+' ? "%2B" : c[k] == '/' ? "%2F" : c[k] == '=' ? "%3D" : NULL;
                if (e != NULL) {
                    memcpy(line + t, e, 3);
                    t += 3;
                } else {
                    line[t++] = (uint8_t)c[k];
                }
            }
        }
        size_t start = (size_t)snprintf(want_line, 0, "http://127.0.0.1:%u", port);
        if (start + t <= 255) {
            snprintf(want_line, sizeof want_line, "GET %.*s HTTP/1.1\r\n", (int)t, line);
        } else {
            post = 1;
            snprintf(want_line, sizeof want_line, "POST %s HTTP/1.1\r\n", path > 0 ? (const char *)uri + start : "/");
        }
    }
    FUZZ_CHECK(strncmp(request_head, want_line, strlen(want_line)) == 0, "the request line: %.80s, not %s", request_head, want_line);
    char host[32];
    snprintf(host, sizeof host, "127.0.0.1:%u", port);
    check_value("Host", host);
    check_value("Connection", "close");
    check_value("Cache-Control", no_cache ? "no-cache" : NULL);
    check_value("Pragma", no_cache ? "no-cache" : NULL);
    check_value("Content-Type", post ? "application/ocsp-request" : NULL);
    if (post)
        FUZZ_CHECK(request_body_length == request_length && memcmp(request_body, request, request_length) == 0, "the POST's body");
    else
        FUZZ_CHECK(request_body_length == 0, "a body with a GET");

    /* ---- the result's shape */
    FUZZ_CHECK(result.reserved == 0 && result.address == htonl(INADDR_LOOPBACK) && result.port == port,
               "the result: address %08x, port %u", result.address, result.port);
    FUZZ_CHECK(((result.flags & HTTPASM_FETCH_RESULT_POST) != 0) == post, "the POST flag %x", result.flags);

    /* ---- the answer */
    memcpy(copy, a, n);
    httpasm_response_head h;
    uint8_t *body = NULL;
    size_t body_length = 0, head_length = 0;
    int valid = expected(copy, n, &h, fields, &body, &body_length, &head_length);
    /* The fetch's client holds room + FETCH_ROOM octets (fetch.asm): a final head whose Content-Length takes the
     * message past that fails at the head (-EMSGSIZE), whatever follows, and before the status is judged. */
    const uint64_t bound = room + 2 * 65536 + 16384;
    if (head_length > 0 && !(h.flags & HTTPASM_RESPONSE_HEAD_NO_BODY) && (h.flags & HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH)
        && (uint64_t)head_length + h.content_length > bound) {
        FUZZ_CHECK(r == -EMSGSIZE, "a Content-Length of %llu past the bound answered %lld", (unsigned long long)h.content_length,
                   (long long)r);
        FUZZ_CHECK(result.status == 0, "a status judged past the bound");
    } else if (valid && h.status == 200) {
        if (body_length <= room) {
            FUZZ_CHECK(r == (int64_t)body_length, "a 200 of %zu octets in a room of %zu answered %lld", body_length, room, (long long)r);
            FUZZ_CHECK(result.length == body_length && (body_length == 0 || memcmp(out, body, body_length) == 0), "the body");
            int64_t max_age;
            uint32_t flags;
            reference_cache(fields, h.field_count, &max_age, &flags);
            FUZZ_CHECK(result.max_age == max_age, "max_age %lld, Cache-Control says %lld", (long long)result.max_age, (long long)max_age);
            FUZZ_CHECK((result.flags & ~HTTPASM_FETCH_RESULT_POST) == flags, "flags %x, Cache-Control says %x", result.flags, flags);
        } else {
            FUZZ_CHECK(r == -EMSGSIZE, "a 200 of %zu octets in a room of %zu answered %lld", body_length, room, (long long)r);
        }
        FUZZ_CHECK(result.status == 200, "status %u", result.status);
    } else if (valid) {
        FUZZ_CHECK(r == -HTTPASM_ERROR_FETCH_STATUS && result.status == h.status, "a %u answered %lld (status %u)", h.status,
                   (long long)r, result.status);
    } else {
        FUZZ_CHECK(r < 0 && r != -HTTPASM_ERROR_FETCH_STATUS && r != -EMSGSIZE && r != -ETIMEDOUT,
                   "an answer the parsers refuse gave %lld", (long long)r);
    }
    if (r < 0)
        FUZZ_CHECK(result.length == 0, "a failure with a length");
    return 0;
}
