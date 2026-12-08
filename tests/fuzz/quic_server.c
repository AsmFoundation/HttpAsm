/*
 * quic_server.c - (M4 step 6b) fuzzes the server's QUIC side end to end: two running servers (one on epoll, one asking
 * for io_uring; two workers each, so the steering program and the hand-over between workers are in play) with
 * options.quic and hq-interop - and (M4 step 7c) HTTP/3 - as the applications, on loopback - the drivers
 * (quic_driver.asm, udp.asm, hq.asm, h3.asm, timers.asm, server.asm) linked from the Fuzz objects, so their blocks steer
 * the fuzzer like the core's. The parser
 * fuzzers prove each codec alone (quic_codec, quic_conn); this one proves what a peer reaches through a UDP socket:
 * datagrams no connection owns, a connection's streams in any order and shape, requests whole, in pieces or broken,
 * resets and stops at any point, connections ended under requests in progress - and that no input stops the server.
 *
 * The input's first octet: bit 0 picks the server (epoll, or io_uring); bits 1-2 the mode:
 *   0  raw datagrams: the rest a list of [length (1 octet: 1-255, times 8)][octets] datagrams - a length octet of 0
 *      ends the list - sent to the server's UDP port from one socket; with bit 3 set, the list goes as one UDP_SEGMENT
 *      train (GSO: one message the server's GRO
 *      side cuts apart, its first datagram choosing the worker for all) when its sizes allow one. What comes back
 *      (Version Negotiations, stateless resets, Retries, a handshake's first flight) is read and dropped.
 *   1  a script: the library's own QUIC client (tests/native/quic_peer.h's configuration) connects, then the rest is a
 *      list of [operation][argument] octets on its streams (script() below: open, write octets of the input, the FIN,
 *      a reset, a stop, another stream, a well-formed request, a pause that takes what the server sent, a key update),
 *      after which the connection closes - or, with bit 3, is abandoned with no close (the server's idle side ends it).
 *   2, 3  both: up to eight raw datagrams of the list, then the script on the octets after them.
 * Bit 4 (M4 step 7c): the script's client speaks HTTP/3 ("h3", quic_peer.h's qp_client_h3) instead of hq-interop - its
 * streams go to h3.asm: operation 0 with the argument's top bit opens a unidirectional stream (the input writes its type
 * octet and what follows: a control stream, QPACK's, a push stream, a reserved type), and operation 6 is an HTTP/3
 * request, a HEADERS frame of QPACK's static table for GET /<argument> and its FIN, the client's control stream (an
 * empty SETTINGS) opened before the script's first such request. The input writes every frame else: SETTINGS,
 * GOAWAY, encoder instructions, frames out of order, sections QPACK must refuse.
 * Bit 5 (M4 step 8b): that control stream also carries MAX_PUSH_ID 63, so the server may push - a request for /100 to
 * /199 is pushed on first (handler()): from /150 on its promise is left unanswered, for the library to cancel - and the
 * input's own frames meet push streams opened, answered and cancelled (its CANCEL_PUSH, GOAWAY, STOP_SENDING among them).
 * For every input it requires the server still serves: a request on a new connection answered whole within TIMEOUT_MS
 * after every input - hq-interop's (quic_peer.h's qp_get), or HTTP/3's (qp_h3) after an input that spoke it - so a
 * finding names the input that broke it.
 *
 * Nondeterministic as server.c is (worker threads, the library's random source): the corpus steers, the invariant
 * judges.
 */
#include "fuzz.h"
#include "../native/quic_peer.h"

#include <errno.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum { TIMEOUT_MS = 5000, SCRIPT_MS = 400, STREAMS_MAX = 64 };

/* The servers ([0] epoll, [1] asking for io_uring) and their ports. */
static httpasm_server *servers[2];
static uint16_t ports[2];

/* handler: "/404" answers 404 (the stream reset with it), "/big" 100,000 octets (past the initial window), anything
 * else "ok " and the target - at once. (M4 step 8b) An HTTP/3 request for /100 to /199 is pushed on first - /pushed, a
 * GET of the request's own origin - the promise answered "pushed" for /100 to /149 and left unanswered from /150 on
 * (the library cancels it: CANCEL_PUSH); a refused push (no MAX_PUSH_ID, past it, no stream) changes nothing else. */
static void handler(void *context, httpasm_exchange *exchange)
{
    (void)context;
    static uint8_t big[100000];
    const httpasm_request *q = httpasm_exchange_request(exchange);
    if (q->version == 30 && q->target_length == 4 && q->target[1] == '1') {
        httpasm_request promised;
        memset(&promised, 0, sizeof promised);
        promised.method = (const uint8_t *)"GET";
        promised.method_length = 3;
        promised.target = (const uint8_t *)"/pushed";
        promised.target_length = 7;
        httpasm_exchange *p = httpasm_exchange_push(exchange, &promised);
        if (p != NULL && q->target[2] < '5')
            httpasm_exchange_respond(p, 200, NULL, 0, (const uint8_t *)"pushed", 6);
    }
    if (q->target_length == 4 && memcmp(q->target, "/404", 4) == 0) {
        httpasm_exchange_respond(exchange, 404, NULL, 0, NULL, 0);
    } else if (q->target_length == 4 && memcmp(q->target, "/big", 4) == 0) {
        httpasm_exchange_respond(exchange, 200, NULL, 0, big, sizeof big);
    } else {
        char text[300];
        int n = snprintf(text, sizeof text, "ok %.*s", (int)(q->target_length < 256 ? q->target_length : 256),
                         (const char *)q->target);
        httpasm_exchange_respond(exchange, 200, NULL, 0, (const uint8_t *)text, (size_t)n);
    }
}

/* LLVMFuzzerInitialize: the configurations and both servers, once for the whole run. Aborts if one cannot start. */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    (void)argc;
    (void)argv;
    FUZZ_CHECK(qp_setup() == 0, "the QUIC configurations were refused");
    httpasm_server_options options;
    memset(&options, 0, sizeof options);
    options.handler = handler;
    options.workers = 2;
    options.idle_timeout_ms = 2000;
    options.address4 = htonl(INADDR_LOOPBACK);
    options.quic = qp_server_config();
    for (int i = 0; i < 2; i++) {
        int error = 0;
        options.flags = i == 1 ? HTTPASM_SERVER_URING : 0;
        servers[i] = httpasm_server_create(&options, &error);
        FUZZ_CHECK(servers[i] != NULL && httpasm_server_start(servers[i]) == 0, "server %d did not start (%d)", i, error);
        ports[i] = httpasm_server_port(servers[i]);
    }
    return 0;
}

/* raw: sends the input's datagrams (each [length / 8][octets], as many as given, up to `most`) to the port - one by one,
 * or, train set, as one UDP_SEGMENT train when every datagram but the last has the first's size - then reads and drops
 * what comes back for a moment. Returns the input's octets used. */
static size_t raw(uint16_t port, const uint8_t *in, size_t n, int most, int train)
{
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    FUZZ_CHECK(fd >= 0, "socket: %d", errno);
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    const uint8_t *datagram[64];
    size_t size[64];
    int count = 0;
    size_t at = 0;
    while (at < n && count < most && count < 64) {
        if (in[at] == 0) {
            at++;                                   /* a zero length ends the list (mode 2's script follows it) */
            break;
        }
        size_t length = (size_t)in[at++] * 8;
        if (length > n - at)
            length = n - at;
        datagram[count] = in + at;
        size[count++] = length;
        at += length;
    }
    int uniform = count > 1 && size[0] > 0;
    for (int i = 1; uniform && i < count; i++)
        uniform = i == count - 1 ? size[i] <= size[0] : size[i] == size[0];
    if (train && uniform) {
        static uint8_t joined[64 * 2048];
        size_t total = 0;
        for (int i = 0; i < count; i++) {
            memcpy(joined + total, datagram[i], size[i]);
            total += size[i];
        }
        char control[CMSG_SPACE(sizeof(uint16_t))];
        memset(control, 0, sizeof control);
        struct iovec iov = { joined, total };
        struct msghdr m = { .msg_name = &to, .msg_namelen = sizeof to, .msg_iov = &iov, .msg_iovlen = 1,
                            .msg_control = control, .msg_controllen = sizeof control };
        struct cmsghdr *cm = CMSG_FIRSTHDR(&m);
        cm->cmsg_level = IPPROTO_UDP;              /* (SOL_UDP: the same 17) */
        cm->cmsg_type = 103;                        /* UDP_SEGMENT */
        cm->cmsg_len = CMSG_LEN(sizeof(uint16_t));
        uint16_t segment = (uint16_t)size[0];
        memcpy(CMSG_DATA(cm), &segment, sizeof segment);
        (void)sendmsg(fd, &m, 0);                   /* (refused - a size the kernel will not segment - is no finding) */
    } else {
        for (int i = 0; i < count; i++)
            (void)sendto(fd, datagram[i], size[i], 0, (struct sockaddr *)&to, sizeof to);
    }
    uint8_t scratch[65536];
    struct pollfd p = { .fd = fd, .events = POLLIN };
    while (poll(&p, 1, 5) > 0 && recv(fd, scratch, sizeof scratch, 0) >= 0) {
    }
    close(fd);
    return at;
}

/* The script's client: its socket, connection, memory, path and the server's address. */
struct client {
    int fd;
    httpasm_quic_connection *c;
    uint8_t *memory;
    httpasm_quic_path path;
    struct sockaddr_in server;
    int connected, ended;
};

/* pump: runs the client for ms: its bursts sent, the server's datagrams taken (every stream's octets consumed: the
 * client reads what comes, whatever it is), its timers met. */
static void pump(struct client *k, int ms)
{
    static uint8_t in[65536];
    httpasm_quic_event events[64];
    uint64_t end = qp_now() + (uint64_t)ms * 1000u;
    while (!k->ended) {
        qp_send(k->fd, k->c, (struct sockaddr *)&k->server, sizeof k->server);
        uint64_t now = qp_now();
        if (now >= end)
            return;
        uint64_t deadline = httpasm_quic_deadline(k->c), until = deadline < end ? deadline : end;
        struct pollfd p = { .fd = k->fd, .events = POLLIN };
        int ready = poll(&p, 1, until > now ? (int)((until - now + 999) / 1000) : 0);
        for (;;) {
            int64_t count;
            if (ready > 0) {
                ssize_t n = recv(k->fd, in, sizeof in, 0);
                if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
                    k->ended = 1;                   /* (cannot happen on loopback: the client ends rather than spin) */
                if (n <= 0)
                    break;
                count = httpasm_quic_receive(k->c, in, (size_t)n, &k->path, 0, qp_now(), events, 64);
            } else {
                if (qp_now() < httpasm_quic_deadline(k->c))
                    break;
                count = httpasm_quic_expire(k->c, qp_now(), events, 64);
            }
            if (count < 0) {
                k->ended = 1;
                break;
            }
            for (int64_t i = 0; i < count; i++) {
                if (events[i].kind == HTTPASM_QUIC_EVENT_CONNECTED)
                    k->connected = 1;
                else if (events[i].kind == HTTPASM_QUIC_EVENT_CLOSED)
                    k->ended = 1;
                else if (events[i].kind == HTTPASM_QUIC_EVENT_STREAM && events[i].length > 0)
                    (void)httpasm_quic_stream_consumed(k->c, events[i].a, events[i].length);
            }
            if (ready <= 0)
                break;
        }
    }
}

/* script: the client connects to the port - speaking HTTP/3 when h3 is set, hq-interop otherwise - and runs the
 * operations in[0..n) - each an operation octet (its low three bits) and an argument octet:
 *   0 open a bidirectional stream (the current one from then on; (h3) a unidirectional one when the argument's top
 *   bit is set); 1 write the next (argument) octets of the input on
 *   the current stream; 2 its FIN; 3 reset it with the argument as the code; 4 stop it (STOP_SENDING) likewise; 5 make
 *   stream (argument modulo the streams opened) current; 6 a request "GET /<argument>\r\n" and its FIN on a new stream
 *   ((h3) HTTP/3's GET /<argument>: HEADERS of QPACK's static table and the FIN, the control stream opened first once);
 *   7 a pause of (argument modulo 8) ms that takes what the server sent (with the argument's top bit, a key update
 *   asked for first) -
 * then pumps a while and closes the connection (abandoned with no close when told). The writes point into the input
 * (the library keeps them until acknowledged): the connection is wiped before the input goes. (M4 step 8b) With push
 * set, the control stream (h3) allows pushes (MAX_PUSH_ID 63) right after its SETTINGS. */
static void script(uint16_t port, const uint8_t *in, size_t n, int abandon, int h3, int push)
{
    const httpasm_quic_config *config = h3 ? &qp_client_h3 : &qp_client;
    struct client k;
    memset(&k, 0, sizeof k);
    k.fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    k.c = aligned_alloc(16, sizeof *k.c);
    k.memory = malloc(config->memory);
    FUZZ_CHECK(k.fd >= 0 && k.c != NULL && k.memory != NULL, "the client's socket or memory");
    k.server.sin_family = AF_INET;
    k.server.sin_port = htons(port);
    k.server.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    struct sockaddr_in local;
    socklen_t local_length = sizeof local;
    FUZZ_CHECK(connect(k.fd, (struct sockaddr *)&k.server, sizeof k.server) == 0
                   && getsockname(k.fd, (struct sockaddr *)&local, &local_length) == 0, "the client's socket: %d", errno);
    uint32_t loopback = htonl(INADDR_LOOPBACK);
    k.path.local.family = k.path.remote.family = AF_INET;
    k.path.local.port = ntohs(local.sin_port);
    k.path.remote.port = port;
    memcpy(k.path.local.address, &loopback, 4);
    memcpy(k.path.remote.address, &loopback, 4);
    memset(k.c, 0, sizeof *k.c);
    FUZZ_CHECK(httpasm_quic_connect(k.c, config, k.memory, config->memory, &k.path, NULL, qp_now()) == 0,
               "the client's start");
    uint64_t deadline = qp_now() + TIMEOUT_MS * 1000u;
    while (!k.connected && !k.ended && qp_now() < deadline)
        pump(&k, 20);
    FUZZ_CHECK(k.connected, "the handshake did not complete (the server's datapath stopped answering)");
    static char lines[512][16];
    /* (7c) HTTP/3's requests: each HEADERS frame kept until the connection is wiped (the core reads written octets until
     * they are acknowledged), as the hq-interop lines are */
    static uint8_t heads[512][64];
    int64_t streams[STREAMS_MAX];
    int opened = 0, current = -1, requests = 0, control = 0;
    for (size_t at = 0; at < n && !k.ended; at += 2) {
        uint8_t op = in[at] & 7, arg = at + 1 < n ? in[at + 1] : 0;
        int64_t s = current >= 0 ? streams[current] : -1;
        switch (op) {
        case 0:
            if (opened < STREAMS_MAX && (s = httpasm_quic_stream_open(k.c, h3 && (arg & 0x80) ? 1 : 0)) >= 0) {
                streams[opened] = s;
                current = opened++;
            }
            break;
        case 1: {
            size_t length = arg, from = at + 2;
            if (from > n)
                from = n;
            if (length > n - from)
                length = n - from;
            if (s >= 0 && length > 0)
                (void)httpasm_quic_stream_write(k.c, (uint64_t)s, in + from, length, 0);
            at += length;                           /* the octets written are not operations */
            break;
        }
        case 2: {
            static const uint8_t none[1];
            if (s >= 0)
                (void)httpasm_quic_stream_write(k.c, (uint64_t)s, none, 0, 1);
            break;
        }
        case 3:
            if (s >= 0)
                (void)httpasm_quic_stream_reset(k.c, (uint64_t)s, arg);
            break;
        case 4:
            if (s >= 0)
                (void)httpasm_quic_stream_stop(k.c, (uint64_t)s, arg);
            break;
        case 5:
            if (opened > 0)
                current = arg % opened;
            break;
        case 6:
            if (h3 && !control) {
                /* the client's control stream, its empty SETTINGS (quic_peer.h's constant), before its first request */
                int64_t u = httpasm_quic_stream_open(k.c, 1);
                if (u >= 0) {
                    (void)httpasm_quic_stream_write(k.c, (uint64_t)u, qp_h3_control, sizeof qp_h3_control, 0);
                    /* (8b) and MAX_PUSH_ID 63 when the input's bit 5 asks (a constant: the core reads it until it is
                     * acknowledged) */
                    static const uint8_t allow_pushes[] = { 0x0d, 0x01, 0x3f };
                    if (push)
                        (void)httpasm_quic_stream_write(k.c, (uint64_t)u, allow_pushes, sizeof allow_pushes, 0);
                }
                control = 1;
            }
            if (opened < STREAMS_MAX && requests < 512 && (s = httpasm_quic_stream_open(k.c, 0)) >= 0) {
                int length = snprintf(lines[requests], sizeof lines[requests], "GET /%u\r\n", arg);
                streams[opened] = s;
                current = opened++;
                if (h3) {
                    lines[requests][length - 2] = 0;    /* the target alone: "/<argument>", after "GET " */
                    size_t head = qp_h3_head(heads[requests], lines[requests] + 4, 0);
                    (void)httpasm_quic_stream_write(k.c, (uint64_t)s, heads[requests++], head, 1);
                } else {
                    (void)httpasm_quic_stream_write(k.c, (uint64_t)s, (const uint8_t *)lines[requests++], (size_t)length, 1);
                }
            }
            break;
        default:
            if (arg & 0x80)
                (void)httpasm_quic_update_keys(k.c, qp_now());
            pump(&k, arg % 8);
            break;
        }
    }
    pump(&k, abandon ? 2 : 10);                   /* (loopback: the server's answers come within it) */
    if (!abandon && httpasm_quic_close(k.c, 0, 0, NULL, 0) == 0)
        qp_send(k.fd, k.c, (struct sockaddr *)&k.server, sizeof k.server);
    httpasm_quic_wipe(k.c);
    close(k.fd);
    free(k.memory);
    free(k.c);
}

/* LLVMFuzzerTestOneInput: one input on the server its first octet picks (this file's header), then the server's check. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 1 || size > FUZZ_MAX)
        return 0;
    uint8_t *in = fuzz_place(data, size);
    int which = in[0] & 1, mode = (in[0] >> 1) & 3, flag = (in[0] >> 3) & 1, h3 = (in[0] >> 4) & 1,
        push = (in[0] >> 5) & 1;
    uint16_t port = ports[which];
    const uint8_t *rest = in + 1;
    size_t n = size - 1;
    if (mode == 0) {
        raw(port, rest, n, 64, flag);
    } else if (mode == 1) {
        script(port, rest, n, flag, h3, push);
    } else {
        size_t used = raw(port, rest, n, 8, flag);
        script(port, rest + used, n - used, 0, h3, push);
    }
    /* the server still serves: a request on a new connection, answered whole - in the protocol the input spoke */
    static uint8_t answer[64];
    long got = h3 ? qp_h3(0, port, "/alive", NULL, 0, answer, sizeof answer, TIMEOUT_MS, NULL, 0)
                  : qp_get(0, port, "/alive", answer, sizeof answer, TIMEOUT_MS, NULL);
    FUZZ_CHECK(got == 9 && memcmp(answer, "ok /alive", 9) == 0, "the server (%s) no longer serves over QUIC (%s: %ld)",
               which ? "io_uring" : "epoll", h3 ? "HTTP/3" : "hq-interop", got);
    return 0;
}
