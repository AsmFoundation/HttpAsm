/*
 * deadline.c - the client's deadline (src/HttpAsm/client.asm, M3 step 7d's httpasm_client_limit) where no test class
 * can take it: a system call failing once with an errno that means "not now", and a server that stops reading while
 * the client's send buffer is small. On a healthy machine neither happens on demand - and M3 step 7d's mutation run
 * found the code for both untested: c8 and c11 (a full socket under a deadline answering -ETIMEDOUT at once) passed
 * every test class, and c14 (a TLS read with no poll for the time left) every class but the one written for it.
 *
 *   1. Transient failures, retried. Under a deadline every wait is a poll for the time left (client_wait), so a call
 *      that fails with EINTR, or with EAGAIN at a send or a read, must cost the request nothing but that call: the
 *      client asks again, and the answer is the one it would have had. faults.c fails the same calls one at a time,
 *      but asks only that each run ends by itself (any outcome is acceptable there, as a lasting failure needs); this
 *      program judges the outcome. On a healthy machine these branches are never taken: a send under a deadline
 *      polls for POLLOUT first, and a TCP socket that polls writable takes at least an octet, so sendmsg and sendto
 *      answer EAGAIN there only under TCP memory pressure (tcp_mem); a read after POLLIN finds octets or the end.
 *      Each run is a child process: it connects (httpasm_client_connect, or httpasm_client_connect_tls), bounds the
 *      client (4 MiB, 10 s), then installs a seccomp filter on its own thread that hands one system call's calls to
 *      a supervisor thread (SECCOMP_RET_USER_NOTIF, as faults.c's part 4 does: every call goes on through
 *      SECCOMP_USER_NOTIF_FLAG_CONTINUE but the k-th, which fails with the errno), and sends a 1 MiB upload to
 *      /echo, then a GET of /big: both must answer 200 with their bodies, octet for octet. The filter comes after
 *      the connect on purpose: the handshake is not under a deadline, and a blocking call's EAGAIN means SO_SNDTIMEO
 *      or SO_RCVTIMEO passed - a timeout, which must fail the call. For each entry (a system call and an errno, in
 *      the clear or over TLS) a counting run (no call fails) says how many calls the two requests make, then calls
 *      fail one at a time, each in a run of its own - every one of them while they number fewer than SWEEP_ALL +
 *      2 x SWEEP_SPREAD (180 at most, measured), else every one of the first SWEEP_ALL and SWEEP_SPREAD or so more,
 *      spread evenly to the last (the upload's calls come first and the download's last: the spread reaches the reads
 *      whatever the upload took). An entry whose counting run sees no call fails the program: its sweep would test
 *      nothing.
 *   2. A stopped server. A child connects, finds its socket (the descriptor the connect took) and shrinks its send
 *      buffer to the least the kernel keeps (SO_SNDBUF 4096: 8 KiB, autotuning off); the parent then stops the
 *      server process (SIGSTOP, waited for: its sockets' receive buffers fill, then their windows close), and the
 *      child makes a request under a 400 ms total: a 1 MiB upload (the send's wait) or a GET (the read's). It must
 *      fail with -ETIMEDOUT at about 400 ms, far from the connect's 3 s timeout, which a blocking call waits out: a
 *      read with no poll for the time left blocks for SO_RCVTIMEO, and so does a send without MSG_DONTWAIT given more
 *      than the socket takes at once - the cleartext body's one sendmsg (1 MiB) does. A TLS send is one record
 *      (10,880 octets at most), and Linux queues one send of up to a segment's size goal (64 KiB with loopback's
 *      GSO) in one buffer without waiting for room: such a send never blocks, here or on any GSO path, so the TLS
 *      flush's MSG_DONTWAIT (the step 7d mutation run's c10) is kept for an engine whose output would hold more, and
 *      no test can catch its loss. The parent continues the server (SIGCONT) after each run, whatever it did.
 *   3. A bound that the kernel refuses (M5's client, C5). httpasm_client_timeout gives a connected client's waits another
 *      bound, by two calls of setsockopt, the sends' and then the reads'. No healthy kernel refuses either; a filter
 *      around a container may. The caller has to hear it, for a wait that it believes unbounded would end at the
 *      connect's time: the first call refused, both bounds are as the connect left them; the second, the sends' alone is
 *      the new one, as httpasm.h says; and the client goes on in either case. Each run is a child process under part 1's
 *      filter and supervisor, which reads both bounds back from the socket.
 *
 * The server: a process of its own (the library's server, cleartext and HTTPS on loopback, forked before this
 * process makes any thread) answering POST /echo with the body it got and GET /big with 256 KiB.
 *
 * Usage: deadline [transient | stopped | refused]   (one part alone: a failure's quicker repetition, or a trace of one part)
 * Exit status: 0 when every run held; 1 with the failing ones listed (2: an unknown argument).
 * Build: tests/native/build.sh.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "httpasm.h"

/* (2026-12-18, one address type everywhere: httpasm_client_connect and _tls took an IPv4 address and a port before)
 * 127.0.0.1 with a port, as the library's httpasm_address holds it: the family, the port in host order, the four
 * octets in network order, the rest zero. */
static httpasm_address loopback_address(uint16_t port)
{
    httpasm_address a;
    memset(&a, 0, sizeof a);
    a.family = AF_INET;
    a.port = port;
    uint32_t octets = htonl(INADDR_LOOPBACK);
    memcpy(a.address, &octets, sizeof octets);
    return a;
}

/* SWEEP_ALL: the calls failed one by one from the first; SWEEP_SPREAD: how many more, spread evenly over the rest
 * up to the last. A run costs a connect, a 1 MiB upload echoed and a 256 KiB download (milliseconds); an entry's
 * calls can number hundreds (a poll before every read and every send). */
#define SWEEP_ALL 64
#define SWEEP_SPREAD 64

/* RUN_SECONDS: a run that has not ended by then hung (SIGALRM ends it, and it is judged a failure): a loopback run
 * takes milliseconds, and the client's own total is 10 s at most. */
#define RUN_SECONDS 20

/* CONNECT_MS: the connect's timeout, which the socket keeps as SO_SNDTIMEO and SO_RCVTIMEO: what a blocking call
 * waits out. STOPPED_TOTAL_MS: part 2's total, far below it; STOPPED_SLACK_MS: how much later than the total its
 * failure may come (a loaded machine's scheduling), still far below the connect's timeout. */
#define CONNECT_MS 3000
#define STOPPED_TOTAL_MS 400
#define STOPPED_SLACK_MS 1100

/* ---- The HTTPS credential. */

/* The HTTPS server's credential: tests/fuzz/tls_server.c's Ed25519 key and its self-signed
 * certificate for "fuzz" (faults.c's and stack.c's too): a test pair, no secret of anyone's. */
static const uint8_t tls_key_der[48] = {
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    0x05, 0x55, 0x06, 0x5a, 0xde, 0x7a, 0x65, 0xe3, 0x96, 0x71, 0x53, 0x36, 0x26, 0x7d, 0x7b, 0x22,
    0xc8, 0x82, 0xde, 0x0a, 0xa2, 0xd4, 0x8a, 0xc0, 0x61, 0x68, 0xee, 0x4e, 0x6e, 0x82, 0xa8, 0x41,
};
static const uint8_t tls_cert_der[312] = {
    0x30, 0x82, 0x01, 0x34, 0x30, 0x81, 0xe7, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x4b, 0xd7,
    0x09, 0x49, 0xd0, 0xc0, 0xda, 0x8f, 0x6a, 0xb7, 0x51, 0x2a, 0x28, 0x13, 0x87, 0x8a, 0x3e, 0x94,
    0x3f, 0xe2, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 0x66, 0x75, 0x7a, 0x7a, 0x30, 0x20, 0x17, 0x0d, 0x32, 0x36,
    0x31, 0x31, 0x32, 0x38, 0x30, 0x34, 0x32, 0x35, 0x34, 0x31, 0x5a, 0x18, 0x0f, 0x32, 0x31, 0x32,
    0x36, 0x31, 0x31, 0x30, 0x34, 0x30, 0x34, 0x32, 0x35, 0x34, 0x31, 0x5a, 0x30, 0x0f, 0x31, 0x0d,
    0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 0x66, 0x75, 0x7a, 0x7a, 0x30, 0x2a, 0x30,
    0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x43, 0xdf, 0x9b, 0xa0, 0x7b, 0xcb, 0xf6,
    0xd3, 0x6f, 0x1f, 0x2d, 0x95, 0xe6, 0x84, 0xa4, 0xf1, 0x5e, 0x5a, 0x34, 0xa3, 0x60, 0xf8, 0x54,
    0x64, 0x3a, 0xd4, 0xc9, 0x53, 0x34, 0xcd, 0x2a, 0x19, 0xa3, 0x53, 0x30, 0x51, 0x30, 0x1d, 0x06,
    0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xb9, 0x3c, 0xa5, 0x04, 0x44, 0xe6, 0x1f, 0x04,
    0x43, 0x15, 0xba, 0x69, 0x64, 0xd7, 0xf6, 0xeb, 0xe9, 0xba, 0x58, 0x90, 0x30, 0x1f, 0x06, 0x03,
    0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0xb9, 0x3c, 0xa5, 0x04, 0x44, 0xe6, 0x1f,
    0x04, 0x43, 0x15, 0xba, 0x69, 0x64, 0xd7, 0xf6, 0xeb, 0xe9, 0xba, 0x58, 0x90, 0x30, 0x0f, 0x06,
    0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x05,
    0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x41, 0x00, 0x1f, 0xdd, 0x64, 0x30, 0x0f, 0x64, 0x6b, 0xb9,
    0xee, 0x3a, 0x8b, 0xd2, 0x47, 0x5e, 0xb4, 0x84, 0xb9, 0x80, 0xbf, 0x58, 0xe4, 0x8e, 0xaa, 0x8d,
    0x90, 0x65, 0xea, 0x58, 0xb1, 0x19, 0xce, 0x52, 0x4a, 0x5b, 0x4f, 0x95, 0x26, 0x93, 0x22, 0x4e,
    0x04, 0x59, 0x01, 0x8d, 0x30, 0x03, 0x03, 0xbd, 0x58, 0x2d, 0x9e, 0x5e, 0x72, 0x0a, 0x13, 0xf5,
    0xc7, 0x1e, 0xed, 0xc8, 0x82, 0x0c, 0x5b, 0x0b,
};

/* The configurations, built once by build_tls before any fork (the server process and every run inherit them): the
 * server's (the library's random source and clock, http/1.1 over ALPN) and the client's (the same). */
static httpasm_private_key tls_key;
static httpasm_tls13_server_config tls_server_config;
static httpasm_tls13_client_config tls_client_config;
static uint8_t tls_server_certificate[400], tls_client_certificate[8];
static const uint8_t tls_protocols[] = "\x08http/1.1";

/* build_tls: the key loaded, both configurations initialized. Returns 0, or -1 when the library refused one (the
 * program cannot test TLS then, and says so). */
static int build_tls(void)
{
    const uint8_t *chain[1] = { tls_cert_der };
    size_t lengths[1] = { sizeof tls_cert_der };
    if (httpasm_private_key_load(&tls_key, tls_key_der, sizeof tls_key_der) != HTTPASM_KEY_ED25519)
        return -1;
    tls_server_config.key = &tls_key;
    tls_server_config.random = httpasm_tls_random;
    tls_server_config.time = httpasm_tls_time;
    tls_server_config.alpn = tls_protocols;
    tls_server_config.alpn_length = sizeof tls_protocols - 1;
    if (httpasm_tls13_server_config_init(&tls_server_config, chain, lengths, 1, tls_server_certificate,
                                         sizeof tls_server_certificate) != 0)
        return -1;
    tls_client_config.random = httpasm_tls_random;
    tls_client_config.time = httpasm_tls_time;
    tls_client_config.alpn = tls_protocols;
    tls_client_config.alpn_length = sizeof tls_protocols - 1;
    return httpasm_tls13_client_config_init(&tls_client_config, NULL, NULL, 0, tls_client_certificate,
                                            sizeof tls_client_certificate) == 0 ? 0 : -1;
}

/* ---- The server process. */

/* /big's answer and /echo's upload: patterns, so that an octet out of place shows (a retried send that sent a part
 * twice, a retried read that lost one). */
static uint8_t big_body[256 << 10];
static uint8_t upload[1 << 20];

/* target_is: whether the request-target is exactly path. */
static int target_is(const httpasm_request *r, const char *path)
{
    size_t n = strlen(path);
    return r->target_length == n && memcmp(r->target, path, n) == 0;
}

/* handler: "/echo" answers the body it got, "/big" big_body, anything else "ok". */
static void handler(void *context, httpasm_exchange *exchange)
{
    (void)context;
    const httpasm_request *r = httpasm_exchange_request(exchange);
    if (target_is(r, "/echo")) {
        size_t length = 0;
        const uint8_t *body = httpasm_exchange_body(exchange, &length);
        httpasm_exchange_respond(exchange, 200, NULL, 0, body, length);
    } else if (target_is(r, "/big")) {
        httpasm_exchange_respond(exchange, 200, NULL, 0, big_body, sizeof big_body);
    } else {
        httpasm_exchange_respond(exchange, 200, NULL, 0, (const uint8_t *)"ok", 2);
    }
}

/* start_server: a server on loopback, any free port, two workers, bodies up to 4 MiB; over TLS when tls is not NULL.
 *   tls  the TLS configuration, or NULL for cleartext.
 * Returns the started server, or NULL when the library refused it (printed). */
static httpasm_server *start_server(const httpasm_tls13_server_config *tls)
{
    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.handler = handler;
    o.workers = 2;
    o.max_body = 4 << 20;
    o.address4 = htonl(INADDR_LOOPBACK);
    o.tls = tls;
    int error = 0;
    httpasm_server *s = httpasm_server_create(&o, &error);
    if (s == NULL) {
        fprintf(stderr, "deadline: the server's create failed (%d)\n", error);
        return NULL;
    }
    if (httpasm_server_start(s) != 0) {
        fprintf(stderr, "deadline: the server's start failed\n");
        httpasm_server_destroy(s);
        return NULL;
    }
    return s;
}

/* serve: the server process's life: a cleartext server and an HTTPS one, their ports written to out, then a wait
 * until every write end of stop is closed - the program's end, or its crash: the server never outlives it - then
 * both stopped and destroyed. Never returns.
 *   out   the pipe's write end the two ports go to (nothing when a server failed: the parent reads a short answer).
 *   stop  the read end of the pipe whose closing ends the process. */
static void serve(int out, int stop)
{
    httpasm_server *cleartext = start_server(NULL);
    httpasm_server *https = cleartext != NULL ? start_server(&tls_server_config) : NULL;
    if (https == NULL)
        exit(1);
    uint16_t ports[2] = { httpasm_server_port(cleartext), httpasm_server_port(https) };
    if (write(out, ports, sizeof ports) != (ssize_t)sizeof ports)
        exit(1);
    close(out);
    char octet;
    ssize_t n;
    do                                              /* SIGSTOP and SIGCONT restart it: only a real EINTR loops */
        n = read(stop, &octet, 1);
    while (n < 0 && errno == EINTR);
    httpasm_server_stop(https);
    httpasm_server_destroy(https);
    httpasm_server_stop(cleartext);
    httpasm_server_destroy(cleartext);
    exit(0);
}

/* ---- What every run shares. */

/* The server process and its ports (set before the first run: the runs inherit them). */
static pid_t server_pid;
static uint16_t cleartext_port, https_port;

/* The run's settings, set by the parent before each fork (the child inherits them). */
static int run_nr;                      /* part 1: the system call handed to the supervisor */
static int run_err;                     /* part 1: the errno of the call that fails */
static long run_fail_at;                /* part 1: that call, 1-based; 0: none fails, they are counted */
static int run_tls;                     /* 1: over TLS */
static int run_upload;                  /* part 2: 1 the 1 MiB upload (the send's wait), 0 a GET (the read's) */
static _Atomic long *counted;           /* part 1: the counting run's calls, in memory shared with the parent */

/* connect_client: the run's connect (part 1 and 2): cleartext, or TLS with "fuzz" as server_name (the
 * certificate's name), CONNECT_MS for the connect and as every blocking call's timeout. Exits the run with 2 when it
 * fails (printed). Returns the client. */
static httpasm_client *connect_client(void)
{
    int error = 0;
    httpasm_client *c;
    if (run_tls) {
        static const char name[] = "fuzz";
        httpasm_tls13_client_options options;
        memset(&options, 0, sizeof options);
        options.server_name = name;
        options.server_name_length = sizeof name - 1;
        httpasm_address at = loopback_address(https_port);
        c = httpasm_client_connect_tls(&at, CONNECT_MS, &tls_client_config, &options, &error);
    } else {
        httpasm_address at = loopback_address(cleartext_port);
        c = httpasm_client_connect(&at, CONNECT_MS, &error);
    }
    if (c == NULL) {
        fprintf(stderr, "    the connect failed (%d)\n", error);
        exit(2);
    }
    return c;
}

/* send_request: one request by the client, with Host "a".
 *   c       the client.
 *   method  "POST" or "GET".
 *   target  the request-target.
 *   body    the body, or NULL.
 *   length  its length.
 *   r       the response, out.
 * Returns httpasm_client_send's result. */
static int send_request(httpasm_client *c, const char *method, const char *target, const uint8_t *body, size_t length,
                        httpasm_client_response *r)
{
    httpasm_request q;
    memset(&q, 0, sizeof q);
    q.method = (const uint8_t *)method;
    q.method_length = (uint32_t)strlen(method);
    q.target = (const uint8_t *)target;
    q.target_length = (uint32_t)strlen(target);
    q.authority = (const uint8_t *)"a";
    q.authority_length = 1;
    return httpasm_client_send(c, &q, body, length, r);
}

/* judge: a run's exit status in words.
 *   status    waitpid's status.
 *   how       the words, out ("" when it exited 0).
 *   how_size  their room.
 * Returns 0 when the run exited 0, 1 otherwise. */
static int judge(int status, char *how, size_t how_size)
{
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        how[0] = 0;
        return 0;
    }
    if (WIFSIGNALED(status) && WTERMSIG(status) == SIGALRM)
        snprintf(how, how_size, "hung (%d s)", RUN_SECONDS);
    else if (WIFSIGNALED(status))
        snprintf(how, how_size, "killed by signal %d", WTERMSIG(status));
    else if (WEXITSTATUS(status) == 100)
        snprintf(how, how_size, "the kernel refused the supervisor or the filter");
    else
        snprintf(how, how_size, "exit %d", WEXITSTATUS(status));
    return 1;
}

/* ---- 1. Transient failures: the supervisor and the filter. */

/* The supervisor's state, in the run's process. */
static _Atomic int notify_fd = -1;      /* the filter's listener, once installed */
static _Atomic long notify_calls;       /* the calls it saw */

/* supervise: the supervisor thread's loop (faults.c's, which says why ENOENT and EINTR are not the end): waits for
 * the listener, then answers each notification - the run_fail_at-th call with -run_err, every other with
 * SECCOMP_USER_NOTIF_FLAG_CONTINUE (the kernel runs it as if no filter were there) - until the listener ends with
 * the process. Created before the filter, on a thread the filter never covers, so it can answer calls of any system
 * call without making them in the middle of its own work.
 *   unused  pthread's argument. Returns NULL. */
static void *supervise(void *unused)
{
    (void)unused;
    int fd;
    while ((fd = atomic_load(&notify_fd)) < 0)
        usleep(50);
    struct seccomp_notif_sizes sizes;
    static _Alignas(16) unsigned char request_space[512], response_space[128];
    if (syscall(SYS_seccomp, SECCOMP_GET_NOTIF_SIZES, 0, &sizes) != 0 || sizes.seccomp_notif > sizeof request_space
        || sizes.seccomp_notif_resp > sizeof response_space)
        _exit(100);
    struct seccomp_notif *request = (struct seccomp_notif *)request_space;
    struct seccomp_notif_resp *response = (struct seccomp_notif_resp *)response_space;
    for (;;) {
        memset(request, 0, sizes.seccomp_notif);    /* RECV requires a zeroed record */
        if (ioctl(fd, SECCOMP_IOCTL_NOTIF_RECV, request) != 0) {
            if (errno == EINTR || errno == ENOENT)
                continue;
            return NULL;                            /* the listener is gone: the process ends */
        }
        long k = atomic_fetch_add(&notify_calls, 1) + 1;
        memset(response, 0, sizes.seccomp_notif_resp);
        response->id = request->id;
        if (k == run_fail_at)
            response->error = -run_err;
        else
            response->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        ioctl(fd, SECCOMP_IOCTL_NOTIF_SEND, response); /* ENOENT: the caller was interrupted meanwhile */
    }
}

/* install_filter: the filter on this thread alone (no TSYNC), handing run_nr's calls to the supervisor. Exits the run
 * with 100 when the kernel refuses it. */
static void install_filter(void)
{
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (unsigned)run_nr, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = { .len = sizeof filter / sizeof filter[0], .filter = filter };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        _exit(100);
    int fd = (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &program);
    if (fd < 0)
        _exit(100);
    atomic_store(&notify_fd, fd);
}

/* transient_run: a part 1 run's whole life in its child (this file's header): the supervisor, the connect, the
 * bound, the filter, the two requests. Reports a failure on stderr. Never returns; ends by exit, not _exit - the
 * Coverage build's marks are written as a process exits (tests/coverage), and these runs are where the retry
 * branches run; nothing unwritten is inherited (stdout is flushed before every fork), and the filter hands exit's
 * own calls (openat, write) to no one. Exits 0 when both requests answered whole; 2 the connect failed; 3 a request
 * failed; 4 an answer differed; 100 (_exit: nothing worth writing) the kernel refused the supervisor's thread or the
 * filter. */
static void transient_run(void)
{
    alarm(RUN_SECONDS);
    pthread_t t;
    if (pthread_create(&t, NULL, supervise, NULL) != 0)
        _exit(100);
    httpasm_client *c = connect_client();
    httpasm_client_limit(c, 4 << 20, 10000);
    install_filter();
    httpasm_client_response r;
    int result = send_request(c, "POST", "/echo", upload, sizeof upload, &r);
    if (result != 0) {
        fprintf(stderr, "    POST /echo: %d\n", result);
        exit(3);
    }
    if (r.head.status != 200 || r.body_length != sizeof upload || memcmp(r.body, upload, sizeof upload) != 0) {
        fprintf(stderr, "    POST /echo: %u, %zu octets, not the upload\n", r.head.status, r.body_length);
        exit(4);
    }
    result = send_request(c, "GET", "/big", NULL, 0, &r);
    if (result != 0) {
        fprintf(stderr, "    GET /big: %d\n", result);
        exit(3);
    }
    if (r.head.status != 200 || r.body_length != sizeof big_body || memcmp(r.body, big_body, sizeof big_body) != 0) {
        fprintf(stderr, "    GET /big: %u, %zu octets, not /big\n", r.head.status, r.body_length);
        exit(4);
    }
    /* Every call was answered before it returned (its caller waits for the supervisor), so the count is whole. */
    if (run_fail_at == 0)
        atomic_store(counted, atomic_load(&notify_calls));
    httpasm_client_close(c);
    exit(0);
}

/* spawn_transient: one part 1 run in a child process, waited for.
 *   how       the outcome's words, out ("" when it answered whole).
 *   how_size  their room.
 * Returns 0 when the run answered both requests whole, 1 otherwise. */
static int spawn_transient(char *how, size_t how_size)
{
    fflush(stdout);                                 /* a child must not inherit unwritten output */
    pid_t pid = fork();
    if (pid < 0) {
        snprintf(how, how_size, "fork failed (%s)", strerror(errno));
        return 1;
    }
    if (pid == 0)
        transient_run();
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
        ;
    return judge(status, how, how_size);
}

/* entry: one system call, the errno its failing call returns, and the transport. */
struct entry {
    const char *name;
    int nr;
    int err;
    int tls;
};

/* The entries: each call a request under a deadline makes, with each errno that means "not now" there. In the
 * clear the request goes out by sendmsg (head and body in one iovec pair) and the answer comes in by recvfrom; over
 * TLS the records go out by sendto (ct_flush) and come in by recvfrom (ct_receive); every wait is poll's. */
static const struct entry entries[] = {
    { "sendmsg EAGAIN", SYS_sendmsg, EAGAIN, 0 },
    { "sendmsg EINTR", SYS_sendmsg, EINTR, 0 },
    { "recvfrom EAGAIN", SYS_recvfrom, EAGAIN, 0 },
    { "recvfrom EINTR", SYS_recvfrom, EINTR, 0 },
    { "poll EINTR", SYS_poll, EINTR, 0 },
    { "sendto EAGAIN (TLS)", SYS_sendto, EAGAIN, 1 },
    { "sendto EINTR (TLS)", SYS_sendto, EINTR, 1 },
    { "recvfrom EAGAIN (TLS)", SYS_recvfrom, EAGAIN, 1 },
    { "recvfrom EINTR (TLS)", SYS_recvfrom, EINTR, 1 },
    { "poll EINTR (TLS)", SYS_poll, EINTR, 1 },
};

/* sweep: an entry's counting run, then its calls failed one at a time (this file's header). Prints the entry's line
 * and each failing run.
 *   e  the entry.
 * Returns the failing runs' count (the counting run's failure, or no call seen, counts as one). */
static int sweep(const struct entry *e)
{
    char how[128];
    run_nr = e->nr;
    run_err = e->err;
    run_tls = e->tls;
    run_fail_at = 0;
    atomic_store(counted, 0);
    if (spawn_transient(how, sizeof how) != 0) {
        printf("deadline: %-26s FAILED: the counting run (no call failed): %s\n", e->name, how);
        return 1;
    }
    long count = atomic_load(counted);
    if (count == 0) {
        printf("deadline: %-26s FAILED: the requests made no such call (the sweep would test nothing)\n", e->name);
        return 1;
    }
    int failures = 0;
    long runs = 0;
    for (long k = 1; k <= count; k++) {
        /* every call of the first SWEEP_ALL, then SWEEP_SPREAD more, evenly spread, the last among them */
        if (k > SWEEP_ALL && k != count) {
            long spread = (count - SWEEP_ALL) / SWEEP_SPREAD;
            if (spread > 1 && (k - SWEEP_ALL) % spread != 0)
                continue;
        }
        run_fail_at = k;
        runs++;
        if (spawn_transient(how, sizeof how) != 0) {
            if (failures < 8)
                printf("deadline: %-26s call %ld of %ld failed with %s: %s\n", e->name, k, count, strerror(e->err), how);
            failures++;
        }
    }
    printf("deadline: %-26s %4ld calls, %3ld failed in turn: %s\n", e->name, count, runs,
           failures == 0 ? "every answer whole" : "FAILED");
    return failures;
}

/* ---- 2. A stopped server. */

/* now_ms: CLOCK_MONOTONIC in milliseconds. */
static long now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* connect_found: connect_client, and which socket it is: the connect takes the lowest free descriptor (this process opens
 * nothing else meanwhile; part 3's other thread opens none), probed before and checked after by its peer's port. Exits the run
 * with 5 when it was another one.
 *   descriptor  the socket, out; the client's, and open as long as that is.
 * Returns the client. */
static httpasm_client *connect_found(int *descriptor)
{
    int probe = open("/dev/null", O_RDONLY);
    if (probe < 0)
        exit(5);
    close(probe);
    httpasm_client *c = connect_client();
    struct sockaddr_in peer;
    socklen_t peer_length = sizeof peer;
    if (getpeername(probe, (struct sockaddr *)&peer, &peer_length) != 0
        || ntohs(peer.sin_port) != (run_tls ? https_port : cleartext_port)) {
        fprintf(stderr, "    the client's socket was not descriptor %d\n", probe);
        exit(5);
    }
    *descriptor = probe;
    return c;
}

/* stopped_run: a part 2 run's whole life in its child (this file's header): the connect, the socket found and its
 * send buffer shrunk, the bound, word to the parent (ready), the parent's word back once the server stopped (go),
 * then the request under the total. Never returns; ends by exit (transient_run says why), 0 when the request failed
 * with -ETIMEDOUT within the total and its slack; 2 the connect failed; 5 the socket was not found or refused the
 * buffer's size; 6 the outcome was another (printed); 7 the parent's word never came.
 *   ready  the pipe's write end the run's word goes to.
 *   go     the read end of the pipe the parent's word comes from. */
static void stopped_run(int ready, int go)
{
    alarm(RUN_SECONDS);
    int probe;
    httpasm_client *c = connect_found(&probe);
    int size = 4096;                                /* the kernel keeps twice it, 8 KiB at least, and stops tuning it */
    if (setsockopt(probe, SOL_SOCKET, SO_SNDBUF, &size, sizeof size) != 0)
        exit(5);
    httpasm_client_limit(c, 0, STOPPED_TOTAL_MS);
    char octet = 'r';
    if (write(ready, &octet, 1) != 1 || read(go, &octet, 1) != 1)
        exit(7);
    httpasm_client_response r;
    long start = now_ms();
    int result = run_upload ? send_request(c, "POST", "/echo", upload, sizeof upload, &r)
                            : send_request(c, "GET", "/", NULL, 0, &r);
    long took = now_ms() - start;
    if (result != -ETIMEDOUT || took < STOPPED_TOTAL_MS - 50 || took >= STOPPED_TOTAL_MS + STOPPED_SLACK_MS) {
        fprintf(stderr, "    %d after %ld ms (-ETIMEDOUT at about %d ms expected; the connect's timeout is %d ms)\n",
                result, took, STOPPED_TOTAL_MS, CONNECT_MS);
        exit(6);
    }
    httpasm_client_close(c);
    exit(0);
}

/* stopped: one part 2 run: the child forked, the server stopped once the child is ready (SIGSTOP, then waitpid's
 * WUNTRACED: every thread of it stopped before the child's request), the child's outcome waited for, the server
 * continued (SIGCONT, waited for too) whatever the child did. Prints its line.
 *   name    the run's name.
 *   tls     1: over TLS.
 *   upload  1: the upload; 0: the GET.
 * Returns 0 when the run held, 1 otherwise. */
static int stopped(const char *name, int tls, int upload)
{
    char how[128] = "";
    int ready[2], go[2];
    if (pipe(ready) != 0)
        return printf("deadline: %-26s FAILED: no pipe\n", name), 1;
    if (pipe(go) != 0) {
        close(ready[0]);
        close(ready[1]);
        return printf("deadline: %-26s FAILED: no pipe\n", name), 1;
    }
    run_tls = tls;
    run_upload = upload;
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) {
        printf("deadline: %-26s FAILED: fork failed (%s)\n", name, strerror(errno));
        return 1;
    }
    if (pid == 0) {
        close(ready[0]);
        close(go[1]);
        stopped_run(ready[1], go[0]);
    }
    close(ready[1]);
    close(go[0]);
    char octet;
    int server_stopped = 0;
    if (read(ready[0], &octet, 1) == 1) {           /* 0: the child ended before it was ready */
        int status = 0;
        if (kill(server_pid, SIGSTOP) == 0 && waitpid(server_pid, &status, WUNTRACED) == server_pid
            && WIFSTOPPED(status)) {
            server_stopped = 1;
            octet = 'g';
            if (write(go[1], &octet, 1) != 1)
                snprintf(how, sizeof how, "the child's pipe refused the word");
        } else {
            snprintf(how, sizeof how, "the server process did not stop");
        }
    }
    close(go[1]);
    close(ready[0]);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
        ;
    kill(server_pid, SIGCONT);                      /* whatever happened: the next run needs it */
    if (server_stopped) {
        int continued = 0;
        while (waitpid(server_pid, &continued, WCONTINUED) < 0 && errno == EINTR)
            ;
    }
    int failed = how[0] != 0 || judge(status, how + strlen(how), sizeof how - strlen(how)) != 0;
    printf("deadline: %-26s %s%s\n", name, failed ? "FAILED: " : "-ETIMEDOUT at the total, as it must", how);
    return failed;
}

/* ---- 3. A bound that the kernel refuses. */

/* The bound that part 3 asks for: a whole second, which every kernel's clock tick divides, so that it is read back as it was
 * written; and less than the connect's, so that neither is taken for the other. */
#define REFUSED_MS 1000

/* socket_bound: how long the kernel lets one of a socket's calls wait, in milliseconds (0: for ever). Exits the run with 5 where
 * it does not say.
 *   fd      the socket.
 *   option  SO_SNDTIMEO or SO_RCVTIMEO. */
static long socket_bound(int fd, int option)
{
    struct timeval bound;
    socklen_t size = sizeof bound;
    if (getsockopt(fd, SOL_SOCKET, option, &bound, &size) != 0)
        exit(5);
    return (long)bound.tv_sec * 1000 + bound.tv_usec / 1000;
}

/* refused_run: a part 3 run's whole life in its child (this file's header): the supervisor, the connect, its socket found, the
 * filter, httpasm_client_timeout with its run_fail_at-th setsockopt refused, and a request over what is left. Never returns; ends
 * by exit (transient_run says why): 0 when call and bounds were as they must be and the request was answered; 2 the connect
 * failed; 3 the request failed; 5 no socket found; 6 another result, or another bound (printed); 100 no filter. */
static void refused_run(void)
{
    alarm(RUN_SECONDS);
    pthread_t t;
    if (pthread_create(&t, NULL, supervise, NULL) != 0)
        _exit(100);
    int fd;
    httpasm_client *c = connect_found(&fd);
    install_filter();
    int result = httpasm_client_timeout(c, REFUSED_MS);
    long sends = socket_bound(fd, SO_SNDTIMEO), reads = socket_bound(fd, SO_RCVTIMEO), calls = atomic_load(&notify_calls);
    int result_due = run_fail_at == 0 ? 0 : -run_err;
    long sends_due = run_fail_at == 1 ? CONNECT_MS : REFUSED_MS, reads_due = run_fail_at == 0 ? REFUSED_MS : CONNECT_MS;
    if (result != result_due || sends != sends_due || reads != reads_due || calls != (run_fail_at == 1 ? 1 : 2)) {
        fprintf(stderr, "    %d after %ld calls, the sends' bound %ld ms, the reads' %ld ms (%d, %ld and %ld expected)\n",
                result, calls, sends, reads, result_due, sends_due, reads_due);
        exit(6);
    }
    httpasm_client_response r;
    result = send_request(c, "GET", "/big", NULL, 0, &r);
    if (result != 0 || r.head.status != 200 || r.body_length != sizeof big_body) {
        fprintf(stderr, "    GET /big afterwards: %d\n", result);
        exit(3);
    }
    httpasm_client_close(c);
    exit(0);
}

/* refused: one part 3 run in a child process, waited for. Prints its line.
 *   name     the run's name.
 *   fail_at  which of the two calls is refused: 1, 2, or 0 for none.
 * Returns 0 when the run held, 1 otherwise. */
static int refused(const char *name, long fail_at)
{
    char how[128];
    run_nr = SYS_setsockopt;
    run_err = EPERM;                                /* what a container's filter answers */
    run_tls = 0;
    run_fail_at = fail_at;
    fflush(stdout);
    pid_t pid = fork();
    if (pid < 0) {
        printf("deadline: %-26s FAILED: fork failed (%s)\n", name, strerror(errno));
        return 1;
    }
    if (pid == 0)
        refused_run();
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
        ;
    int failed = judge(status, how, sizeof how);
    printf("deadline: %-26s %s%s\n", name, failed ? "FAILED: " : fail_at == 0 ? "both bounds set" : "told, and the client goes on", how);
    return failed;
}

int main(int argc, char **argv)
{
    /* which parts run: all of them, or the one named */
    int transient = 1, stopped_part = 1, refused_part = 1;
    if (argc == 2 && strcmp(argv[1], "transient") == 0) {
        stopped_part = refused_part = 0;
    } else if (argc == 2 && strcmp(argv[1], "stopped") == 0) {
        transient = refused_part = 0;
    } else if (argc == 2 && strcmp(argv[1], "refused") == 0) {
        transient = stopped_part = 0;
    } else if (argc != 1) {
        fprintf(stderr, "usage: deadline [transient | stopped | refused]\n");
        return 2;
    }
    for (size_t i = 0; i < sizeof upload; i++)
        upload[i] = (uint8_t)(i * 131u + (i >> 9));
    for (size_t i = 0; i < sizeof big_body; i++)
        big_body[i] = (uint8_t)(i * 7u + (i >> 11));
    if (build_tls() != 0) {
        printf("deadline: FAILED: the library refused the TLS configuration\n");
        return 1;
    }
    counted = mmap(NULL, sizeof *counted, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (counted == MAP_FAILED) {
        printf("deadline: FAILED: no shared memory for the counts\n");
        return 1;
    }
    /* The server process first, while this process has no thread but its own: a fork copies only the forking
     * thread, and every run's fork below comes from this single-threaded process too. */
    int ports_pipe[2], stop_pipe[2];
    if (pipe(ports_pipe) != 0 || pipe(stop_pipe) != 0) {
        printf("deadline: FAILED: no pipes\n");
        return 1;
    }
    fflush(stdout);
    server_pid = fork();
    if (server_pid < 0) {
        printf("deadline: FAILED: no server process\n");
        return 1;
    }
    if (server_pid == 0) {
        close(ports_pipe[0]);
        close(stop_pipe[1]);
        serve(ports_pipe[1], stop_pipe[0]);
    }
    close(ports_pipe[1]);
    close(stop_pipe[0]);
    uint16_t ports[2];
    if (read(ports_pipe[0], ports, sizeof ports) != (ssize_t)sizeof ports) {
        printf("deadline: FAILED: the servers did not start\n");
        return 1;
    }
    close(ports_pipe[0]);
    cleartext_port = ports[0];
    https_port = ports[1];
    int failures = 0;
    for (size_t i = 0; transient && i < sizeof entries / sizeof entries[0]; i++)
        failures += sweep(&entries[i]);
    if (stopped_part) {
        failures += stopped("stopped: an upload", 0, 1);
        failures += stopped("stopped: a GET", 0, 0);
        failures += stopped("stopped: an upload (TLS)", 1, 1);
        failures += stopped("stopped: a GET (TLS)", 1, 0);
    }
    if (refused_part) {
        failures += refused("refused: no bound", 0);
        failures += refused("refused: the sends' bound", 1);
        failures += refused("refused: the reads' bound", 2);
    }
    close(stop_pipe[1]);                            /* the server process's stop */
    int status = 0;
    while (waitpid(server_pid, &status, 0) < 0 && errno == EINTR)
        ;
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        printf("deadline: FAILED: the server process ended badly (status %d)\n", status);
        failures++;
    }
    printf("deadline: %s\n", failures == 0 ? "every transient failure retried, every deadline kept, every refusal told" : "FAILED");
    return failures == 0 ? 0 : 1;
}
