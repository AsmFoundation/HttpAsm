/*
 * fallback.c - proves that a server asking for io_uring (HTTPASM_SERVER_URING) runs every worker
 * on epoll, and serves, when the kernel refuses io_uring_setup: what Docker's default seccomp
 * profile does, and what an old kernel, io_uring_disabled, or a memlock limit on a kernel that
 * charges rings to it can do.
 *
 * Deterministic on every kernel: before starting the server, this program refuses the call
 * itself with a seccomp filter (EPERM for io_uring_setup, for every thread), checks that the
 * filter holds, then requires httpasm_server_io to say EPOLL and a request over TCP to be
 * answered. The .NET suite cannot do this in its own process (a seccomp filter can never be
 * removed, and the suite's io_uring run needs rings afterwards), hence a program of its own.
 *
 * Then (2027-01-01) a kernel that has IPv6 for TCP and refuses it for UDP, by a filter of its own: no whole one does, but a
 * server with both must not say of itself then that it listens over IPv6, where its HTTP/3 does not. Left to choose its
 * families it leaves IPv6 out only where TCP's listener finds none; here its start fails, with -EAFNOSUPPORT, and nothing
 * listens. (Without IPv6 on the machine there is nothing to see, and the program says so.) And, in a child of its own, one
 * that will not keep a socket to IPv6 alone (IPV6_V6ONLY), without which a server of HTTP/3 alone over IPv6 could not choose
 * itself a port: its start fails with the kernel's word, and leaves no descriptor open.
 *
 * Then (M4 step 6a) a kernel without IPv6, the same way: a filter refuses socket(AF_INET6)
 * with EAFNOSUPPORT - what a kernel built without IPv6, or booted with ipv6.disable=1, answers.
 * A server left to choose its families (neither flag nor address: httpasm.h's
 * HTTPASM_SERVER_IPV4 rule) must start, say IPv4 alone (httpasm_server_listening) and serve over
 * IPv4; a server asked for IPv6 - by HTTPASM_SERVER_IPV6, or by an IPv6 address - must fail its
 * start with -EAFNOSUPPORT and listen on nothing (no IPv4 listener of its left running either:
 * the port answers no connection). And (2026-12-31) so does a server of HTTP/3 alone (HTTPASM_SERVER_HTTP3_ONLY), whose
 * UDP sockets are all it has: left to choose it serves over IPv4, asked for IPv6 it does not start.
 *
 * Then (M4 step 6b) a kernel without epoll_pwait2 (before Linux 5.11, or a seccomp profile that does not know it): a
 * third filter refuses it with ENOSYS. A QUIC server - whose workers wait with epoll_pwait2 for QUIC's microsecond timers
 * - must take the refusal as epoll_wait in milliseconds for the rest of its start: a 1 MiB answer over QUIC (quic_peer.h's
 * client), which its pacer's timers let out, must come whole, and the idle server must sleep, not retry the refused call
 * at every turn (its CPU over a quiet window).
 *
 * Then (2027-01-01) a kernel that does not say which address a client reached: a fourth filter refuses getsockname with
 * EPERM once a server runs (its start asks by the same call for the port that it got). httpasm_exchange_local must say
 * -ENOTCONN then and leave the caller's address as it was - and never read an answer that nobody wrote.
 *
 * Usage: fallback
 * Exit status: 0 when all held: the server came up on epoll and answered 200 with its body, and
 * the other cases came out as above; 1 when not (printed); 2 when a filter could not be installed
 * or did not hold.
 * Build: tests/native/build.sh.
 */
#include <arpa/inet.h>
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "httpasm.h"
#include "quic_peer.h"                                  /* (M4 step 6b) the epoll_pwait2 case's QUIC server and client */

static const char body[] = "served on epoll";

/* (M4 step 6b) The large answer the epoll_pwait2 case asks for over QUIC: 1 MiB, more than an initial window, so the
 * server's pacer and congestion window hold it back and its timers - waited for in milliseconds once epoll_pwait2 is
 * refused - must bring the rest. */
#define BIG_ANSWER (1 << 20)
static uint8_t big_answer[BIG_ANSWER];

/* handler: answers every request 200 with `body`, at once - (6b) a request for /big with big_answer.
 *   context  unused; exchange  the request. */
static void handler(void *context, httpasm_exchange *exchange)
{
    (void)context;
    const httpasm_request *request = httpasm_exchange_request(exchange);
    if (request->target_length == 4 && memcmp(request->target, "/big", 4) == 0) {
        httpasm_exchange_respond(exchange, 200, NULL, 0, big_answer, sizeof big_answer);
        return;
    }
    httpasm_exchange_respond(exchange, 200, NULL, 0, (const uint8_t *)body, sizeof body - 1);
}

/* whose_handler: (2027-01-01) answers with what httpasm_exchange_local says: "ours" where it tells 127.0.0.1, "nobody"
 * where it returns -ENOTCONN and the address is as it was before, "wrong" else.
 *   context  unused; exchange  the request. */
static void whose_handler(void *context, httpasm_exchange *exchange)
{
    (void)context;
    httpasm_address before, local;
    memset(&before, 0xa5, sizeof before);
    local = before;
    int said = httpasm_exchange_local(exchange, &local);
    uint32_t loopback = htonl(INADDR_LOOPBACK);
    const char *word = said == 0 && local.family == AF_INET && memcmp(local.address, &loopback, sizeof loopback) == 0 ? "ours"
                       : said == -ENOTCONN && memcmp(&local, &before, sizeof local) == 0                                ? "nobody"
                                                                                                                         : "wrong";
    httpasm_exchange_respond(exchange, 200, NULL, 0, (const uint8_t *)word, strlen(word));
}

/* refuse_getsockname: (2027-01-01) installs a fourth seccomp filter, on every thread of the process - a running server's
 * workers too - that makes getsockname fail with EPERM and allows everything else. Returns 0, or -1 (errno set) when the
 * kernel refused the filter. */
static int refuse_getsockname(void)
{
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),                  /* another ABI: untouched */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_getsockname, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = { .len = sizeof filter / sizeof filter[0], .filter = filter };
    return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &program);
}

/* refuse_epoll_pwait2: (M4 step 6b) installs a third seccomp filter, on every thread of the process, that makes
 * epoll_pwait2 fail with ENOSYS - a kernel before Linux 5.11, or a seccomp profile that does not know the call - and
 * allows everything else. Returns 0, or -1 (errno set) when the kernel refused the filter. */
static int refuse_epoll_pwait2(void)
{
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),                  /* another ABI: untouched */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 441, 0, 1),                /* epoll_pwait2 (__NR_ may be missing from old headers) */
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = { .len = sizeof filter / sizeof filter[0], .filter = filter };
    return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &program);
}

/* cpu_ms: the process's CPU time in milliseconds (every thread's: the server's workers too). */
static double cpu_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &t);
    return (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6;
}

/* no_pwait2: (M4 step 6b) after refuse_epoll_pwait2's filter: a QUIC server on epoll - whose workers wait with
 * epoll_pwait2 for QUIC's microsecond timers - takes the refusal as epoll_wait in milliseconds, rounded up, for the rest
 * of its start: a 1 MiB answer over QUIC, which its timers pace out, comes whole, and the idle server then sleeps (a
 * worker retrying the refused call at every turn would spin a core: its CPU over a quiet window says).
 * Returns 0, or 1 on a failed check (printed). */
static int no_pwait2(void)
{
    if (qp_setup() != 0) {
        fprintf(stderr, "fallback: the QUIC configurations were refused\n");
        return 1;
    }
    memset(big_answer, 'x', sizeof big_answer);
    httpasm_server_options options;
    memset(&options, 0, sizeof options);
    options.handler = handler;
    options.workers = 1;
    options.address4 = htonl(INADDR_LOOPBACK);          /* IPv4 alone (the IPv6 filter is still in place) */
    options.quic = qp_server_config();
    int error = 0;
    httpasm_server *server = httpasm_server_create(&options, &error);
    if (server == NULL || httpasm_server_start(server) != 0) {
        fprintf(stderr, "fallback: the QUIC server did not start without epoll_pwait2 (create error %d)\n", error);
        httpasm_server_destroy(server);
        return 1;
    }
    int failed = 0;
    static uint8_t got[BIG_ANSWER];
    long n = qp_get(0, httpasm_server_port(server), "/big", got, sizeof got, 15000, NULL);
    if (n != BIG_ANSWER || memcmp(got, big_answer, sizeof got) != 0) {
        fprintf(stderr, "fallback: the 1 MiB QUIC answer without epoll_pwait2 did not come whole (%ld)\n", n);
        failed = 1;
    }
    double before = cpu_ms();
    struct timespec quiet = { 0, 300000000L };
    nanosleep(&quiet, NULL);
    double used = cpu_ms() - before;
    if (used > 60) {
        fprintf(stderr, "fallback: the idle QUIC server ran %.1f ms of a 300 ms quiet window without epoll_pwait2 (a worker "
                "retrying the refused call)\n", used);
        failed = 1;
    }
    httpasm_server_destroy(server);
    if (!failed)
        printf("fallback: epoll_pwait2 refused by seccomp; the QUIC server waited in milliseconds, sent 1 MiB whole, and "
               "slept when idle (%.1f ms of CPU in 300 ms)\n", used);
    return failed;
}

/* refuse_io_uring: installs a seccomp filter, on every thread of the process (TSYNC), that
 * makes io_uring_setup fail with EPERM and allows everything else. Returns 0, or -1 (errno set)
 * when the kernel refused the filter. Needs no privilege: PR_SET_NO_NEW_PRIVS comes first. */
static int refuse_io_uring(void)
{
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),                  /* another ABI: untouched */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_io_uring_setup, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = { .len = sizeof filter / sizeof filter[0], .filter = filter };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        return -1;
    return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &program);
}

/* refuse_udp6: (2027-01-01) installs a seccomp filter, on every thread of the process, that makes socket() fail with
 * EAFNOSUPPORT for UDP over IPv6 and allows everything else, TCP over IPv6 too. Returns 0, or -1 (errno set) when the
 * kernel refused the filter. PR_SET_NO_NEW_PRIVS was set by refuse_io_uring's. */
static int refuse_udp6(void)
{
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),                  /* another ABI: untouched */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 0, 6),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),    /* the family */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET6, 0, 4),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])),    /* the type, with its flags */
        BPF_STMT(BPF_ALU | BPF_AND | BPF_K, 0xF),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SOCK_DGRAM, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EAFNOSUPPORT & SECCOMP_RET_DATA)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = { .len = sizeof filter / sizeof filter[0], .filter = filter };
    return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &program);
}

/* refuse_v6only: (2027-01-01) installs a seccomp filter, on every thread of the process, that makes setsockopt() fail with
 * ENOPROTOOPT for IPV6_V6ONLY and allows everything else. Returns 0, or -1 (errno set) when the kernel refused the filter.
 * PR_SET_NO_NEW_PRIVS was set by refuse_io_uring's. */
static int refuse_v6only(void)
{
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),                  /* another ABI: untouched */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_setsockopt, 0, 5),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])),    /* the level */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_IPV6, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])),    /* the option */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPV6_V6ONLY, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (ENOPROTOOPT & SECCOMP_RET_DATA)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = { .len = sizeof filter / sizeof filter[0], .filter = filter };
    return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &program);
}

/* refuse_ipv6: (M4 step 6a) installs another seccomp filter, on every thread of the process, that
 * makes socket() fail with EAFNOSUPPORT for AF_INET6 (its first argument's low half: the family)
 * and allows everything else - a kernel without IPv6. Returns 0, or -1 (errno set) when the kernel
 * refused the filter. PR_SET_NO_NEW_PRIVS was set by refuse_io_uring's. */
static int refuse_ipv6(void)
{
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),                  /* another ABI: untouched */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),    /* the family */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET6, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EAFNOSUPPORT & SECCOMP_RET_DATA)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = { .len = sizeof filter / sizeof filter[0], .filter = filter };
    return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &program);
}

/* ask: sends one request to 127.0.0.1:port and reads the answer until the server closes.
 *   port  the server's; answer, size  where the answer goes (NUL-terminated).
 * Returns the answer's length, or -1 on a socket error (printed). */
static ssize_t ask(uint16_t port, char *answer, size_t size)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    if (fd < 0 || connect(fd, (struct sockaddr *)&to, sizeof to) != 0) {
        perror("fallback: connect");
        return -1;
    }
    static const char request[] = "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
    if (write(fd, request, sizeof request - 1) != (ssize_t)(sizeof request - 1)) {
        perror("fallback: write");
        close(fd);
        return -1;
    }
    size_t used = 0;
    for (;;) {
        ssize_t n = read(fd, answer + used, size - 1 - used);
        if (n < 0) {
            perror("fallback: read");
            close(fd);
            return -1;
        }
        if (n == 0 || (used += (size_t)n) == size - 1)
            break;
    }
    answer[used] = 0;
    close(fd);
    return (ssize_t)used;
}

/* no_address: (2027-01-01) a server is asked which address its client reached, before and after refuse_getsockname's
 * filter: it says 127.0.0.1, and then that nobody knows. Last of all cases, for no server starts behind that filter.
 * Returns 0, 1 on a failed check (printed), 2 when the filter could not be installed or did not hold. */
static int no_address(void)
{
    httpasm_server_options options;
    memset(&options, 0, sizeof options);
    options.handler = whose_handler;
    options.workers = 1;
    options.address4 = htonl(INADDR_LOOPBACK);
    int error = 0;
    httpasm_server *server = httpasm_server_create(&options, &error);
    if (server == NULL || httpasm_server_start(server) != 0) {
        fprintf(stderr, "fallback: the server that is asked for addresses did not start (create error %d)\n", error);
        httpasm_server_destroy(server);
        return 1;
    }
    int failed = 0;
    for (int refused = 0; refused < 2; refused++) {
        if (refused) {
            if (refuse_getsockname() != 0) {
                perror("fallback: seccomp (getsockname)");
                return 2;
            }
            struct sockaddr_in name;
            socklen_t length = sizeof name;
            int fd = socket(AF_INET, SOCK_STREAM, 0);
            if (getsockname(fd, (struct sockaddr *)&name, &length) == 0 || errno != EPERM) {
                fprintf(stderr, "fallback: the getsockname filter did not hold (errno %d)\n", errno);
                return 2;
            }
            close(fd);
        }
        const char *wanted = refused ? "nobody" : "ours";
        char answer[4096];
        ssize_t length = ask(httpasm_server_port(server), answer, sizeof answer);
        const char *content = length < 0 ? NULL : strstr(answer, "\r\n\r\n");
        if (content == NULL || strcmp(content + 4, wanted) != 0) {
            fprintf(stderr, "fallback: asked for its client's side of an address, getsockname %s, the server said not \"%s\" but: %s\n",
                    refused ? "refused" : "allowed", wanted, length < 0 ? "(none)" : answer);
            failed = 1;
        }
    }
    httpasm_server_destroy(server);
    if (!failed)
        printf("fallback: getsockname refused by seccomp; httpasm_exchange_local said so, and wrote nothing\n");
    return failed;
}

/* no_udp6: (2027-01-01) behind refuse_udp6's filter: a server with TCP and QUIC that is left to choose its families fails its start with -EAFNOSUPPORT, and listens on nothing. qp_setup
 * went before.
 * Returns 0, or 1 on a failed check (printed). */
static int no_udp6(void)
{
    int six = socket(AF_INET6, SOCK_STREAM, 0);
    if (six < 0) {
        printf("fallback: this machine has no IPv6: nothing to see of a server whose UDP side alone lacks it\n");
        return 0;
    }
    close(six);
    httpasm_server_options options;
    memset(&options, 0, sizeof options);
    options.handler = handler;
    options.workers = 2;
    options.quic = qp_server_config();
    int error = 0;
    httpasm_server *server = httpasm_server_create(&options, &error);
    int started = server == NULL ? error : httpasm_server_start(server);
    uint32_t listening = server == NULL ? 0 : httpasm_server_listening(server);
    httpasm_server_destroy(server);
    if (started != -EAFNOSUPPORT || listening != 0) {
        fprintf(stderr, "fallback: a server whose UDP side alone lacks IPv6: start %d, listening %u - not -EAFNOSUPPORT, 0\n", started, listening);
        return 1;
    }
    printf("fallback: IPv6 refused for UDP alone by seccomp; a server with TCP and QUIC did not start with half of it\n");
    return 0;
}

/* no_v6only: (2027-01-01) in a child, which refuse_v6only's filter ends with: a server of HTTP/3 alone over IPv6 alone, at a port of the kernel's choice, fails its start with the kernel's
 * word and leaves no descriptor open. qp_setup went before.
 * Returns 0; 1 on a failed check (printed); or 2 when there was no child, or the filter could not be installed. */
static int no_v6only(void)
{
    int six = socket(AF_INET6, SOCK_DGRAM, 0);
    if (six < 0)
        return 0;                               /* (no_udp6 says that there is no IPv6) */
    close(six);
    fflush(NULL);                               /* (what waits to be printed would be printed twice) */
    pid_t child = fork();
    if (child == 0) {
        if (refuse_v6only() != 0)
            _exit(2);
        httpasm_server_options options;
        memset(&options, 0, sizeof options);
        options.handler = handler;
        options.workers = 1;
        options.quic = qp_server_config();
        options.flags = HTTPASM_SERVER_HTTP3_ONLY | HTTPASM_SERVER_IPV6;
        int error = 0, before = dup(0);
        close(before);
        httpasm_server *server = httpasm_server_create(&options, &error);
        int started = server == NULL ? error : httpasm_server_start(server);
        httpasm_server_destroy(server);
        int after = dup(0);
        exit(started == -ENOPROTOOPT && after == before ? 0 : 1);      /* (not _exit: a run for coverage writes its marks as a process ends) */
    }
    int status = 0;
    if (child < 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status) > 1) {
        fprintf(stderr, "fallback: the child without IPV6_V6ONLY did not run (status 0x%x, errno %d)\n", (unsigned)status, errno);
        return 2;
    }
    if (WEXITSTATUS(status) != 0) {
        fprintf(stderr, "fallback: HTTP/3 alone over IPv6, IPV6_V6ONLY refused: the start did not fail with -ENOPROTOOPT, or left a descriptor open\n");
        return 1;
    }
    printf("fallback: IPV6_V6ONLY refused by seccomp; a server of HTTP/3 alone over IPv6 did not start, and left nothing open\n");
    return 0;
}

/* no_ipv6_alone: (2026-12-31) no_ipv6's rule for a server of HTTP/3 alone, whose UDP sockets are opened by code of their own and not behind a listener's: left to choose its
 * families it serves over IPv4 alone, on a port of the kernel's choice, and one asked for IPv6 fails its start with -EAFNOSUPPORT. qp_setup went before.
 * Returns 0, or 1 on a failed check (printed). */
static int no_ipv6_alone(void)
{
    int failed = 0, error = 0;
    /* what is asked for: nothing, the flag of IPv6 beside IPv4's, or an address of IPv6 */
    for (int how = 0; how < 3; how++) {
        httpasm_server_options options;
        memset(&options, 0, sizeof options);
        options.handler = handler;
        options.workers = 2;                            /* the second worker follows the first's choice */
        options.quic = qp_server_config();
        options.flags = HTTPASM_SERVER_HTTP3_ONLY | (how == 1 ? HTTPASM_SERVER_IPV4 | HTTPASM_SERVER_IPV6 : 0);
        if (how == 1)
            options.address4 = htonl(INADDR_LOOPBACK);
        if (how == 2)
            options.address6[15] = 1;                   /* ::1 */
        httpasm_server *server = httpasm_server_create(&options, &error);
        int started = server == NULL ? error : httpasm_server_start(server);
        uint32_t listening = server == NULL ? 0 : httpasm_server_listening(server);
        int wanted = how == 0 ? 0 : -EAFNOSUPPORT;
        if (started != wanted || listening != (how == 0 ? HTTPASM_SERVER_IPV4 : 0u)) {
            fprintf(stderr, "fallback: HTTP/3 alone without IPv6 (case %d): start %d, listening %u - not %d, %u\n", how, started, listening, wanted,
                    how == 0 ? HTTPASM_SERVER_IPV4 : 0u);
            failed = 1;
        } else if (how == 0) {
            uint8_t got[64];
            long length = qp_h3(0, httpasm_server_port(server), "/", NULL, 0, got, sizeof got, 5000, NULL, 0);
            if (length != (long)sizeof body - 1 || memcmp(got, body, sizeof body - 1) != 0) {
                fprintf(stderr, "fallback: no answer over HTTP/3 without IPv6 (%ld)\n", length);
                failed = 1;
            }
        }
        httpasm_server_destroy(server);
    }
    if (!failed)
        printf("fallback: HTTP/3 alone, without IPv6: left to choose it served IPv4, asked for IPv6 it did not start\n");
    return failed;
}

/* no_ipv6: (M4 step 6a) after refuse_ipv6's filter: a server left to choose its families serves IPv4
 * alone; one asked for IPv6 - the flag, or an IPv6 address - fails its start with -EAFNOSUPPORT and
 * leaves nothing listening.
 * Returns 0, or 1 on a failed check (printed). */
static int no_ipv6(void)
{
    int failed = 0;
    httpasm_server_options options;
    memset(&options, 0, sizeof options);
    options.handler = handler;
    options.workers = 2;                                /* the second worker follows the first's choice */
    int error = 0;
    httpasm_server *server = httpasm_server_create(&options, &error);
    int started = server == NULL ? -1 : httpasm_server_start(server);
    if (started != 0) {
        fprintf(stderr, "fallback: the server left to choose did not start (create error %d, start %d)\n", error, started);
        httpasm_server_destroy(server);
        return 1;
    }
    uint32_t listening = httpasm_server_listening(server);
    if (listening != HTTPASM_SERVER_IPV4) {
        fprintf(stderr, "fallback: httpasm_server_listening says %u without IPv6, not HTTPASM_SERVER_IPV4 alone\n", listening);
        failed = 1;
    }
    char answer[4096];
    ssize_t length = ask(httpasm_server_port(server), answer, sizeof answer);
    if (length < 0 || strncmp(answer, "HTTP/1.1 200 ", 13) != 0) {
        fprintf(stderr, "fallback: no 200 over IPv4 without IPv6; the answer was: %s\n", length < 0 ? "(none)" : answer);
        failed = 1;
    }
    httpasm_server_destroy(server);

    /* Asked for, by the flag (with the IPv4 loopback beside it: neither family may be left running) or by an address. */
    for (int how = 0; how < 2; how++) {
        memset(&options, 0, sizeof options);
        options.handler = handler;
        options.workers = 2;
        if (how == 0) {
            options.address4 = htonl(INADDR_LOOPBACK);
            options.flags = HTTPASM_SERVER_IPV4 | HTTPASM_SERVER_IPV6;
        } else {
            options.address6[15] = 1;                   /* ::1 */
        }
        server = httpasm_server_create(&options, &error);
        if (server == NULL) {
            fprintf(stderr, "fallback: create refused case %d (%d)\n", how, error);
            failed = 1;
            continue;
        }
        started = httpasm_server_start(server);
        if (started != -EAFNOSUPPORT || httpasm_server_listening(server) != 0) {
            fprintf(stderr, "fallback: IPv6 asked for (case %d) on a kernel without it: start %d, listening %u - not -EAFNOSUPPORT, 0\n",
                    how, started, httpasm_server_listening(server));
            failed = 1;
        }
        if (how == 0 && httpasm_server_port(server) != 0) {
            /* the IPv4 listener the start opened first is gone with the failure: its port refuses */
            int fd = socket(AF_INET, SOCK_STREAM, 0);
            struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(httpasm_server_port(server)),
                                      .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
            if (fd >= 0 && connect(fd, (struct sockaddr *)&to, sizeof to) == 0) {
                fprintf(stderr, "fallback: a failed start left its IPv4 listener accepting on port %u\n", httpasm_server_port(server));
                failed = 1;
            }
            if (fd >= 0)
                close(fd);
        }
        httpasm_server_destroy(server);
    }
    if (!failed)
        printf("fallback: IPv6 refused by seccomp; the server left to choose served IPv4 alone, one asked for IPv6 failed its start\n");
    return failed;
}

/* main: refuses io_uring, starts a server that asks for it, and checks it fell back and serves;
 * then refuses IPV6_V6ONLY (no_v6only), UDP over IPv6 (no_udp6), all of IPv6 and checks the families (no_ipv6, no_ipv6_alone),
 * epoll_pwait2 (no_pwait2) and at last getsockname (no_address).
 * Returns 0, 1 on a failed check, 2 when a filter could not be installed or did not hold. */
int main(void)
{
    if (refuse_io_uring() != 0) {
        perror("fallback: seccomp");
        return 2;
    }
    uint8_t params[120] = { 0 };
    long probe = syscall(__NR_io_uring_setup, 1, params);
    if (probe >= 0 || errno != EPERM) {
        fprintf(stderr, "fallback: the filter did not hold (io_uring_setup returned %ld, errno %d)\n", probe, errno);
        return 2;
    }

    httpasm_server_options options;
    memset(&options, 0, sizeof options);
    options.handler = handler;
    options.workers = 2;
    options.address4 = htonl(INADDR_LOOPBACK);
    options.flags = HTTPASM_SERVER_URING;
    int error = 0;
    httpasm_server *server = httpasm_server_create(&options, &error);
    if (server == NULL || httpasm_server_start(server) != 0) {
        fprintf(stderr, "fallback: the server did not start (create error %d)\n", error);
        return 1;
    }
    int failed = 0;
    uint32_t io = httpasm_server_io(server);
    if (io != HTTPASM_SERVER_IO_EPOLL) {
        fprintf(stderr, "fallback: httpasm_server_io says %u, not HTTPASM_SERVER_IO_EPOLL (%d)\n", io, HTTPASM_SERVER_IO_EPOLL);
        failed = 1;
    }
    char answer[4096];
    ssize_t length = ask(httpasm_server_port(server), answer, sizeof answer);
    if (length < 0 || strncmp(answer, "HTTP/1.1 200 ", 13) != 0 || strstr(answer, body) == NULL) {
        fprintf(stderr, "fallback: no 200 with the body; the answer was: %s\n", length < 0 ? "(none)" : answer);
        failed = 1;
    }
    httpasm_server_destroy(server);
    if (!failed)
        printf("fallback: io_uring refused by seccomp; the server ran on epoll and answered 200\n");

    /* (2027-01-01) IPv6 for TCP alone. */
    if (qp_setup() != 0) {
        fprintf(stderr, "fallback: the QUIC configurations were refused\n");
        return 1;
    }
    int only = no_v6only();
    if (only == 2)
        return 2;
    failed |= only;
    if (refuse_udp6() != 0) {
        perror("fallback: seccomp (UDP over IPv6)");
        return 2;
    }
    errno = 0;
    int udp6 = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (udp6 >= 0 || errno != EAFNOSUPPORT) {
        fprintf(stderr, "fallback: the filter of UDP over IPv6 did not hold (socket %d, errno %d)\n", udp6, errno);
        return 2;
    }
    failed |= no_udp6();

    /* (M4 step 6a) A kernel without IPv6. */
    if (refuse_ipv6() != 0) {
        perror("fallback: seccomp (IPv6)");
        return 2;
    }
    errno = 0;
    int six = socket(AF_INET6, SOCK_STREAM, 0);
    int four = socket(AF_INET, SOCK_STREAM, 0);
    if (six >= 0 || errno != EAFNOSUPPORT || four < 0) {
        fprintf(stderr, "fallback: the IPv6 filter did not hold (AF_INET6 socket %d, errno %d; AF_INET socket %d)\n", six, errno, four);
        return 2;
    }
    close(four);
    failed |= no_ipv6();
    failed |= no_ipv6_alone();

    /* (M4 step 6b) A kernel without epoll_pwait2. */
    if (refuse_epoll_pwait2() != 0) {
        perror("fallback: seccomp (epoll_pwait2)");
        return 2;
    }
    errno = 0;
    long pwait2 = syscall(441, -1, NULL, 0, NULL, NULL, 0);
    if (pwait2 >= 0 || errno != ENOSYS) {
        fprintf(stderr, "fallback: the epoll_pwait2 filter did not hold (it returned %ld, errno %d)\n", pwait2, errno);
        return 2;
    }
    failed |= no_pwait2();
    int address = no_address();
    return address == 2 ? 2 : address | failed;
}
