/*
 * untold.c - timeouts over a kernel that does not say what the other side's has (src/HttpAsm/connection.asm's ha_conn_way; M5's client, C5).
 *
 * A window of idle_timeout_ms or response_timeout_ms that ends is not yet a verdict: HttpAsm asks the kernel then (TCP_INFO) how much the other side's has acknowledged, whether more is on its way, and how long ago octets last left for it.
 * Linux says all three. A sandbox may refuse the question, and gVisor answers it with its round trips and its congestion window, and leaves the rest at 0. "0 ms ago" is just now: read there, it gives a request a new window each time that
 * its window ends, and a server that never answers is waited for until the program ends. So nothing may be read where nothing was said, and what our own kernel took decides alone.
 *
 * The first form of that code went by the segment size, which gVisor left at 0 too (release-20260601.0 still did). Its release-20261226.0 tells it, and there every request would have waited so (found by running the tests in it, 2026-12-27).
 *
 * How a kernel is made to say nothing: a seccomp filter on this program's threads hands getsockopt(IPPROTO_TCP, TCP_INFO) to a thread of this program's (SECCOMP_RET_USER_NOTIF, as cancel.c uses it), which answers in the kernel's place,
 *   refused     ENOPROTOOPT, or
 *   as gVisor   0, with the fields that gVisor's pkg/sentry/socket/netstack fills in, at values it gave over its loopback, or
 *   emptied     what the kernel itself says, but that nothing is on its way: so it is for a moment whenever a client has taken the last of what the server's kernel held, however much the server has still to send.
 *
 * That moment is short where the server sends as soon as there is room. Under io_uring it is not: a send that is queued goes with the next submission, and a window that ended is judged before that. A server that takes the moment for idleness cuts a client in the
 * middle of an answer that it reads (until 2026-12-31 it did: one run in twenty of a test of the .NET suite, beside busy loops).
 *
 * Neither kernel answers SIOCOUTQ either, how much of what a socket was given is on its way still: gVisor's knows it of no TCP socket (ENOPROTOOPT). Whoever takes that for "nothing" closes
 * a connection on a content whose answer came first, at once, and what the server says of what it reads meets a reset, which costs it the rest: until 2026-12-27 it was so.
 *
 * What has to hold over each of the two, on epoll and on io_uring, with windows of 500 ms:
 *   1. a request that its server reads and never answers fails with -ETIMEDOUT, over HTTP/1.1 and HTTP/2;
 *   2. so does one of 16 MiB whose server reads nothing of it, over both;
 *   3. a connection that idles is closed by its server;
 *   4. a client that reads nothing of an answer of 16 MiB is cut at the end of its second window: in the first one the server's kernel took what it has room for, in the second nothing moved;
 *   5. and one that reads on has it whole, though that takes it four windows: what its server's kernel takes comes in time to show that it moves;
 *   6. a content whose server answers before it reads it is with that server whole, though its connection's time is over 50 ms behind the answer: a million octets, and 48,000 for which its kernel has little room;
 *   7. and though the client's worker stops right behind the answer, where that server needs two seconds for the million;
 *   8. but one of six octets left at once, and keeps nobody: its connection closes when its time is over, and waits for no server;
 *   9. a PING that nobody answers ends its connection when its time is over, though a request goes the same way every 120 ms: our socket takes each of them, and the server none.
 * And over the third:
 *  10. a client that reads an answer of 16 MiB at 400 KB a second for three windows, and then as fast as it comes, has it whole, over HTTP/1.1 and HTTP/2, copied or lent. The server's kernel makes room for a third of what it holds at once, a megabyte or so,
 *      so there are windows in which it takes nothing: what the client took decides alone, and it took enough in each;
 *  11. and still a connection that idles is closed in time, and a client that reads nothing is cut in time (3 and 4).
 *   None of the ends by time comes a window later: nobody is given time for what nobody said. A machine that stands still makes such an end late and never early, so each run is made up to four times, and once in time is enough. And the question has to
 *   have been asked in every run, or nothing was tried.
 * And all of it once more where answers have a rate and a grace (httpasm_server_times, 2027-01-01) in the place of windows. There what the client's kernel acknowledged counts alone, for ours has room as well when it makes its send buffer larger; but
 * where that is not said, what ours had room for is all that anybody knows, and has to keep a client that reads on.
 *
 * Each run is a child process of its own (a filter stays for its threads' lives), given 30 s, and all of them go at once: windows are waited for, not worked for.
 *
 * Usage: untold
 * Exit status: 0 when every run held; 1 with the failing ones named.
 * Build: tests/native/build.sh.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <pthread.h>
#include <semaphore.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "httpasm.h"

enum {
    WINDOW = 500,               /* ms: the server's idle timeout, and the upstreams' response timeout */
    SOONEST = WINDOW - 50,      /* an end that comes sooner than this is one too soon (a worker reads its clock once a turn, some milliseconds behind) */
    LATEST = 2 * WINDOW - 100,  /* and one that comes later is one window too late */
    STOPPED = 3 * WINDOW - 200, /* so likewise for a client that reads nothing, whose first window moved */
    TRIES = 4,
    RUN_SECONDS = 30,           /* a run that has not ended by then hangs: that is what this program looks for */
    LONG = 16 << 20,            /* more than two kernels hold between a server and a client */
    PIECE = 65536,              /* what the client that reads on takes at a time, */
    PIECE_US = 8000,            /* and how often: two seconds for all of it */
    PING_DELAY = 100,           /* ms of silence behind which a PING goes, whose answer has a window to come */
    KEPT = 50,                  /* ms: how long a connection is kept behind a content whose answer came first */
    LUMP_PIECE = 16384,         /* what a client takes at a time for whom the server's kernel seldom makes room, */
    LUMP_US = 40000,            /* and how often: its own kernel says that there is room again every 127,000 octets, which is within a window */
    FAST_RATE = 4000000,        /* octets a second that an answer has to be taken at, where it has a rate: half of what the client that reads on takes, and a megabyte of more send buffer is a quarter of a second */
    SLOW_RATE = 200000,         /* and for those who take lumps: half of what they take. What is acknowledged is said there */
    TCP_INFO_NR = 11,           /* TCP_INFO (linux/tcp.h, which does not go with netinet/tcp.h) */
    UNACKED = 24,               /* where its answer has tcpi_unacked, */
    NOTSENT = 144,              /* and tcpi_notsent_bytes: the two that say whether anything is on its way */
    SIOCOUTQ_NR = 0x5411,       /* SIOCOUTQ (linux/sockios.h) */
};

static const char *running = "untold";          /* the run's name, for its sentences */

/* fail: ends the run with a sentence on stderr. exit, not _exit: the Coverage build writes its marks as a process exits. */
static _Noreturn void __attribute__((format(printf, 1, 2))) fail(const char *format, ...)
{
    va_list list;
    va_start(list, format);
    fprintf(stderr, "    %s: ", running);
    vfprintf(stderr, format, list);
    fputc('\n', stderr);
    va_end(list);
    exit(1);
}

/* now_ms: the monotonic clock in milliseconds. */
static long now_ms(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

/* ---- The kernel that says nothing. */

static enum { REFUSES, AS_GVISOR, EMPTIED } kernel;     /* how it answers (this file's header) */
static _Atomic int notify_fd = -1;              /* the filter's listener, once installed */
static _Atomic int asked;                       /* so many questions were put to it, */
static _Atomic int asked_way;                   /* and so many for what is on its way (SIOCOUTQ) */
static _Atomic int hidden;                      /* so often it said that nothing was, where something was */

/* gvisor_says: struct tcp_info as gVisor fills it in (netstack.go, its case linux.TCP_INFO), at what it said of a connection over its loopback on 2026-12-27.
 *   info    where the caller wants it.
 *   length  its room; what is written is no more, and is told there, as Linux does. */
static void gvisor_says(void *info, socklen_t *length)
{
    unsigned char said[232] = { 0 };            /* (its struct's length then) */
    uint32_t rto = 200000, segment = 65455, rtt = 50, varies = 25, threshold = 0x7FFFFFFF, congestion = 10;
    said[0] = 1;                                /* tcpi_state: TCP_ESTABLISHED */
    memcpy(said + 8, &rto, 4);                  /* tcpi_rto, us */
    memcpy(said + 16, &segment, 4);             /* tcpi_snd_mss */
    memcpy(said + 68, &rtt, 4);                 /* tcpi_rtt, us */
    memcpy(said + 72, &varies, 4);              /* tcpi_rttvar */
    memcpy(said + 76, &threshold, 4);           /* tcpi_snd_ssthresh */
    memcpy(said + 80, &congestion, 4);          /* tcpi_snd_cwnd */
    if (*length > sizeof said)
        *length = sizeof said;
    memcpy(info, said, *length);
}

/* emptied_says: the kernel's own answer, but that nothing is on its way. (Whoever answers may ask: the filter is not on its thread, and the socket is the process's.)
 *   question  what is asked, TCP_INFO or SIOCOUTQ, into the asker's own memory. Returns 0, or -errno. */
static int emptied_says(const struct seccomp_notif *question)
{
    int s = (int)question->data.args[0];
    if (question->data.nr == SYS_ioctl)
        return ioctl(s, SIOCOUTQ_NR, (void *)(uintptr_t)question->data.args[2]) == 0 ? 0 : -errno;
    unsigned char *info = (void *)(uintptr_t)question->data.args[3];
    if (getsockopt(s, IPPROTO_TCP, TCP_INFO_NR, info, (socklen_t *)(uintptr_t)question->data.args[4]) != 0)
        return -errno;
    static const unsigned char none[4];
    if (memcmp(info + UNACKED, none, 4) != 0 || memcmp(info + NOTSENT, none, 4) != 0)
        atomic_fetch_add(&hidden, 1);
    memcpy(info + UNACKED, none, 4);
    memcpy(info + NOTSENT, none, 4);
    return 0;
}

/* supervise: the thread that answers in the kernel's place. The caller's memory is this process's own.
 *   unused  pthread's argument. Returns NULL once the filter's threads are gone. */
static void *supervise(void *unused)
{
    (void)unused;
    int fd;
    while ((fd = atomic_load(&notify_fd)) < 0)
        usleep(50);
    struct seccomp_notif_sizes sizes;
    _Alignas(16) unsigned char in[512], out[128];
    if (syscall(SYS_seccomp, SECCOMP_GET_NOTIF_SIZES, 0, &sizes) != 0 || sizes.seccomp_notif > sizeof in || sizes.seccomp_notif_resp > sizeof out)
        fail("the kernel has no user notifications: %s", strerror(errno));
    struct seccomp_notif *question = (struct seccomp_notif *)in;
    struct seccomp_notif_resp *answer = (struct seccomp_notif_resp *)out;
    for (;;) {
        memset(in, 0, sizeof in);               /* (RECV requires a zeroed record) */
        if (ioctl(fd, SECCOMP_IOCTL_NOTIF_RECV, question) != 0) {
            if (errno == EINTR || errno == ENOENT)
                continue;
            return NULL;
        }
        memset(out, 0, sizeof out);
        answer->id = question->id;
        if (question->data.nr == SYS_ioctl) {
            answer->error = kernel == EMPTIED ? emptied_says(question) : -ENOPROTOOPT;
            atomic_fetch_add(&asked_way, 1);
            ioctl(fd, SECCOMP_IOCTL_NOTIF_SEND, answer);
            continue;
        }
        if (kernel == AS_GVISOR)
            gvisor_says((void *)(uintptr_t)question->data.args[3], (socklen_t *)(uintptr_t)question->data.args[4]);
        else
            answer->error = kernel == EMPTIED ? emptied_says(question) : -ENOPROTOOPT;
        atomic_fetch_add(&asked, 1);
        ioctl(fd, SECCOMP_IOCTL_NOTIF_SEND, answer);
    }
}

/* say_nothing: from here on this thread, and every one that it makes, asks supervise() for TCP_INFO and the kernel for everything else. The supervisor must be running already: under the filter it would wait for itself. */
static void say_nothing(void)
{
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 0, 10),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_ioctl, 0, 2),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SIOCOUTQ_NR, 5, 6),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_getsockopt, 0, 5),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[1])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_TCP, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[2])),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, TCP_INFO_NR, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = { .len = sizeof filter / sizeof filter[0], .filter = filter };
    pthread_t supervisor;
    if (pthread_create(&supervisor, NULL, supervise, NULL) != 0)
        fail("no thread");
    int fd = prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ? -1 : (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &program);
    if (fd < 0)
        fail("the kernel refused the filter: %s", strerror(errno));
    atomic_store(&notify_fd, fd);

    /* What this thread asks is answered in that way, or nothing here would be. */
    unsigned char info[148] = { 0 };
    socklen_t length = sizeof info;
    uint32_t segment = 0;
    int s = socket(AF_INET, SOCK_STREAM, 0), result = getsockopt(s, IPPROTO_TCP, TCP_INFO_NR, info, &length), error = errno;
    memcpy(&segment, info + 16, 4);
    if (kernel == REFUSES ? result == 0 || error != ENOPROTOOPT : result != 0 || length != sizeof info || (kernel == AS_GVISOR && segment != 65455))
        fail("the question is not answered as it should be: %d (%s), %u octets, a segment of %u", result, strerror(error), length, segment);
    int way = 0;
    if (kernel != EMPTIED && (ioctl(s, SIOCOUTQ_NR, &way) == 0 || errno != ENOPROTOOPT))
        fail("the kernel says what is on its way: %d (%s)", way, strerror(errno));
    close(s);
    atomic_store(&asked, 0);
    atomic_store(&asked_way, 0);
}

/* ---- The server, and a worker for the client's requests: one and the same. */

static httpasm_server *server;
static uint32_t rate;                           /* octets a second that its answers have to be taken at, with a grace of a window; 0: by windows */
static uint8_t *content;                        /* LONG octets: an answer's, and a request's */
static httpasm_exchange *_Atomic unanswered[TRIES * 2]; /* what the server will never answer, */
static _Atomic int unanswered_count;            /* so many of them (they are let go at the end, so that the server can stop) */

/* handler: the server's: /long has LONG octets, and so has /lent, from where they lie; /never nothing, ever, anything else a word. */
static void handler(void *context, httpasm_exchange *exchange)
{
    (void)context;
    const httpasm_request *request = httpasm_exchange_request(exchange);
    if (request->target_length == 5 && memcmp(request->target, "/lent", 5) == 0) {
        httpasm_exchange_respond_borrowed(exchange, 200, NULL, 0, content, LONG, NULL, NULL);   /* (nobody asks when it is over: the content stays) */
        return;
    }
    if (request->target_length == 6 && memcmp(request->target, "/never", 6) == 0) {
        if (httpasm_exchange_defer(exchange) == 0)
            atomic_store(&unanswered[atomic_fetch_add(&unanswered_count, 1)], exchange);
        return;
    }
    int whole = request->target_length == 5 && memcmp(request->target, "/long", 5) == 0;
    httpasm_exchange_respond(exchange, 200, NULL, 0, content, whole ? LONG : 2);
}

/* silent_listener: a port whose connections nobody takes: the kernel says yes to each, holds what its receive buffer has room for, and nobody reads it.
 *   port  receives it. room: its connections' receive buffers. Returns the listener. */
static int silent_listener(uint16_t *port, int room)
{
    struct sockaddr_in at = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t length = sizeof at;
    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0 || setsockopt(s, SOL_SOCKET, SO_RCVBUF, &room, sizeof room) != 0 || bind(s, (struct sockaddr *)&at, sizeof at) != 0 || listen(s, 16) != 0 || getsockname(s, (struct sockaddr *)&at, &length) != 0)
        fail("no listener: %s", strerror(errno));
    *port = ntohs(at.sin_port);
    return s;
}

/* greet: (a thread) an HTTP/2 server that opens every window wide, and then reads nothing.
 *   listener  where its connections come. Returns NULL. */
static void *greet(void *listener)
{
    static const uint8_t frames[] = {
        0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0x7F, 0xFF, 0xFF, 0xFF,    /* SETTINGS: INITIAL_WINDOW_SIZE 2^31 - 1 */
        0, 0, 4, 8, 0, 0, 0, 0, 0, 0x7F, 0xFF, 0, 0,                /* WINDOW_UPDATE: the connection's likewise */
        0, 0, 0, 4, 1, 0, 0, 0, 0,                                  /* SETTINGS, ACK: the client's own */
    };
    for (;;) {
        int s = accept((int)(intptr_t)listener, NULL, NULL);
        if (s < 0 || send(s, frames, sizeof frames, MSG_NOSIGNAL) != (ssize_t)sizeof frames)
            return NULL;
    }
}

/* make_upstream: one member on 127.0.0.1, whose answers have a window to come.
 *   port  its port. h2: it speaks HTTP/2, which nobody has to agree on first. keeps: how long an idle connection is kept, ms; 0: as long as ever. pings: a silent one is asked by PING, and
 *         its answers have ten windows to come. Returns it. */
static httpasm_upstream *make_upstream(uint16_t port, int h2, uint32_t keeps, int pings)
{
    httpasm_upstream_member member;
    memset(&member, 0, sizeof member);
    member.address.family = AF_INET;
    member.address.port = port;
    member.address.address[0] = 127;
    member.address.address[3] = 1;
    member.flags = h2 ? HTTPASM_UPSTREAM_MEMBER_H2C : 0;
    httpasm_upstream_options options;
    memset(&options, 0, sizeof options);
    options.members = &member;
    options.member_count = 1;
    options.response_timeout_ms = WINDOW;
    options.keepalive_ms = keeps;
    if (pings) {
        options.response_timeout_ms = 10 * WINDOW;
        options.ping_delay_ms = PING_DELAY;
        options.ping_timeout_ms = WINDOW;
    }
    int error = 0;
    httpasm_upstream *it = httpasm_upstream_create(&options, &error);
    if (it == NULL)
        fail("httpasm_upstream_create: %d", error);
    return it;
}

/* ---- What happens beside one another in a try, each with how long it took. */

static struct request {
    const char *name;
    httpasm_upstream *to;
    const char *target;
    size_t length;                              /* its content's */
    long began, took;                           /* ms */
    int error;
    sem_t over;
} requests[] = {
    { .name = "a request that is never answered, over HTTP/1.1", .target = "/never" },
    { .name = "a request that is never answered, over HTTP/2", .target = "/never" },
    { .name = "a content that nobody reads, over HTTP/1.1", .target = "/unread", .length = LONG },
    { .name = "a content that nobody reads, over HTTP/2", .target = "/unread", .length = LONG },
};
enum { REQUESTS = sizeof requests / sizeof requests[0] };
enum { PINGED = 10 };
static struct request pinged[PINGED];           /* requests over one connection that is asked by PING, a POST each, which goes nowhere else when it fails */

/* A content that its server answers before it reads it, each over a connection of its own, and that server. */
static struct early {
    struct request post;
    int room;                                   /* its server's receive buffer */
    int closes;                                 /* the client's socket closes when its time is over; else it waits for the server's close */
    int listener;                               /* where the server's connections come, one after another */
    _Atomic int slowly;                         /* the next content takes that server two seconds */
    _Atomic size_t had;                         /* so much of a content had come as its connection ended, */
    _Atomic int closed;                         /* and the client's socket was gone then, not only done with sending */
    sem_t ended;                                /* posted behind those two */
} earlies[] = {
    { .post = { .name = "a content of a million octets whose server answers first", .target = "/early", .length = 1000000 }, .room = 65536 },
    { .post = { .name = "a content of 48,000 octets whose server answers first", .target = "/early", .length = 48000 }, .room = 8192 },
    { .post = { .name = "a content of six octets whose server answers first", .target = "/early", .length = 6 }, .room = 65536, .closes = 1 },
};
enum { EARLIES = sizeof earlies / sizeof earlies[0] };

/* reads_on: (a thread) an HTTP/2 server that answers a request before it reads the content, rests for as long as the client may need to have done with it, and reads it then, saying of each piece
 * that there is room again, as whoever reads does.
 * An answer that ends ends its stream, and what the client has not put on its way by then stays with it. Up to 65,535 octets go with the head. More goes once the client knows of the windows: in the turn
 * that acknowledges them, right behind the acknowledgment, so that is waited for. (A pause of 100 ms was not enough on a busy machine.)
 *   early  what it answers so. Returns NULL. */
static void *reads_on(void *early)
{
    static const uint8_t opens[] = {
        0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0x7F, 0xFF, 0xFF, 0xFF,    /* SETTINGS, WINDOW_UPDATE and the acknowledgment: greet's */
        0, 0, 4, 8, 0, 0, 0, 0, 0, 0x7F, 0xFF, 0, 0,
        0, 0, 0, 4, 1, 0, 0, 0, 0,
    };
    static const uint8_t answer[] = { 0, 0, 1, 1, 5, 0, 0, 0, 1, 0x88 };    /* HEADERS, END_STREAM and END_HEADERS, stream 1: ":status: 200" (HPACK's static table) */
    static const uint8_t room[] = { 0, 0, 4, 8, 0, 0, 0, 0, 0, 0, 0, 1, 0 };
    static _Thread_local uint8_t into[PIECE];
    struct early *it = early;
    for (;;) {
        int s = accept(it->listener, NULL, NULL);
        if (s < 0 || send(s, opens, sizeof opens, MSG_NOSIGNAL) != (ssize_t)sizeof opens)
            return NULL;
        /* The client's preface, 24 octets, and then its frames: a head of nine octets each, whose length says where the next one begins. */
        size_t skip = 24, head = 0, had = 0;
        uint8_t frame[9];
        int slowly = atomic_load(&it->slowly), asked_for = 0, all_goes = it->post.length <= 65535, answered = 0;
        ssize_t n;
        while ((n = recv(s, into, slowly ? PIECE / 4 : PIECE, 0)) > 0) {
            for (size_t at = 0; at < (size_t)n;) {
                size_t some = (size_t)n - at < skip ? (size_t)n - at : skip;
                if (some != 0 && head == 9 && frame[3] == 0)
                    had += some;                /* DATA */
                skip -= some;
                at += some;
                if (skip != 0 || at == (size_t)n)
                    continue;
                if (head == 9)
                    head = 0;
                frame[head++] = into[at++];
                if (head == 9) {
                    skip = (size_t)frame[0] << 16 | (size_t)frame[1] << 8 | frame[2];
                    asked_for |= frame[3] == 1;                     /* HEADERS */
                    all_goes |= frame[3] == 4 && (frame[4] & 1);    /* SETTINGS, ACK */
                }
            }
            if (!answered && asked_for && all_goes) {
                send(s, answer, sizeof answer, MSG_NOSIGNAL);
                answered = 1;
                usleep(6 * KEPT * 1000);
                continue;
            }
            send(s, room, sizeof room, MSG_NOSIGNAL);       /* (where nobody has the client's socket any more, a reset is the answer) */
            if (slowly && answered)
                usleep((useconds_t)(2000000 / (it->post.length / (PIECE / 4))));
        }
        /* The client's FIN says no more than that nothing comes. What it hears behind it tells the rest: where its socket is gone, the first of two words is answered with a reset, and the second fails. */
        int closed = n < 0;
        for (int i = 0; i < 2 && !closed; i++) {
            closed = send(s, room, sizeof room, MSG_NOSIGNAL) < 0;
            usleep(20 * 1000);
        }
        close(s);
        atomic_store(&it->had, had);
        atomic_store(&it->closed, closed);
        sem_post(&it->ended);
    }
}

/* done: a request's end, on the worker (httpasm_upstream_done). */
static void done(void *context, httpasm_exchange *exchange, const httpasm_client_response *response, int error)
{
    (void)exchange;
    (void)response;
    struct request *it = context;
    it->took = now_ms() - it->began;
    it->error = error;
    sem_post(&it->over);
}

/* post: a request goes on its way. */
static void post(struct request *it)
{
    httpasm_request request;
    memset(&request, 0, sizeof request);
    request.method = (const uint8_t *)(it->length != 0 ? "POST" : "GET");
    request.method_length = it->length != 0 ? 4 : 3;
    request.target = (const uint8_t *)it->target;
    request.target_length = (uint32_t)strlen(it->target);
    request.authority = (const uint8_t *)"a.test";
    request.authority_length = 6;
    it->began = now_ms();
    int result = httpasm_upstream_post(server, it->to, &request, it->length != 0 ? content : NULL, it->length, done, it);
    if (result != 0)
        fail("%s: the post was refused: %d", it->name, result);
}

/* connected: a client's connection to the server, with a small receive buffer.
 *   request  what it asks at once, length octets. Returns the socket. */
static int connected(const char *request, size_t length)
{
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(httpasm_server_port(server)), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int room = 65536, s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s < 0 || setsockopt(s, SOL_SOCKET, SO_RCVBUF, &room, sizeof room) != 0 || connect(s, (struct sockaddr *)&to, sizeof to) != 0 || send(s, request, length, MSG_NOSIGNAL) != (ssize_t)length)
        fail("no connection to the server: %s", strerror(errno));
    return s;
}

/* asked_for: the same for a request that is a string. */
static int asked_for(const char *request)
{
    return connected(request, strlen(request));
}

/* all_of: what comes over a connection until its server closes it.
 *   s         the socket.
 *   piece_us  the pause behind each read; 0: none. Returns the octets. */
static size_t all_of(int s, int piece_us)
{
    static _Thread_local char into[PIECE];
    size_t whole = 0;
    for (ssize_t n; (n = recv(s, into, sizeof into, 0)) > 0 && whole < LONG; whole += (size_t)n)
        if (piece_us != 0)
            usleep((useconds_t)piece_us);
    return whole;
}

static long idled;                              /* ms: from a request to its connection's end, which comes one window behind the answer */
static size_t stopped_had, went_on_had;         /* octets: what they had of the long answer */

/* idles: (a thread) a client that asks once, and then says nothing.
 *   unused  pthread's argument. Returns NULL. */
static void *idles(void *unused)
{
    (void)unused;
    char answer[1024];
    long since = now_ms();                      /* (before the server's answer begins its window: a client held up behind that would call a whole one short) */
    int s = asked_for("GET / HTTP/1.1\r\nHost: a\r\n\r\n");
    if (recv(s, answer, sizeof answer, 0) <= 0)
        fail("the server did not answer");
    if (recv(s, answer, sizeof answer, 0) != 0)
        fail("something came behind the answer");
    idled = now_ms() - since;
    close(s);
    return NULL;
}

/* stops: (a thread) a client that asks for the long answer, reads nothing of it for longer than a client may, and looks then what there is of it.
 *   unused  pthread's argument. Returns NULL. */
static void *stops(void *unused)
{
    (void)unused;
    int s = asked_for("GET /long HTTP/1.1\r\nHost: a\r\n\r\n");
    usleep(STOPPED * 1000);
    stopped_had = all_of(s, 0);
    close(s);
    return NULL;
}

/* goes_on: (a thread) a client that reads the long answer for four windows.
 *   unused  pthread's argument. Returns NULL. */
static void *goes_on(void *unused)
{
    (void)unused;
    int s = asked_for("GET /long HTTP/1.1\r\nHost: a\r\n\r\n");
    went_on_had = all_of(s, PIECE_US);
    close(s);
    return NULL;
}

/* An HTTP/2 client's first octets: the preface, SETTINGS and WINDOW_UPDATE that open every window wide, and HEADERS, END_STREAM and END_HEADERS, stream 1: GET, "http", five octets of a path, "a" (HPACK's static table). */
#define OVER_HTTP2(path) \
    "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" "\0\0\6\4\0\0\0\0\0" "\0\4\x7F\xFF\xFF\xFF" "\0\0\4\x8\0\0\0\0\0" "\x7F\xFF\0\0" "\0\0\xC\1\5\0\0\0\1" "\x82\x86\4\5" path "\x41\1" "a"

/* Clients for whom the server's kernel seldom makes room, each with what it had of its answer in the end. */
static struct lumps {
    const char *name, *request;
    size_t length;                              /* the request's */
    size_t had;
} lumps[] = {
    { .name = "a copied answer over HTTP/1.1", .request = "GET /long HTTP/1.1\r\nHost: a\r\n\r\n", .length = sizeof "GET /long HTTP/1.1\r\nHost: a\r\n\r\n" - 1 },
    { .name = "a lent answer over HTTP/1.1", .request = "GET /lent HTTP/1.1\r\nHost: a\r\n\r\n", .length = sizeof "GET /lent HTTP/1.1\r\nHost: a\r\n\r\n" - 1 },
    { .name = "a copied answer over HTTP/2", .request = OVER_HTTP2("/long"), .length = sizeof OVER_HTTP2("/long") - 1 },
    { .name = "a lent answer over HTTP/2", .request = OVER_HTTP2("/lent"), .length = sizeof OVER_HTTP2("/lent") - 1 },
};
enum { LUMPS = sizeof lumps / sizeof lumps[0] };

/* in_lumps: (a thread) a client that reads its answer slowly for three windows, and then as fast as it comes.
 *   client  which. Returns NULL. */
static void *in_lumps(void *client)
{
    static _Thread_local char into[LUMP_PIECE];
    struct lumps *it = client;
    int s = connected(it->request, it->length);
    long since = now_ms();
    size_t had = 0;
    for (ssize_t n; had < LONG && (n = recv(s, into, sizeof into, 0)) > 0; had += (size_t)n)
        if (now_ms() - since < 3 * WINDOW)
            usleep(LUMP_US);
    it->had = had;
    close(s);
    return NULL;
}

/* sends_on: (a thread) a request every 120 ms to a server that reads nothing and answers nothing.
 *   unused  pthread's argument. Returns NULL. */
static void *sends_on(void *unused)
{
    (void)unused;
    for (int i = 0; i < PINGED; i++) {
        post(&pinged[i]);
        usleep(120 * 1000);
    }
    return NULL;
}

/* early_came: waits for the end of the connection that a content went over whose answer came first.
 *   it    the content. when: why the connection ended, for the sentence. Fails where the server did not have all of it, or the connection closed in another way than it should. */
static void early_came(struct early *it, const char *when)
{
    while (sem_wait(&it->ended) != 0)
        ;
    if (atomic_load(&it->had) != it->post.length)
        fail("%s: %zu of them came, %s", it->post.name, atomic_load(&it->had), when);
    if (atomic_load(&it->closed) != it->closes)
        fail("%s: its connection %s, %s", it->post.name, it->closes ? "waited for the server's close" : "closed and did not wait for the server's close", when);
}

/* try: everything once, all of it at the same time.
 *   last  it has to hold now. Returns 1 when it did. */
static int try(int last)
{
    static void *(*const clients[])(void *) = { idles, stops, goes_on, sends_on };
    enum { CLIENTS = sizeof clients / sizeof clients[0] };
    pthread_t threads[CLIENTS];
    for (int i = 0; i < REQUESTS; i++)
        post(&requests[i]);
    for (int i = 0; i < EARLIES; i++)
        post(&earlies[i].post);
    for (int i = 0; i < CLIENTS; i++)
        if (pthread_create(&threads[i], NULL, clients[i], NULL) != 0)
            fail("no thread");
    for (int i = 0; i < REQUESTS; i++)
        while (sem_wait(&requests[i].over) != 0)
            ;
    for (int i = 0; i < CLIENTS; i++)
        pthread_join(threads[i], NULL);
    for (int i = 0; i < PINGED; i++)
        while (sem_wait(&pinged[i].over) != 0)
            ;
    for (int i = 0; i < EARLIES; i++) {
        while (sem_wait(&earlies[i].post.over) != 0)
            ;
        if (earlies[i].post.error != 0)
            fail("%s: %d", earlies[i].post.name, earlies[i].post.error);
        early_came(&earlies[i], "its time was over");
    }

    if (pinged[0].error != -ETIMEDOUT || pinged[0].took < PING_DELAY + SOONEST)
        fail("%s: %d after %ld ms", pinged[0].name, pinged[0].error, pinged[0].took);
    int held = pinged[0].took <= PING_DELAY + LATEST;
    if (last && !held)
        fail("%s: given up after %ld ms, %d times", pinged[0].name, pinged[0].took, TRIES);
    for (int i = 0; i < REQUESTS; i++) {
        const struct request *it = &requests[i];
        if (it->error != -ETIMEDOUT || it->took < SOONEST)
            fail("%s: %d after %ld ms", it->name, it->error, it->took);
        held = held && it->took <= LATEST;
        if (last && it->took > LATEST)
            fail("%s: given up after %ld ms, %d times", it->name, it->took, TRIES);
    }
    if (idled < SOONEST)
        fail("a connection that idles was closed after %ld ms", idled);
    if (last && idled > LATEST)
        fail("a connection that idles was closed after %ld ms, %d times", idled, TRIES);
    if (last && stopped_had >= LONG)
        fail("a client that read nothing was not cut within %d ms, %d times", STOPPED, TRIES);
    if (last && went_on_had < LONG)
        fail("a client that read on had %zu octets of %d, %d times", went_on_had, LONG, TRIES);
    return held && idled <= LATEST && stopped_had < LONG && went_on_had >= LONG;
}

/* try_emptied: everything over the kernel whose client has just taken all, once.
 *   last  it has to hold now. Returns 1 when it did. */
static int try_emptied(int last)
{
    pthread_t clients[LUMPS], idler, stopper;
    for (int i = 0; i < LUMPS; i++)
        if (pthread_create(&clients[i], NULL, in_lumps, &lumps[i]) != 0)
            fail("no thread");
    if (pthread_create(&idler, NULL, idles, NULL) != 0 || pthread_create(&stopper, NULL, stops, NULL) != 0)
        fail("no thread");
    for (int i = 0; i < LUMPS; i++)
        pthread_join(clients[i], NULL);
    pthread_join(idler, NULL);
    pthread_join(stopper, NULL);

    int held = idled <= LATEST && stopped_had < LONG;
    if (idled < SOONEST || (last && idled > LATEST))
        fail("a connection that idles was closed after %ld ms", idled);
    if (last && stopped_had >= LONG)
        fail("a client that read nothing was not cut within %d ms, %d times", STOPPED, TRIES);
    for (int i = 0; i < LUMPS; i++) {
        held = held && lumps[i].had >= LONG;
        if (last && lumps[i].had < LONG)
            fail("%s: a client that read on had %zu octets of %d, %d times", lumps[i].name, lumps[i].had, LONG, TRIES);
    }
    return held;
}

/* ---- The runs. */

/* started: the server of a run, on one backend.
 *   uring  io_uring (where the kernel refuses it, the workers are on epoll all the same). */
static void started(int uring)
{
    say_nothing();                              /* (before any thread of the library's: they have the filter from this one) */
    content = malloc(LONG);
    if (content == NULL)
        fail("no memory");
    memset(content, 'x', LONG);
    int error = 0;
    httpasm_server_options options = { .handler = handler, .workers = 2, .idle_timeout_ms = WINDOW, .address4 = htonl(INADDR_LOOPBACK), .flags = uring ? HTTPASM_SERVER_URING : 0,
                                       .times = { .answer_rate = rate, .answer_grace_ms = rate != 0 ? WINDOW : 0 } };
    server = httpasm_server_create(&options, &error);
    if (server == NULL || (error = httpasm_server_start(server)) != 0)
        fail("no server: %d", error);
}

/* body_emptied: one run over the kernel whose client has just taken all.
 *   uring  as started's. */
static void body_emptied(int uring)
{
    started(uring);
    int left = TRIES;
    while (!try_emptied(left == 1))
        left--;
    if (atomic_load(&hidden) < LUMPS)
        fail("something was on its way %d times as the kernel said that nothing was: nothing was tried", atomic_load(&hidden));
    httpasm_server_stop(server);
    httpasm_server_destroy(server);
}

/* body: one run over a kernel that says nothing, in one of the two ways.
 *   uring  as started's. */
static void body(int uring)
{
    started(uring);
    uint16_t unread, unread_h2;
    pthread_t greeter;
    silent_listener(&unread, 65536);
    int greeting = silent_listener(&unread_h2, 65536);
    if (pthread_create(&greeter, NULL, greet, (void *)(intptr_t)greeting) != 0)
        fail("no thread");
    for (int i = 0; i < EARLIES; i++) {
        uint16_t port;
        pthread_t reader;
        earlies[i].listener = silent_listener(&port, earlies[i].room);
        earlies[i].post.to = make_upstream(port, 1, KEPT, 0);
        sem_init(&earlies[i].post.over, 0, 0);
        sem_init(&earlies[i].ended, 0, 0);
        if (pthread_create(&reader, NULL, reads_on, &earlies[i]) != 0)
            fail("no thread");
    }
    httpasm_upstream *silent = make_upstream(unread_h2, 1, 0, 1);
    for (int i = 0; i < PINGED; i++) {
        pinged[i] = (struct request){ .name = "a connection whose PING nobody answers", .to = silent, .target = "/silent", .length = 10 };
        sem_init(&pinged[i].over, 0, 0);
    }
    for (int i = 0; i < REQUESTS; i++) {
        int h2 = i % 2;
        requests[i].to = make_upstream(requests[i].length == 0 ? httpasm_server_port(server) : h2 ? unread_h2 : unread, h2, 0, 0);
        sem_init(&requests[i].over, 0, 0);
    }

    int left = TRIES;
    while (!try(left == 1))
        left--;
    if (atomic_load(&asked) < REQUESTS)
        fail("the kernel was asked %d times: nothing was tried", atomic_load(&asked));

    /* Once more, and the worker stops right behind the answer. */
    struct early *last = &earlies[0];
    atomic_store(&last->slowly, 1);
    post(&last->post);
    while (sem_wait(&last->post.over) != 0)
        ;
    if (last->post.error != 0)
        fail("%s: %d", last->post.name, last->post.error);
    if (atomic_load(&asked_way) == 0)
        fail("nobody asked the kernel what is on its way: nothing was tried");

    for (int i = 0; i < atomic_load(&unanswered_count); i++)
        httpasm_exchange_respond(atomic_load(&unanswered[i]), 204, NULL, 0, NULL, 0);       /* (nobody waits for it any more) */
    httpasm_server_stop(server);
    early_came(last, "the worker stopped");
    httpasm_server_destroy(server);
    for (int i = 0; i < EARLIES; i++)
        httpasm_upstream_destroy(earlies[i].post.to);
    httpasm_upstream_destroy(silent);
    for (int i = 0; i < REQUESTS; i++)
        httpasm_upstream_destroy(requests[i].to);
}

/* main: the three kernels, by windows and by a rate, on both backends, beside one another. Returns 0 when all held. */
int main(void)
{
    static const char *const kernels[] = { "a kernel that refuses the question", "a kernel that answers as gVisor's", "a client that has just taken all" };
    enum { RUNS = 4 * sizeof kernels / sizeof kernels[0] };
    static char names[RUNS][80];
    pid_t children[RUNS];
    int failed = 0;
    for (int i = 0; i < RUNS; i++)
        snprintf(names[i], sizeof names[i], "%s, by %s, %s", kernels[i / 4], i % 4 < 2 ? "windows" : "a rate", i % 2 == 0 ? "epoll" : "io_uring");
    printf("untold: windows over a kernel that does not say what moved\n");
    fflush(stdout);                             /* a child must not inherit unwritten output */
    for (int i = 0; i < RUNS; i++) {
        children[i] = fork();
        if (children[i] == 0) {
            alarm(RUN_SECONDS);
            running = names[i];
            kernel = i / 4;
            rate = i % 4 < 2 ? 0 : kernel == EMPTIED ? SLOW_RATE : FAST_RATE;
            (kernel == EMPTIED ? body_emptied : body)(i % 2);
            exit(0);
        }
    }
    for (int i = 0; i < RUNS; i++) {
        int status = 0;
        while (children[i] > 0 && waitpid(children[i], &status, 0) < 0 && errno == EINTR)
            ;
        int good = children[i] > 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0;
        printf("  %s: %s\n", names[i], good ? "held" : children[i] > 0 && WIFSIGNALED(status) ? (WTERMSIG(status) == SIGALRM ? "FAILED: somebody waits for ever" : strsignal(WTERMSIG(status))) : "FAILED");
        failed += !good;
    }
    if (failed != 0)
        printf("untold: %d of %d FAILED\n", failed, RUNS);
    else
        printf("untold: all held\n");
    return failed != 0;
}
