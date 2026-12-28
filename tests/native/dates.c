/*
 * dates.c - the Date field's value (src/HttpAsm/date.asm) on every day the realtime clock can
 * hold, against glibc's gmtime_r: an IMF-fixdate (RFC 9110 5.6.7), "Sun, 06 Nov 1994 08:49:37
 * GMT", English names whatever the locale.
 *
 * The server reads the clock through the PLT (clock_gettime), so this program defines
 * clock_gettime itself: an executable's definition comes first in the lookup of every shared
 * library's references, as faults.c's malloc does. CLOCK_REALTIME and CLOCK_REALTIME_COARSE
 * return the second this program sets; every other clock (the server's monotonic ones) goes
 * to the kernel. A worker reformats its Date when the realtime second changes (server.asm's
 * refresh_clock, after each wait), so setting the second before each request sets the Date of
 * its response.
 *
 * Checked, over one keep-alive connection:
 *   1. a clock at 1970-01-01T00:00:00Z from the server's start: the worker's first Date is the
 *      epoch's, not the zeroed buffer it starts with (found here: its cached second started at
 *      0, the same second, so the Date was never formatted);
 *   2. every day from 1970-01-01 to 2262-04-11, the last day the kernel's CLOCK_REALTIME can
 *      hold (it refuses times past KTIME_SEC_MAX, 2^63 ns), each at another second of its day:
 *      day d at second (d * 7919) mod 86400, which visits all 86,400 seconds of a day (7919 is
 *      prime to 86,400) - every year, leap rule, month length, weekday and HH:MM:SS;
 *   3. the last second the kernel can hold;
 *   4. the Date of an answer that this thread gives to a deferred request. It takes the worker's where that stands for this second
 *      (date.asm's ha_date_now), and the worker may be writing the next second's just then: nobody may see one half of each. The
 *      two meet within nanoseconds, so each is made to stand before every one of its instructions in turn (the trap
 *      flag, SIGTRAP after each) while the other does all it has to:
 *        - the answer stands while the worker writes the next second's Date;
 *        - the worker stands, from its look at the clock until its handler is called, while an answer is given by a thread
 *          whose clock says the old second still, or the new one.
 *      The two seconds differ in every letter and digit that a Date can differ in, so a mix of them is neither's.
 *
 * Usage: dates            (HTTPASM_TEST_IO=uring: the server on io_uring)
 * Exit status: 0 when every Date matched; 1 on a mismatch or an I/O failure (printed).
 * Build: tests/native/build.sh.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <link.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

#include "httpasm.h"

/* The last second the kernel's CLOCK_REALTIME may be set to: KTIME_SEC_MAX = (2^63 - 1) ns
 * in seconds, 2262-04-11T23:47:16Z (timespec64_valid_settod refuses it and later ones). */
#define KTIME_SEC_MAX 9223372036LL

/* The second the realtime clocks report, or -1 for the kernel's own. */
static _Atomic long long fake_second = -1;
/* What they report to this thread alone, or -1: one that read its clock just before the second changed. */
static _Thread_local long long own_second = -1;

/* One thread that is made to stand (the 4th check): it runs with the trap flag, and on_trap counts its instructions of the library's. */
enum { TRAP_FLAG = 0x100 };
static uint8_t *text_begins, *text_ends;        /* where these lie */
static struct {
    atomic_long at;                             /* so many so far */
    atomic_long stand;                          /* it stands before this one, once, and goes on at its own speed */
    atomic_int stood;                           /* 1: it came there */
    void (*meanwhile)(void);                    /* what it waits for then */
} steps;
static _Thread_local int on_worker;             /* 1: this is the worker's thread */
static atomic_int follow;                       /* 1: the worker is stepped from its next look at the realtime clock on */

/* step_on, step_off: this thread is stepped from here on, or no more. (Past the red zone, which a function without calls may use.) */
static inline __attribute__((always_inline)) void step_on(void)
{
    __asm__ volatile("leaq -128(%%rsp), %%rsp\n\tpushfq\n\torq $0x100, (%%rsp)\n\tpopfq\n\tleaq 128(%%rsp), %%rsp" ::: "cc", "memory");
}
static inline __attribute__((always_inline)) void step_off(void)
{
    __asm__ volatile("leaq -128(%%rsp), %%rsp\n\tpushfq\n\tandq $~0x100, (%%rsp)\n\tpopfq\n\tleaq 128(%%rsp), %%rsp" ::: "cc", "memory");
}

/* on_trap: SIGTRAP, behind an instruction of the stepped thread's: the next one is at RIP. */
static void on_trap(int signal, siginfo_t *info, void *context)
{
    (void)signal;
    (void)info;
    greg_t *registers = ((ucontext_t *)context)->uc_mcontext.gregs;
    uint8_t *at = (uint8_t *)registers[REG_RIP];
    if (at < text_begins || at >= text_ends || atomic_fetch_add(&steps.at, 1) != atomic_load(&steps.stand))
        return;
    int saved = errno;
    atomic_store(&steps.stood, 1);
    steps.meanwhile();
    errno = saved;
    registers[REG_EFL] &= ~(greg_t)TRAP_FLAG;
}

/* clock_gettime: the program's own, found before libc's by libhttpasm.so's PLT. The realtime
 * clocks report fake_second when one is set, or the thread's own; every clock else is the kernel's, through the
 * system call (libc's vDSO path would be this function again). Returns 0, or -1 with errno. */
int clock_gettime(clockid_t clock, struct timespec *ts)
{
    long long fake = own_second >= 0 ? own_second : atomic_load(&fake_second);
    if (fake >= 0 && (clock == CLOCK_REALTIME || clock == CLOCK_REALTIME_COARSE)) {
        ts->tv_sec = (time_t)fake;
        ts->tv_nsec = 0;
        if (on_worker && atomic_exchange(&follow, 0) != 0)
            step_on();
        return 0;
    }
    return (int)syscall(SYS_clock_gettime, clock, ts);
}

static _Atomic(httpasm_exchange *) waiting;     /* a request that was deferred, for this program's own thread to answer; or NULL */
static atomic_int handled;                      /* 1: a request was answered at once since this was 0 */

/* handler: answers every request 200 with no content, at once; one for another target than "/" it defers and leaves in waiting.
 *   context  unused; exchange  the request. */
static void handler(void *context, httpasm_exchange *exchange)
{
    (void)context;
    step_off();
    on_worker = 1;
    if (httpasm_exchange_request(exchange)->target_length > 1) {
        if (httpasm_exchange_defer(exchange) == 0)
            atomic_store(&waiting, exchange);
        return;
    }
    atomic_store(&handled, 1);
    httpasm_exchange_respond(exchange, 200, NULL, 0, NULL, 0);
}

/* expected: the IMF-fixdate of second t, from glibc's calendar (gmtime_r) and the English names
 * RFC 9110 5.6.7 fixes. out holds 64 octets (the compiler cannot bound gmtime_r's fields to two
 * digits, so the room is its worst case); the date is 29 octets and a NUL for every second the
 * kernel's clock can hold, which check() verifies. */
static void expected(long long t, char out[64])
{
    static const char days[7][4] = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
    static const char months[12][4] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
    time_t when = (time_t)t;
    struct tm tm;
    gmtime_r(&when, &tm);
    snprintf(out, 64, "%s, %02d %s %04d %02d:%02d:%02d GMT", days[tm.tm_wday], tm.tm_mday, months[tm.tm_mon],
             tm.tm_year + 1900, tm.tm_hour, tm.tm_min, tm.tm_sec);
}

/* ask: sends one request on fd, a connected keep-alive socket: for "/", or one that the handler defers. Returns 0, or -1 (printed). */
static int ask(int fd, int deferred)
{
    static const char at_once[] = "GET / HTTP/1.1\r\nHost: t\r\n\r\n", later[] = "GET /later HTTP/1.1\r\nHost: t\r\n\r\n";
    const char *request = deferred ? later : at_once;
    if (write(fd, request, strlen(request)) != (ssize_t)strlen(request)) {
        perror("dates: write");
        return -1;
    }
    return 0;
}

/* read_date: reads a response's head from fd and copies its Date value.
 *   fd  the socket; date  receives the 29 octets and a NUL.
 * Returns 0, or -1 when the response did not come or had no Date (printed). The responses have
 * no content (Content-Length: 0), so the head is the whole response. */
static int read_date(int fd, char date[30])
{
    char head[512];
    size_t used = 0;
    for (;;) {
        ssize_t n = read(fd, head + used, sizeof head - 1 - used);
        if (n <= 0) {
            fprintf(stderr, "dates: the response did not come (read returned %zd)\n", n);
            return -1;
        }
        used += (size_t)n;
        head[used] = 0;
        if (strstr(head, "\r\n\r\n") != NULL)
            break;
        if (used == sizeof head - 1) {
            fprintf(stderr, "dates: a head longer than %zu octets\n", sizeof head - 1);
            return -1;
        }
    }
    const char *field = strstr(head, "\r\nDate: ");
    if (field == NULL || strlen(field + 8) < 29) {
        fprintf(stderr, "dates: no Date in: %s\n", head);
        return -1;
    }
    memcpy(date, field + 8, 29);
    date[29] = 0;
    return 0;
}

/* date_of: sends one request on fd, which is answered at once, and copies its response's Date (ask, read_date). Returns 0, or -1 (printed). */
static int date_of(int fd, char date[30])
{
    return ask(fd, 0) != 0 ? -1 : read_date(fd, date);
}

/* check: sets the clock to t, asks, and compares the Date with expected(t).
 *   fd  the connection; t  the second. Returns 0, or 1 on a mismatch or failure (printed). */
static int check(int fd, long long t)
{
    atomic_store(&fake_second, t);
    char want[64], got[30];
    expected(t, want);
    if (strlen(want) != 29) {
        fprintf(stderr, "dates: the oracle's date for %lld is not 29 octets: \"%s\"\n", t, want);
        return 1;
    }
    if (date_of(fd, got) != 0)
        return 1;
    if (memcmp(want, got, 29) != 0) {
        /* A NUL inside got would end %s early: print the octets in hex as well. */
        fprintf(stderr, "dates: at %lld the Date was \"%.29s\", not \"%s\"; octets:", t, got, want);
        for (int i = 0; i < 29; i++)
            fprintf(stderr, " %02x", (unsigned char)got[i]);
        fputc('\n', stderr);
        return 1;
    }
    return 0;
}

/* ---- The 4th check: an answer of this thread's, and the worker, who writes the next second's Date. */

/* The two seconds, whose Dates differ wherever two can (main says so, or stops): Thu, 01 Jan 1970 00:00:00 GMT and Wed, 28 Nov 2249 19:38:57 GMT. */
#define OLD_SECOND 0LL
#define NEW_SECOND 8833088337LL
static char old_date[64], new_date[64];
static int plain;                               /* the connection whose requests are answered at once */
static atomic_int given;                        /* 1: the answer that the worker stands for was given */

/* find_library: dl_iterate_phdr's: where the library's instructions lie. */
static int find_library(struct dl_phdr_info *info, size_t size, void *unused)
{
    (void)size;
    (void)unused;
    if (strstr(info->dlpi_name, "libhttpasm.so") == NULL)
        return 0;
    for (int i = 0; i < info->dlpi_phnum; i++)
        if (info->dlpi_phdr[i].p_type == PT_LOAD && (info->dlpi_phdr[i].p_flags & PF_X) != 0) {
            text_begins = (uint8_t *)info->dlpi_addr + info->dlpi_phdr[i].p_vaddr;
            text_ends = text_begins + info->dlpi_phdr[i].p_memsz;
        }
    return 1;
}

/* the_worker_writes: the second changes, and the worker has written its Date and answered with it when this returns. (In the trap's handler of this thread, which stands before
 * an instruction of the library's and so holds no lock of the C library's.) */
static void the_worker_writes(void)
{
    if (check(plain, NEW_SECOND) != 0)
        exit(1);                                /* (exit, not _exit: a Coverage build writes its marks as the process exits) */
}

/* an_answer_is_given: the worker waits until the other thread has given one. */
static void an_answer_is_given(void)
{
    while (atomic_load(&given) == 0)
        sched_yield();
}

/* stands_before: whoever is stepped next stands before this instruction of its, for that long. */
static void stands_before(long instruction, void (*meanwhile)(void))
{
    atomic_store(&steps.at, 0);
    atomic_store(&steps.stand, instruction);
    atomic_store(&steps.stood, 0);
    steps.meanwhile = meanwhile;
}

/* deferred_one: the clock at the old second and the worker's Date with it, and a request on fd that waits for this thread's answer. Returns its exchange, or NULL (printed). */
static httpasm_exchange *deferred_one(int fd)
{
    if (check(plain, OLD_SECOND) != 0 || ask(fd, 1) != 0)
        return NULL;
    httpasm_exchange *exchange;
    while ((exchange = atomic_exchange(&waiting, NULL)) == NULL)
        sched_yield();
    return exchange;
}

/* is_whole: reads the answer on fd, whose Date must be one of these two (the same one twice: only that). what and instruction name the case. Returns 0 for the first, 1 for the
 * second, or -1 (printed). */
static int is_whole(int fd, const char *one, const char *other, const char *what, long instruction)
{
    char got[30];
    if (read_date(fd, got) != 0)
        return -1;
    if (memcmp(got, one, 29) == 0)
        return 0;
    if (memcmp(got, other, 29) == 0)
        return 1;
    fprintf(stderr, "dates: %s, before instruction %ld: the Date was \"%s\", not \"%s\"%s%s\n", what, instruction, got, one, one == other ? "" : " or ", one == other ? "" : other);
    return -1;
}

/* crossed: every stand of an answer's, then of the worker's. fd: a second connection. Returns 0, or 1 at the first Date that is nobody's (printed). */
static int crossed(int fd)
{
    long instruction;
    int came[2] = { 0, 0 };
    for (instruction = 0;; instruction++) {
        httpasm_exchange *exchange = deferred_one(fd);
        if (exchange == NULL)
            return 1;
        stands_before(instruction, the_worker_writes);
        step_on();
        int r = httpasm_exchange_respond(exchange, 200, NULL, 0, NULL, 0);
        step_off();
        int which = r != 0 ? -1 : is_whole(fd, old_date, new_date, "an answer stood while the worker wrote", instruction);
        if (which < 0)
            return 1;
        if (atomic_load(&steps.stood) == 0)
            break;                              /* it has no more instructions */
        came[which]++;
    }
    if (came[0] == 0 || came[1] == 0) {
        fprintf(stderr, "dates: %d answers had the old second's Date and %d the new one's: they never met\n", came[0], came[1]);
        return 1;
    }
    printf("dates: an answer stood before each of its %ld instructions while the worker wrote: %d with the old second's Date, %d with the new one's\n", instruction, came[0], came[1]);

    for (instruction = 0;; instruction++)
        for (int newer = 0; newer < 2; newer++) {
            httpasm_exchange *exchange = deferred_one(fd);
            if (exchange == NULL)
                return 1;
            stands_before(instruction, an_answer_is_given);
            atomic_store(&given, 0);
            atomic_store(&handled, 0);
            atomic_store(&follow, 1);
            atomic_store(&fake_second, NEW_SECOND);
            if (ask(plain, 0) != 0)
                return 1;
            while (atomic_load(&steps.stood) == 0 && atomic_load(&handled) == 0)
                sched_yield();
            int stood = atomic_load(&steps.stood);
            own_second = newer ? NEW_SECOND : OLD_SECOND;
            int r = httpasm_exchange_respond(exchange, 200, NULL, 0, NULL, 0);
            own_second = -1;
            atomic_store(&given, 1);
            const char *want = newer ? new_date : old_date;
            if (r != 0 || is_whole(plain, new_date, new_date, "the worker stood while it wrote: its own answer", instruction) != 0
                || is_whole(fd, want, want, newer ? "the worker stood while it wrote: an answer of the new second's" : "the worker stood while it wrote: an answer of the old second's", instruction) != 0)
                return 1;
            if (!stood) {
                printf("dates: the worker stood before each of its %ld instructions from its clock to its handler while an answer was given\n", instruction);
                return 0;
            }
        }
}

/* connected: a socket to the server at this port, or -1 (printed). */
static int connected(uint16_t port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int one = 1;
    if (fd < 0 || setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one) != 0 || connect(fd, (struct sockaddr *)&to, sizeof to) != 0) {
        perror("dates: connect");
        return -1;
    }
    return fd;
}

/* main: starts a server with the clock at the epoch, then checks the Date on every day the
 * clock can hold, and that of answers that cross the change of a second. Returns 0, or 1 at the first mismatch or failure. */
int main(void)
{
    const char *io = getenv("HTTPASM_TEST_IO");
    int uring = io != NULL && strcmp(io, "uring") == 0;
    atomic_store(&fake_second, 0);                  /* the server starts at the epoch's first second */

    httpasm_server_options options;
    memset(&options, 0, sizeof options);
    options.handler = handler;
    options.workers = 1;
    options.address4 = htonl(INADDR_LOOPBACK);
    options.flags = uring ? HTTPASM_SERVER_URING : 0;
    int error = 0;
    httpasm_server *server = httpasm_server_create(&options, &error);
    if (server == NULL || httpasm_server_start(server) != 0) {
        fprintf(stderr, "dates: the server did not start (error %d)\n", error);
        return 1;
    }
    if (uring && httpasm_server_io(server) != HTTPASM_SERVER_IO_URING) {
        fprintf(stderr, "dates: io_uring was asked for and the server runs on epoll\n");
        return 1;
    }

    int fd = connected(httpasm_server_port(server));
    if (fd < 0)
        return 1;

    /* 1. The epoch's first second, read by the worker's first refresh at its start. */
    int failed = check(fd, 0);
    /* 2. Every day the kernel's clock can hold, each at another second of its day. */
    long long days = 0;
    for (long long day = 0; failed == 0; day++) {
        long long t = day * 86400 + (day * 7919) % 86400;
        if (t >= KTIME_SEC_MAX)
            break;
        failed = check(fd, t);
        days++;
    }
    /* 3. The last second the kernel can hold. */
    if (failed == 0)
        failed = check(fd, KTIME_SEC_MAX - 1);
    /* 4. Answers of this thread's that cross the change of a second. */
    expected(OLD_SECOND, old_date);
    expected(NEW_SECOND, new_date);
    for (int i = 0; i < 26; i++)
        if (old_date[i] == new_date[i] && strchr(", :", old_date[i]) == NULL) {
            fprintf(stderr, "dates: \"%s\" and \"%s\" are alike at %d\n", old_date, new_date, i);
            return 1;
        }
    struct sigaction action = { .sa_sigaction = on_trap, .sa_flags = SA_SIGINFO };
    sigaction(SIGTRAP, &action, NULL);
    if (dl_iterate_phdr(find_library, NULL) == 0 || text_begins == NULL) {
        fprintf(stderr, "dates: libhttpasm.so is not there\n");
        return 1;
    }
    alarm(300);                                 /* (a run that takes longer hangs) */
    plain = fd;
    int other = connected(httpasm_server_port(server));
    if (failed == 0)
        failed = other < 0 || crossed(other) != 0;
    atomic_store(&fake_second, NEW_SECOND);

    close(other);
    close(fd);
    httpasm_server_stop(server);
    httpasm_server_destroy(server);
    if (failed != 0)
        return 1;
    printf("dates (%s): the Date matched gmtime_r on %lld days, 1970-01-01 to 2262-04-11, at every second of a day\n",
           uring ? "io_uring" : "epoll", days);
    return 0;
}
