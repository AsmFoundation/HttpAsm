/*
 * openload.c - requests that come as from many people who know nothing of each other: at a rate of their own, at random moments, over HTTP/1.1. The time of each counts from the moment it was due, whether or not a connection was free for it
 * then, so a server that falls behind cannot hide that by being asked less often (h2load and wrk wait for each answer before they ask again). latency.py runs it.
 *
 * Usage: openload PORT CONNECTIONS RATE SECONDS SEED QUICK [SLOW SHARE]
 *   PORT         of 127.0.0.1
 *   CONNECTIONS  how many are kept open; each has one request under way at the most, and the one that has rested longest takes the next
 *   RATE         requests a second, on the average: the time from one to the next is exponential
 *   SECONDS      for how long requests come; those of the first tenth are not counted
 *   SEED         a number: with the same one the same requests come at the same moments
 *   QUICK, SLOW  targets, and of a thousand requests SHARE ask for SLOW. Each has an answer that is always equally long
 * Prints a line for each kind: "quick" or "slow", how many there were, and of their times in us the median, the 90th, 99th and 99.9th percentile, the longest and the mean. And how long, in ns, this program was ready to run while somebody
 * else had its processor ("waited"): with much of that its figures are worth nothing. It asks for events all the time and never sleeps, so it needs a processor for itself.
 * Exit status: 0; 1 when a connection ended, or answers were missing five seconds after the last request; 2 for a wrong call, or when there is no server; 3 when a million requests waited for a connection.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <math.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum { WAITING = 1 << 20 /* requests that no connection was free for: a power of two */, EVENTS = 64 };
static const int64_t SECOND = 1000000000;                   /* ns */

/* A request: when it is due, ns, and its kind: 0 quick, 1 slow. */
struct request { int64_t due; int kind; };

/* A connection: its socket, the request that it has under way, and how much of the answer has come. */
struct connection { int fd; struct request of; size_t came; };

/* One kind's times, us, in the order in which the answers came. */
struct times { double *all; size_t n, room; };

/* now: ns, on the clock that only goes on. */
static int64_t now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec * SECOND + t.tv_nsec;
}

static uint64_t state;                                      /* where the row of random numbers is: main's SEED, then chance's. Never 0 */

/* chance: a number from 0 to just below 1, the next one of a row that the seed decides (xorshift64). */
static double chance(void)
{
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return (double)(state >> 11) / 9007199254740992.0;
}

/* by_size: qsort's order for times. */
static int by_size(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return x < y ? -1 : x > y;
}

/* said: prints one kind's line, or nothing for a kind that had no answer. Leaves the times in order of size. */
static void said(const char *kind, struct times *t)
{
    if (t->n == 0)
        return;
    double sum = 0;
    for (size_t i = 0; i < t->n; i++)
        sum += t->all[i];
    qsort(t->all, t->n, sizeof *t->all, by_size);
    static const double parts[] = { 0.5, 0.9, 0.99, 0.999, 1 };
    printf("%s %zu", kind, t->n);
    for (size_t i = 0; i < sizeof parts / sizeof *parts; i++)
        printf(" %.1f", t->all[(size_t)((double)(t->n - 1) * parts[i])]);
    printf(" %.1f\n", sum / (double)t->n);
}

/* ended: says why there is nothing to print, and ends the program with this status. */
static void ended(int status, const char *why)
{
    fprintf(stderr, "openload: %s\n", why);
    exit(status);
}

/* connected: one more connection to the server; ends the program where there is none. */
static int connected(int port)
{
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int one = 1, fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&to, sizeof to) != 0 || setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one) != 0)
        ended(2, strerror(errno));
    return fd;
}

/* measured: asks once and waits, and returns how many octets the answer has, head and content. Later answers to the same request are counted against that, and nobody looks into them: so this program is never what the server waits for. */
static size_t measured(int fd, const char *ask, size_t length)
{
    static char room[1 << 20];
    size_t n = 0, whole = 0;
    if (send(fd, ask, length, 0) != (ssize_t)length)
        ended(1, "a request did not leave");
    while (whole == 0 || n < whole) {
        ssize_t came = recv(fd, room + n, sizeof room - 1 - n, 0);
        if (came <= 0)
            ended(1, "a connection ended within its first answer");
        n += (size_t)came;
        room[n] = 0;
        const char *head = strstr(room, "\r\n\r\n"), *content = strcasestr(room, "\r\ncontent-length:");
        if (head != NULL && (content == NULL || content > head))
            ended(1, "an answer without a Content-Length");
        if (head != NULL)
            whole = (size_t)(head + 4 - room) + strtoul(content + 17, NULL, 10);
    }
    return whole;
}

int main(int count, char **arguments)
{
    if (count != 7 && count != 9)
        ended(2, "PORT CONNECTIONS RATE SECONDS SEED QUICK [SLOW SHARE]");
    int port = atoi(arguments[1]), many = atoi(arguments[2]), kinds = count == 9 ? 2 : 1;
    double rate = atof(arguments[3]), seconds = atof(arguments[4]), share = count == 9 ? atof(arguments[8]) / 1000 : 0;
    if (port <= 0 || many <= 0 || rate <= 0 || seconds <= 0)
        ended(2, "a port, connections, a rate and seconds above 0");
    state = (strtoull(arguments[5], NULL, 10) + 1) * 0x9E3779B97F4A7C15u | 1;       /* (neighbours far apart, and never 0; the first numbers of such rows are still alike, so they are passed over) */
    for (int i = 0; i < 64; i++)
        chance();

    static char asks[2][300];
    size_t lengths[2] = { 0, 0 }, answers[2] = { 0, 0 };
    struct connection *all = calloc((size_t)many, sizeof *all);
    int *spare = malloc((size_t)many * sizeof *spare), first = 0, spares = 0;       /* the free connections, a ring: spare[first] has rested longest */
    struct request *waiting = malloc(WAITING * sizeof *waiting);                    /* those that were due while no connection was free, a ring as well */
    size_t taken = 0, put = 0;                                                      /* so many were taken out of it, and put into it */
    int poll = epoll_create1(0);
    if (all == NULL || spare == NULL || waiting == NULL || poll < 0)
        ended(2, "no memory");
    for (int i = 0; i < many; i++) {
        all[i].fd = connected(port);
        for (int k = 0; k < kinds && i == 0; k++) {
            lengths[k] = (size_t)snprintf(asks[k], sizeof asks[k], "GET %s HTTP/1.1\r\nHost: a\r\n\r\n", arguments[6 + k]);
            answers[k] = measured(all[i].fd, asks[k], lengths[k]);
        }
        struct epoll_event e = { .events = EPOLLIN, .data.u32 = (uint32_t)i };
        epoll_ctl(poll, EPOLL_CTL_ADD, all[i].fd, &e);
        spare[spares++] = i;
    }

    struct times times[2] = { { 0 } };
    static char room[1 << 16];
    int64_t began = now(), ends = began + (int64_t)(seconds * 1e9), counted = began + (int64_t)(seconds * 1e8), next = began;
    size_t out = 0;                                                                 /* requests under way */
    for (;;) {
        int64_t t = now();
        if (t >= ends && out == 0 && taken == put)
            break;
        if (t >= ends + 5 * SECOND)
            ended(1, "answers are missing five seconds after the last request");
        for (; next <= t && next < ends; next += (int64_t)(-log(1 - chance()) / rate * 1e9) + 1) {
            if (put - taken == WAITING)
                ended(3, "a million requests wait for a connection: the server is too slow for this rate");
            waiting[put++ % WAITING] = (struct request){ .due = next, .kind = share > 0 && chance() < share };      /* (both by the row alone, whatever the server does) */
        }
        while (taken != put && spares > 0) {
            struct connection *c = &all[spare[first]];
            first = (first + 1) % many;
            spares--;
            c->of = waiting[taken++ % WAITING];
            c->came = 0;
            out++;
            if (send(c->fd, asks[c->of.kind], lengths[c->of.kind], 0) != (ssize_t)lengths[c->of.kind])
                ended(1, "a request did not leave");
        }
        struct epoll_event events[EVENTS];
        int n = epoll_wait(poll, events, EVENTS, 0);                                /* (never asleep: to be woken takes longer than what is measured) */
        for (int i = 0; i < n; i++) {
            struct connection *c = &all[events[i].data.u32];
            ssize_t came = recv(c->fd, room, sizeof room, MSG_DONTWAIT);
            if (came < 0 && errno == EAGAIN)
                continue;
            if (came <= 0)
                ended(1, "a connection ended");
            c->came += (size_t)came;
            if (c->came < answers[c->of.kind])
                continue;
            struct times *kind = &times[c->of.kind];
            if (c->of.due >= counted) {
                if (kind->n == kind->room && (kind->all = realloc(kind->all, (kind->room = kind->room * 2 + 65536) * sizeof *kind->all)) == NULL)
                    ended(2, "no memory");
                kind->all[kind->n++] = (double)(now() - c->of.due) / 1000;
            }
            out--;
            spare[(first + spares++) % many] = (int)events[i].data.u32;
        }
    }
    said("quick", &times[0]);
    said("slow", &times[1]);
    unsigned long long ran, waited = 0;
    FILE *mine = fopen("/proc/self/schedstat", "r");
    if (mine != NULL && fscanf(mine, "%llu %llu", &ran, &waited) == 2)
        printf("waited %llu\n", waited);
    return 0;
}
