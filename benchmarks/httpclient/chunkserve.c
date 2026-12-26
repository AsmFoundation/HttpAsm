/*
 * chunkserve.c - (M5's client, C5) a server whose answers name no length, for httpclient.sh's CHUNKED=on: what a client pays for the
 * chunks of a long HTTP/1.1 answer. httpasm-serve answers with a Content-Length, for it has the whole content at hand; most programs that
 * write a content as they make it send it so.
 *
 *   GET /bytes/N   N octets of 'x' (any N that fits the memory) in chunks of 16 KiB, the last one shorter; anything else: no octets.
 *
 * chunkserve --port P [anything else: httpclient.sh passes what httpasm-serve takes, and none of it is looked at]
 *
 * It listens on 127.0.0.1 and keeps every connection until its client closes it, a thread for each. An answer is built whole, framing and all, when its
 * size is first asked for on a connection, and sent from there each time after: sending is all the work it has, so that a client on one CPU is what
 * bounds a run and not this server on two. No more than that: it reads heads alone (a request with a content would be read as heads), it judges
 * nothing, and it speaks HTTP/1.1 in the clear only. NEVER a server for anything but a measurement on this machine.
 *
 * Build: cc -O2 -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -pthread chunkserve.c -o chunkserve (httpclient.sh does it itself).
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

/* The octets of a chunk: what a program that writes its content in buffers of 16 KiB makes of it. */
enum { CHUNK = 16384 };

/* send_all: sends all of these octets, however many the socket takes at a time.
 *   fd  the connection; p, n  the octets.
 * Returns 0; -1 where the client is gone. */
static int send_all(int fd, const char *p, size_t n)
{
    while (n > 0) {
        ssize_t sent = send(fd, p, n, MSG_NOSIGNAL);
        if (sent <= 0)
            return -1;
        p += sent;
        n -= (size_t)sent;
    }
    return 0;
}

/* build: an answer of size octets of 'x', its head and its chunks, in memory that the caller frees.
 *   size  the content's octets; length  gets the answer's, framing and all.
 * Returns it, or NULL where there is no memory. */
static char *build(size_t size, size_t *length)
{
    /* (a chunk's framing takes 8 octets at the most here: four digits and two line ends) */
    char *answer = malloc(size + (size / CHUNK + 2) * 16 + 256);
    if (answer == NULL)
        return NULL;
    char *at = answer + sprintf(answer, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
    for (size_t left = size; left > 0;) {
        size_t n = left < CHUNK ? left : CHUNK;
        at += sprintf(at, "%zx\r\n", n);
        memset(at, 'x', n);
        at += n;
        *at++ = '\r';
        *at++ = '\n';
        left -= n;
    }
    at += sprintf(at, "0\r\n\r\n");
    *length = (size_t)(at - answer);
    return answer;
}

/* serve: a connection's thread: each head that comes is answered, until the client closes or breaks a rule - a head that does not fit 8 KiB.
 *   arg  the connection's descriptor, which it closes. Returns NULL. */
static void *serve(void *arg)
{
    int fd = (int)(intptr_t)arg;
    char in[8192];
    size_t have = 0;
    char *answer = NULL;                    /* the one that was asked for last: a run asks for one size */
    size_t built = 0, length = 0;
    for (;;) {
        char *end;
        in[have] = 0;
        while ((end = strstr(in, "\r\n\r\n")) == NULL) {
            ssize_t came = recv(fd, in + have, sizeof in - 1 - have, 0);    /* (no room left: 0, as the client's end) */
            if (came <= 0)
                goto out;
            have += (size_t)came;
            in[have] = 0;
        }
        size_t want = 0, used = (size_t)(end + 4 - in);
        const char *path = strstr(in, " /bytes/");
        if (path != NULL)
            want = strtoull(path + 8, NULL, 10);
        have -= used;
        memmove(in, in + used, have);       /* (what came of the next head) */
        if (answer == NULL || built != want) {
            free(answer);
            answer = build(want, &length);
            if (answer == NULL)
                goto out;
            built = want;
        }
        if (send_all(fd, answer, length) != 0)
            goto out;
    }
out:
    free(answer);
    close(fd);
    return NULL;
}

/* main: listens on 127.0.0.1 at --port's port, and gives each connection a thread, until it is killed.
 * Returns 1 where it cannot listen. */
int main(int argc, char **argv)
{
    int port = 0, one = 1;
    for (int i = 1; i + 1 < argc; i++)
        if (strcmp(argv[i], "--port") == 0)
            port = atoi(argv[i + 1]);
    signal(SIGPIPE, SIG_IGN);
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in at = { .sin_family = AF_INET, .sin_port = htons((uint16_t)port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    if (bind(listener, (struct sockaddr *)&at, sizeof at) != 0 || listen(listener, 512) != 0) {
        perror("chunkserve");
        return 1;
    }
    for (;;) {
        int fd = accept(listener, NULL, NULL);
        if (fd < 0)
            continue;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
        pthread_t thread;
        if (pthread_create(&thread, NULL, serve, (void *)(intptr_t)fd) != 0)
            close(fd);
        else
            pthread_detach(thread);
    }
}
