/*
 * resolve.c - the fetcher's default resolver (src/HttpAsm/fetch.asm's httpasm_resolve, M3 step 7d) against answers no
 * real resolver gives on demand: getaddrinfo is this program's own (an executable's definition comes first in the
 * lookup of libhttpasm.so's PLT references, as dates.c's clock_gettime and faults.c's malloc do), answering a list
 * the check scripts - an address twice, an entry of another family among them, more entries than the room, none,
 * a failure. Checked:
 *   1. the hints httpasm_resolve asks with: AF_INET, SOCK_STREAM, no service, no flags;
 *   2. an answer listing an address twice (as /etc/hosts or two DNS records can): each address once, in order;
 *   3. an entry of another family (AF_INET6) among them: passed over, whatever the hints asked (a guard);
 *   4. more addresses than the room: the room's count, the first ones;
 *   5. room for none: 0, the list freed all the same;
 *   6. getaddrinfo's failure: its code, negative (glibc's EAI_* are), and a positive one (another C library's
 *      convention) negated;
 *   7. every answer's list freed exactly once (freeaddrinfo is this program's too, counting).
 *
 * Usage: resolve
 * Exit status: 0 when every check holds; 1 when one fails (printed).
 * Build: tests/native/build.sh.
 */
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>

#include "httpasm.h"

/* The scripted answer: its entries' families and addresses (host order: 0x7F000001 is 127.0.0.1), and the code
 * getaddrinfo returns (0: the list). */
static int script_families[16];
static uint32_t script_addresses[16];
static int script_count;
static int script_code;

/* What httpasm_resolve asked: the last hints and name, and the lists made and freed. */
static struct addrinfo asked_hints;
static char asked_name[256];
static int lists_made, lists_freed;

/* The entries one answer is built from (a list lives until the next answer: freeaddrinfo frees nothing). */
static struct addrinfo entries[16];
static struct sockaddr_in addresses4[16];
static struct sockaddr_in6 addresses6[16];

/* getaddrinfo: the program's own, found before libc's by libhttpasm.so's PLT. Records what it was asked and
 * answers the script: its code, or a list of its entries in order. */
int getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **result)
{
    snprintf(asked_name, sizeof asked_name, "%s", node != NULL ? node : "(null)");
    if (hints != NULL)
        asked_hints = *hints;
    if (service != NULL)
        snprintf(asked_name, sizeof asked_name, "(a service was asked)");
    if (script_code != 0)
        return script_code;
    for (int i = 0; i < script_count; i++) {
        memset(&entries[i], 0, sizeof entries[i]);
        entries[i].ai_family = script_families[i];
        entries[i].ai_socktype = SOCK_STREAM;
        if (script_families[i] == AF_INET) {
            memset(&addresses4[i], 0, sizeof addresses4[i]);
            addresses4[i].sin_family = AF_INET;
            addresses4[i].sin_addr.s_addr = htonl(script_addresses[i]);
            entries[i].ai_addr = (struct sockaddr *)&addresses4[i];
            entries[i].ai_addrlen = sizeof addresses4[i];
        } else {
            memset(&addresses6[i], 0, sizeof addresses6[i]);
            addresses6[i].sin6_family = AF_INET6;
            addresses6[i].sin6_addr.s6_addr[15] = 1;
            entries[i].ai_addr = (struct sockaddr *)&addresses6[i];
            entries[i].ai_addrlen = sizeof addresses6[i];
        }
        entries[i].ai_next = i + 1 < script_count ? &entries[i + 1] : NULL;
    }
    *result = script_count > 0 ? &entries[0] : NULL;
    lists_made++;
    return 0;
}

/* freeaddrinfo: the program's own - counts the lists freed (they are this program's statics). */
void freeaddrinfo(struct addrinfo *list)
{
    (void)list;
    lists_freed++;
}

static int failures;

/* check: one condition, printed when it fails. */
static void check(int condition, const char *what)
{
    if (!condition) {
        printf("resolve: FAILED: %s\n", what);
        failures++;
    }
}

/* resolve: httpasm_resolve of "fuzz.test" into a room of capacity addresses (host order out). */
static int resolve(uint32_t *out, uint32_t capacity)
{
    uint32_t room[16];
    int n = httpasm_resolve(NULL, "fuzz.test", room, capacity);
    for (int i = 0; i < n && i < 16; i++)
        out[i] = ntohl(room[i]);
    return n;
}

int main(void)
{
    uint32_t got[16];
    /* 1, 2: an address twice; each once, in order; the hints */
    script_count = 4;
    script_families[0] = script_families[1] = script_families[2] = script_families[3] = AF_INET;
    script_addresses[0] = 0x7F000001;
    script_addresses[1] = 0x0A000001;
    script_addresses[2] = 0x7F000001;
    script_addresses[3] = 0x0A000002;
    int n = resolve(got, 8);
    check(n == 3 && got[0] == 0x7F000001 && got[1] == 0x0A000001 && got[2] == 0x0A000002, "an address twice kept once, in order");
    check(asked_hints.ai_family == AF_INET && asked_hints.ai_socktype == SOCK_STREAM && asked_hints.ai_flags == 0
              && asked_hints.ai_protocol == 0, "the hints: AF_INET, SOCK_STREAM, no flags");
    check(strcmp(asked_name, "fuzz.test") == 0, "the name asked, and no service");
    /* 3: another family among them */
    script_count = 3;
    script_families[0] = AF_INET6;
    script_families[1] = AF_INET;
    script_families[2] = AF_INET6;
    script_addresses[1] = 0x01020304;
    n = resolve(got, 8);
    check(n == 1 && got[0] == 0x01020304, "an entry of another family passed over");
    /* 4: more than the room */
    script_count = 5;
    for (int i = 0; i < 5; i++) {
        script_families[i] = AF_INET;
        script_addresses[i] = 0x0B000000u + (uint32_t)i;
    }
    n = resolve(got, 3);
    check(n == 3 && got[0] == 0x0B000000 && got[2] == 0x0B000002, "the room's count, the first ones");
    /* 5: room for none */
    n = resolve(got, 0);
    check(n == 0, "room for none: 0");
    /* 6: failures */
    script_code = EAI_NONAME;
    check(resolve(got, 8) == EAI_NONAME && EAI_NONAME < 0, "getaddrinfo's negative code");
    script_code = 8;                                        /* another library's positive convention */
    check(resolve(got, 8) == -8, "a positive code negated");
    script_code = 0;
    /* 7: every list freed once */
    check(lists_made == 4 && lists_freed == 4, "every list freed once");
    printf("resolve: %s (%d lists made, %d freed)\n", failures == 0 ? "every check held" : "FAILED", lists_made, lists_freed);
    return failures == 0 ? 0 : 1;
}
