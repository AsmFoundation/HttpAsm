/*
 * cookies.c - the cookie store under two threads, in every order their instructions can have (M5's client, C5; src/HttpAsm/cookies.asm).
 *
 * Whoever asks the store for a request's cookies takes no lock: it looks at a version, reads what may change under it, and looks again. What can be
 * wrong with that lies between two instructions, and threads left to themselves come upon it by chance or never. Here nothing is left to them:
 *
 *     the reader begins, and stands before one of its instructions;
 *     the writer begins, and stands before one of its own;
 *     the reader goes on to its end - or stands a second time, or waits for the writer, who goes on after some microseconds -;
 *     the writer goes on to its end, and then the reader to its own.
 *
 * Every instruction of the reader's call is met with every one of the writer's from its taking the store's lock to its having given it back, and with the
 * writer's whole call in one piece; and each such pair a second time, with a second stand of the reader's drawn at random. (Of a loop's passes the first three and,
 * unless it is a long one, the last.) x86 shows loads in their order, and stores, so an order of instructions is all that two threads can make of a call. (A
 * call interrupted more than twice is not tried: the reader's last look at the version refuses its answer for the first change that met it.)
 * For each order:
 *   - the reader's answer is the store's as it was before the change, or after it, or after one of its several calls; never of two of them;
 *   - the store then answers as after the change;
 *   - nobody touches an octet behind the store's memory: its allocators are this program's, and each piece they give ends where an inaccessible page begins.
 *     (A stale pointer leads to a block that is another cookie's by now. That is meant; but the lengths of two cookies, mixed, would lead past the block.)
 *   - both calls end.
 * The changes are the scenarios' below: each way a store has to change, under readers that write a Cookie value, that sweep, that list, and beside a second writer.
 *
 * How they are made to stand: each call runs once alone with the trap flag set, SIGTRAP after every instruction, which tells its instructions in their order. Then for each order the
 * instruction to stand before gets an int3 written over its first octet, in this process's copy of the library's code; its handler puts the octet back, and stands. One
 * signal instead of hundreds: an order takes some 80 microseconds. The store lies at the same addresses with the same random key for each: its memory is taken down once and
 * put back.
 *
 * Two controls come first, each of which must be seen: a pair of numbers read without a version, which some order has to tear, and an octet read behind
 * a piece of memory, which has to fault.
 *
 * Usage: cookies [STRIDE [SCENARIO]]    every STRIDE-th order, 7 unless said: 570,000 of them, in half a minute on four CPUs of a Xeon E5-2690 v2; 1: all four million; SCENARIO: that
 *                                       one alone, by its number from 0
 * Exit status: 0; 1 when an order failed (printed: which, and where both stood); 2 on a setup error.
 * Build: tests/native/build.sh.
 */
#define _GNU_SOURCE             /* REG_RIP */
#include <cpuid.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>
#include <x86intrin.h>

#include "httpasm.h"

enum {
    READER, WRITER, SIDES,
    TRAP_FLAG = 0x100,
    INT3 = 0xCC,
    PAGE = 4096,
    GUARD = 64 * PAGE,          /* the inaccessible pages behind a piece: more than any mix of lengths passes it by */
    PIECES = 32,
    CALLS = 3,                  /* of one change, at most */
    ANSWER_MOST = 1 << 16,
    TEXT_MOST = 1 << 14,
    TRACE_MOST = 1 << 17,
    PASSES = 3,
    LONG = 32,                  /* a loop of more passes is not followed to its last: each pass costs two signals */
    PATIENCE = 60000,           /* the clock's ticks for which one side waits for the other, who may be waiting for it */
    ALARM = 900,                /* s: a scenario that takes longer hangs */
    /* struct ck, as cookies.asm has it: */
    BUCKETS_AT = 16, MASK_AT = 24, LOCK_AT = 64,
};

/* ---- The store's memory. */

/* A piece of memory the store asked for, and what it held when it was taken down. */
static struct { size_t size; uint8_t *at, *kept; int used, was_used; } pieces[PIECES];
static httpasm_cookies *store;
static int making;              /* a store is being created: what calloc is asked for is its table of buckets */

/* The C library's own, which this program's pass everything else to. */
extern void *__libc_calloc(size_t, size_t);
extern void __libc_free(void *);

/* posix_memalign: the store's allocator but for its table of buckets. The piece ends where the inaccessible pages begin, but for what the alignment asks; its pages are used again for the
 * next one of its size, as they were left, for what new memory holds is nobody's promise. Called by whoever holds the store's lock, or makes the store: never by two at once. Returns
 * 0, or ENOMEM. */
int posix_memalign(void **p, size_t alignment, size_t n)
{
    int i = 0;
    while (i < PIECES && pieces[i].at != NULL && (pieces[i].used || pieces[i].size != n))
        i++;
    if (i == PIECES)
        return ENOMEM;
    if (pieces[i].at == NULL) {
        size_t room = (n + PAGE - 1) & ~(size_t)(PAGE - 1);
        uint8_t *pages = mmap(NULL, room + GUARD, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        pieces[i].kept = malloc(n);
        if (pages == MAP_FAILED || pieces[i].kept == NULL || mprotect(pages, room, PROT_READ | PROT_WRITE) != 0)
            return ENOMEM;
        pieces[i].size = n;
        pieces[i].at = (uint8_t *)((uintptr_t)(pages + room - n) & ~(uintptr_t)(alignment - 1));
    }
    pieces[i].used = 1;
    *p = pieces[i].at;
    return 0;
}

void *calloc(size_t count, size_t n)
{
    void *p;
    if (!making)
        return __libc_calloc(count, n);
    return posix_memalign(&p, 16, count * n) == 0 ? memset(p, 0, count * n) : NULL;
}

void free(void *p)
{
    for (int i = 0; i < PIECES && pieces[i].at != NULL; i++)
        if (pieces[i].at == p) {
            pieces[i].used = 0;
            return;
        }
    __libc_free(p);
}

static uint8_t **buckets(void) { return *(uint8_t ***)((uint8_t *)store + BUCKETS_AT); }
static size_t bucket_count(void) { return *(uint32_t *)((uint8_t *)store + MASK_AT) + (size_t)1; }

/* take_down, put_back: the store with everything in it, as it is now; and the same store again, whatever became of it: no pointer in it changes. */
static void take_down(void)
{
    for (int i = 0; i < PIECES; i++)
        if ((pieces[i].was_used = pieces[i].used) != 0)
            memcpy(pieces[i].kept, pieces[i].at, pieces[i].size);
}
static void put_back(void)
{
    for (int i = 0; i < PIECES; i++)
        if ((pieces[i].used = pieces[i].was_used) != 0)
            memcpy(pieces[i].at, pieces[i].kept, pieces[i].size);
}

/* ---- Two threads, one turn. */

/* An instruction, and how many times the call comes to it before the time that is meant. */
typedef struct { uint8_t *at; long passes; } place;

/* One of the two and its call. */
typedef struct {
    place stop;                 /* it stands before this, and the turn is the other's; at NULL: it does not */
    place again;                /* the reader's: a second time before this, its passes counted from the first stand on */
    int stood;                  /* how many times it stood */
    int over_it;                /* the trap's own instruction is being stepped over, and the trap set again behind it */
} side;

static side sides[SIDES];
static _Thread_local side *mine;
static atomic_int turn;         /* whose instructions run */
static atomic_int over[SIDES];  /* its call has returned */
static atomic_long rounds;      /* one more: the reader begins again */

static uint8_t *text_begins, *text_ends;    /* the instructions that are looked at: the library's, or the control's */
static uint8_t *library;                    /* where the library was loaded, for a report */

/* The one trap there is at a time: whose it is, what stood in its place. The other side may come by it, or set its own, in the moments when both run (after PATIENCE): so nobody
 * touches it without trap_lock. */
static uint8_t *trap_at;
static uint8_t trap_was;
static long trap_passes;
static side *trap_whose;
static atomic_flag trap_lock = ATOMIC_FLAG_INIT;

/* While a call is followed alone: its instructions, and before which of them the store's lock was held. */
static int following;
static uint8_t **trace;
static uint8_t locked[TRACE_MOST + 1];
static long traced;

static void lock_trap(void)
{
    while (atomic_flag_test_and_set(&trap_lock))
        _mm_pause();
}
static void unlock_trap(void) { atomic_flag_clear(&trap_lock); }

/* clear_trap: the octet it stands on is the code's again; whoever ran into it before that reads the instruction anew. */
static void clear_trap(void)
{
    lock_trap();
    if (trap_at != NULL)
        *(volatile uint8_t *)trap_at = trap_was;
    unlock_trap();
}
static void set_trap(side *whose, place p)
{
    lock_trap();
    if (trap_at != NULL)
        *(volatile uint8_t *)trap_at = trap_was;
    trap_whose = whose;
    trap_passes = p.passes;
    trap_was = *(volatile uint8_t *)p.at;
    trap_at = p.at;
    *(volatile uint8_t *)trap_at = INT3;
    unlock_trap();
}

/* await: until it is this side's turn, or the other has ended; or, with a patience, for so many ticks: the other may stand before a lock that this one holds. */
static void await(int me, uint64_t patience)
{
    uint64_t begun = __rdtsc();
    for (unsigned i = 1; atomic_load(&turn) != me && !atomic_load(&over[!me]); i++) {
        if (patience != 0 && __rdtsc() - begun > patience)
            return;
        if (i % 4096 == 0)
            sched_yield();      /* (a machine with one CPU to spare) */
        else
            _mm_pause();
    }
}

/* is_locked: whether somebody holds the store's lock. (The control has no store.) */
static int is_locked(void) { return store != NULL && (*(volatile uint32_t *)((uint8_t *)store + LOCK_AT) & 1) != 0; }

/* on_trap: SIGTRAP. Of the trap flag: a call is being followed, or a trap was stepped over. Of an int3: this side stands, unless the trap was the other's, or for a later pass. */
static void on_trap(int signal, siginfo_t *info, void *context)
{
    (void)signal;
    (void)info;
    greg_t *registers = ((ucontext_t *)context)->uc_mcontext.gregs;
    uint8_t *at = (uint8_t *)registers[REG_RIP];
    side *me = mine;
    if (following) {
        if (at < text_begins || at >= text_ends || traced == TRACE_MOST)
            return;
        locked[traced] = (uint8_t)is_locked();
        trace[traced++] = at;
        return;
    }
    if (me->over_it) {
        me->over_it = 0;
        registers[REG_EFL] &= ~(greg_t)TRAP_FLAG;
        lock_trap();
        if (trap_whose == me)
            *(volatile uint8_t *)trap_at = INT3;
        unlock_trap();
        return;
    }
    /* The instruction itself, which is whole again; sigreturn makes sure that the CPU reads it anew. Of a trap that is the other's nothing is left then: it does not stand there. */
    registers[REG_RIP]--;
    lock_trap();
    *(volatile uint8_t *)trap_at = trap_was;
    int stands = me == trap_whose && at - 1 == trap_at, later = stands && trap_passes > 0;
    trap_passes -= later;
    unlock_trap();
    if (!stands)
        return;
    if (later) {
        me->over_it = 1;
        registers[REG_EFL] |= TRAP_FLAG;
        return;
    }
    int saved = errno;
    me->stood++;
    if (me == &sides[READER]) {
        atomic_store(&turn, WRITER);
        /* (A reader without a lock waits for as long as it takes: the writer comes to its stand, or to its end. One that may hold the lock must not.) */
        await(READER, me->stood == 1 && !is_locked() ? 0 : PATIENCE);
        if (me->stood == 1 && me->again.at != NULL && (atomic_load(&turn) == READER || atomic_load(&over[WRITER])))
            set_trap(me, me->again);
    } else {
        atomic_store(&turn, READER);
        await(WRITER, PATIENCE);
    }
    errno = saved;
}

/* step_on, step_off: SIGTRAP after each instruction of this thread from here on, or no more. (Past the red zone, which a function without calls may use.) */
static inline __attribute__((always_inline)) void step_on(void)
{
    __asm__ volatile("leaq -128(%%rsp), %%rsp\n\tpushfq\n\torq $0x100, (%%rsp)\n\tpopfq\n\tleaq 128(%%rsp), %%rsp" ::: "cc", "memory");
}
static inline __attribute__((always_inline)) void step_off(void)
{
    __asm__ volatile("leaq -128(%%rsp), %%rsp\n\tpushfq\n\tandq $~0x100, (%%rsp)\n\tpopfq\n\tleaq 128(%%rsp), %%rsp" ::: "cc", "memory");
}

/* ---- The scenarios. */

enum { RECEIVE, SET, REMOVE, CLEAR, LATER, PAIR };      /* a call that changes the store (LATER: a Cookie value asked for when a cookie has expired); PAIR: the control's */
enum { WRITE, LIST, WRITE_LATER, RECEIVES, READ_PAIR }; /* what the reader does */

/* A call. In a text "{N}" stands for N letters. RECEIVE: a Set-Cookie value from the host; SET and REMOVE: such a value read, then given as the program's own. */
typedef struct { int what; const char *host, *text; } call;

typedef struct {
    const char *name;
    call before[5];
    call change[CALLS];
    int reads;
    const char *host, *target;  /* whose cookies are asked for */
    call other;                 /* RECEIVES: what the reader receives */
    uint32_t most, per_domain;
    int same_second;            /* the reader asks in the second of all the others, so that what it marks as used does not choose who goes at a limit */
    int crowded;                /* all of its domains share one bucket */
} scenario;

#define A "www.a.example"
static const scenario scenarios[] = {
    { .name = "a new value in the block that is there",
      .before = { { RECEIVE, A, "z=1; Path=/x/y/z" }, { RECEIVE, A, "a=one{40}; Path=/x/y" }, { RECEIVE, A, "c=3" } },
      .change = { { RECEIVE, A, "a=another{90}; Path=/x/y" } }, .reads = WRITE, .host = A, .target = "/x/y/z" },
    { .name = "a new value in another block",
      .before = { { RECEIVE, A, "z=1; Path=/x/y/z" }, { RECEIVE, A, "a=one{40}; Path=/x/y" }, { RECEIVE, A, "c=3" } },
      .change = { { RECEIVE, A, "a=another{300}; Path=/x/y" } }, .reads = WRITE, .host = A, .target = "/x/y/z" },
    { .name = "one cookie more among a domain's",
      .before = { { RECEIVE, A, "z=1; Path=/x/y/z" }, { RECEIVE, A, "a=1; Domain=a.example" }, { RECEIVE, A, "c=3" } },
      .change = { { RECEIVE, A, "b=2; Path=/x" } }, .reads = WRITE, .host = A, .target = "/x/y/z" },
    { .name = "a domain's first cookie, in the block of a domain that went",
      .before = { { RECEIVE, "old.example", "o=1" }, { RECEIVE, "old.example", "o=1; Max-Age=0" }, { RECEIVE, A, "p=1; Domain=a.example" } },
      .change = { { RECEIVE, A, "h=1" } }, .reads = WRITE, .host = A, .target = "/", .crowded = 1 },
    { .name = "a domain's last cookie goes, and its block becomes another domain's, and a third's",
      .before = { { RECEIVE, A, "h=1" }, { RECEIVE, A, "p=1; Domain=a.example" } },
      .change = { { RECEIVE, A, "h=; Max-Age=0" }, { RECEIVE, "www.b.example", "q=1" }, { RECEIVE, "a.longer.name.example", "r=1" } }, .reads = WRITE, .host = A, .target = "/", .crowded = 1 },
    { .name = "a cookie's block becomes another's, whose value is as long as its path was",
      .before = { { RECEIVE, A, "b=1; Path=/x/y/{3000}" }, { RECEIVE, A, "c=3" } },
      .change = { { RECEIVE, A, "b=; Path=/x/y/{3000}; Max-Age=0" }, { RECEIVE, A, "a={3000}; Path=/x/y" } }, .reads = WRITE, .host = A, .target = "/x/y/{3000}" },
    { .name = "one too many of a domain",
      .before = { { RECEIVE, A, "a=1" }, { RECEIVE, A, "b=2" }, { RECEIVE, A, "c=3; Path=/x" } },
      .change = { { RECEIVE, A, "d=4" } }, .reads = WRITE, .host = A, .target = "/x", .per_domain = 3, .same_second = 1 },
    { .name = "one too many of all",
      .before = { { RECEIVE, A, "a=1" }, { RECEIVE, A, "b=2" }, { RECEIVE, "c.example", "c=3" } },
      .change = { { RECEIVE, "d.example", "d=4" } }, .reads = WRITE, .host = A, .target = "/", .most = 3, .same_second = 1 },
    { .name = "what expired goes, as somebody asks later",
      .before = { { RECEIVE, A, "a=1; Max-Age=10" }, { RECEIVE, A, "b=2; Domain=a.example" }, { RECEIVE, A, "c=3; Max-Age=10; Domain=a.example" } },
      .change = { { LATER, "c.example", "" } }, .reads = WRITE, .host = A, .target = "/" },
    { .name = "the reader's own sweep, beside a cookie that comes",
      .before = { { RECEIVE, A, "a=1; Max-Age=10" }, { RECEIVE, A, "b=2" } },
      .change = { { RECEIVE, A, "c=3" } }, .reads = WRITE_LATER, .host = A, .target = "/" },
    { .name = "all go",
      .before = { { RECEIVE, A, "a=1; Path=/x" }, { RECEIVE, A, "b=2; Domain=a.example" }, { RECEIVE, "c.example", "c=3" } },
      .change = { { CLEAR, "", "" } }, .reads = WRITE, .host = A, .target = "/x" },
    { .name = "the program removes one and sets another",
      .before = { { RECEIVE, A, "a=1; Path=/x" }, { RECEIVE, A, "b=2; Domain=a.example" } },
      .change = { { REMOVE, "", "b=; Domain=a.example; Path=/" }, { SET, "", "d=4; Domain=a.example; Path=/x" } }, .reads = WRITE, .host = A, .target = "/x" },
    { .name = "a list, beside a new value",
      .before = { { RECEIVE, A, "a=one{40}; Path=/x/y" }, { RECEIVE, A, "c=3" } },
      .change = { { RECEIVE, A, "a=another{90}; Path=/x/y" } }, .reads = LIST, .host = A, .target = "/x/y" },
    { .name = "two writers, each with a new value",
      .before = { { RECEIVE, A, "a=1; Path=/x" }, { RECEIVE, A, "b=2" } },
      .change = { { RECEIVE, A, "a=another{300}; Path=/x" } }, .reads = RECEIVES, .other = { RECEIVE, A, "b=another" }, .host = A, .target = "/x" },
    { .name = "two writers, each with a first cookie of one domain",
      .before = { { RECEIVE, "c.example", "c=3" } },
      .change = { { RECEIVE, A, "a=1; Path=/x" } }, .reads = RECEIVES, .other = { RECEIVE, A, "b=2" }, .host = A, .target = "/x" },
};
enum { SCENARIOS = sizeof scenarios / sizeof scenarios[0] };

/* The control: two numbers that belong together, changed one after the other, and read so. Its functions are in a section of their own. */
static const scenario control = { .name = "the control", .change = { { PAIR, "", "" } }, .reads = READ_PAIR };
static volatile uint64_t pair[2];
extern uint8_t __start_control_text[], __stop_control_text[];
__attribute__((section("control_text"), noinline)) static int64_t read_pair(void)
{
    uint64_t first = pair[0];
    return (int64_t)(first * 10 + pair[1]);
}
__attribute__((section("control_text"), noinline)) static void change_pair(void)
{
    pair[0] = 1;
    pair[1] = 1;
}

/* ---- The calls. */

static uint8_t answer[ANSWER_MOST], states[CALLS + 1][ANSWER_MOST], final_state[ANSWER_MOST];
static int64_t answered, state_length[CALLS + 1], final_length;
static uint8_t texts[SIDES][TEXT_MOST], targets[SIDES][TEXT_MOST];
static const scenario *playing;
static int calls;               /* of its change */
static uint8_t *first_of_reader;    /* the first instruction of the reader's call */

/* expand: a text with its "{N}" written out, into room. Returns its length. */
static size_t expand(uint8_t *room, const char *text)
{
    size_t n = 0;
    while (*text != 0) {
        if (*text == '{') {
            char *end;
            size_t letters = strtoul(text + 1, &end, 10);
            text = end + 1;
            memset(room + n, 'x', letters);
            n += letters;
        } else {
            room[n++] = (uint8_t)*text++;
        }
    }
    return n;
}

/* fatal: a call that failed where none may. */
static _Noreturn void fatal(const char *what, long long said)
{
    fprintf(stderr, "cookies: \"%s\": %s: %lld\n", playing->name, what, said);
    exit(2);
}

/* request_of: a request to a host; its target is in this side's room. */
static httpasm_cookie_request request_of(int who, const char *host, const char *target, int64_t now)
{
    httpasm_cookie_request request = { .host = (const uint8_t *)host, .host_length = (uint32_t)strlen(host), .target = targets[who], .now = now };
    request.target_length = (uint32_t)expand(targets[who], target);
    return request;
}

/* The changes are a millisecond apart, all in one second; the reader asks in the next, so that it marks the cookies it sends as used, whatever has become of them meanwhile. AFTER is when some
 * have expired. */
enum { NOW = 1000000, ASKED = NOW + 1300, ASKED_AT_ONCE = NOW + 300, AFTER = NOW + 20000 };

/* asked: when the reader asks. */
static int64_t asked(void) { return playing->reads == WRITE_LATER ? AFTER : playing->same_second ? ASKED_AT_ONCE : ASKED; }

/* perform: a call that changes the store; followed: its instructions are written down (what comes before the library's call, and behind it, is not the library's). */
static void perform(const call *c, int who, int64_t now, int followed)
{
    size_t length = expand(texts[who], c->text);
    httpasm_cookie_request from = request_of(who, c->host, "/", c->what == LATER ? AFTER : now);
    httpasm_cookie cookie;
    if ((c->what == SET || c->what == REMOVE) && httpasm_cookie_read(&cookie, texts[who], length, now) != HTTPASM_SET_COOKIE_KEPT)
        fatal("httpasm_cookie_read refused", 0);
    long long r = 0;
    if (followed)
        step_on();
    switch (c->what) {
    case RECEIVE: r = httpasm_cookies_receive(store, &from, texts[who], length); break;
    case SET: r = httpasm_cookies_set(store, &cookie, now); break;
    case REMOVE: r = httpasm_cookies_remove(store, &cookie) == 1 ? 0 : -1; break;
    case CLEAR: r = httpasm_cookies_clear(store, 0) > 0 ? 0 : -1; break;
    case LATER: r = httpasm_cookies_write(store, &from, NULL, 0); break;
    case PAIR: change_pair(); break;
    }
    if (followed)
        step_off();
    if (r != HTTPASM_SET_COOKIE_KEPT && r != HTTPASM_SET_COOKIE_EXPIRED)
        fatal("a call of a change answered", r);
}

/* change: the change's calls, but those before the first one and from the last one on. */
static void change(int first, int last, int followed)
{
    for (int i = first; i < last; i++)
        perform(&playing->change[i], WRITER, NOW + 100 + i, followed);
}

/* ask: what the reader does; what it was told is in answer and answered. */
static void ask(int followed)
{
    if (playing->reads == RECEIVES) {
        perform(&playing->other, READER, NOW + 200, followed);
        return;
    }
    httpasm_cookie_request to = { 0 };
    if (playing->reads != READ_PAIR)
        to = request_of(READER, playing->host, playing->target, asked());
    uint32_t count = 0;
    if (followed)
        step_on();
    switch (playing->reads) {
    case LIST: answered = httpasm_cookies_list(store, &to, answer, sizeof answer, &count); break;
    case READ_PAIR: answered = read_pair(); break;
    default: answered = httpasm_cookies_write(store, &to, answer, sizeof answer); break;
    }
    if (followed)
        step_off();
    if (answered < 0 || answered > (int64_t)sizeof answer)
        fatal("the reader's call answered", answered);
}

/* at_rest: what the store answers when nobody else is there; under RECEIVES the Cookie value of the scenario's request. */
static void at_rest(void)
{
    if (playing->reads != RECEIVES) {
        ask(0);
        return;
    }
    httpasm_cookie_request to = request_of(READER, playing->host, playing->target, asked());
    answered = httpasm_cookies_write(store, &to, answer, sizeof answer);
}

/* begin: the store as the scenario begins with it. (The control's pair for a store.) */
static void begin(void)
{
    pair[0] = pair[1] = 0;
    if (store != NULL)
        put_back();
}

/* reader: the other thread: a call for each round. */
static void *reader(void *unused)
{
    (void)unused;
    mine = &sides[READER];
    for (long round = 1;; round++) {
        for (unsigned i = 1; atomic_load(&rounds) != round; i++)
            if (i % 4096 == 0)
                sched_yield();
            else
                _mm_pause();
        /* The other thread has written into the code that comes: cpuid, and none of it was read before that. */
        unsigned a, b, c, d;
        __cpuid(0, a, b, c, d);
        ask(0);
        atomic_store(&turn, WRITER);
        atomic_store(&over[READER], 1);
    }
    return NULL;
}

/* ---- An order. */

/* same: whether an answer is this state's. (A pair is its value alone.) */
static int same(const uint8_t *state, int64_t length)
{
    return answered == length && (playing->reads == READ_PAIR || memcmp(answer, state, (size_t)length) == 0);
}

/* report: what went wrong, in which order: where both stood. Called by a signal's handler too, when the process is over. */
static void report(const char *what)
{
    char line[600];
    const place *p[3] = { &sides[READER].stop, &sides[WRITER].stop, &sides[READER].again };
    char where[3][60];
    for (int i = 0; i < 3; i++)
        if (p[i]->at == NULL)
            strcpy(where[i], "not at all");
        else
            snprintf(where[i], sizeof where[i], "before +0x%lx, pass %ld", (unsigned long)(p[i]->at - library), p[i]->passes);
    int n = snprintf(line, sizeof line, "cookies: \"%s\": %s. The reader was to stand %s (it stood %d times), the writer %s (%d), the reader again %s. (In libhttpasm.so.)\n",
                     playing->name, what, where[0], sides[READER].stood, where[1], sides[WRITER].stood, where[2]);
    if (write(2, line, (size_t)n) != n)
        _exit(1);
}

/* on_fault: SIGSEGV or SIGBUS - an octet of nobody's -, SIGALRM: an order that does not end. */
static void on_fault(int signal, siginfo_t *info, void *context)
{
    char what[160];
    unsigned long at = (unsigned long)((uint8_t *)((ucontext_t *)context)->uc_mcontext.gregs[REG_RIP] - library);
    if (signal == SIGALRM)
        snprintf(what, sizeof what, "no end after %d s, at +0x%lx", ALARM, at);
    else
        snprintf(what, sizeof what, "signal %d at +0x%lx, address %p", signal, at, info->si_addr);
    report(what);
    _exit(1);
}

/* order: the reader stands before r, the writer before w, the reader once more before again (at NULL: does not). Returns the state the reader's answer was, or -1. */
static int order(place r, place w, place again)
{
    begin();
    memset(sides, 0, sizeof sides);
    sides[READER].stop = r;
    sides[READER].again = again;
    sides[WRITER].stop = w;
    atomic_store(&over[READER], 0);
    atomic_store(&over[WRITER], 0);
    atomic_store(&turn, READER);
    set_trap(&sides[READER], r);
    atomic_fetch_add(&rounds, 1);
    await(WRITER, 0);
    int early = atomic_load(&over[READER]);
    clear_trap();
    if (w.at != NULL)
        set_trap(&sides[WRITER], w);
    change(0, calls, 0);
    atomic_store(&over[WRITER], 1);
    atomic_store(&turn, READER);
    for (unsigned i = 1; !atomic_load(&over[READER]); i++)
        if (i % 4096 == 0)
            sched_yield();
        else
            _mm_pause();
    clear_trap();
    /* (several states may have one answer: it counts as the last one's) */
    int state = playing->reads == RECEIVES ? 0 : calls;
    while (playing->reads != RECEIVES && state >= 0 && !same(states[state], state_length[state]))
        state--;
    if (state < 0) {
        report("an answer of no state of the store");
        return -1;
    }
    if (playing->reads != RECEIVES && early && !same(states[0], state_length[0])) {
        report("the reader had ended before the change began, and saw it");
        return -1;
    }
    if (playing->reads != RECEIVES && r.at == first_of_reader && r.passes == 0 && w.at == NULL && state != calls) {
        report("the change was over before the reader began, and it did not see it");
        return -1;
    }
    at_rest();
    if (!same(final_state, final_length)) {
        report("the store is not as after the change");
        return -1;
    }
    return state;
}

/* follow: a call of the reader's or the writer's, alone, its instructions written down in to, and in locked. Returns how many. */
static long follow(int who, uint8_t **to)
{
    begin();
    trace = to;
    traced = 0;
    memset(locked, 0, sizeof locked);
    following = 1;
    if (who == READER)
        ask(1);
    else
        change(0, calls, 1);
    following = 0;
    if (traced == TRACE_MOST)
        fatal("more instructions than there is room for", traced);
    return traced;
}

/* passes_of: for each of n instructions how many times the call had come to it before, into passes. Returns how many places are worth a stand, and which, as indices, in chosen: of a loop's
 * passes the first PASSES, and the last of a loop that is not LONG. */
static long passes_of(uint8_t **followed, long n, long *passes, long *chosen)
{
    long *count = calloc((size_t)(text_ends - text_begins), sizeof *count), many = 0;
    if (count == NULL)
        exit(2);
    for (long i = 0; i < n; i++)
        passes[i] = count[followed[i] - text_begins]++;
    for (long i = 0; i < n; i++)
        if (passes[i] < PASSES || (passes[i] < LONG && passes[i] == count[followed[i] - text_begins] - 1))
            chosen[many++] = i;
    free(count);
    return many;
}

/* one_bucket: whether every domain of the store is in one bucket. */
static int one_bucket(void)
{
    int used = 0;
    for (size_t i = 0; i < bucket_count(); i++)
        used += buckets()[i] != NULL;
    return used == 1;
}

/* make: the scenario's store, taken down. A crowded one is made again until its random key puts all of its domains in one bucket, before the change and after it. */
static void make(void)
{
    if (playing->reads == READ_PAIR)
        return;
    for (int tries = 0; tries < 1000000; tries++) {
        httpasm_cookies_options options = { .max_cookies = playing->most != 0 ? playing->most : 64, .max_per_domain = playing->per_domain };
        int error = 0;
        making = 1;
        store = httpasm_cookies_create(&options, &error);
        making = 0;
        if (store == NULL)
            fatal("httpasm_cookies_create", error);
        for (int i = 0; i < 5 && playing->before[i].host != NULL; i++)
            perform(&playing->before[i], WRITER, NOW + i, 0);
        take_down();
        if (!playing->crowded)
            return;
        int crowded = one_bucket();
        if (crowded) {
            change(0, calls, 0);
            crowded = one_bucket();
            put_back();
        }
        if (crowded)
            return;
        httpasm_cookies_destroy(store);
    }
    fatal("no key puts its domains in one bucket", 0);
}

/* play: a scenario's orders. Returns how many failed (of the control some must), and prints how many answers were of each state. */
static long play(const scenario *s, long stride)
{
    static uint8_t *followed[SIDES][TRACE_MOST];
    static long passes[SIDES][TRACE_MOST], chosen[SIDES][TRACE_MOST];
    playing = s;
    for (calls = 0; calls < CALLS && s->change[calls].host != NULL; calls++)
        ;
    mine = &sides[WRITER];
    make();
    /* What the answers may be, and what the store answers in the end. */
    for (int i = 0; i <= calls; i++) {
        begin();
        change(0, i, 0);
        ask(0);
        state_length[i] = answered;
        if (s->reads != READ_PAIR)
            memcpy(states[i], answer, (size_t)answered);
    }
    at_rest();
    final_length = answered;
    if (s->reads != READ_PAIR)
        memcpy(final_state, answer, (size_t)answered);
    /* The instructions; of the writer's those before which it holds the lock, the one that takes it and the one behind that which gives it back. */
    long many[SIDES], writes = follow(WRITER, followed[WRITER]), held = 0;
    many[WRITER] = passes_of(followed[WRITER], writes, passes[WRITER], chosen[WRITER]);
    for (long i = 0, n = many[WRITER]; i < n; i++) {
        long at = chosen[WRITER][i];
        if (s->reads == READ_PAIR || locked[at] || locked[at + 1] || (at > 0 && locked[at - 1]))
            chosen[WRITER][held++] = at;
    }
    many[WRITER] = held;
    if (held < 2)
        fatal("a change took no lock", held);
    long reads = follow(READER, followed[READER]);
    many[READER] = passes_of(followed[READER], reads, passes[READER], chosen[READER]);
    first_of_reader = followed[READER][0];
    const place nowhere = { NULL, 0 };
    long count[CALLS + 1] = { 0 }, orders = 0, wrong = 0, turn_of = 0;
    struct timespec begun, ended;
    clock_gettime(CLOCK_MONOTONIC, &begun);
    uint64_t draw = 20261224;
    for (long i = 0; i < many[READER] && wrong < 5; i++) {
        long k = chosen[READER][i];
        place r = { followed[READER][k], passes[READER][k] };
        for (long j = -1; j < many[WRITER] && wrong < 5; j++) {
            place w = nowhere;
            if (j >= 0)
                w = (place){ followed[WRITER][chosen[WRITER][j]], passes[WRITER][chosen[WRITER][j]] };
            if (turn_of++ % stride != 0)
                continue;
            /* the reader's second stand: any instruction of its behind the first, as it is come to when nothing disturbs it */
            draw = draw * 6364136223846793005u + 1442695040888963407u;
            long next = k + 1 + (long)((draw >> 33) % 200);
            place again = nowhere;
            if (next < reads)
                again = (place){ followed[READER][next], passes[READER][next] - (followed[READER][next] == r.at ? r.passes : 0) };
            for (long b = 0; b < k && again.at != NULL && again.at != r.at; b++)
                again.passes -= followed[READER][b] == again.at;
            if (again.passes > LONG)
                again = nowhere;
            for (int second = 0; second < 1 + (again.at != NULL); second++) {
                int state = order(r, w, second ? again : nowhere);
                orders++;
                state < 0 ? wrong++ : count[state]++;
            }
        }
    }
    clock_gettime(CLOCK_MONOTONIC, &ended);
    printf("cookies: %s: %ld orders of the reader's %ld instructions with the writer's %ld in %ld s:", s->name, orders, many[READER], many[WRITER], (long)(ended.tv_sec - begun.tv_sec));
    for (int i = 0; i <= calls; i++)
        printf("%s %ld", i == 0 ? " before it" : i == calls ? ", after it" : ", between", count[i]);
    printf("\n");
    return wrong;
}

/* ---- The program. */

/* find_library: dl_iterate_phdr's: where the library's instructions lie. */
static int find_library(struct dl_phdr_info *info, size_t size, void *unused)
{
    (void)size;
    (void)unused;
    if (strstr(info->dlpi_name, "libhttpasm.so") == NULL)
        return 0;
    library = (uint8_t *)info->dlpi_addr;
    for (int i = 0; i < info->dlpi_phnum; i++)
        if (info->dlpi_phdr[i].p_type == PT_LOAD && (info->dlpi_phdr[i].p_flags & PF_X) != 0) {
            text_begins = library + info->dlpi_phdr[i].p_vaddr;
            text_ends = text_begins + info->dlpi_phdr[i].p_memsz;
        }
    return 1;
}

/* child: runs one thing in a process of its own: a scenario (its number), the control (-1), a read behind a piece (-2). Returns its pid. (A scenario's process leaves by exit, which
 * writes a Coverage build's marks out.) */
static pid_t child(int what, long stride)
{
    fflush(stdout);
    pid_t pid = fork();
    if (pid != 0)
        return pid;
    if (what == -2) {
        void *p;
        if (posix_memalign(&p, 64, 4160) != 0)
            _exit(2);
        _exit(((volatile uint8_t *)p)[4160] == 0);
    }
    if (what == -1) {
        text_begins = __start_control_text;
        text_ends = __stop_control_text;
        dup2(open("/dev/null", O_WRONLY), 2);       /* (what it finds is meant) */
    }
    /* int3 is written into this process's copy of the code. */
    uint8_t *pages = (uint8_t *)((uintptr_t)text_begins & ~(uintptr_t)(PAGE - 1));
    if (mprotect(pages, (size_t)(text_ends - pages), PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        perror("cookies: the code cannot be made writable");
        _exit(2);
    }
    struct sigaction action = { .sa_sigaction = on_trap, .sa_flags = SA_SIGINFO };
    sigaction(SIGTRAP, &action, NULL);
    action.sa_sigaction = on_fault;
    if (sigaction(SIGSEGV, &action, NULL) != 0 || sigaction(SIGBUS, &action, NULL) != 0 || sigaction(SIGALRM, &action, NULL) != 0)
        _exit(2);
    alarm(ALARM);
    pthread_t thread;
    if (pthread_create(&thread, NULL, reader, NULL) != 0)
        _exit(2);
    if (what == -1)
        _exit(play(&control, 1) == 0);
    exit(play(&scenarios[what], stride) != 0);
}

int main(int argc, char **argv)
{
    long stride = argc > 1 ? atol(argv[1]) : 7;
    int only = argc > 2 ? atoi(argv[2]) : -1, status = 0, failed = 0, ran = 0;
    if (stride < 1 || only >= SCENARIOS || dl_iterate_phdr(find_library, NULL) == 0 || text_begins == NULL) {
        fprintf(stderr, "cookies: no stride, no such scenario, or no libhttpasm.so\n");
        return 2;
    }
    if (waitpid(child(-2, 0), &status, 0) < 0 || !WIFSIGNALED(status) || WTERMSIG(status) != SIGSEGV) {
        fprintf(stderr, "cookies: an octet read behind a piece of memory did not fault: this check sees nothing\n");
        return 1;
    }
    if (waitpid(child(-1, 1), &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "cookies: no order tore the control's pair: this check sees nothing\n");
        return 1;
    }
    /* A scenario takes two CPUs. */
    cpu_set_t allowed;
    int at_once = sched_getaffinity(0, sizeof allowed, &allowed) == 0 ? CPU_COUNT(&allowed) / 2 : 1, running = 0;
    int next = only < 0 ? 0 : only, end = only < 0 ? SCENARIOS : only + 1;
    while (next < end || running > 0) {
        if (next < end && (running == 0 || running < at_once)) {
            if (child(next++, stride) < 0)
                return 2;
            running++;
            ran++;
            continue;
        }
        if (wait(&status) < 0)
            return 2;
        running--;
        failed += !WIFEXITED(status) || WEXITSTATUS(status) != 0;
    }
    if (failed != 0) {
        printf("cookies: FAILED: %d of %d scenarios\n", failed, ran);
        return 1;
    }
    printf("cookies: both controls seen; %d scenarios, one of every %ld orders of a reader and a writer: each answer one state of the store, no octet read or written behind its memory\n", ran, stride);
    return 0;
}
