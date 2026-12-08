/*
 * quic_heap.c - (M4 step 6b) differential fuzzing of the QUIC driver's timer heap (src/HttpAsm/timers.asm: a 4-ary
 * min-heap of a worker's connections by their deadlines, in microseconds). The heap is internal - the driver's alone -
 * so this fuzzer links its object (timers.o, with the whole library's Fuzz objects, as server.c does) and calls its three
 * entry points directly: ha_heap_set, ha_heap_remove and ha_heap_top keep the System V ABI's argument registers and
 * clobber only caller-saved ones, so C calls them as declared below.
 *
 * Each input is a list of operations on CONNECTIONS connections (2 octets each: the operation and its argument):
 *   set a connection's deadline (from the argument and the next octets: low values, so equal deadlines meet often,
 *   and UINT64_MAX - "no timer" - takes it out); remove a connection; read the top.
 * After each, the heap must agree with a plain model (every connection's deadline, or none, searched linearly): the
 * count the same; ha_heap_top's connection holding the least deadline (any of the least when several share it); every
 * connection in the heap at the slot its heap_index names, every one out of it with HA_HEAP_NONE and deadline UINT64_MAX;
 * and every item's parent ((i - 1) / 4) due no later than it. A broken climb, sink, fill or index is a crash with the
 * input that shows it.
 *
 * The connection records mirror the head of driver.inc's struc qconn as far as the heap reads it (deadline at 16,
 * heap_index at 56) and the heap struc qheap (items, count, capacity): a change to either there must change these.
 */
#include "fuzz.h"

enum { CONNECTIONS = 64 };

/* driver.inc's struc qheap. */
struct qheap {
    void **items;
    uint32_t count;
    uint32_t capacity;
};

/* driver.inc's struc qconn, as far as the heap reads it (the rest of the record is the driver's). */
struct qconn {
    void *worker;
    void *quic;
    uint64_t deadline;      /* 16: the heap's key (UINT64_MAX: not in the heap) */
    void *pending_next;
    void *all_next;
    void *all_prev;
    void *app;
    uint32_t heap_index;    /* 56: its slot, or HA_HEAP_NONE */
    uint32_t flags;
    uint8_t rest[192];
};
_Static_assert(__builtin_offsetof(struct qconn, deadline) == 16, "qconn.deadline");
_Static_assert(__builtin_offsetof(struct qconn, heap_index) == 56, "qconn.heap_index");

#define HA_HEAP_NONE 0xFFFFFFFFu

/* timers.asm's entry points (hidden in libhttpasm.so; linked here from the object). */
void ha_heap_set(struct qheap *heap, struct qconn *connection, uint64_t deadline);
void ha_heap_remove(struct qheap *heap, struct qconn *connection);
struct qconn *ha_heap_top(struct qheap *heap);

static struct qconn connections[CONNECTIONS];
static void *items[CONNECTIONS];
static uint64_t model[CONNECTIONS];                /* each connection's deadline in the model; UINT64_MAX: none */

/* check: the heap against the model (this file's header). */
static void check(struct qheap *heap)
{
    uint32_t count = 0;
    uint64_t least = UINT64_MAX;
    for (int i = 0; i < CONNECTIONS; i++) {
        struct qconn *c = &connections[i];
        if (model[i] == UINT64_MAX) {
            FUZZ_CHECK(c->heap_index == HA_HEAP_NONE && c->deadline == UINT64_MAX, "connection %d out of the model, in the "
                       "heap (index %u, deadline %llu)", i, c->heap_index, (unsigned long long)c->deadline);
            continue;
        }
        count++;
        if (model[i] < least)
            least = model[i];
        FUZZ_CHECK(c->deadline == model[i], "connection %d's deadline %llu, the model's %llu", i,
                   (unsigned long long)c->deadline, (unsigned long long)model[i]);
        FUZZ_CHECK(c->heap_index < heap->count && heap->items[c->heap_index] == c, "connection %d not at its slot %u", i,
                   c->heap_index);
    }
    FUZZ_CHECK(heap->count == count, "the heap holds %u, the model %u", heap->count, count);
    struct qconn *top = ha_heap_top(heap);
    FUZZ_CHECK(count == 0 ? top == NULL : top != NULL && top->deadline == least, "the top is not the least (%llu)",
               (unsigned long long)least);
    for (uint32_t i = 1; i < heap->count; i++) {
        struct qconn *item = heap->items[i], *parent = heap->items[(i - 1) / 4];
        FUZZ_CHECK(parent->deadline <= item->deadline, "slot %u's parent is due after it", i);
    }
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > FUZZ_MAX)
        return 0;
    const uint8_t *in = fuzz_place(data, size);
    struct qheap heap = { items, 0, CONNECTIONS };
    memset(connections, 0, sizeof connections);
    for (int i = 0; i < CONNECTIONS; i++) {
        connections[i].heap_index = HA_HEAP_NONE;
        connections[i].deadline = UINT64_MAX;
        model[i] = UINT64_MAX;
    }
    for (size_t at = 0; at + 1 < size; at += 2) {
        int which = in[at] % CONNECTIONS, op = in[at] / CONNECTIONS;   /* 0-3: four operations */
        uint8_t arg = in[at + 1];
        struct qconn *c = &connections[which];
        switch (op) {
        case 0:
        case 1: {
            /* a deadline from few values (ties meet), or - with the argument's top value - none at all */
            uint64_t deadline = arg == 0xFF ? UINT64_MAX : (uint64_t)(arg & 0x3F) * (op == 0 ? 1 : 1000003);
            ha_heap_set(&heap, c, deadline);
            model[which] = deadline;
            break;
        }
        case 2:
            ha_heap_remove(&heap, c);
            model[which] = UINT64_MAX;
            break;
        default:
            break;                                  /* the top is read by check, after every operation */
        }
        check(&heap);
    }
    return 0;
}
