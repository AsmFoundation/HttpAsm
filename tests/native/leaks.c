/*
 * leaks.c - which blocks libhttpasm.so asks for and never frees, over a whole run of any program: a shared object to preload
 * (M5's client, C4e, 2026-12-23).
 *
 *   LD_PRELOAD=/path/leaks.so HTTPASM_LEAKS=FILE program ...      (tests/native/leaks.sh does all of it, and names the places)
 *
 * It stands in front of the C library's allocator, or of the checked one when that is preloaded behind it
 * (LD_PRELOAD=leaks.so:libc_malloc_debug.so.0, tests/run-linux.sh's run_heap), and follows every block whose request came from
 * libhttpasm.so's code until it is freed, whoever frees it. When a process that loaded the library ends it writes FILE.PID: "library
 * PATH", then a line "N OCTETS SITE" for each place that still has N blocks of OCTETS in all, the most octets first, SITE as
 * libhttpasm.so+0xOFFSET (the return address: `nm` names the function, hidden ones too). (A file a process: the programs a run starts, and
 * those that started it, are preloaded too, and one that ends later would write over the answer.) Every other block - the runtime's,
 * the program's own - passes through unlooked at. tests/native/faults.c does the same for its own scenario by itself, so that each
 * failure it injects is judged too.
 *
 * What is left is not always the library's fault: a server or a client that the program never destroyed keeps its blocks. The test suite
 * disposes every one, so there any line is a finding.
 *
 * Build: cc -O2 -std=c11 -fPIC -shared -o leaks.so leaks.c -ldl -lpthread
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <link.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* BLOCKS: the table's slots, a power of two: past the blocks the library holds at once and the freed slots between them (a freed slot is used
 * again by the next block whose search meets it). */
#define BLOCKS (1u << 20)
#define BLOCK_GONE ((uintptr_t)1)

/* blocks: open addressing by the block's address, lock-free, for any thread asks and frees. A block has one owner, so nothing else touches its
 * slot between its making and its freeing. */
static struct block {
    _Atomic uintptr_t address;          /* 0: never used; BLOCK_GONE: freed; else the block */
    uintptr_t site;                     /* the return address into the library */
    size_t octets;
} blocks[BLOCKS];
static _Atomic int blocks_full;         /* non-zero: a block found no slot, so the report is short: said in it */

/* The library's code, [library_start, library_end), once it is loaded: 0 before. A process that loads it with dlopen (the .NET runtime)
 * has it later than its first allocations: library_look asks again until it is there. */
static _Atomic uintptr_t library_start, library_end;
static char library_path[4096];         /* its file, for the report */

/* The allocator behind this one (RTLD_NEXT), found at the first call. */
static void *(*next_malloc)(size_t);
static void *(*next_calloc)(size_t, size_t);
static void *(*next_realloc)(void *, size_t);
static void *(*next_memalign)(size_t, size_t);
static void (*next_free)(void *);

/* early: what dlsym itself asks for while the allocator behind is being looked up, in a static area never given back. */
static _Alignas(16) uint8_t early[65536];
static size_t early_used;
static _Thread_local int looking_up;

/* early_block: n octets of early, zero already, or NULL when it is used up. */
static void *early_block(size_t n)
{
    size_t size = (n + 15) & ~(size_t)15;
    if (early_used + size > sizeof early)
        return NULL;
    void *p = early + early_used;
    early_used += size;
    return p;
}

/* is_early: whether p lies in early. */
static int is_early(const void *p)
{
    return (const uint8_t *)p >= early && (const uint8_t *)p < early + sizeof early;
}

/* look_up: the allocator behind this one. The first call comes before the program has a second thread. */
static void look_up(void)
{
    looking_up = 1;
    next_calloc = (void *(*)(size_t, size_t))dlsym(RTLD_NEXT, "calloc");
    next_realloc = (void *(*)(void *, size_t))dlsym(RTLD_NEXT, "realloc");
    next_memalign = (void *(*)(size_t, size_t))dlsym(RTLD_NEXT, "memalign");
    next_free = (void (*)(void *))dlsym(RTLD_NEXT, "free");
    next_malloc = (void *(*)(size_t))dlsym(RTLD_NEXT, "malloc");
    looking_up = 0;
}

/* library_segments: dl_iterate_phdr's callback for library_look: takes the loaded extent of libhttpasm.so, and ends the walk there. */
static int library_segments(struct dl_phdr_info *info, size_t size, void *unused)
{
    (void)size;
    (void)unused;
    if (strstr(info->dlpi_name, "libhttpasm.so") == NULL)
        return 0;
    uintptr_t start = UINTPTR_MAX, end = 0;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        uintptr_t from = info->dlpi_addr + ph->p_vaddr;
        if (ph->p_type != PT_LOAD)
            continue;
        start = from < start ? from : start;
        end = from + ph->p_memsz > end ? from + ph->p_memsz : end;
    }
    snprintf(library_path, sizeof library_path, "%s", info->dlpi_name);
    atomic_store(&library_end, end);
    atomic_store(&library_start, start);
    return 1;
}

/* from_library: whether caller lies in the library. The walk that finds the library takes the loader's lock, which a thread that asks for
 * memory may hold already: dl_iterate_phdr's is recursive. It is walked for a caller outside every object met so far only while the
 * library is not loaded, and rarely then: once in 64 calls. */
static int from_library(const void *caller)
{
    uintptr_t start = atomic_load_explicit(&library_start, memory_order_acquire);
    if (start == 0) {
        static _Atomic unsigned calls;
        Dl_info info;
        if ((atomic_fetch_add(&calls, 1) & 63) != 0 && (dladdr(caller, &info) == 0 || strstr(info.dli_fname, "libhttpasm.so") == NULL))
            return 0;
        if (dl_iterate_phdr(library_segments, NULL) == 0)
            return 0;
        start = atomic_load(&library_start);
    }
    return (uintptr_t)caller >= start && (uintptr_t)caller < atomic_load(&library_end);
}

/* block_slot: where a search for a block begins (the multiplier is 2^64 over the golden ratio). */
static size_t block_slot(uintptr_t address)
{
    return (size_t)((uint64_t)address * 0x9E3779B97F4A7C15u >> 44) & (BLOCKS - 1);
}

/* made: follows p, asked for by caller with n octets; nothing for a NULL or another's. */
static void made(void *p, size_t n, const void *caller)
{
    if (p == NULL || !from_library(caller))
        return;
    size_t at = block_slot((uintptr_t)p);
    for (size_t tried = 0; tried < BLOCKS; tried++, at = (at + 1) & (BLOCKS - 1)) {
        uintptr_t held = atomic_load(&blocks[at].address);
        if (held <= BLOCK_GONE && atomic_compare_exchange_strong(&blocks[at].address, &held, (uintptr_t)p)) {
            blocks[at].site = (uintptr_t)caller;
            blocks[at].octets = n;
            return;
        }
    }
    atomic_store(&blocks_full, 1);
}

/* gone: p is about to be freed, or moved by realloc: no longer followed. Returns its slot's index, or BLOCKS: a block nobody follows. Before
 * the free, not after: the address may be another thread's new block the moment it is free. */
static size_t gone(void *p)
{
    if (p == NULL || atomic_load_explicit(&library_start, memory_order_relaxed) == 0)
        return BLOCKS;
    size_t at = block_slot((uintptr_t)p);
    for (size_t tried = 0; tried < BLOCKS; tried++, at = (at + 1) & (BLOCKS - 1)) {
        uintptr_t held = atomic_load(&blocks[at].address);
        if (held == 0)
            break;
        if (held == (uintptr_t)p) {
            atomic_store(&blocks[at].address, BLOCK_GONE);
            return at;
        }
    }
    return BLOCKS;
}

/* The allocator's entry points, each the C library's contract. */
void *malloc(size_t n)
{
    if (next_malloc == NULL) {
        if (looking_up)
            return early_block(n);
        look_up();
    }
    void *p = next_malloc(n);
    made(p, n, __builtin_return_address(0));
    return p;
}

void *calloc(size_t count, size_t n)
{
    if (next_malloc == NULL) {
        if (looking_up)
            return n != 0 && count > SIZE_MAX / n ? NULL : early_block(count * n);
        look_up();
    }
    void *p = next_calloc(count, n);
    made(p, count * n, __builtin_return_address(0));
    return p;
}

void *realloc(void *p, size_t n)
{
    if (next_malloc == NULL)
        look_up();
    if (is_early(p)) {                          /* (its length unknown: no more than what is left of early) */
        void *q = next_malloc(n);
        size_t most = (size_t)(early + sizeof early - (uint8_t *)p);
        if (q != NULL)
            memcpy(q, p, n < most ? n : most);
        return q;
    }
    size_t at = gone(p);
    size_t octets = at < BLOCKS ? blocks[at].octets : 0;
    uintptr_t site = at < BLOCKS ? blocks[at].site : 0;
    void *q = next_realloc(p, n);
    if (q != NULL)
        made(q, n, __builtin_return_address(0));
    else if (site != 0 && n != 0)
        made(p, octets, (const void *)site);    /* (it stayed as it was) */
    return q;
}

int posix_memalign(void **out, size_t alignment, size_t n)
{
    if (next_malloc == NULL)
        look_up();
    if (alignment < sizeof(void *) || (alignment & (alignment - 1)) != 0)
        return EINVAL;
    void *p = next_memalign(alignment, n);
    if (p == NULL)
        return ENOMEM;
    made(p, n, __builtin_return_address(0));
    *out = p;
    return 0;
}

void *aligned_alloc(size_t alignment, size_t n)
{
    if (next_malloc == NULL)
        look_up();
    void *p = next_memalign(alignment, n);
    made(p, n, __builtin_return_address(0));
    return p;
}

void *memalign(size_t alignment, size_t n)
{
    if (next_malloc == NULL)
        look_up();
    void *p = next_memalign(alignment, n);
    made(p, n, __builtin_return_address(0));
    return p;
}

void free(void *p)
{
    if (is_early(p))
        return;
    gone(p);
    if (next_free != NULL)
        next_free(p);
}

/* SITES: the places the report has room for; blocks from any other are summed under the last line. */
#define SITES 512

/* report: the program ended (exit's destructors): what is left, by place, into HTTPASM_LEAKS.PID - nothing from a process that never
 * loaded the library. Other threads may still run, and ask and free: what they hold at this moment is counted. */
__attribute__((destructor)) static void report(void)
{
    static struct place { uintptr_t site; size_t count, octets; } places[SITES + 1];
    const char *name = getenv("HTTPASM_LEAKS");
    char path[4096];
    size_t used = 0;
    if (name == NULL || atomic_load(&library_start) == 0
        || (size_t)snprintf(path, sizeof path, "%s.%ld", name, (long)getpid()) >= sizeof path)
        return;
    for (size_t i = 0; i < BLOCKS; i++) {
        if (atomic_load(&blocks[i].address) <= BLOCK_GONE)
            continue;
        size_t k = 0;
        while (k < used && places[k].site != blocks[i].site)
            k++;
        if (k == used && used < SITES)
            places[used++].site = blocks[i].site;
        places[k].count++;
        places[k].octets += blocks[i].octets;
    }
    FILE *out = fopen(path, "w");
    if (out == NULL)
        return;
    fprintf(out, "library %s\n", library_path);
    for (size_t left = used; left > 0; left--) {        /* the most octets first (a selection, for some dozen lines at most) */
        size_t most = 0;
        for (size_t k = 1; k < used; k++)
            if (places[k].octets > places[most].octets)
                most = k;
        fprintf(out, "%zu %zu libhttpasm.so+%#lx\n", places[most].count, places[most].octets,
                (unsigned long)(places[most].site - atomic_load(&library_start)));
        places[most].octets = 0;
        places[most].count = 0;
        places[most] = places[used - 1];
        used--;
    }
    if (places[SITES].count != 0)
        fprintf(out, "%zu %zu from more places than the report has room for\n", places[SITES].count, places[SITES].octets);
    if (atomic_load(&blocks_full))
        fprintf(out, "the table was full: more blocks than %u at once\n", BLOCKS);
    fclose(out);
}
