/*
 * unwind.c - whether a debugger can walk the stack out of every instruction of libhttpasm.so. The library has a table for that (.eh_frame), which src/HttpAsm/debug.cs read from its machine code.
 *
 * debug.cs believes some things of that code: that nobody writes over a place where a register is kept, and that what all ways to an instruction agree on holds there. This one believes nothing. It is loaded into another
 * program, any of tests/native's (LD_PRELOAD), steps through each instruction of the library that the program runs, and keeps a list of its own of who called whom: at every call, where the return address was put, and what
 * the registers held. Before each instruction it walks the stack by the table, from there to whoever called the library, and every frame has to be as the list has it: the place of its return address, and the registers that
 * the caller is to find as it left them. The first time that an instruction comes, the compiler's own unwinder (libgcc's, which C++'s exceptions go by, and many profilers) is asked for the same.
 *
 *   How it steps      the processor's trap flag: SIGTRAP after every instruction. Each name that the library exports is here too, and the program's calls come to these, for a preloaded object is searched first: each sets the
 *                     flag and goes on to the library's own. So does the thread that the library starts (pthread_create is here as well). What the library calls in turn, and a program's callback, runs at its own speed: its
 *                     return address is exchanged for unwind_back's, which sets the flag again.
 *   What it leaves    a function that showed nothing new the last EIGHT times it was called, by itself or by what it called, runs at its own speed from then on, but at every call whose number is a power of two. Without that a
 *                     signature would take minutes: its multiplication is the same sixty instructions, ten thousand times. A name's calls that are let by cost no trap at all: its stub counts them down.
 *
 * Nothing of the library's is changed for it, and nothing of the program's: what the program checks it goes on checking.
 *
 * Usage: LD_PRELOAD=.../unwind.so tests/native/bin/tiers        (or another one; not one that steps by itself: claims, cookies, takers)
 *   UNWIND_SECONDS=N    ends the program after N seconds with the report (and 0, unless a stack was wrong): for one that would take an hour
 *   UNWIND_SEEN=FILE    adds the instructions that were looked at to this file: an octet for each of the code's, 1 where one begins that was
 * Exit status: the program's; 97 when a stack was not as it should be (each one printed: where, and what); 98 on a setup error.
 * Build: tests/native/build.sh, which writes unwind_names.h, a NAME(...) for each name that the library exports.
 */
#define _GNU_SOURCE             /* REG_RIP, RTLD_NEXT, dl_iterate_phdr */
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <ucontext.h>
#include <unistd.h>
#include <unwind.h>

enum {
    TRAP_FLAG = 0x100,
    DEPTH = 128,                /* calls within each other, at most */
    KEPT = 6,                   /* rbx, rbp, r12 to r15 */
    RSP = 7,                    /* DWARF's number of it */
    EIGHT = 8,
    REPORTS = 20,               /* stacks that are printed before it goes quiet */
    STARTS = 4096,              /* threads whose beginning is under way at once, at most */
    STACK_OF_AN_EXPRESSION = 8,
    SETUP = 98, ASTRAY = 97,    /* exit statuses */
};

/* DWARF's numbers of the registers that a function gives back, and where the kernel puts each of the sixteen for a signal's handler. */
static const uint8_t kept_numbers[KEPT] = { 3, 6, 12, 13, 14, 15 };
static const uint8_t places[16] = { REG_RAX, REG_RDX, REG_RCX, REG_RBX, REG_RSI, REG_RDI, REG_RBP, REG_RSP, REG_R8, REG_R9, REG_R10, REG_R11, REG_R12, REG_R13, REG_R14, REG_R15 };

/* ---- The library's table, read anew: nothing here comes from the program that wrote it. */

enum { SAME, IN_MEMORY, BY_EXPRESSION, LOST };  /* where a register of the caller's is: in the register itself; in memory, so far from the CFA; in memory, where an expression says; nowhere */

/* What the table says of a stretch of code. The CFA is the address just above the return address. */
struct row {
    const uint8_t *expression;                  /* what computes the CFA, or NULL: then it is the register `base` and `offset` */
    uint64_t length;                            /* of the expression */
    int64_t offset;
    int64_t place[KEPT];                        /* for IN_MEMORY the distance; for BY_EXPRESSION its length, and */
    const uint8_t *where[KEPT];                 /* the expression */
    uint8_t base;
    uint8_t how[KEPT];
};

static struct {
    uint64_t base;                              /* where it was loaded */
    uint64_t text, size;                        /* its code */
    const uint8_t *header;                      /* .eh_frame_hdr */
    char path[4096];
    struct row *rows;
    uint32_t rows_used, rows_room;
    uint32_t *row_at;                           /* for each octet of the code, its row's number and 1; 0: no function's */
    uint8_t *declared;                          /* 1 where a function begins that the sources declare as one: such a one returns to where it was called from */
    _Atomic uint8_t *seen;                      /* 1 where an instruction begins that was looked at */
    _Atomic uint32_t *calls;                    /* for a function's beginning: how often it was called, */
    _Atomic uint32_t *news;                     /* and which of these calls was the last one that came to an instruction nobody had come to */
    int32_t **pass;                             /* and where the stub of its name counts the calls that are let by; NULL: no name of the library's */
} library;

static atomic_ullong steps, walks, different;   /* instructions stepped through; stacks that the compiler's unwinder walked as well; different instructions */
static atomic_int astray;                       /* stacks that were not as they should be */

static _Noreturn void __attribute__((format(printf, 1, 2))) unready(const char *format, ...)
{
    va_list list;
    va_start(list, format);
    fprintf(stderr, "unwind: ");
    vfprintf(stderr, format, list);
    va_end(list);
    fprintf(stderr, "\n");
    _exit(SETUP);
}

static void *room(uint64_t size)
{
    void *at = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (at == MAP_FAILED)
        unready("no memory: errno %d", errno);
    return at;
}

static uint64_t unsigned_at(const uint8_t **at)
{
    uint64_t value = 0;
    for (int shift = 0;; shift += 7) {
        uint8_t octet = *(*at)++;
        value |= (uint64_t)(octet & 127) << shift;
        if (octet < 128)
            return value;
    }
}

static int64_t signed_at(const uint8_t **at)
{
    int64_t value = 0;
    for (int shift = 0;;) {
        uint8_t octet = *(*at)++;
        value |= (int64_t)((uint64_t)(octet & 127) << shift);
        shift += 7;
        if (octet < 128)
            return shift < 64 && (octet & 64) ? value | (int64_t)(~UINT64_C(0) << shift) : value;
    }
}

static uint64_t little_at(const uint8_t *at, int octets)
{
    uint64_t value = 0;
    for (int i = 0; i < octets; i++)
        value |= (uint64_t)at[i] << 8 * i;
    return value;
}

/* cover: this row holds for these octets of the code. */
static void cover(const struct row *row, uint64_t begin, uint64_t end)
{
    if (begin >= end)
        return;
    if (begin < library.text || end > library.text + library.size)
        unready("the table has a function outside the code: 0x%lx to 0x%lx", (unsigned long)(begin - library.base), (unsigned long)(end - library.base));
    if (library.rows_used == library.rows_room)
        unready("the table has more than %u rows", library.rows_room);
    library.rows[library.rows_used++] = *row;
    for (uint64_t at = begin; at < end; at++) {
        if (library.row_at[at - library.text] != 0)
            unready("the table has two entries for 0x%lx", (unsigned long)(at - library.base));
        library.row_at[at - library.text] = library.rows_used;
    }
}

/* run: an entry's instructions (DWARF 6.4.2), from `at` to `end`; the row they end with is `row`'s. `first` is what the common part left, for DW_CFA_restore. */
static uint64_t run(const uint8_t *at, const uint8_t *end, struct row *row, const struct row *first, uint64_t address, int64_t unit)
{
    while (at < end) {
        uint8_t code = *at++;
        uint64_t moved = 0;
        int number = -1, operand = code & 63, how = SAME;
        int64_t place = 0;
        const uint8_t *where = NULL;
        switch (code & 0xC0 ? code & 0xC0 : code) {
        case 0x40: moved = (uint64_t)operand; break;
        case 0x02: moved = little_at(at, 1); at += 1; break;
        case 0x03: moved = little_at(at, 2); at += 2; break;
        case 0x04: moved = little_at(at, 4); at += 4; break;
        case 0x80: number = operand; how = IN_MEMORY; place = (int64_t)unsigned_at(&at) * unit; break;
        case 0x07: number = (int)unsigned_at(&at); how = LOST; break;
        case 0x08: number = (int)unsigned_at(&at); how = SAME; break;
        case 0x00: break;
        case 0x0C: row->base = (uint8_t)unsigned_at(&at); row->offset = (int64_t)unsigned_at(&at); row->expression = NULL; break;
        case 0x0E:
            if (row->expression != NULL)
                unready("the table changes an offset where there is an expression: 0x%lx", (unsigned long)(address - library.base));
            row->offset = (int64_t)unsigned_at(&at);
            break;
        case 0x0F: row->length = unsigned_at(&at); row->expression = at; at += row->length; break;
        case 0x10: number = (int)unsigned_at(&at); how = BY_EXPRESSION; place = (int64_t)unsigned_at(&at); where = at; at += place; break;
        default: unready("the table has an instruction that this does not know: 0x%02x at 0x%lx", code, (unsigned long)(address - library.base));
        }
        if (moved != 0) {
            cover(row, address, address + moved);
            address += moved;
        }
        if (number == 16 && first == NULL) {
            if (how != IN_MEMORY || place != -8)    /* the return address, said once for all */
                unready("the table has the return address somewhere else than on top");
        } else if (number >= 0) {
            int which = 0;
            while (which < KEPT && kept_numbers[which] != number)
                which++;
            if (which == KEPT)
                unready("the table speaks of register %d, which no function gives back: 0x%lx", number, (unsigned long)(address - library.base));
            row->how[which] = (uint8_t)how;
            row->place[which] = place;
            row->where[which] = where;
        }
    }
    return address;
}

/* read_table: .eh_frame_hdr's list of the functions, in their order, and each one's entry. */
static void read_table(void)
{
    const uint8_t *header = library.header;
    if (header[0] != 1 || header[1] != 0x1B || header[2] != 0x03 || header[3] != 0x3B)
        unready("the table's index is not in the usual form: %02x %02x %02x %02x", header[0], header[1], header[2], header[3]);
    uint32_t count = (uint32_t)little_at(header + 8, 4);
    uint64_t last = 0;
    for (uint32_t i = 0; i < count; i++) {
        uint64_t address = (uint64_t)header + (uint64_t)(int64_t)(int32_t)little_at(header + 12 + 8 * i, 4);
        const uint8_t *entry = header + (int32_t)little_at(header + 16 + 8 * i, 4);
        if (address <= last)
            unready("the table's index is not in order at 0x%lx", (unsigned long)(address - library.base));
        last = address;
        const uint8_t *end = entry + 4 + little_at(entry, 4), *common = entry + 4 - (int32_t)little_at(entry + 4, 4);
        /* What entries have in common: version 1, "zR", code counted in octets, data in so many, the return address's column 16, addresses of 32 bits from where they stand. */
        const uint8_t *at = common + 8;
        if (little_at(common + 4, 4) != 0 || *at++ != 1 || strcmp((const char *)at, "zR") != 0)
            unready("the table has an entry of a form that this does not know");
        at += 3;
        uint64_t code_unit = unsigned_at(&at);
        int64_t unit = signed_at(&at);
        uint64_t column = unsigned_at(&at), more = unsigned_at(&at);
        if (code_unit != 1 || column != 16 || more != 1 || *at++ != 0x1B)
            unready("the table has an entry of a form that this does not know");
        struct row row = { .how = { SAME, SAME, SAME, SAME, SAME, SAME } };
        run(at, common + 4 + little_at(common, 4), &row, NULL, 0, unit);
        struct row first = row;
        uint64_t begin = (uint64_t)(entry + 8) + (uint64_t)(int64_t)(int32_t)little_at(entry + 8, 4), size = little_at(entry + 12, 4);
        if (begin != address)
            unready("the table's index names 0x%lx, and the entry says 0x%lx", (unsigned long)(address - library.base), (unsigned long)(begin - library.base));
        at = entry + 16;
        at += unsigned_at(&at);
        uint64_t reached = run(at, end, &row, &first, begin, unit);
        cover(&row, reached, begin + size);
    }
}

/* ---- What is known of a thread's stack, by having looked on. */

struct frame {
    uint64_t slot;                              /* where its return address lies, */
    uint64_t back;                              /* and what it is */
    uint64_t kept[KEPT];                        /* what the registers held at the call */
    uint32_t function;                          /* where the function begins, from the code's beginning on */
    uint32_t is_from_outside;                   /* 1: it was called by something that is not the library's */
};

static __thread struct {
    struct frame frames[DEPTH];
    struct { uint64_t slot, back; } away[DEPTH];    /* calls that run at their own speed, and come back by unwind_back: the place of each one's return address, and the address that stood there */
    int depth, aways;
    int is_back;                                /* the next instruction of the library's is where such a call came back to */
    uint64_t last, last_rsp;                    /* the instruction before this one, and rsp there; 0: it was not the library's */
} self __attribute__((tls_model("initial-exec")));

static int is_inside(uint64_t address)
{
    return address - library.text < library.size;
}

/* name_of: a place in the code in words. It reads the file again: nobody asks twice. */
static void name_of(uint64_t address, char *words, size_t size)
{
    unsigned long at = (unsigned long)(address - library.base);
    snprintf(words, size, "+0x%lx", at);
    int file = open(library.path, O_RDONLY | O_CLOEXEC);
    struct stat status;
    if (file < 0 || fstat(file, &status) != 0)
        return;
    const uint8_t *data = mmap(NULL, (size_t)status.st_size, PROT_READ, MAP_PRIVATE, file, 0);
    close(file);
    if (data == MAP_FAILED)
        return;
    const Elf64_Ehdr *elf = (const Elf64_Ehdr *)data;
    const Elf64_Shdr *sections = (const Elf64_Shdr *)(data + elf->e_shoff);
    uint64_t nearest = 0;
    for (int i = 0; i < elf->e_shnum; i++) {
        if (sections[i].sh_type != SHT_SYMTAB)
            continue;
        const Elf64_Sym *symbols = (const Elf64_Sym *)(data + sections[i].sh_offset);
        const char *strings = (const char *)data + sections[sections[i].sh_link].sh_offset;
        for (uint64_t s = 0; s < sections[i].sh_size / sizeof *symbols; s++)
            if (symbols[s].st_shndx != SHN_ABS && symbols[s].st_shndx != SHN_UNDEF && symbols[s].st_value <= at && symbols[s].st_value >= nearest && symbols[s].st_name != 0) {
                nearest = symbols[s].st_value;
                snprintf(words, size, "%s+0x%lx (+0x%lx)", strings + symbols[s].st_name, at - (unsigned long)nearest, at);
            }
    }
    munmap((void *)data, (size_t)status.st_size);
}

/* wrong: a stack that is not as it should be. */
static void __attribute__((format(printf, 3, 4))) wrong(uint64_t instruction, int frame, const char *format, ...)
{
    int count = atomic_fetch_add(&astray, 1);
    if (count >= REPORTS)
        return;
    char where[256], what[512], whose[256] = "";
    name_of(instruction, where, sizeof where);
    if (frame >= 0 && frame < self.depth)
        name_of(library.text + self.frames[frame].function, whose, sizeof whose);
    va_list list;
    va_start(list, format);
    vsnprintf(what, sizeof what, format, list);
    va_end(list);
    dprintf(2, "unwind: before %s, %d calls deep: the frame of %s: %s\n", where, self.depth, whose, what);
    if (count == REPORTS - 1)
        dprintf(2, "unwind: no more of these are printed\n");
}

/* evaluate: an expression of the table's. The address that it reads has to lie in this thread's stack, between `low` and `high`. NULL, or why there is no value. */
static const char *evaluate(const uint8_t *at, uint64_t length, const uint64_t *registers, uint32_t known, uint64_t low, uint64_t high, uint64_t *value)
{
    uint64_t stack[STACK_OF_AN_EXPRESSION];
    int top = 0;
    for (const uint8_t *end = at + length; at < end;) {
        uint8_t code = *at++;
        if (top > STACK_OF_AN_EXPRESSION - 1)
            return "its expression is too deep";
        if (code >= 0x70 && code < 0x80) {                      /* DW_OP_breg: a register and a distance */
            if (!(known >> (code - 0x70) & 1))
                return "its expression asks for a register that the functions below did not keep";
            stack[top++] = registers[code - 0x70] + (uint64_t)signed_at(&at);
        } else if (code == 0x06 && top > 0) {                   /* DW_OP_deref */
            if (stack[top - 1] < low || stack[top - 1] > high - 8 || stack[top - 1] % 8 != 0)
                return "its expression reads outside the stack";
            stack[top - 1] = *(const uint64_t *)stack[top - 1];
        } else if (code == 0x23 && top > 0) {                   /* DW_OP_plus_uconst */
            stack[top - 1] += unsigned_at(&at);
        } else if (code == 0x11) {                              /* DW_OP_consts */
            stack[top++] = (uint64_t)signed_at(&at);
        } else if (code == 0x1E && top > 1) {                   /* DW_OP_mul */
            top--;
            stack[top - 1] *= stack[top];
        } else if (code == 0x22 && top > 1) {                   /* DW_OP_plus */
            top--;
            stack[top - 1] += stack[top];
        } else
            return "its expression has something that this does not know";
    }
    if (top != 1)
        return "its expression leaves no value, or several";
    *value = stack[0];
    return NULL;
}

/* What the compiler's unwinder saw: each frame's instruction, its stack pointer, and its registers. */
struct seen_frames {
    int count;
    struct { uint64_t instruction, stack; uint64_t kept[KEPT]; } frames[DEPTH];
};

static _Unwind_Reason_Code note(struct _Unwind_Context *context, void *argument)
{
    struct seen_frames *walk = argument;
    if (walk->count == DEPTH)
        return _URC_END_OF_STACK;
    walk->frames[walk->count].instruction = _Unwind_GetIP(context);
    walk->frames[walk->count].stack = _Unwind_GetCFA(context);
    for (int i = 0; i < KEPT; i++)
        walk->frames[walk->count].kept[i] = _Unwind_GetGR(context, kept_numbers[i]);
    walk->count++;
    return _URC_NO_REASON;
}

/* check: walks the stack from this instruction to whoever called the library, by the table, and holds each frame against the list. */
static void check(const greg_t *now, uint64_t instruction, int is_new)
{
    uint64_t registers[16];
    for (int i = 0; i < 16; i++)
        registers[i] = (uint64_t)now[places[i]];
    uint32_t known = 0xFFFF;
    uint64_t at = instruction, high = self.frames[0].slot + 8, lost[DEPTH] = { 0 };
    int last = self.depth - 1;
    for (int f = self.depth - 1; f >= 0; f--) {
        const struct frame *frame = &self.frames[f];
        uint32_t number = library.row_at[at - library.text];
        if (number == 0) {
            wrong(instruction, f, "the table has nothing for it");
            return;
        }
        const struct row *row = &library.rows[number - 1];
        uint64_t cfa = 0;
        const char *reason = NULL;
        if (row->expression != NULL)
            reason = evaluate(row->expression, row->length, registers, known, registers[RSP], high, &cfa);
        else if (known >> row->base & 1)
            cfa = registers[row->base] + (uint64_t)row->offset;
        else
            reason = "it goes by a register that the functions below did not keep";
        if (reason != NULL || cfa != frame->slot + 8) {
            wrong(instruction, f, "%s: its return address would be at 0x%lx, and is at 0x%lx", reason != NULL ? reason : "the table is wrong", (unsigned long)(cfa - 8), (unsigned long)frame->slot);
            return;
        }
        /* The registers as they were here, for the expressions: none of these may go by what another one of the same row has just become. */
        uint64_t here[16];
        uint32_t known_here = known;
        memcpy(here, registers, sizeof here);
        for (int i = 0; i < KEPT; i++) {
            int register_ = kept_numbers[i];
            if (row->how[i] == LOST) {
                known &= ~(1u << register_);
                lost[f] |= 1u << i;
                continue;
            }
            if (row->how[i] == IN_MEMORY || row->how[i] == BY_EXPRESSION) {
                uint64_t place = cfa + (uint64_t)row->place[i];
                if (row->how[i] == BY_EXPRESSION && (reason = evaluate(row->where[i], (uint64_t)row->place[i], here, known_here, registers[RSP], high, &place)) != NULL) {
                    wrong(instruction, f, "register %d: %s", register_, reason);
                    return;
                }
                if (place < registers[RSP] || place >= cfa) {
                    wrong(instruction, f, "register %d would be kept at 0x%lx, and the stack is from 0x%lx to 0x%lx", register_, (unsigned long)place, (unsigned long)registers[RSP], (unsigned long)cfa);
                    return;
                }
                registers[register_] = *(const uint64_t *)place;
                known |= 1u << register_;
            }
            if ((known >> register_ & 1) && registers[register_] != frame->kept[i]) {
                wrong(instruction, f, "register %d would be 0x%lx for its caller, and was 0x%lx at the call", register_, (unsigned long)registers[register_], (unsigned long)frame->kept[i]);
                return;
            }
            if (!(known >> register_ & 1))
                lost[f] |= 1u << i;
        }
        registers[RSP] = cfa;
        /* What a call may change is nobody's above it: a row that went by one of these would be right only as long as nobody is called. */
        known &= 1u << 3 | 1u << 6 | 1u << RSP | 0xFu << 12;
        last = f;
        if (frame->is_from_outside)
            break;
        at = frame->back - 1;
    }
    if (!is_new)
        return;
    /* The same of the compiler's unwinder. Its first frames are this handler's and the signal's. */
    struct seen_frames walk = { .count = 0 };
    _Unwind_Backtrace(note, &walk);
    atomic_fetch_add_explicit(&walks, 1, memory_order_relaxed);
    int i = 0;
    while (i < walk.count && !(walk.frames[i].instruction == instruction && walk.frames[i].stack == (uint64_t)now[REG_RSP]))
        i++;
    for (int f = self.depth - 1; f >= last; f--) {
        const struct frame *frame = &self.frames[f];
        if (self.aways > 0 && self.away[self.aways - 1].slot == frame->slot)
            return;                             /* (its return address is unwind_back's while it runs: a last call that left the library) */
        i++;
        if (i >= walk.count) {
            wrong(instruction, f, "the compiler's unwinder ends before it, behind %d frames", walk.count);
            return;
        }
        if (walk.frames[i].instruction != frame->back || walk.frames[i].stack != frame->slot + 8) {
            wrong(instruction, f, "the compiler's unwinder goes on at 0x%lx with the stack at 0x%lx, and it was called from 0x%lx with 0x%lx", (unsigned long)walk.frames[i].instruction, (unsigned long)walk.frames[i].stack,
                  (unsigned long)frame->back, (unsigned long)frame->slot + 8);
            return;
        }
        for (int k = 0; k < KEPT; k++)
            if (!(lost[f] >> k & 1) && walk.frames[i].kept[k] != frame->kept[k]) {
                wrong(instruction, f, "the compiler's unwinder has 0x%lx for register %d, which was 0x%lx at the call", (unsigned long)walk.frames[i].kept[k], kept_numbers[k], (unsigned long)frame->kept[k]);
                return;
            }
    }
}

/* ---- Stepping. */

extern const uint8_t unwind_back[];

/* is_call: whether the instruction at this address calls something, and where it ends. */
static int is_call(uint64_t address, uint64_t *end)
{
    const uint8_t *at = (const uint8_t *)address;
    while (*at == 0x3E || *at == 0x2E || *at == 0x66 || (*at & 0xF0) == 0x40)       /* hints, and REX */
        at++;
    if (*at == 0xE8) {
        *end = (uint64_t)at + 5;
        return 1;
    }
    if (*at != 0xFF || (at[1] >> 3 & 7) != 2)
        return 0;
    int mode = at[1] >> 6, operand = at[1] & 7;
    uint64_t length = 2;
    if (mode != 3 && operand == 4)
        length += 1 + (mode == 0 && (at[2] & 7) == 5 ? 4 : 0);
    length += mode == 1 ? 1 : mode == 2 || (mode == 0 && operand == 5) ? 4 : 0;
    *end = (uint64_t)at + length;
    return 1;
}

static int is_return(uint64_t address)
{
    const uint8_t *at = (const uint8_t *)address;
    if (*at == 0xF3)
        at++;
    return *at == 0xC3 || *at == 0xC2;
}

/* let_go: what has just been called runs at its own speed, and comes back by unwind_back. */
static void let_go(greg_t *registers)
{
    uint64_t *slot = (uint64_t *)registers[REG_RSP];
    if (self.aways == DEPTH)
        unready("more than %d calls within each other", DEPTH);
    self.away[self.aways].slot = (uint64_t)slot;
    self.away[self.aways++].back = *slot;
    *slot = (uint64_t)unwind_back;
    registers[REG_EFL] &= ~TRAP_FLAG;
    self.last = 0;
}

/* enter: a function of the library's begins here. Whether it is to run at its own speed. */
static int enter(const greg_t *registers, uint64_t address, int is_from_outside)
{
    uint64_t slot = (uint64_t)registers[REG_RSP];
    while (self.depth > 0 && self.frames[self.depth - 1].slot <= slot)      /* (one that ended with a jump out of the library) */
        self.depth--;
    if (self.depth == DEPTH)
        unready("more than %d calls within each other", DEPTH);
    struct frame *frame = &self.frames[self.depth++];
    frame->slot = slot;
    frame->back = *(const uint64_t *)slot;
    for (int i = 0; i < KEPT; i++)
        frame->kept[i] = (uint64_t)registers[places[kept_numbers[i]]];
    frame->function = (uint32_t)(address - library.text);
    frame->is_from_outside = (uint32_t)is_from_outside;
    uint32_t call = atomic_fetch_add_explicit(&library.calls[frame->function], 1, memory_order_relaxed) + 1;
    /* (Only one that the sources declare as a function: a routine inside one may leave by its caller's end, and never come back.) */
    if (!library.declared[frame->function] || call <= atomic_load_explicit(&library.news[frame->function], memory_order_relaxed) + EIGHT || (call & (call - 1)) == 0)
        return 0;
    int32_t *pass = library.pass[frame->function];
    if (is_from_outside && pass != NULL) {
        uint32_t next = 1;
        while (next <= call)
            next <<= 1;
        __atomic_store_n(pass, (int32_t)(next - call - 1), __ATOMIC_RELAXED);
        atomic_store_explicit(&library.calls[frame->function], next - 1, memory_order_relaxed);
    }
    return 1;
}

/* on_trap: an instruction is over, and here is the next one, which has not begun. */
static void on_trap(int signal, siginfo_t *info, void *argument)
{
    (void)signal;
    (void)info;
    int error = errno;
    ucontext_t *context = argument;
    greg_t *registers = context->uc_mcontext.gregs;
    uint64_t rip = (uint64_t)registers[REG_RIP], rsp = (uint64_t)registers[REG_RSP], end;
    while (self.depth > 0 && self.frames[self.depth - 1].slot < rsp)        /* (returned, or its return address taken from the stack: then it is a part of its caller from here on) */
        self.depth--;
    if (!is_inside(rip)) {
        /* Out of the library: by a return, or by a call or a last call, that comes back into it unless an outsider had called. */
        if (self.last != 0 && !is_return(self.last) && is_inside(*(const uint64_t *)rsp))
            let_go(registers);
        registers[REG_EFL] &= ~TRAP_FLAG;
        self.last = 0;
        errno = error;
        return;
    }
    if (self.last == 0) {
        if (self.is_back)
            self.is_back = 0;
        else if (is_inside(*(const uint64_t *)rsp) || enter(registers, rip, 1)) {
            /* Nothing to do here: whoever called it is no business of ours. And one that the library itself called by a pointer that the program gave it, to the stub of this name, while it runs at its own speed, goes back
             * to where nobody knows who called whom. */
            registers[REG_EFL] &= ~TRAP_FLAG;
            errno = error;
            return;
        }
    } else if (rsp == self.last_rsp - 8 && is_call(self.last, &end) && *(const uint64_t *)rsp == end && enter(registers, rip, 0)) {
        let_go(registers);
        errno = error;
        return;
    }
    int is_new = !atomic_exchange_explicit(&library.seen[rip - library.text], 1, memory_order_relaxed);
    if (is_new) {
        atomic_fetch_add_explicit(&different, 1, memory_order_relaxed);
        for (int f = self.depth - 1; f >= 0; f--) {
            uint32_t function = self.frames[f].function;
            atomic_store_explicit(&library.news[function], atomic_load_explicit(&library.calls[function], memory_order_relaxed), memory_order_relaxed);
            if (self.frames[f].is_from_outside)
                break;
        }
    }
    atomic_fetch_add_explicit(&steps, 1, memory_order_relaxed);
    if (self.depth > 0)
        check(registers, rip, is_new);
    self.last = rip;
    self.last_rsp = rsp;
    errno = error;
}

/* unwind_true_back: where a call goes back to that ran at its own speed. (It may not touch a vector register: nobody saved them. Nothing of the library's relies on one behind a call, but this is not the place to say so.) */
__attribute__((target("general-regs-only"), used, visibility("hidden"))) uint64_t unwind_true_back(uint64_t slot)
{
    while (self.aways > 0)
        if (self.away[--self.aways].slot == slot) {
            self.is_back = 1;
            return self.away[self.aways].back;
        }
    static const char words[] = "unwind: a call came back that nobody had let go\n";
    if (write(2, words, sizeof words - 1) < 0)
        _exit(SETUP);
    _exit(SETUP);
}

/* unwind_back: a call that ran at its own speed returns here instead of to the library, and everything stays as it left it: the registers; the flags, for some of the library's functions answer by them (the one that looks a field
 * up in HPACK's static table, say); and the 128 octets below the stack pointer, which a signal spares too. */
__asm__(
    ".pushsection .text\n"
    ".globl unwind_back\n.hidden unwind_back\n.type unwind_back, @function\n"
    "unwind_back:\n"
    "    leaq -136(%rsp), %rsp\n"               /* (below those 128, and room for where it goes back) */
    "    pushfq\n"
    "    pushq %rax\n    pushq %rcx\n    pushq %rdx\n    pushq %rsi\n    pushq %rdi\n    pushq %r8\n    pushq %r9\n    pushq %r10\n    pushq %r11\n    pushq %rbp\n"
    "    leaq 216(%rsp), %rdi\n"                /* (where its return address was) */
    "    movq %rsp, %rbp\n"
    "    andq $-16, %rsp\n"
    "    cld\n"
    "    call unwind_true_back\n"
    "    movq %rbp, %rsp\n"
    "    movq %rax, 88(%rsp)\n"
    "    popq %rbp\n    popq %r11\n    popq %r10\n    popq %r9\n    popq %r8\n    popq %rdi\n    popq %rsi\n    popq %rdx\n    popq %rcx\n    popq %rax\n"
    "    orl $0x100, (%rsp)\n"
    "    popfq\n"                               /* the trap comes behind the next instruction, */
    "    ret $128\n"                            /* which is this one */
    ".popsection\n");

/* unwind_step_into: a thread's beginning, with the trap flag: rdi its argument, rsi where. */
void *unwind_step_into(void *argument, void *(*routine)(void *)) __attribute__((visibility("hidden")));
__asm__(
    ".pushsection .text\n"
    ".globl unwind_step_into\n.hidden unwind_step_into\n.type unwind_step_into, @function\n"
    "unwind_step_into:\n"
    "    pushfq\n"
    "    orl $0x100, (%rsp)\n"
    "    popfq\n"
    "    jmp *%rsi\n"
    ".popsection\n");

/* The library's names. The program's calls come here, and go on with the trap flag unless there are calls left to let by. (Two threads may count one call at once: then one more is stepped through, or one less.) */
#define NAME(name)                                                                                                        \
    __attribute__((used, visibility("hidden"))) void *unwind_to_##name;                                                   \
    __attribute__((used, visibility("hidden"))) int32_t unwind_pass_##name;                                               \
    __asm__(".pushsection .text\n.globl " #name "\n.type " #name ", @function\n" #name ":\n"                              \
            "    subl $1, unwind_pass_" #name "(%rip)\n    jns 1f\n    movl $0, unwind_pass_" #name "(%rip)\n"           \
            "    pushfq\n    orl $0x100, (%rsp)\n    popfq\n1:\n    jmp *unwind_to_" #name "(%rip)\n.popsection\n");
#include "unwind_names.h"
#undef NAME

static const struct { const char *name; void **to; int32_t *pass; } names[] = {
#define NAME(name) { #name, &unwind_to_##name, &unwind_pass_##name },
#include "unwind_names.h"
#undef NAME
};

/* pthread_create: the thread that the library starts is stepped through as well. */
static struct start { void *(*routine)(void *); void *argument; } starts[STARTS];

static void *begin(void *argument)
{
    struct start start = *(const struct start *)argument;
    return unwind_step_into(start.argument, start.routine);
}

typedef int creates_thread(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);

/* create: the C library's own. (A program may have one of its own before ours, as tests/native/forks does.) */
static int create(pthread_t *thread, const pthread_attr_t *attributes, void *(*routine)(void *), void *argument)
{
    creates_thread *theirs;
    *(void **)&theirs = dlsym(RTLD_NEXT, "pthread_create");
    return theirs(thread, attributes, routine, argument);
}

int pthread_create(pthread_t *thread, const pthread_attr_t *attributes, void *(*routine)(void *), void *argument)
{
    static atomic_uint used;
    if (!is_inside((uint64_t)routine))
        return create(thread, attributes, routine, argument);
    struct start *start = &starts[atomic_fetch_add(&used, 1) % STARTS];
    *start = (struct start){ routine, argument };
    return create(thread, attributes, begin, start);
}

/* ---- The beginning and the end. */

static int find_library(struct dl_phdr_info *info, size_t size, void *argument)
{
    (void)size;
    (void)argument;
    const char *name = strrchr(info->dlpi_name, '/');
    if (name == NULL || strcmp(name, "/libhttpasm.so") != 0)
        return 0;
    library.base = info->dlpi_addr;
    snprintf(library.path, sizeof library.path, "%s", info->dlpi_name);
    for (int i = 0; i < info->dlpi_phnum; i++)
        if (info->dlpi_phdr[i].p_type == PT_GNU_EH_FRAME)
            library.header = (const uint8_t *)(info->dlpi_addr + info->dlpi_phdr[i].p_vaddr);
    return 1;
}

static void over(void);

/* enough: ends the program after UNWIND_SECONDS, with the report: what it was made to run by then is what it was made for. */
static void *enough(void *argument)
{
    (void)argument;
    sleep((unsigned)atoi(getenv("UNWIND_SECONDS")));
    over();
    _exit(0);
}

__attribute__((constructor)) static void ready(void)
{
    if (!dl_iterate_phdr(find_library, NULL))
        return;                                 /* (a shell, say, that starts the program) */
    if (library.header == NULL)
        unready("%s has no table", library.path);
    int file = open(library.path, O_RDONLY | O_CLOEXEC);
    struct stat status;
    if (file < 0 || fstat(file, &status) != 0)
        unready("%s: errno %d", library.path, errno);
    const uint8_t *data = mmap(NULL, (size_t)status.st_size, PROT_READ, MAP_PRIVATE, file, 0);
    close(file);
    if (data == MAP_FAILED)
        unready("%s: errno %d", library.path, errno);
    const Elf64_Ehdr *elf = (const Elf64_Ehdr *)data;
    const Elf64_Shdr *sections = (const Elf64_Shdr *)(data + elf->e_shoff), *symbols = NULL;
    const char *section_names = (const char *)data + sections[elf->e_shstrndx].sh_offset;
    for (int i = 0; i < elf->e_shnum; i++) {
        if (strcmp(section_names + sections[i].sh_name, ".text") == 0) {
            library.text = library.base + sections[i].sh_addr;
            library.size = sections[i].sh_size;
        } else if (sections[i].sh_type == SHT_SYMTAB)
            symbols = &sections[i];
    }
    if (library.size == 0 || symbols == NULL)
        unready("%s has no symbols: this takes a Release build's", library.path);
    library.row_at = room(library.size * sizeof *library.row_at);
    library.declared = room(library.size);
    library.seen = room(library.size);
    library.calls = room(library.size * sizeof *library.calls);
    library.news = room(library.size * sizeof *library.news);
    library.pass = room(library.size * sizeof *library.pass);
    library.rows_room = 1 << 20;
    library.rows = room(library.rows_room * sizeof *library.rows);
    const Elf64_Sym *symbol = (const Elf64_Sym *)(data + symbols->sh_offset);
    for (uint64_t i = 0; i < symbols->sh_size / sizeof *symbol; i++)
        if (ELF64_ST_TYPE(symbol[i].st_info) == STT_FUNC && library.base + symbol[i].st_value - library.text < library.size)
            library.declared[library.base + symbol[i].st_value - library.text] = 1;
    munmap((void *)data, (size_t)status.st_size);
    read_table();
    for (size_t i = 0; i < sizeof names / sizeof *names; i++) {
        if ((*names[i].to = dlsym(RTLD_NEXT, names[i].name)) == NULL)
            unready("the library has no %s any more: build this again", names[i].name);
        if (is_inside((uint64_t)*names[i].to))
            library.pass[(uint64_t)*names[i].to - library.text] = names[i].pass;
    }
    struct sigaction action = { .sa_sigaction = on_trap, .sa_flags = SA_SIGINFO | SA_RESTART };
    if (sigaction(SIGTRAP, &action, NULL) != 0)
        unready("sigaction: errno %d", errno);
    pthread_t thread;
    if (getenv("UNWIND_SECONDS") != NULL && create(&thread, NULL, enough, NULL) != 0)
        unready("no thread");
}

__attribute__((destructor)) static void over(void)
{
    if (library.size == 0)
        return;
    fprintf(stderr, "unwind: %llu instructions of the library's stepped through, %llu different ones; the compiler's unwinder asked %llu times; %s\n", (unsigned long long)steps, (unsigned long long)different,
            (unsigned long long)walks, astray == 0 ? "every stack as it should be" : "STACKS WERE NOT AS THEY SHOULD BE");
    const char *path = getenv("UNWIND_SEEN");
    int file = path == NULL || *path == 0 ? -1 : open(path, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (file >= 0 && flock(file, LOCK_EX) == 0 && ftruncate(file, (off_t)library.size) == 0) {
        uint8_t *all = mmap(NULL, library.size, PROT_READ | PROT_WRITE, MAP_SHARED, file, 0);
        if (all != MAP_FAILED)
            for (uint64_t i = 0; i < library.size; i++)
                if (library.seen[i])
                    all[i] = 1;
        close(file);
    }
    if (astray != 0) {
        fflush(NULL);
        _exit(ASTRAY);
    }
}
