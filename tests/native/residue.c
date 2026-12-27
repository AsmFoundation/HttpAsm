/*
 * residue.c - what a call leaves of a secret where nobody looks after it: on the stack below its caller, and in the registers a callee
 * may leave anything in. (M5's client, C5) HTTP's Basic and Digest: the user name, the password, H(A1) and everything made of them; and the
 * writers of a request's head, of the Authorization field in it.
 *
 * Looking for the secret itself is not enough: a hash's message schedule, its state between two blocks or a digest's words in the other
 * byte order give it away as well as its octets do, and no list of such forms is ever whole. So each call runs twice, with two
 * secrets of one length and one kind in the same places of memory, on the same stretch of stack painted the same, its registers all the
 * same before it: then whatever differs afterwards was made of the secret. Nothing may differ, but for what the call gives out to
 * everybody: the response of a request, and the user name's hash where Digest sends that (known_word).
 *
 * The calls: httpasm_md5 of the password (its stack alone: what a hash leaves in registers is its caller's to clear, as with the library's
 * other hashes); httpasm_basic_write, and what it refuses; and for challenges of each hash, plain and -sess, with and without a qop, with userhash:
 * httpasm_digest_init, httpasm_digest_write, httpasm_digest_verify of a wrong proof (what the right one would have been is no less a
 * secret), httpasm_digest_next. And httpasm_h1_write_request, httpasm_hpack_encode, with and without Huffman's code, and httpasm_qpack_encode, whose dynamic
 * tables may take what they like: their stack, and the encoder's own memory, which lives as long as its connection and may know nothing of a field that is
 * never indexed, not a hash of it either (RFC 7541 7.1.3, RFC 9204 7.1.3). At each CPU tier the machine has.
 *
 * Interrupted: a signal has the kernel write every register on the stack of the thread it comes to, 128 octets below what that has in
 * use, and there they stay. So each call of Basic and Digest runs again with a signal behind every instruction (the trap flag,
 * SIGTRAP on the same stack), once for each secret, and the registers it finds are compared. Where they differ, a signal leaves something of the
 * secret: that stretch of the stack must be zeros when the call is over; and nothing may differ any more once the wiping is deep in the
 * stack, for what is wiped is not wiped again. Both runs must take as many instructions. (Found on 2026-12-27: of 100 signals that came
 * while a session was made and used once 7 left half of H(A1), for the registers were cleared behind the stack.)
 *
 * Four controls come first, each of which must be seen: a function that leaves the password in its frame, one that leaves half of it
 * in xmm7, an encoder whose table takes a field that is no credential's, and a function that leaves nothing, but has the password in
 * xmm7 until it has been deep in the stack. And each call must keep rbx, rbp, r12 to r15, the stack pointer and a clear direction
 * flag, as registers.c has it.
 *
 * Usage: residue
 * Exit status: 0 when nothing was left; 1 when something was (printed: where, and the two values); 2 on a setup error.
 * Build: tests/native/build.sh.
 */
#define _GNU_SOURCE     /* (the names of a signal's registers) */
#include <cpuid.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ucontext.h>

#include "httpasm.h"

enum {
    DEPTH = 64 * 1024,      /* the stretch of stack a call gets */
    PAINT = 0xA5,
    STATE = 4096,           /* room for XSAVE's area: 2,696 octets with AVX-512 */
    STATE_HEADER = 512,     /* where its header begins: which parts are in use says nothing about what is in them */
    STATE_BEGINS = 576,     /* and where the parts behind it do */
    REGISTERS = 18,
    A_LENGTH = 1 << 20,     /* an answer that is expected to be the octets of a text, whatever they are */
    DEEP = 4096,            /* deeper in the stack than the calls that are interrupted work, and less deep than they wipe */
    MOST_STEPS = 1 << 18,   /* the instructions of such a call at most */
    COPIED = 3300,          /* how far below a signal's frame .NET's handler, by which its garbage collector stops a thread, copies the registers once more: into a
                               CONTEXT of 3,232 octets in its own frame */
    TRAP = 0x100,           /* the flag that has the CPU trap behind each instruction */
};

/* What spent works with, reached rip-relative: a register that held an address could not be looked at. */
__attribute__((visibility("hidden"))) uint64_t spent_registers[REGISTERS];      /* rax rcx rdx rsi rdi r8-r11, rbx rbp r12-r15, rsp, the flags */
__attribute__((visibility("hidden"), aligned(64))) uint8_t spent_before[STATE];  /* the vector registers every call begins with */
__attribute__((visibility("hidden"), aligned(64))) uint8_t spent_after[STATE];   /* and what it left in them */
__attribute__((visibility("hidden"))) uint64_t spent_stack, spent_function, spent_trap;                /* (spent_trap: whether the call is interrupted) */
extern __attribute__((visibility("hidden"))) const char spent_back[];                                   /* where the call comes back to */

/* What rbx, rbp and r12 to r15 hold when a call begins. */
static const uint64_t kept[6] = { 0x1b1b1b1b1b1b1b1b, 0x2b2b2b2b2b2b2b2b, 0x3c3c3c3c3c3c3c3c, 0x4d4d4d4d4d4d4d4d, 0x5e5e5e5e5e5e5e5e, 0x6f6f6f6f6f6f6f6f };

/* spent(function, arguments, top): calls a function of up to ten integer arguments on the stack below top (16-aligned), and stores every
 * register as the call left it before anything else touches one. (0xE7: x87, SSE, AVX and AVX-512's three; what the CPU lacks of them
 * is ignored.) */
__asm__(
    "    .intel_syntax noprefix\n"
    "    .text\n"
    "    .p2align 4\n"
    "    .globl spent\n"
    "    .hidden spent\n"
    "    .type spent, @function\n"
    "spent:\n"
    "    push    rbx\n"
    "    push    rbp\n"
    "    push    r12\n"
    "    push    r13\n"
    "    push    r14\n"
    "    push    r15\n"
    "    mov     [rip + spent_stack], rsp\n"
    "    mov     [rip + spent_function], rdi\n"
    "    mov     r10, rsi\n"
    "    mov     rsp, rdx\n"
    "    push    qword ptr [r10 + 72]\n"
    "    push    qword ptr [r10 + 64]\n"
    "    push    qword ptr [r10 + 56]\n"
    "    push    qword ptr [r10 + 48]\n"
    "    mov     eax, 0xE7\n"
    "    xor     edx, edx\n"
    "    xrstor64 [rip + spent_before]\n"
    "    mov     rdi, [r10]\n"
    "    mov     rsi, [r10 + 8]\n"
    "    mov     rdx, [r10 + 16]\n"
    "    mov     rcx, [r10 + 24]\n"
    "    mov     r8, [r10 + 32]\n"
    "    mov     r9, [r10 + 40]\n"
    "    movabs  rbx, 0x1b1b1b1b1b1b1b1b\n"
    "    movabs  rbp, 0x2b2b2b2b2b2b2b2b\n"
    "    movabs  r12, 0x3c3c3c3c3c3c3c3c\n"
    "    movabs  r13, 0x4d4d4d4d4d4d4d4d\n"
    "    movabs  r14, 0x5e5e5e5e5e5e5e5e\n"
    "    movabs  r15, 0x6f6f6f6f6f6f6f6f\n"
    "    xor     r11d, r11d\n"
    "    xor     r10d, r10d\n"
    "    mov     rax, [rip + spent_trap]\n"
    "    test    eax, eax\n"
    "    jz      1f\n"
    "    pushfq\n"                                      /* (where the call's return address comes) */
    "    or      qword ptr [rsp], 0x100\n"
    "    popfq\n"
    "1:  mov     rax, [rip + spent_function]\n"
    "    call    rax\n"
    "    .globl spent_back\n"
    "    .hidden spent_back\n"
    "spent_back:\n"
    "    mov     [rip + spent_registers], rax\n"
    "    mov     [rip + spent_registers + 8], rcx\n"
    "    mov     [rip + spent_registers + 16], rdx\n"
    "    mov     [rip + spent_registers + 24], rsi\n"
    "    mov     [rip + spent_registers + 32], rdi\n"
    "    mov     [rip + spent_registers + 40], r8\n"
    "    mov     [rip + spent_registers + 48], r9\n"
    "    mov     [rip + spent_registers + 56], r10\n"
    "    mov     [rip + spent_registers + 64], r11\n"
    "    mov     [rip + spent_registers + 72], rbx\n"
    "    mov     [rip + spent_registers + 80], rbp\n"
    "    mov     [rip + spent_registers + 88], r12\n"
    "    mov     [rip + spent_registers + 96], r13\n"
    "    mov     [rip + spent_registers + 104], r14\n"
    "    mov     [rip + spent_registers + 112], r15\n"
    "    mov     [rip + spent_registers + 120], rsp\n"
    "    mov     rsp, [rip + spent_stack]\n"                /* (pushfq writes: not on the stack that is looked at) */
    "    pushfq\n"
    "    pop     rax\n"
    "    mov     [rip + spent_registers + 128], rax\n"
    "    cld\n"
    "    mov     eax, 0xE7\n"
    "    xor     edx, edx\n"
    "    xsave64 [rip + spent_after]\n"
    "    pop     r15\n"
    "    pop     r14\n"
    "    pop     r13\n"
    "    pop     r12\n"
    "    pop     rbp\n"
    "    pop     rbx\n"
    "    ret\n"
    "    .size spent, . - spent\n"
    /* leaves_in_xmm7(password): the second control */
    "    .p2align 4\n"
    "    .globl leaves_in_xmm7\n"
    "    .hidden leaves_in_xmm7\n"
    "    .type leaves_in_xmm7, @function\n"
    "leaves_in_xmm7:\n"
    "    movq    xmm7, qword ptr [rdi]\n"
    "    xor     eax, eax\n"
    "    ret\n"
    "    .size leaves_in_xmm7, . - leaves_in_xmm7\n"
    /* leaves_to_a_signal(password): the fourth: deep in the stack at its end, as those are that wipe there, and the register cleared behind that */
    "    .p2align 4\n"
    "    .globl leaves_to_a_signal\n"
    "    .hidden leaves_to_a_signal\n"
    "    .type leaves_to_a_signal, @function\n"
    "leaves_to_a_signal:\n"
    "    movq    xmm7, qword ptr [rdi]\n"
    "    sub     rsp, 8192\n"
    "    nop\n"
    "    add     rsp, 8192\n"
    "    pxor    xmm7, xmm7\n"
    "    xor     eax, eax\n"
    "    ret\n"
    "    .size leaves_to_a_signal, . - leaves_to_a_signal\n"
    "    .att_syntax\n");
void spent(const void *function, const uint64_t *arguments, uint8_t *top);
int leaves_in_xmm7(const uint8_t *password);
int leaves_to_a_signal(const uint8_t *password);

/* leaves_in_frame: the first control: what a function that forgets its frame does. */
static int leaves_in_frame(const uint8_t *secret)
{
    volatile uint8_t copy[16];
    for (size_t i = 0; i < sizeof copy; i++)
        copy[i] = secret[i];
    return copy[0] == 0;
}

/* The secrets: two of each, of one length, so that a call goes the same way for both, and otherwise as different as they can be: the last
 * octets of one password are 63 in Base64, the other's are not. A second pair is so short that it is looked at an octet at a time. */
static const char *const all_users[2][2] = { { "Mufasa the lion", "Zazuzu our bird" }, { "Leo", "sim" } };
static const char *const all_passwords[2][2] = { { "Circle of Life, and more to be hash\xFF\xF0", "Square my Beef: not fewer 0f octets, " }, { "\xFF\xF0?", "abc" } };
static const char *const *users = all_users[0], *const *passwords = all_passwords[0];
/* The octet of a name or a password that is refused stands at another place in each of the two: where it stands is no less theirs. */
static size_t refused_at(const char *secret, int which) { return which == 0 ? 0 : strlen(secret) - 1; }
static uint8_t user[32], password[64];

/* The Authorization field's value for the writers of a head: two of the same characters in another order, so that Huffman's code makes as many octets of both. */
static const char *const all_values[2][2] = { { "Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ", "Basic F2clNHIuVGcvpjbpRGZhxWQQZt" }, { "k3Y", "Y3k" } };
static const char *const *values = all_values[0];
static char value[64];
/* The names it goes by: the last is no credential's, so an encoder's table takes it. */
static const char bearing[] = "authorization", ordinary[] = "x-token";

/* Everything a call reads or writes, at the same addresses for both secrets. */
static uint8_t memory[2048] __attribute__((aligned(16))), after[2048] __attribute__((aligned(16))), text[1024];
static uint8_t encoder[32 * 1024] __attribute__((aligned(64)));
static httpasm_field fields[2];
static httpasm_request message;
static httpasm_challenge challenge;
static httpasm_digest_request request;
static uint8_t body[32], digest[16];
static const uint8_t draw[12] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
static const char wrong[] = "rspauth=\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"", wrong_md5[] = "rspauth=\"0123456789abcdef0123456789abcdef\"";
static const char next_nonce[] = "nextnonce=\"another nonce\"";

/* The challenges: each hash with a nonce so short that a last block still holds H(A1)'s digits, and with a long one. */
static const char *const challenges[] = {
    "Digest realm=\"r\", nonce=\"n\", qop=auth",
    "Digest realm=\"r\", nonce=\"n\"",
    "Digest realm=\"http-auth@example.org\", nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\", qop=\"auth-int\", algorithm=MD5-sess, userhash=true",
    "Digest realm=\"r\", nonce=\"n\", algorithm=SHA-256",
    "Digest realm=\"r\", nonce=\"n\", algorithm=SHA-256-sess, qop=auth, userhash=true",
    "Digest realm=\"http-auth@example.org\", nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\", qop=\"auth-int\", algorithm=SHA-256",
    "Digest realm=\"r\", nonce=\"n\", algorithm=SHA-512-256",
    "Digest realm=\"r\", nonce=\"n\", algorithm=SHA-512-256-sess, qop=auth, userhash=true",
    "Digest realm=\"http-auth@example.org\", nonce=\"7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v\", qop=\"auth-int\", algorithm=SHA-512-256",
};

enum kind { IN_FRAME, IN_XMM7, TO_A_SIGNAL, IN_TABLE, HASH, HEAD_H1, HEAD_HPACK, HEAD_HPACK_CODED, HEAD_QPACK, BASIC, BASIC_USER, BASIC_PASSWORD, INIT, INIT_USER, WRITE, VERIFY, NEXT };

/* What a call left, for each of the two secrets; and what it gave out, which may be left: hashes in hexadecimal digits. */
static struct left {
    uint8_t stack[DEPTH], state[STATE], encoder[sizeof encoder];
    uint64_t registers[REGISTERS];
    char known[2][65];
} left[2];
static uint8_t stack[DEPTH] __attribute__((aligned(4096)));
static int failures;

/* The parts of the vector registers that a signal's frame has, as the CPU lays them out: the first two in one (the others' numbers are leaf 13's). What lies between two
 * of them nobody writes, and it holds what the stack had there before. So does a part that is not in use, on some processors: it counts as zeros. (Intel's with AMX
 * leave the memory of the tiles' configuration as it was, though the kernel has them save it. A response's digest had been there, and was first taken for a register's.) */
static struct { uint32_t number, at, end; } parts[64] = { { 0, 0, STATE_HEADER - 96 } };
static int part_count = 1;

/* An interrupted call: a sum of all registers behind each instruction, of the first secret's; where the other's differ from them, the lowest address that a
 * signal's frame has there, and the highest; and whether they still did once the call had been deep in the stack. */
static struct {
    uint64_t sums[MOST_STEPS];
    long steps;
    int which, deep, late;
    uint8_t *low, *high;
} walk;

/* on_step: SIGTRAP, behind each instruction. `context` has every register, and lies on the stack that is looked at. */
static void on_step(int number, siginfo_t *information, void *context)
{
    greg_t *general = ((ucontext_t *)context)->uc_mcontext.gregs;
    const uint8_t *vectors = (const uint8_t *)((ucontext_t *)context)->uc_mcontext.fpregs;
    uint8_t *top = (uint8_t *)general[REG_RSP], *frame = context;
    uint64_t sum = 0, word, there, used;
    (void)number, (void)information;
    if (general[REG_RIP] == (greg_t)spent_back) {
        general[REG_EFL] &= ~(greg_t)TRAP;              /* the call is over */
        return;
    }
    for (int i = 0; i <= REG_RIP; i++)                  /* (r8-r15, rdi, rsi, rbp, rbx, rdx, rax, rcx, rsp, rip) */
        sum = (sum ^ (uint64_t)general[i]) * 0x9E3779B97F4A7C15u;
    memcpy(&there, vectors + 472, sizeof there);        /* (which parts the kernel says it has: struct _fpx_sw_bytes' xfeatures) */
    memcpy(&used, vectors + STATE_HEADER, sizeof used); /* (which of them are in use: XSTATE_BV) */
    for (int p = 0; p < part_count; p++) {
        for (uint32_t i = parts[p].at; i < parts[p].end && (there >> parts[p].number & 1) != 0; i += 8) {
            word = 0;
            if ((used >> parts[p].number & 1) != 0)
                memcpy(&word, vectors + i, sizeof word);
            sum = (sum ^ word) * 0x9E3779B97F4A7C15u;
        }
    }
    walk.deep |= top < stack + sizeof stack - DEEP;
    if (walk.steps < MOST_STEPS && walk.which == 0) {
        walk.sums[walk.steps] = sum;
    } else if (walk.steps < MOST_STEPS && walk.sums[walk.steps] != sum) {
        walk.late |= walk.deep;
        if (frame < walk.low)
            walk.low = frame;                           /* (the vector registers lie above the others) */
        if (top - 128 > walk.high)
            walk.high = top - 128;
    }
    walk.steps++;
}

/* session: a session of the secrets in `memory`, made outside the call that is looked at. */
static void session(void)
{
    if (httpasm_digest_init((httpasm_digest *)memory, sizeof memory, &challenge, user, strlen(users[0]), password, strlen(passwords[0]), draw, sizeof draw) != 0) {
        fprintf(stderr, "residue: a challenge was refused\n");
        exit(2);
    }
}

/* between: the octets of `text` behind `name` up to the next DQUOTE, into known[at]. */
static void between(struct left *l, int at, const char *name)
{
    const char *found = strstr((const char *)text, name);
    if (found != NULL)
        snprintf(l->known[at], sizeof l->known[at], "%.*s", (int)strcspn(found + strlen(name), "\""), found + strlen(name));
}

/* encoding: an encoder made in `encoder` outside the call that is looked at, with a dynamic table of 4,096 octets that takes what it may: QPACK's, or
 * HPACK's with flags. */
static void encoding(int qpack, uint32_t flags)
{
    int made;
    if (qpack)
        made = httpasm_qpack_encoder_init(encoder, sizeof encoder, 4096, 16, HTTPASM_QPACK_HUFFMAN | HTTPASM_QPACK_DYNAMIC | HTTPASM_QPACK_INDEX_ALL) == 0
               && httpasm_qpack_encoder_settings((httpasm_qpack_encoder *)encoder, 4096, 16) == 0;
    else
        made = httpasm_hpack_init(encoder, sizeof encoder, 4096, flags | HTTPASM_HPACK_INDEX_ALL) == 0;
    if (!made) {
        fprintf(stderr, "residue: an encoder was refused\n");
        exit(2);
    }
}

/* run: one kind of call with the secrets of one kind, and what it left kept. Returns its answer. */
static int64_t run(enum kind kind, int which)
{
    struct left *l = &left[which];
    uint64_t a[10] = { 0 };
    const void *function = NULL;
    memset(l->known, 0, sizeof l->known);
    memcpy(user, users[which], strlen(users[which]));
    memcpy(password, passwords[which], strlen(passwords[which]));
    if (kind == BASIC_USER || kind == INIT_USER)
        user[refused_at(users[which], which)] = ':';
    if (kind == BASIC_PASSWORD)
        password[refused_at(passwords[which], which)] = 1;
    const uint64_t u = strlen(users[which]), p = strlen(passwords[which]);
    memset(text, 0, sizeof text);
    memset(after, 0, sizeof after);
    memset(encoder, 0, sizeof encoder);
    memcpy(value, values[which], strlen(values[which]));
    fields[0] = (httpasm_field){ (const uint8_t *)(kind == IN_TABLE ? ordinary : bearing), (const uint8_t *)value,
                                 (uint32_t)strlen(kind == IN_TABLE ? ordinary : bearing), (uint32_t)strlen(values[which]), 0, 0, 0 };
    fields[1] = (httpasm_field){ (const uint8_t *)"accept", (const uint8_t *)"*/*", 6, 3, 0, 0, 0 };
    memset(&message, 0, sizeof message);
    message.method = (const uint8_t *)"GET";
    message.method_length = 3;
    message.target = (const uint8_t *)"/";
    message.target_length = 1;
    message.authority = (const uint8_t *)"a";
    message.authority_length = 1;
    message.fields = fields;
    message.field_count = 2;
    memset(&request, 0, sizeof request);
    request.method = (const uint8_t *)"GET";
    request.method_length = 3;
    request.target = (const uint8_t *)"/dir/index.html";
    request.target_length = 15;
    request.content = body;
    switch (kind) {
    case IN_FRAME:
        function = (const void *)leaves_in_frame;
        a[0] = (uint64_t)password;
        break;
    case IN_XMM7:
        function = (const void *)leaves_in_xmm7;
        a[0] = (uint64_t)password;
        break;
    case TO_A_SIGNAL:
        function = (const void *)leaves_to_a_signal;
        a[0] = (uint64_t)password;
        break;
    case HASH:
        function = (const void *)httpasm_md5;
        a[0] = (uint64_t)password, a[1] = p, a[2] = (uint64_t)digest;
        break;
    case HEAD_H1:
        function = (const void *)httpasm_h1_write_request;
        a[0] = (uint64_t)text, a[1] = sizeof text, a[2] = (uint64_t)&message;
        break;
    case IN_TABLE:
    case HEAD_HPACK:
    case HEAD_HPACK_CODED:
        encoding(0, kind == HEAD_HPACK ? 0 : HTTPASM_HPACK_HUFFMAN);
        function = (const void *)httpasm_hpack_encode;
        a[0] = (uint64_t)encoder, a[1] = (uint64_t)fields, a[2] = 2, a[3] = (uint64_t)text, a[4] = sizeof text;
        break;
    case HEAD_QPACK:
        encoding(1, 0);
        function = (const void *)httpasm_qpack_encode;
        a[0] = (uint64_t)encoder, a[1] = 0, a[2] = (uint64_t)fields, a[3] = 2, a[4] = (uint64_t)text, a[5] = sizeof text;
        break;
    case BASIC:
    case BASIC_USER:
    case BASIC_PASSWORD:
        function = (const void *)httpasm_basic_write;
        a[0] = (uint64_t)text, a[1] = sizeof text, a[2] = (uint64_t)user, a[3] = u, a[4] = (uint64_t)password, a[5] = p;
        break;
    case INIT:
    case INIT_USER:
        memset(memory, 0, sizeof memory);
        function = (const void *)httpasm_digest_init;
        a[0] = (uint64_t)memory, a[1] = sizeof memory, a[2] = (uint64_t)&challenge, a[3] = (uint64_t)user, a[4] = u, a[5] = (uint64_t)password, a[6] = p;
        a[7] = (uint64_t)draw, a[8] = sizeof draw;
        break;
    case WRITE:
        session();
        function = (const void *)httpasm_digest_write;
        a[0] = (uint64_t)memory, a[1] = (uint64_t)&request, a[2] = (uint64_t)text, a[3] = sizeof text;
        break;
    case VERIFY:
        session();
        if (httpasm_digest_write((httpasm_digest *)memory, &request, text, sizeof text) <= 0)
            exit(2);
        function = (const void *)httpasm_digest_verify;
        a[0] = (uint64_t)memory, a[1] = (uint64_t)&request;
        a[2] = (uint64_t)(httpasm_digest_strength(&challenge) == 1 ? wrong_md5 : wrong);
        a[3] = strlen((const char *)a[2]);
        break;
    case NEXT:
        session();
        function = (const void *)httpasm_digest_next;
        a[0] = (uint64_t)memory, a[1] = (uint64_t)next_nonce, a[2] = sizeof next_nonce - 1, a[3] = (uint64_t)after, a[4] = sizeof after;
        break;
    }
    memset(stack, PAINT, sizeof stack);
    memset(spent_after, 0, sizeof spent_after);
    spent(function, a, stack + sizeof stack);
    memcpy(l->stack, stack, sizeof stack);
    memcpy(l->state, spent_after, sizeof spent_after);
    memcpy(l->registers, spent_registers, sizeof spent_registers);
    memcpy(l->encoder, encoder, sizeof encoder);
    /* what goes over the network: the response, and a hashed user name */
    if (kind == INIT && httpasm_digest_write((httpasm_digest *)memory, &request, text, sizeof text) <= 0)
        exit(2);
    if (kind == WRITE)
        between(l, 0, "response=\"");
    if (kind == HASH)
        for (int i = 0; i < 16; i++)
            snprintf(l->known[0] + 2 * i, 3, "%02x", digest[i]);
    if (kind >= INIT && strstr((const char *)text, "userhash=true") != NULL)
        between(l, 1, "username=\"");
    httpasm_digest_wipe((httpasm_digest *)memory);
    return (int64_t)l->registers[0];
}

/* known_word: whether four octets are a part of what a call gave out: four of a hash's digits, or a word of the hash in either byte
 * order. */
static int known_word(const struct left *l, uint32_t word)
{
    for (int i = 0; i < 2; i++) {
        size_t n = strlen(l->known[i]);
        for (size_t k = 0; k + 4 <= n; k++)
            if (memcmp(l->known[i] + k, &word, 4) == 0)
                return 1;
        for (size_t k = 0; k + 8 <= n; k += 8) {
            unsigned value = 0;
            if (sscanf(l->known[i] + k, "%8x", &value) == 1 && (value == word || __builtin_bswap32(value) == word))
                return 1;
        }
    }
    return 0;
}

/* differences: the places of two stretches of memory, by four octets, whose octets differ and are not known ones: how many, the first
 * in *first. */
static size_t differences(const uint8_t *one, const uint8_t *other, size_t from, size_t to, size_t *first)
{
    size_t count = 0;
    for (size_t i = from; i < to; i += 4) {
        uint32_t a, b;
        memcpy(&a, one + i, 4);
        memcpy(&b, other + i, 4);
        if (a != b && !(known_word(&left[0], a) && known_word(&left[1], b)) && count++ == 0)
            *first = i;
    }
    return count;
}

/* look: one kind of call with both secrets: what they left, compared. Returns whether anything of the secret was left; prints it when
 * nothing may be. */
static int look(const char *what, const char *tier, enum kind kind, int64_t expected)
{
    int64_t one = run(kind, 0), other = run(kind, 1);      /* (each whole: a declarator's initializer is sequenced) */
    size_t at = 0, n;
    int seen = 0, quiet = kind <= IN_TABLE;
    const int passing = kind >= HASH && kind <= HEAD_QPACK;        /* what these leave in registers is their caller's to clear */
    if (kind != HASH && (one != other || (expected == A_LENGTH ? one <= 0 : one != expected))) {
        printf("residue: %s at %s: answered %lld and %lld\n", what, tier, (long long)one, (long long)other);
        failures++;
        return 0;
    }
    if ((n = differences(left[0].stack, left[1].stack, 0, DEPTH, &at)) != 0) {
        seen = 1;
        if (!quiet)
            printf("residue: %s at %s: %zu words of the stack differ, the first %zu octets below the caller's: %02x%02x%02x%02x and %02x%02x%02x%02x\n", what, tier, n,
                   DEPTH - at, left[0].stack[at], left[0].stack[at + 1], left[0].stack[at + 2], left[0].stack[at + 3], left[1].stack[at], left[1].stack[at + 1],
                   left[1].stack[at + 2], left[1].stack[at + 3]);
    }
    if ((n = differences(left[0].encoder, left[1].encoder, 0, sizeof left[0].encoder, &at)) != 0) {
        seen = 1;
        if (!quiet)
            printf("residue: %s at %s: %zu words of the encoder differ, the first %zu octets into it: %02x%02x%02x%02x and %02x%02x%02x%02x\n", what, tier, n, at,
                   left[0].encoder[at], left[0].encoder[at + 1], left[0].encoder[at + 2], left[0].encoder[at + 3], left[1].encoder[at], left[1].encoder[at + 1],
                   left[1].encoder[at + 2], left[1].encoder[at + 3]);
    }
    n = differences(left[0].state, left[1].state, 0, STATE_HEADER, &at);
    n += differences(left[0].state, left[1].state, STATE_BEGINS, STATE, &at);
    if (!passing && n != 0) {
        seen = 1;
        if (!quiet)
            printf("residue: %s at %s: %zu words of the vector registers differ, the first at %zu of XSAVE's area\n", what, tier, n, at);
    }
    n = differences((const uint8_t *)left[0].registers, (const uint8_t *)left[1].registers, 0, sizeof left[0].registers, &at);
    if (!passing && n != 0) {
        seen = 1;
        if (!quiet)
            printf("residue: %s at %s: general register %zu differs: %016llx and %016llx\n", what, tier, at / 8, (unsigned long long)left[0].registers[at / 8],
                   (unsigned long long)left[1].registers[at / 8]);
    }
    for (int which = 0; which < 2; which++) {
        const uint64_t *r = left[which].registers;
        if (memcmp(r + 9, kept, sizeof kept) != 0 || r[15] != (uint64_t)(stack + DEPTH - 32) || (r[16] & 0x400) != 0) {
            printf("residue: %s at %s: a register that a callee keeps came back changed\n", what, tier);
            failures++;
            break;
        }
    }
    if (seen && !quiet)
        failures++;
    return seen;
}

/* look_interrupted: one kind of call with both secrets, a signal behind every instruction: what those would leave that find something of the secret in a
 * register has to be wiped when the call is over. Returns whether something would be left; prints it when nothing may be. */
static int look_interrupted(const char *what, const char *tier, enum kind kind)
{
    const int quiet = kind <= IN_TABLE;
    long first = 0;
    walk.low = stack + sizeof stack;
    walk.high = stack;
    walk.late = 0;
    spent_trap = 1;
    for (walk.which = 0; walk.which < 2; walk.which++) {
        walk.steps = walk.deep = 0;
        run(kind, walk.which);
        if (walk.which == 0)
            first = walk.steps;
    }
    spent_trap = 0;
    if (first != walk.steps || first >= MOST_STEPS || walk.low >= walk.high) {
        printf("residue: %s at %s, interrupted: %ld instructions with one secret, %ld with the other, or nothing of either in a register\n", what, tier, first, walk.steps);
        failures++;
        return 0;
    }
    run(kind, 1);                                       /* without a signal: what the call wipes is zeros now, and what nobody wrote is PAINT */
    const uint8_t *bare = walk.low - COPIED;
    while (bare < walk.high && *bare == 0)
        bare++;
    if (quiet)
        return bare < walk.high && walk.late;
    if (bare < walk.high || walk.late) {
        printf("residue: %s at %s, interrupted: a signal leaves something of the secret%s: its registers lie up to %td octets below the caller's, and not everything is wiped at %td\n", what, tier,
               walk.late ? " that comes while the stack is wiped" : "", stack + sizeof stack - walk.low + COPIED, stack + sizeof stack - bare);
        failures++;
        return 1;
    }
    return 0;
}

/* look_twice: a call of Basic's or Digest's, as it is and, with the first pair of secrets, interrupted: some ten thousand signals each, and what wipes is the
 * same for a short secret. Returns how many calls that are. */
static int look_twice(const char *what, const char *tier, enum kind kind, int64_t expected)
{
    look(what, tier, kind, expected);
    if (users != all_users[0])
        return 1;
    look_interrupted(what, tier, kind);
    return 2;
}

/* every_call: each call at one tier with the pair of secrets that `users` and `passwords` name. Returns how many. */
static int every_call(const char *tier)
{
    static const struct { const char *name; enum kind kind; int64_t expected; } kinds[] = {
        { "digest_init", INIT, 0 }, { "digest_init, a user name refused", INIT_USER, 0xFFFFFFFF & -(int64_t)HTTPASM_ERROR_AUTH_USER }, { "digest_write", WRITE, A_LENGTH },
        { "digest_verify", VERIFY, 0xFFFFFFFF & -(int64_t)HTTPASM_ERROR_AUTH_PROOF }, { "digest_next", NEXT, 1 },
    };
    int calls = 5;
    look("md5", tier, HASH, 0);
    look("h1_write_request", tier, HEAD_H1, A_LENGTH);
    look("hpack_encode", tier, HEAD_HPACK, A_LENGTH);
    look("hpack_encode, Huffman's code", tier, HEAD_HPACK_CODED, A_LENGTH);
    look("qpack_encode", tier, HEAD_QPACK, A_LENGTH);
    calls += look_twice("basic_write", tier, BASIC, A_LENGTH);
    calls += look_twice("basic_write, a user name refused", tier, BASIC_USER, -HTTPASM_ERROR_AUTH_USER);
    calls += look_twice("basic_write, a password refused", tier, BASIC_PASSWORD, -HTTPASM_ERROR_AUTH_PASSWORD);
    for (size_t i = 0; i < sizeof challenges / sizeof challenges[0]; i++) {
        size_t offset = 0;
        char what[256];
        if (httpasm_challenge_next((const uint8_t *)challenges[i], strlen(challenges[i]), &offset, &challenge) != 1) {
            fprintf(stderr, "residue: no challenge: %s\n", challenges[i]);
            exit(2);
        }
        for (size_t k = 0; k < sizeof kinds / sizeof kinds[0]; k++) {
            snprintf(what, sizeof what, "%s (%s)", kinds[k].name, challenges[i]);
            calls += look_twice(what, tier, kinds[k].kind, kinds[k].expected);
        }
    }
    return calls;
}

int main(void)
{
    static const struct { const char *name; uint64_t cap; } tiers[] = {
        { "v1", HTTPASM_CPU_CAP_V1 }, { "v2", HTTPASM_CPU_CAP_V2 }, { "v3", HTTPASM_CPU_CAP_V3 }, { "v4", HTTPASM_CPU_ALL },
    };
    memset(body, 0x5C, sizeof body);
    __asm__ volatile("xsave64 %0" : "=m"(spent_before) : "a"(0xE7), "d"(0) : "memory");
    for (unsigned i = 2, size, at, kind, unused; i < 63; i++) {
        if (__get_cpuid_count(13, i, &size, &at, &kind, &unused) != 0 && size != 0 && (kind & 1) == 0) {
            parts[part_count].number = i;               /* (one that a program has: the kernel's own have no place in the area) */
            parts[part_count].at = at;
            parts[part_count++].end = at + size;
        }
    }
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_sigaction = on_step;
    action.sa_flags = SA_SIGINFO;                       /* (no SA_ONSTACK: it is to come where the call works) */
    sigaction(SIGTRAP, &action, NULL);
    int controls = look("the first control", "any tier", IN_FRAME, 0);
    controls += look("the second control", "any tier", IN_XMM7, 0);
    controls += look("the third control", "any tier", IN_TABLE, A_LENGTH);
    controls += look_interrupted("the fourth control", "any tier", TO_A_SIGNAL);
    if (controls != 4 || failures != 0 || look("the fourth control, not interrupted", "any tier", TO_A_SIGNAL, 0) != 0) {
        fprintf(stderr, "residue: %d of the 4 controls were seen, or one that leaves nothing: this check sees nothing\n", controls);
        return 1;
    }
    int calls = 0;
    for (int pair = 0; pair < 2; pair++) {
        users = all_users[pair];
        passwords = all_passwords[pair];
        values = all_values[pair];
        if (strlen(users[0]) != strlen(users[1]) || strlen(passwords[0]) != strlen(passwords[1]) || strlen(values[0]) != strlen(values[1])) {
            fprintf(stderr, "residue: two secrets of different lengths\n");
            return 2;
        }
        for (size_t t = 0; t < sizeof tiers / sizeof tiers[0]; t++) {
            httpasm_cpu_limit(tiers[t].cap);
            calls += every_call(tiers[t].name);
        }
    }
    httpasm_cpu_limit(HTTPASM_CPU_ALL);
    if (failures != 0) {
        printf("residue: FAILED: %d of %d calls\n", failures, calls);
        return 1;
    }
    printf("residue: the four controls seen; %d calls with two secrets each left nothing that differs, on the stack, in a register or in an encoder, nor to a signal\n", calls);
    return 0;
}
