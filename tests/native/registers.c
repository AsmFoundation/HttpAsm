/*
 * registers.c - the registers the System V x86-64 ABI says a callee keeps (rbx, rbp, r12-r15 and the stack pointer,
 * the direction flag clear on return), kept by M3 step 7d's entry points: those whose frames hold what they build -
 * httpasm_fetch's request-target (an empty path's "/" and a query of up to 255 octets, flush against its frame's top)
 * and httpasm_ocsp_fetch's GET line (the request's base64 in the same 256 octets) - and the others step 7d added.
 * An octet written past a frame's top lands on a register the entry point saved there, and the caller gets it back
 * changed: no test that calls from C# or from C notices that (their compilers keep what they need wherever they
 * like), so the step 7d mutation run's f23b - the frame's bound one octet too far, a 256-octet query built into 256
 * octets of room plus the saved r15's lowest octet - passed every class.
 *
 * kept_call (below, in assembly) calls a function with up to twelve integer arguments after loading sentinels into
 * rbx, rbp and r12-r15 (DF clear, as the ABI has every call made), and answers which came back otherwise: a bit each
 * for rbx, rbp, r12, r13, r14, r15, rsp, and DF set on return. Each call below is judged on both: its answer, and
 * every bit 0.
 *
 * The fetches' calls need no network: each fetch's target is built before its address is judged, and 127.0.0.1
 * without HTTPASM_FETCH_ALLOW_LOOPBACK is refused (-HTTPASM_ERROR_FETCH_REFUSED) before any connect. The online
 * verification's (7d's second part: httpasm_online_*, httpasm_chain_verify_online - nine arguments, three on the
 * stack) fetch for real, from online_pki.h's responder on a thread of this process: every response asked, every CRL
 * fetched and added to the cache's store, a missing issuer fetched and copied - the deep calls behind the entry
 * point all run under kept_call's sentinels. (7d3) httpasm_online_verify, the engines' search, from the cache; (7d3b)
 * httpasm_online_staple - twelve arguments, six on the stack - copying the leaf's response under the cache's lock.
 * (8a) Certificate Transparency's entry points over transparency.h's fixtures (ct_calls) - and, as only a native
 * program can arrange, one SCT judged twice at the same depth: with the issuer's key, then without it, which must not
 * take the hash the first call left in the frame the second reuses. (8b) Certificate Transparency in the engines
 * (tls_ct.h): a validating client with logs receiving a server's flight, each record's httpasm_tls13_receive under
 * kept_call - the chain validated, then the leaf entry's two SCTs judged (an RSA log's and a P-256 log's verification
 * under ha_tls_peer_validate's frame) - and httpasm_tls13_peer_ct after, with a result and without. (M3 step 9c) The
 * same world in TLS 1.2 (tls_ct.h's tls12): the client's whole side and the server's, each receive under kept_call.
 * (M5's client, C5) The content codings' decoder: a body of each coding in pieces, until every answer it has was met.
 *
 * Usage: registers
 * Exit status: 0 when every call kept every register; 1 with the failing calls listed.
 * Build: tests/native/build.sh.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "httpasm.h"
#include "online_pki.h"
#include "transparency.h"
#include "tls_ct.h"

/* The trampoline's state: where it writes the changed registers' bits, and the stack pointer to compare. Globals,
 * not statics: the assembly names them (hidden: the executable's own, reached rip-relative). */
__attribute__((visibility("hidden"))) uint64_t *kept_changed;
__attribute__((visibility("hidden"))) uint64_t kept_rsp;

/* kept_call(fn, args, changed): calls fn(args[0], ..., args[11]) - six in registers, six on the stack (7d3b's
 * httpasm_online_staple takes twelve; a function of fewer ignores the rest) - with sentinels in rbx, rbp, r12-r15
 * and rsp 16-aligned at the call, then writes to *changed a bit for each register
 * that came back otherwise (1 rbx, 2 rbp, 4 r12, 8 r13, 16 r14, 32 r15, 64 rsp, 128 DF set), puts the stack pointer
 * and DF right again (so a failing callee still returns here), and returns fn's rax. Not reentrant (the globals). */
__asm__(
    "    .intel_syntax noprefix\n"
    "    .text\n"
    "    .p2align 4\n"
    "    .globl kept_call\n"
    "    .type kept_call, @function\n"
    "kept_call:\n"
    "    push    rbx\n"
    "    push    rbp\n"
    "    push    r12\n"
    "    push    r13\n"
    "    push    r14\n"
    "    push    r15\n"
    "    sub     rsp, 8\n"                      /* six pushes, 8 and the return address: 16-aligned */
    "    mov     [rip + kept_changed], rdx\n"
    "    mov     [rip + kept_rsp], rsp\n"
    "    mov     rax, rdi\n"
    "    mov     r10, rsi\n"
    "    push    qword ptr [r10 + 88]\n"        /* the stack arguments, the twelfth to the seventh: six */
    "    push    qword ptr [r10 + 80]\n"        /* slots keep rsp 16-aligned at the call */
    "    push    qword ptr [r10 + 72]\n"
    "    push    qword ptr [r10 + 64]\n"
    "    push    qword ptr [r10 + 56]\n"
    "    push    qword ptr [r10 + 48]\n"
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
    "    call    rax\n"
    "    add     rsp, 48\n"
    "    xor     r11d, r11d\n"
    "    movabs  r10, 0x1b1b1b1b1b1b1b1b\n"
    "    cmp     rbx, r10\n"
    "    je      1f\n"
    "    or      r11d, 1\n"
    "1:  movabs  r10, 0x2b2b2b2b2b2b2b2b\n"
    "    cmp     rbp, r10\n"
    "    je      1f\n"
    "    or      r11d, 2\n"
    "1:  movabs  r10, 0x3c3c3c3c3c3c3c3c\n"
    "    cmp     r12, r10\n"
    "    je      1f\n"
    "    or      r11d, 4\n"
    "1:  movabs  r10, 0x4d4d4d4d4d4d4d4d\n"
    "    cmp     r13, r10\n"
    "    je      1f\n"
    "    or      r11d, 8\n"
    "1:  movabs  r10, 0x5e5e5e5e5e5e5e5e\n"
    "    cmp     r14, r10\n"
    "    je      1f\n"
    "    or      r11d, 16\n"
    "1:  movabs  r10, 0x6f6f6f6f6f6f6f6f\n"
    "    cmp     r15, r10\n"
    "    je      1f\n"
    "    or      r11d, 32\n"
    "1:  cmp     rsp, [rip + kept_rsp]\n"
    "    je      1f\n"
    "    or      r11d, 64\n"
    "    mov     rsp, [rip + kept_rsp]\n"       /* back where the pops below expect it */
    "1:  pushfq\n"
    "    pop     r10\n"
    "    test    r10d, 0x400\n"
    "    jz      1f\n"
    "    or      r11d, 128\n"
    "    cld\n"
    "1:  mov     r10, [rip + kept_changed]\n"
    "    mov     [r10], r11\n"
    "    add     rsp, 8\n"
    "    pop     r15\n"
    "    pop     r14\n"
    "    pop     r13\n"
    "    pop     r12\n"
    "    pop     rbp\n"
    "    pop     rbx\n"
    "    ret\n"
    "    .size kept_call, . - kept_call\n"
    "    .att_syntax prefix\n");

int64_t kept_call(const void *fn, const uint64_t *args, uint64_t *changed);

/* KEPT_ARGS: the arguments kept_call passes - every array handed to it has this many (the unused ones zero:
 * C zero-fills an initializer's missing elements) */
#define KEPT_ARGS 12

static int failures;

/* check: one call through kept_call, its answer and its registers judged; prints a failure.
 *   what      the call's name.
 *   fn        the entry point.
 *   args      its KEPT_ARGS arguments (the unused ones anything: arrays of fewer are zero-filled).
 *   expected  its answer. */
static void check(const char *what, const void *fn, const uint64_t args[KEPT_ARGS], int64_t expected)
{
    uint64_t changed = 0;
    int64_t got = kept_call(fn, args, &changed);
    if (got != expected || changed != 0) {
        printf("registers: FAILED: %s answered %lld (%lld expected), changed:%s%s%s%s%s%s%s%s\n", what, (long long)got,
               (long long)expected, changed & 1 ? " rbx" : "", changed & 2 ? " rbp" : "", changed & 4 ? " r12" : "",
               changed & 8 ? " r13" : "", changed & 16 ? " r14" : "", changed & 32 ? " r15" : "",
               changed & 64 ? " rsp" : "", changed & 128 ? " DF" : "");
        failures++;
    }
}

/* uri_with_target: "http://127.0.0.1:1" then a query target of exactly n octets ("?" then n - 1 "q"): an empty
 * path, so the fetch builds "/" and the query (n + 1 octets) - in its frame up to n = 255, on the heap past it.
 *   out  room for 19 + n octets.
 *   n    the target's octets (1 at least).
 * Returns the URI's length. */
static size_t uri_with_target(char *out, size_t n)
{
    size_t at = (size_t)sprintf(out, "http://127.0.0.1:1?");
    memset(out + at, 'q', n - 1);
    return at + n - 1;
}

/* kept: one call through kept_call whose answer is not a constant (a pointer, a void call's leftover) - its
 * registers judged alone. Returns the answer (*failed raised when a register came back otherwise). */
static int64_t kept(const char *what, const void *fn, const uint64_t args[KEPT_ARGS], int *failed)
{
    uint64_t changed = 0;
    int64_t got = kept_call(fn, args, &changed);
    if (changed != 0) {
        printf("registers: FAILED: %s changed bits 0x%llx\n", what, (unsigned long long)changed);
        (*failed)++;
    }
    return got;
}

/* online_calls: the online verification's entry points under kept_call, against online_pki.h's responder: the
 * object's create; a verification of [leaf, CA] judged hard for both (each responder asked - the CA's request built
 * for the anchor, the leaf's for the CA -, each response kept); the same from the cache; [leaf] alone with no
 * revocation (the CA fetched from caIssuers, copied, the path through it); with NO_OCSP, both CRLs fetched and added
 * to the cache's store (the second in place); the stats, the work room and the destroy. Returns the failures. */
static int online_calls(void)
{
    static on_pki pki;
    static on_server server;
    static uint8_t store_room[16384], work[1 << 20];
    int failed = 0;
    if (on_serve_start(&server, &pki) != 0) {
        printf("registers: FAILED: the online responder could not start\n");
        return 1;
    }
    httpasm_trust_store store;
    if (httpasm_trust_store_init(&store, store_room, sizeof store_room) != 0 || httpasm_trust_store_add(&store, pki.root, pki.root_length) < 0) {
        printf("registers: FAILED: the online fixtures' root was not taken\n");
        return 1;
    }
    size_t room = httpasm_online_work(2);
    if (room > sizeof work) {
        printf("registers: FAILED: httpasm_online_work(2) is %zu octets, past the test's room\n", room);
        return 1;
    }
    const uint8_t *chain[2] = { pki.leaf, pki.ca };
    size_t lengths[2] = { pki.leaf_length, pki.ca_length };
    httpasm_revocation hard;
    memset(&hard, 0, sizeof hard);
    httpasm_path_options options;
    memset(&options, 0, sizeof options);
    options.time = ON_TIME;
    options.revocation = &hard;
    httpasm_path_options plain = options;
    plain.revocation = NULL;
    httpasm_chain_result result;
    for (uint32_t flags = 0; flags <= HTTPASM_ONLINE_NO_OCSP; flags += HTTPASM_ONLINE_NO_OCSP) {
        httpasm_online_options settings;
        memset(&settings, 0, sizeof settings);
        settings.fetch.flags = HTTPASM_FETCH_ALLOW_LOOPBACK;
        settings.fetch.timeout_ms = 2000;
        settings.fetch.total_ms = 5000;
        settings.flags = flags;
        int error = 0;
        uint64_t create_args[KEPT_ARGS] = { (uint64_t)&settings, (uint64_t)&error };
        httpasm_online *online = (httpasm_online *)kept("httpasm_online_create", (const void *)httpasm_online_create, create_args, &failed);
        if (online == NULL) {
            printf("registers: FAILED: httpasm_online_create answered NULL (%d)\n", error);
            return failed + 1;
        }
        uint64_t verify_args[KEPT_ARGS] = { (uint64_t)&result, (uint64_t)online, (uint64_t)&store, (uint64_t)chain, (uint64_t)lengths, 2,
                                    (uint64_t)&options, (uint64_t)work, room };
        check(flags ? "httpasm_chain_verify_online, NO_OCSP (both CRLs fetched)" : "httpasm_chain_verify_online (both responders asked)",
              (const void *)httpasm_chain_verify_online, verify_args, 0);
        check("httpasm_chain_verify_online, from the cache", (const void *)httpasm_chain_verify_online, verify_args, 0);
        /* (7d3) the engines' search: the same verification through httpasm_online_verify, the object first - a
         * trampoline that swaps the first two arguments and jumps, so a 0 also says the swap reached the verification
         * (unswapped, it would take the result for the object) */
        uint64_t hook_args[KEPT_ARGS] = { (uint64_t)online, (uint64_t)&result, (uint64_t)&store, (uint64_t)chain, (uint64_t)lengths, 2,
                                  (uint64_t)&options, (uint64_t)work, room };
        check("httpasm_online_verify (httpasm_chain_verify_fn's shape), from the cache", (const void *)httpasm_online_verify, hook_args, 0);
        /* (7d3b) a server's staple - twelve arguments, six on the stack: the leaf's response from the cache (the
         * verifications above fetched it), its octets the answer and the copy, its expiry written; with NO_OCSP the
         * CA's CRL decides the leaf and there is nothing to staple (-1). Nothing is fetched either way. */
        static uint8_t staple[4096];
        int64_t expires = 0;
        memset(staple, 0, sizeof staple);
        uint64_t staple_args[KEPT_ARGS] = { (uint64_t)online, (uint64_t)&result, (uint64_t)&store, (uint64_t)chain, (uint64_t)lengths,
                                            2, (uint64_t)ON_TIME, (uint64_t)staple, sizeof staple, (uint64_t)&expires,
                                            (uint64_t)work, room };
        check(flags ? "httpasm_online_staple, NO_OCSP (nothing to staple)" : "httpasm_online_staple, from the cache",
              (const void *)httpasm_online_staple, staple_args, flags ? -1 : (int64_t)pki.leaf_ocsp_length);
        if (!flags && (memcmp(staple, pki.leaf_ocsp, pki.leaf_ocsp_length) != 0 || expires <= ON_TIME)) {
            printf("registers: FAILED: httpasm_online_staple copied other octets or no expiry (%lld)\n", (long long)expires);
            failed++;
        }
        uint64_t issuer_args[KEPT_ARGS] = { (uint64_t)&result, (uint64_t)online, (uint64_t)&store, (uint64_t)chain, (uint64_t)lengths, 1,
                                    (uint64_t)&plain, (uint64_t)work, room };
        check("httpasm_chain_verify_online, the CA fetched from caIssuers", (const void *)httpasm_chain_verify_online, issuer_args, 0);
        httpasm_online_stats stats;
        uint64_t stats_args[KEPT_ARGS] = { (uint64_t)online, (uint64_t)&stats };
        kept("httpasm_online_stats_get", (const void *)httpasm_online_stats_get, stats_args, &failed);
        if (stats.entries != 3 || stats.fetches != 3) {
            printf("registers: FAILED: the online cache holds %llu entries after %llu fetches (3 and 3 expected)\n",
                   (unsigned long long)stats.entries, (unsigned long long)stats.fetches);
            failed++;
        }
        uint64_t work_args[KEPT_ARGS] = { 2 };
        check("httpasm_online_work", (const void *)httpasm_online_work, work_args, (int64_t)room);
        uint64_t destroy_args[KEPT_ARGS] = { (uint64_t)online };
        kept("httpasm_online_destroy", (const void *)httpasm_online_destroy, destroy_args, &failed);
    }
    return failed;
}

/* ct_calls: (M3 step 8a) Certificate Transparency's entry points over transparency.h's fixtures - three logs initialized
 * (the Let's Encrypt end entity's two P-256 logs, the RSA-2048 test log), the end entity's own SCT list walked, one of its
 * SCTs verified (its precertificate's TBSCertificate rebuilt as parts, ECDSA under them) and verified again at once
 * without the issuer's key (SIGNATURE: the first call's hash, left in the frame, is no key), then the whole check: the
 * two embedded SCTs, and again with the RSA log's TLS SCT (RSA's verification under the same frames). Returns the
 * failures. */
static int ct_calls(void)
{
    static httpasm_ct_log logs[3];
    int failed = 0;
    memset(logs, 0, sizeof logs);
    const uint8_t *keys[3] = { tr_log_a, tr_log_b, tr_rsa_log };
    size_t lengths[3] = { sizeof tr_log_a, sizeof tr_log_b, sizeof tr_rsa_log };
    for (int i = 0; i < 3; i++) {
        logs[i].key = keys[i];
        logs[i].key_length = lengths[i];
        logs[i].operator_id = (uint32_t)i + 1;
        logs[i].state = HTTPASM_CT_LOG_USABLE;
        uint64_t init_args[KEPT_ARGS] = { (uint64_t)&logs[i] };
        check("httpasm_ct_log_init", (const void *)httpasm_ct_log_init, init_args, 0);
    }
    httpasm_ct_input input;
    memset(&input, 0, sizeof input);
    input.certificate = tr_leaf;
    input.certificate_length = sizeof tr_leaf;
    input.issuer_key = tr_issuer;
    input.issuer_key_length = sizeof tr_issuer;
    input.time = TR_TIME;
    httpasm_sct_cursor cursor;
    httpasm_sct sct;
    uint64_t list_args[KEPT_ARGS] = { (uint64_t)&cursor, (uint64_t)tr_own, sizeof tr_own };
    check("httpasm_sct_list_init", (const void *)httpasm_sct_list_init, list_args, 0);
    uint64_t next_args[KEPT_ARGS] = { (uint64_t)&cursor, (uint64_t)&sct };
    check("httpasm_sct_next", (const void *)httpasm_sct_next, next_args, 1);
    const httpasm_ct_log *found = NULL;
    uint64_t verify_args[KEPT_ARGS] = { (uint64_t)&sct, HTTPASM_SCT_EMBEDDED, (uint64_t)&input, (uint64_t)logs, 3, (uint64_t)&found };
    check("httpasm_sct_verify (an embedded SCT: the precertificate rebuilt)", (const void *)httpasm_sct_verify, verify_args, HTTPASM_SCT_VALID);
    /* the same SCT at once without the issuer's key, through the same trampoline - so at the same depth, over the frame
     * the call before left, the issuer key's hash it made still there: SIGNATURE (a precert entry cannot be rebuilt
     * without the key), never VALID from a stale hash */
    input.issuer_key = NULL;
    input.issuer_key_length = 0;
    check("httpasm_sct_verify (the same SCT, no issuer key: the hash a call before left is no key)", (const void *)httpasm_sct_verify,
          verify_args, HTTPASM_SCT_SIGNATURE);
    input.issuer_key = tr_issuer;
    input.issuer_key_length = sizeof tr_issuer;
    httpasm_ct_result result;
    uint64_t check_args[KEPT_ARGS] = { (uint64_t)&result, (uint64_t)&input, (uint64_t)logs, 3, 0 };
    check("httpasm_ct_check (the end entity's own SCTs)", (const void *)httpasm_ct_check, check_args, 0);
    input.tls = tr_rsa_tls;
    input.tls_length = sizeof tr_rsa_tls;
    check("httpasm_ct_check (and the RSA log's TLS SCT)", (const void *)httpasm_ct_check, check_args, 0);
    if (result.count != 3 || result.why[2] != HTTPASM_SCT_VALID || result.source[2] != HTTPASM_SCT_TLS) {
        printf("registers: FAILED: httpasm_ct_check recorded %u SCTs, the third's verdict %u\n", result.count, result.why[2]);
        failed++;
    }
    return failed;
}

/* tls_ct_calls' count of receives that changed a register (kept's *failed). */
static int tc_failed;

/* tc_kept_receive: httpasm_tls13_receive under kept_call (tls_ct.h's receive), its registers judged.
 *   c, in, length, event  receive's arguments. Returns its answer. */
static int64_t tc_kept_receive(httpasm_tls13_connection *c, uint8_t *in, size_t length, httpasm_tls13_event *event)
{
    uint64_t args[KEPT_ARGS] = { (uint64_t)c, (uint64_t)in, length, (uint64_t)event };
    return kept("httpasm_tls13_receive (a server's flight: its chain validated, its SCTs judged)", (const void *)httpasm_tls13_receive,
                args, &tc_failed);
}

/* tc_kept_after: httpasm_tls13_peer_ct under kept_call on the completed connection - 1 (judged here), with a result and
 * with NULL.
 *   c  the client's connection. */
static void tc_kept_after(httpasm_tls13_connection *c)
{
    httpasm_ct_result r;
    uint64_t args[KEPT_ARGS] = { (uint64_t)c, (uint64_t)&r };
    check("httpasm_tls13_peer_ct", (const void *)httpasm_tls13_peer_ct, args, 1);
    uint64_t bare[KEPT_ARGS] = { (uint64_t)c, 0 };
    check("httpasm_tls13_peer_ct (no result)", (const void *)httpasm_tls13_peer_ct, bare, 1);
}

/* tls_ct_calls: (M3 step 8b) the client's side of tls_ct.h's handshake, every receive under kept_call, peer_ct after.
 * Returns the failures. */
static int tls_ct_calls(void)
{
    static tc_world world;
    if (tc_prepare(&world) != 0) {
        printf("registers: FAILED: the CT handshake's world was refused, or its first run did not comply\n");
        return 1;
    }
    tc_failed = 0;
    long taken = tc_client(&world, tc_kept_receive, tc_kept_after);
    if (taken <= 0) {
        printf("registers: FAILED: the CT handshake under kept_call answered %ld\n", taken);
        tc_failed++;
    }
    return tc_failed;
}

/* tls12_calls: (M3 step 9c) tls_ct.h's TLS 1.2 world - the client's side (the server's flight and end, our validation,
 * CT, our Certificate, ClientKeyExchange, CertificateVerify, ChangeCipherSpec and Finished: tls/client12.asm, whose
 * CertificateStatus move runs std and cld) and the server's (the hello and the client's answer: tls/server12.asm),
 * every receive under kept_call, peer_ct after the client's. Returns the failures. */
static int tls12_calls(void)
{
    static tc_world world;
    world.tls12 = 1;
    if (tc_prepare(&world) != 0) {
        printf("registers: FAILED: the TLS 1.2 handshake's world was refused, or its first run did not comply\n");
        return 1;
    }
    tc_failed = 0;
    long taken = tc_client(&world, tc_kept_receive, tc_kept_after);
    if (taken <= 0) {
        printf("registers: FAILED: the TLS 1.2 client under kept_call answered %ld\n", taken);
        tc_failed++;
    }
    taken = tc_server(&world, tc_kept_receive);
    if (taken <= 0) {
        printf("registers: FAILED: the TLS 1.2 server under kept_call answered %ld\n", taken);
        tc_failed++;
    }
    return tc_failed;
}

/* coding_calls: the content codings' entry points under kept_call (M5's client, C5), at v1 and at the best tier, whose loops use
 * other registers: a name, a checksum, and a body of each coding, made by the library's own encoders of 200,000 octets - more
 * than br and zstd begin with a window for - and decoded in pieces of 50 and of 1,000 octets into rooms of 700, so that every
 * answer is met: more input, a full room, a larger block and the move into it, the end; then the same body with octets in its
 * middle changed, whose answer is an error once what came before is given out. Returns the failures. */
static int coding_calls(void)
{
    enum { CONTENT = 200000, BODY = CONTENT + 4096, BLOCK = 4 << 20, ROOM = 700, GZIP_HEAD = 10, ZLIB_HEAD = 2, ZLIB_TAIL = 4 };
    static uint8_t content[CONTENT], body[BODY], blocks[2][BLOCK] __attribute__((aligned(64))), room[ROOM];
    static const uint64_t tiers[2] = { HTTPASM_CPU_CAP_V1, HTTPASM_CPU_ALL };
    static const char *const names[] = { "", "gzip", "deflate", "br", "zstd" };
    int failed = 0;
    uint32_t state = 1;
    for (size_t i = 0; i < CONTENT; i++) {          /* some letters more often than others, and half of it what stood 1,000 octets before */
        state = state * 1103515245u + 12345u;
        content[i] = i % 1000 < 500 && i >= 1000 ? content[i - 1000] : (uint8_t)"etaoin s"[(state >> 16 & 7) & (state >> 20 & 7)];
    }
    for (int t = 0; t < 2; t++) {
        httpasm_cpu_limit(tiers[t]);
        uint64_t name_args[KEPT_ARGS] = { (uint64_t)"x-GZIP", 6 };
        check("httpasm_coding", (const void *)httpasm_coding, name_args, HTTPASM_CODING_GZIP);
        uint64_t nine_args[KEPT_ARGS] = { 0, (uint64_t)"123456789", 9 };
        check("httpasm_crc32, nine octets", (const void *)httpasm_crc32, nine_args, 0xCBF43926);
        uint64_t crc_args[KEPT_ARGS] = { 0, (uint64_t)content, CONTENT };
        uint32_t crc = (uint32_t)kept("httpasm_crc32", (const void *)httpasm_crc32, crc_args, &failed);
        for (uint32_t coding = HTTPASM_CODING_GZIP; coding <= HTTPASM_CODING_ZSTD; coding++) {
            int64_t length;
            if (coding == HTTPASM_CODING_GZIP) {    /* the ZLIB stream's blocks between a member's header and its trailer */
                static const uint8_t head[GZIP_HEAD] = { 0x1F, 0x8B, 8 };
                length = httpasm_zlib_compress(body + GZIP_HEAD - ZLIB_HEAD, BODY - GZIP_HEAD, content, CONTENT) - ZLIB_HEAD - ZLIB_TAIL + GZIP_HEAD;
                memcpy(body, head, GZIP_HEAD);
                uint32_t tail[2] = { crc, CONTENT };
                memcpy(body + length, tail, sizeof tail);
                length += (int64_t)sizeof tail;
            } else {
                length = coding == HTTPASM_CODING_DEFLATE ? httpasm_zlib_compress(body, BODY, content, CONTENT)
                       : coding == HTTPASM_CODING_BR      ? httpasm_brotli_compress(body, BODY, content, CONTENT)
                                                          : httpasm_zstd_compress(body, BODY, content, CONTENT);
            }
            for (int broken = 0; broken < 2; broken++) {
                if (broken)
                    memset(body + length / 2, 0xFF, 64);
                unsigned which = 0, answers = 0, calls = 0;
                size_t at = 0;
                int answer;
                uint64_t init_args[KEPT_ARGS] = { (uint64_t)blocks[0], httpasm_decoder_room(coding), coding };
                check("httpasm_decoder_init", (const void *)httpasm_decoder_init, init_args, 0);
                do {
                    size_t left = (size_t)length - at, piece = ++calls % 2 == 0 ? 1000 : 50, give = left < piece ? left : piece;
                    httpasm_decoder_io io = { body + at, give, room, ROOM };
                    uint64_t decode_args[KEPT_ARGS] = { (uint64_t)blocks[which], (uint64_t)&io };
                    answer = (int)kept("httpasm_decoder_decode", (const void *)httpasm_decoder_decode, decode_args, &failed);
                    at += give - io.in_left;
                    answers |= 1u << (answer < 0 ? 4 : answer);
                    if (answer == HTTPASM_DECODER_ROOM) {
                        size_t wanted = httpasm_decoder_wanted((const httpasm_decoder *)blocks[which]);
                        uint64_t move_args[KEPT_ARGS] = { (uint64_t)blocks[which ^ 1], wanted, (uint64_t)blocks[which] };
                        check("httpasm_decoder_move", (const void *)httpasm_decoder_move, move_args, wanted <= BLOCK ? 0 : -1);
                        which ^= 1;
                    }
                } while (answer == HTTPASM_DECODER_OUTPUT || answer == HTTPASM_DECODER_ROOM || (answer == HTTPASM_DECODER_INPUT && at < (size_t)length));
                unsigned wanted = 1u << HTTPASM_DECODER_INPUT | 1u << HTTPASM_DECODER_OUTPUT | 1u << (broken ? 4 : HTTPASM_DECODER_DONE)
                                | (coding >= HTTPASM_CODING_BR ? 1u << HTTPASM_DECODER_ROOM : 0);
                if (answers != wanted) {
                    printf("registers: FAILED: a %s body of %s gave the answers 0x%x, 0x%x expected (a bit each, errors bit 4)\n",
                           broken ? "broken" : "whole", names[coding], answers, wanted);
                    failed++;
                }
            }
        }
    }
    httpasm_cpu_limit(HTTPASM_CPU_ALL);
    return failed;
}

int main(void)
{
    static char uri[1024];
    static uint8_t room[64];
    httpasm_fetch_options options;
    memset(&options, 0, sizeof options);            /* no ALLOW flag: 127.0.0.1 refused before any connect */
    httpasm_fetch_result result;
    const int64_t refused = -HTTPASM_ERROR_FETCH_REFUSED;

    /* httpasm_fetch: targets of 254 and 255 octets (the frame's, its last octet at the frame's top) and 256 and 257
     * (the heap's) */
    for (size_t n = 254; n <= 257; n++) {
        size_t length = uri_with_target(uri, n);
        uint64_t args[KEPT_ARGS] = { (uint64_t)&options, (uint64_t)uri, length, (uint64_t)room, sizeof room, (uint64_t)&result, 0, 0 };
        char what[64];
        snprintf(what, sizeof what, "httpasm_fetch, a %zu-octet query target", n);
        check(what, (const void *)httpasm_fetch, args, refused);
    }

    /* httpasm_ocsp_fetch: GET lines up to RFC 9919 6's 255 octets of URL (its target, built in the same 256 octets,
     * is the URL less "http://127.0.0.1:1": 237 at most here), then POSTs (the target the URI's own) past them: the
     * whole URL is 30 octets and the path, so paths of 200 to 225 GET and 226 to 240 POST */
    static const uint8_t request[] = { 0x30, 0x03, 0x02, 0x01, 0x05 };   /* "MAMCAQU=": "MAMCAQU%3D", 10 octets */
    for (size_t path = 200; path <= 240; path++) {
        int at = sprintf(uri, "http://127.0.0.1:1/");
        memset(uri + at, 'p', path);
        size_t length = (size_t)at + path;
        uint64_t args[KEPT_ARGS] = { (uint64_t)&options, (uint64_t)uri, length, (uint64_t)request, sizeof request,
                             (uint64_t)room, sizeof room, (uint64_t)&result };
        char what[64];
        snprintf(what, sizeof what, "httpasm_ocsp_fetch, a %zu-octet path", path);
        check(what, (const void *)httpasm_ocsp_fetch, args, refused);
    }

    /* httpasm_url_read, httpasm_fetch_address_allowed, httpasm_resolve (getaddrinfo's "localhost") */
    httpasm_url url;
    size_t length = uri_with_target(uri, 255);
    uint64_t read_args[KEPT_ARGS] = { (uint64_t)&url, (uint64_t)uri, length, 0, 0, 0, 0, 0 };
    check("httpasm_url_read", (const void *)httpasm_url_read, read_args, 0);
    uint64_t allowed_args[KEPT_ARGS] = { htonl(0x08080808), 0, 0, 0, 0, 0, 0, 0 };
    check("httpasm_fetch_address_allowed", (const void *)httpasm_fetch_address_allowed, allowed_args, 1);
    uint32_t addresses[8];
    uint64_t resolve_args[KEPT_ARGS] = { 0, (uint64_t)"localhost", (uint64_t)addresses, 8, 0, 0, 0, 0 };
    uint64_t changed = 0;
    int64_t n = kept_call((const void *)httpasm_resolve, resolve_args, &changed);
    if (n < 1 || changed != 0) {
        printf("registers: FAILED: httpasm_resolve answered %lld, changed bits 0x%llx\n", (long long)n, (unsigned long long)changed);
        failures++;
    }

    failures += online_calls();
    failures += ct_calls();
    failures += tls_ct_calls();
    failures += tls12_calls();
    failures += coding_calls();

    printf("registers: %s\n", failures == 0 ? "every call kept rbx, rbp, r12-r15, rsp and DF" : "FAILED");
    return failures == 0 ? 0 : 1;
}
