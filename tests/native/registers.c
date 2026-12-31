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
 * (M5's client, C5) An upstream behind a proxy (tunnel_calls): SOCKS' messages and answers, create with all that each kind may name, its
 * refusals, a request to a proxy that reads it, posted, on_tunnel's answer, and the release. Pinned connections' own (pin_calls): both unpins, and what
 * binds a token to a connection and to a certificate. The four posts of a server with several workers (idle_calls), which look for a connection
 * that idles before they take their turn; and what lets go of an upstream there: whether it is in use, and its retirement. The blocking client in two steps
 * (client_calls): made, opened in vain, cancelled, closed; and opened to a server whose answer to its TLS hello is no TLS.
 * (M5's client, C5) The fields behind a streamed body (trailer_calls), asked for where they may be: inside on_body's last call, on the worker's own stack.
 * (2026-12-30) An answer whose body is lent (loan_calls): refused, copied all the same with done() called inside the call, lent with a flag in done()'s place,
 * and lent by another thread than the connection's.
 *
 * Usage: registers
 * Exit status: 0 when every call kept every register; 1 with the failing calls listed.
 * Build: tests/native/build.sh.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <semaphore.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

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

/* tunnel_done: a posted request's done(): its error told to whoever waits. context: the waiter's error, a semaphore behind it. */
struct tunnel_end {
    int error;
    sem_t done;
};
static void tunnel_done(void *context, httpasm_exchange *exchange, const httpasm_client_response *response, int error)
{
    struct tunnel_end *end = context;
    (void)exchange;
    (void)response;
    end->error = error;
    sem_post(&end->done);
}

/* tunnel_asked: an on_tunnel nobody calls here: its address is create's to keep. */
static int tunnel_asked(void *context, httpasm_upstream *upstream, uint64_t tunnel, const httpasm_client_response *refusal)
{
    (void)context;
    (void)upstream;
    (void)tunnel;
    (void)refusal;
    return 0;
}

/* pin_calls: (M5's client, C5) the entry points of pinned connections: both unpins of a number that the server's one worker may give and gave nobody, and
 * of one that names a worker it has not; what binds a token to a connection that an answer does not have, and to a certificate (its signature's
 * hash is SHA-384).
 *   server  running, with one worker. */
static void pin_calls(httpasm_server *server)
{
    static const struct {
        const char *what;
        int (*unpin)(httpasm_server *, uint64_t);
    } unpins[2] = { { "httpasm_upstream_unpin", httpasm_upstream_unpin }, { "httpasm_upstream_unpin_close", httpasm_upstream_unpin_close } };
    const uint64_t number = (uint64_t)1 << 63;
    for (int i = 0; i < 2; i++) {
        const uint64_t nobodys[KEPT_ARGS] = { (uint64_t)server, number }, elsewhere[KEPT_ARGS] = { (uint64_t)server, number | 1 };
        check(unpins[i].what, (const void *)unpins[i].unpin, nobodys, 0);
        check(unpins[i].what, (const void *)unpins[i].unpin, elsewhere, (int64_t)(uint32_t)-EINVAL);
    }
    static httpasm_client_response answer;
    static uint8_t out[64];
    const uint64_t answer_args[KEPT_ARGS] = { (uint64_t)&answer, (uint64_t)out };
    check("httpasm_upstream_end_point, of no connection", (const void *)httpasm_upstream_end_point, answer_args, 0);
    const uint64_t certificate_args[KEPT_ARGS] = { (uint64_t)tr_leaf, sizeof tr_leaf, (uint64_t)out };
    check("httpasm_tls_server_end_point", (const void *)httpasm_tls_server_end_point, certificate_args, 48);
}

/* tunnel_calls: (M5's client, C5) the proxies' entry points under kept_call: a SOCKS handshake of each version by hand; an upstream of each kind with
 * everything it may name, made and released, CONNECT's head outgrowing its first room; two refusals, before create's block and behind it; then, on a server
 * that never listens, a request with credentials of its own to a proxy that is not there - the head outgrows its room, the post says 0 and done() the
 * proxy's error -, and on_tunnel's answers: one nobody waits for, NULL, and one that is no value. Returns the failures. */
static int tunnel_calls(void)
{
    static const uint8_t wide[3000] = { [0 ... 2999] = 'w' };
    static const uint8_t method[2] = { 5, 2 }, status[2] = { 1, 0 }, reply5[10] = { 5, 0, 0, 1 }, reply4[8] = { 0, 90 };
    static const uint8_t versions[3] = { HTTPASM_SOCKS_5, HTTPASM_SOCKS_4, HTTPASM_SOCKS_4A };
    static const int messages[3][3] = { { 4, 15, 18 }, { 13, 0, 0 }, { 25, 0, 0 } };       /* each message's octets, as the documents lay them out */
    int failed = 0;
    for (int v = 0; v < 3; v++) {
        uint8_t out[HTTPASM_SOCKS_MESSAGE_MAX];
        httpasm_socks s;
        memset(&s, 0, sizeof s);
        s.version = versions[v];
        s.host = (const uint8_t *)(v == 1 ? "192.0.2.1" : "origin.test");
        s.host_length = v == 1 ? 9 : 11;
        s.port = 443;
        s.user = (const uint8_t *)"user";
        s.user_length = 4;
        s.password = v == 0 ? (const uint8_t *)"password" : NULL;
        s.password_length = v == 0 ? 8 : 0;
        for (int step = 0; step < (v == 0 ? 3 : 1); step++) {
            uint64_t write_args[KEPT_ARGS] = { (uint64_t)&s, (uint64_t)out, sizeof out };
            check("httpasm_socks_write", (const void *)httpasm_socks_write, write_args, messages[v][step]);
            const uint8_t *answer = v != 0 ? reply4 : step == 0 ? method : step == 1 ? status : reply5;
            size_t length = v != 0 ? sizeof reply4 : step < 2 ? 2 : sizeof reply5;
            uint64_t read_args[KEPT_ARGS] = { (uint64_t)&s, (uint64_t)answer, length };
            check("httpasm_socks_read", (const void *)httpasm_socks_read, read_args, (int64_t)length);
        }
    }
    httpasm_upstream_member member;
    memset(&member, 0, sizeof member);
    member.address.family = AF_INET;
    member.address.port = 1;                    /* (nothing listens there: a dial is refused at once) */
    member.address.address[0] = 127;
    member.address.address[3] = 1;
    httpasm_upstream_proxy proxy;
    httpasm_upstream_options options;
    memset(&options, 0, sizeof options);
    options.members = &member;
    options.member_count = 1;
    options.flags = HTTPASM_UPSTREAM_FAIL_FAST;
    options.proxy = &proxy;
    int error = 0;
    uint64_t create_args[KEPT_ARGS] = { (uint64_t)&options, (uint64_t)&error };
    httpasm_field agent;
    memset(&agent, 0, sizeof agent);
    agent.name = (const uint8_t *)"User-Agent";
    agent.name_length = 10;
    agent.value = wide;
    agent.value_length = sizeof wide;
    static httpasm_tls13_client_config tls;
    tls.random = httpasm_tls_random;
    tls.time = httpasm_tls_time;
    if (httpasm_tls13_client_config_init(&tls, NULL, NULL, 0, NULL, 0) != 0) {
        printf("registers: FAILED: the proxies' TLS configuration was refused\n");
        return failed + 1;
    }
    for (uint32_t kind = HTTPASM_UPSTREAM_PROXY_FORWARD; kind <= HTTPASM_UPSTREAM_PROXY_SOCKS5; kind++) {
        const int http = kind <= HTTPASM_UPSTREAM_PROXY_CONNECT;
        memset(&proxy, 0, sizeof proxy);
        proxy.kind = (httpasm_upstream_proxy_kind)kind;
        if (kind != HTTPASM_UPSTREAM_PROXY_FORWARD) {
            proxy.host = (const uint8_t *)(kind == HTTPASM_UPSTREAM_PROXY_SOCKS4 ? "192.0.2.1" : "origin.test");
            proxy.host_length = kind == HTTPASM_UPSTREAM_PROXY_SOCKS4 ? 9 : 11;
            proxy.port = 65535;
        }
        if (http) {
            proxy.authorization = (const uint8_t *)"Basic dXNlcjpwYXNzd29yZA==";
            proxy.authorization_length = 26;
            proxy.tls = &tls;
        } else {
            proxy.user = (const uint8_t *)"user";
            proxy.user_length = 4;
        }
        if (kind == HTTPASM_UPSTREAM_PROXY_CONNECT) {
            proxy.fields = &agent;
            proxy.field_count = 1;
            proxy.on_tunnel = tunnel_asked;
        }
        httpasm_upstream *upstream = (httpasm_upstream *)kept("httpasm_upstream_create, behind a proxy", (const void *)httpasm_upstream_create, create_args, &failed);
        if (upstream == NULL) {
            printf("registers: FAILED: a proxy of kind %u was refused (%d)\n", kind, error);
            failed++;
            continue;
        }
        uint64_t destroy_args[KEPT_ARGS] = { (uint64_t)upstream };
        kept("httpasm_upstream_destroy, behind a proxy", (const void *)httpasm_upstream_destroy, destroy_args, &failed);
    }
    proxy.password_length = 8;
    check("httpasm_upstream_create, a password's length and nowhere to read it", (const void *)httpasm_upstream_create, create_args, 0);
    memset(&proxy, 0, sizeof proxy);
    proxy.kind = HTTPASM_UPSTREAM_PROXY_CONNECT;
    proxy.host = (const uint8_t *)"no origin";
    proxy.host_length = 9;
    proxy.port = 443;
    check("httpasm_upstream_create, an origin no request can name", (const void *)httpasm_upstream_create, create_args, 0);

    httpasm_server_options server_options;
    memset(&server_options, 0, sizeof server_options);
    server_options.flags = HTTPASM_SERVER_NO_LISTEN;
    server_options.workers = 1;
    httpasm_server *server = httpasm_server_create(&server_options, &error);
    memset(&proxy, 0, sizeof proxy);
    proxy.kind = HTTPASM_UPSTREAM_PROXY_FORWARD;
    httpasm_upstream *upstream = httpasm_upstream_create(&options, &error);
    if (server == NULL || httpasm_server_start(server) != 0 || upstream == NULL) {
        printf("registers: FAILED: the proxies' server did not start (%d)\n", error);
        return failed + 1;
    }
    httpasm_field fields[2];
    memset(fields, 0, sizeof fields);
    fields[0].name = (const uint8_t *)"Proxy-Authorization";
    fields[0].name_length = 19;
    fields[0].value = (const uint8_t *)"Basic dXNlcjpwYXNzd29yZA==";
    fields[0].value_length = 26;
    fields[1] = agent;
    httpasm_request request;
    memset(&request, 0, sizeof request);
    request.method = (const uint8_t *)"GET";
    request.method_length = 3;
    request.target = (const uint8_t *)"/";
    request.target_length = 1;
    request.authority = (const uint8_t *)"origin.test";
    request.authority_length = 11;
    request.fields = fields;
    request.field_count = 2;
    struct tunnel_end end;
    end.error = 0;
    sem_init(&end.done, 0, 0);
    uint64_t post_args[KEPT_ARGS] = { (uint64_t)server, (uint64_t)upstream, (uint64_t)&request, 0, 0, (uint64_t)tunnel_done, (uint64_t)&end };
    check("httpasm_upstream_post, to a proxy that reads it", (const void *)httpasm_upstream_post, post_args, 0);
    while (sem_wait(&end.done) != 0)
        ;
    if (end.error != -(HTTPASM_ERROR_PROXY + ECONNREFUSED)) {
        printf("registers: FAILED: a proxy that is not there was told as %d\n", end.error);
        failed++;
    }
    const uint64_t nobodys = (uint64_t)1 << 40;
    uint64_t answer_args[KEPT_ARGS] = { (uint64_t)server, nobodys, (uint64_t)"Basic dXNlcjpwYXNzd29yZA==", 26 };
    check("httpasm_upstream_tunnel_authorize", (const void *)httpasm_upstream_tunnel_authorize, answer_args, 0);
    uint64_t none_args[KEPT_ARGS] = { (uint64_t)server, nobodys, 0, 0 };
    check("httpasm_upstream_tunnel_authorize, NULL", (const void *)httpasm_upstream_tunnel_authorize, none_args, 0);
    uint64_t wrong_args[KEPT_ARGS] = { (uint64_t)server, nobodys, (uint64_t)"no\nvalue", 8 };
    check("httpasm_upstream_tunnel_authorize, no value", (const void *)httpasm_upstream_tunnel_authorize, wrong_args, (int64_t)(uint32_t)-EINVAL);
    pin_calls(server);
    httpasm_server_stop(server);
    httpasm_server_destroy(server);
    httpasm_upstream_destroy(upstream);
    return failed;
}

/* idle_origin: an origin's thread for idle_calls: one connection taken, and each request on it answered "ok" until it ends.
 *   listener  the listening socket, cast. Returns NULL. */
static void *idle_origin(void *listener)
{
    static const char answer[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    char request[4096];
    size_t have = 0;
    ssize_t n;
    int s = accept((int)(intptr_t)listener, NULL, NULL);
    while ((n = recv(s, request + have, sizeof request - 1 - have, 0)) > 0) {
        have += (size_t)n;
        request[have] = 0;
        const char *end = strstr(request, "\r\n\r\n");
        if (end == NULL || have < (size_t)(end - request) + 4 + (strstr(request, "Content-Length: 2") != NULL ? 2 : 0))
            continue;                           /* its head, and the two octets some of them bring */
        have = 0;
        send(s, answer, sizeof answer - 1, MSG_NOSIGNAL);
    }
    close(s);
    return NULL;
}

/* What the callbacks of idle_calls' requests tell whoever waits: the end's error, or its answer's octets in all. */
struct idle_end {
    int error;
    size_t length;
    sem_t done;
};

/* idle_done: done() of a request whose answer comes whole. */
static void idle_done(void *context, httpasm_exchange *exchange, const httpasm_client_response *response, int error)
{
    struct idle_end *end = context;
    (void)exchange;
    end->error = error;
    end->length = error == 0 ? response->body_length : 0;
    sem_post(&end->done);
}

/* idle_head: head() of a streamed one: the end already, where the answer came whole or not at all. */
static void idle_head(void *context, httpasm_upstream_stream *stream, const httpasm_client_response *response, int error)
{
    if (stream == NULL)
        idle_done(context, NULL, response, error);
}

/* idle_body: its on_body, pushed: the octets counted, the end told. Returns 0: more may come. */
static int idle_body(void *context, const uint8_t *octets, size_t length, int status)
{
    struct idle_end *end = context;
    (void)octets;
    end->length += length;
    if (status != 0) {
        end->error = status < 0 ? status : 0;
        sem_post(&end->done);
    }
    return 0;
}

/* idle_sent: an upload's piece came back: it is on the stack of its caller, who waits for the answer. */
static void idle_sent(void *context, httpasm_upstream_piece *piece, int status)
{
    (void)context;
    (void)piece;
    (void)status;
}

/* idle_calls: (M5's client, C5) the four posts under kept_call on a server of three workers, twice each, one request after the other: the first takes its turn,
 * and each after it looks for a connection that idles and goes for the one there is, whichever worker's turn it is. The origin takes one connection
 * and no more, so a request that went elsewhere would wait for its answer in vain, five seconds. That connection keeps the upstream in use at the end; retired,
 * it is that until its worker closed it, and no longer. Returns the failures. */
static int idle_calls(void)
{
    int failed = 0, error = 0;
    struct sockaddr_in at = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t length = sizeof at;
    pthread_t origin;
    int listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (bind(listener, (struct sockaddr *)&at, sizeof at) != 0 || listen(listener, 8) != 0 || getsockname(listener, (struct sockaddr *)&at, &length) != 0
        || pthread_create(&origin, NULL, idle_origin, (void *)(intptr_t)listener) != 0) {
        printf("registers: FAILED: the posts' origin did not start\n");
        return 1;
    }
    httpasm_upstream_member member;
    memset(&member, 0, sizeof member);
    member.address.family = AF_INET;
    member.address.port = ntohs(at.sin_port);
    member.address.address[0] = 127;
    member.address.address[3] = 1;
    httpasm_upstream_options options;
    memset(&options, 0, sizeof options);
    options.members = &member;
    options.member_count = 1;
    options.response_timeout_ms = 5000;
    httpasm_server_options server_options;
    memset(&server_options, 0, sizeof server_options);
    server_options.flags = HTTPASM_SERVER_NO_LISTEN;
    server_options.workers = 3;
    httpasm_server *server = httpasm_server_create(&server_options, &error);
    httpasm_upstream *upstream = httpasm_upstream_create(&options, &error);
    if (server == NULL || httpasm_server_start(server) != 0 || upstream == NULL) {
        printf("registers: FAILED: the posts' server did not start (%d)\n", error);
        return 1;
    }
    httpasm_request request;
    memset(&request, 0, sizeof request);
    request.method = (const uint8_t *)"POST";
    request.method_length = 4;
    request.target = (const uint8_t *)"/";
    request.target_length = 1;
    request.authority = (const uint8_t *)"origin.test";
    request.authority_length = 11;
    struct idle_end end;
    sem_init(&end.done, 0, 0);
    httpasm_upstream_stream *upload = NULL;
    static const uint8_t two[2] = { 'n', 'o' };
    uint64_t whole[KEPT_ARGS] = { (uint64_t)server, (uint64_t)upstream, (uint64_t)&request, (uint64_t)two, 2, (uint64_t)idle_done, (uint64_t)&end };
    uint64_t streamed[KEPT_ARGS] = { (uint64_t)server, (uint64_t)upstream, (uint64_t)&request, (uint64_t)two, 2, 0, (uint64_t)idle_head, (uint64_t)idle_body, (uint64_t)&end };
    uint64_t pieces[KEPT_ARGS] = { (uint64_t)server, (uint64_t)upstream, (uint64_t)&request, 2, 0, (uint64_t)idle_head, (uint64_t)idle_body, (uint64_t)idle_sent,
                                   (uint64_t)&end, (uint64_t)&upload };
    const struct {
        const char *what;
        const void *function;
        const uint64_t *args;
    } posts[4] = { { "httpasm_upstream_post, where something idles", (const void *)httpasm_upstream_post, whole },
                   { "httpasm_upstream_post_borrowed, where something idles", (const void *)httpasm_upstream_post_borrowed, whole },
                   { "httpasm_upstream_post_streamed, where something idles", (const void *)httpasm_upstream_post_streamed, streamed },
                   { "httpasm_upstream_post_upload, where something idles", (const void *)httpasm_upstream_post_upload, pieces } };
    for (int i = 0; i < 8; i++) {
        end.error = 0;
        end.length = 0;
        check(posts[i % 4].what, posts[i % 4].function, posts[i % 4].args, 0);
        if (i % 4 == 3) {
            static httpasm_upstream_piece piece;
            memset(&piece, 0, sizeof piece);
            piece.octets = two;
            piece.length = 2;
            piece.flags = HTTPASM_UPSTREAM_PIECE_LAST;
            const uint64_t send_args[KEPT_ARGS] = { (uint64_t)server, (uint64_t)upload, (uint64_t)&piece };
            check("httpasm_upstream_send", (const void *)httpasm_upstream_send, send_args, 0);
        }
        while (sem_wait(&end.done) != 0)
            ;
        if (end.error != 0 || end.length != 2) {
            printf("registers: FAILED: %s: answered with %d, %zu octets\n", posts[i % 4].what, end.error, end.length);
            failed++;
        }
    }
    const uint64_t none[KEPT_ARGS] = { 0 }, it[KEPT_ARGS] = { (uint64_t)upstream }, quietly[KEPT_ARGS] = { 0, (uint64_t)upstream },
                   woken[KEPT_ARGS] = { (uint64_t)server, (uint64_t)upstream }, nobodys[KEPT_ARGS] = { (uint64_t)server };
    check("httpasm_upstream_in_use, NULL", (const void *)httpasm_upstream_in_use, none, 0);
    check("httpasm_upstream_in_use, a connection idling", (const void *)httpasm_upstream_in_use, it, 1);
    check("httpasm_upstream_field_limit", (const void *)httpasm_upstream_field_limit, it, -1);
    check("httpasm_upstream_field_limit, NULL", (const void *)httpasm_upstream_field_limit, none, -1);
    check("httpasm_upstream_retire, NULL", (const void *)httpasm_upstream_retire, nobodys, (int64_t)(uint32_t)-EINVAL);
    check("httpasm_upstream_retire, nobody woken", (const void *)httpasm_upstream_retire, quietly, 0);
    check("httpasm_upstream_retire", (const void *)httpasm_upstream_retire, woken, 0);
    for (int i = 0; i < 5000 && httpasm_upstream_in_use(upstream) != 0; i++)
        usleep(1000);
    check("httpasm_upstream_in_use, retired and closed", (const void *)httpasm_upstream_in_use, it, 0);
    httpasm_server_stop(server);
    httpasm_server_destroy(server);
    httpasm_upstream_destroy(upstream);
    shutdown(listener, SHUT_RDWR);              /* (an origin that never had a connection stops waiting for one) */
    pthread_join(origin, NULL);
    close(listener);
    return failed;
}

/* no_tls: a server's thread: one connection taken, answered with something that is no TLS record, and closed.
 *   listener  the listening socket, cast. Returns NULL. */
static void *no_tls(void *listener)
{
    static const char answer[] = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n";
    int s = accept((int)(intptr_t)listener, NULL, NULL);
    char hello[4096];
    if (recv(s, hello, sizeof hello, 0) > 0)
        send(s, answer, sizeof answer - 1, MSG_NOSIGNAL);
    close(s);
    return NULL;
}

/* client_calls: (M5's client, C5) httpasm_client_create, _open and _cancel, and what a request and the close then do, under kept_call: a client opened where
 * nobody listens, a second time, asked for something, cancelled and asked again; then one opened over TLS to no_tls, whose handshake fails in the engine
 * (client_shake's whole frame, the alert sent). Returns the failures. */
static int client_calls(void)
{
    int failed = 0;
    uint64_t none[KEPT_ARGS] = { 0 };
    httpasm_address address;
    memset(&address, 0, sizeof address);
    address.family = AF_INET;
    address.port = 1;                           /* (nothing listens there) */
    address.address[0] = 127;
    address.address[3] = 1;
    httpasm_request request;
    httpasm_client_response response;
    memset(&request, 0, sizeof request);
    request.method = (const uint8_t *)"GET";
    request.method_length = 3;
    request.target = (const uint8_t *)"/";
    request.target_length = 1;
    request.authority = (const uint8_t *)"127.0.0.1";
    request.authority_length = 9;
    httpasm_client *client = (httpasm_client *)kept("httpasm_client_create", (const void *)httpasm_client_create, none, &failed);
    uint64_t open_args[KEPT_ARGS] = { (uint64_t)client, (uint64_t)&address, 3000 };
    uint64_t send_args[KEPT_ARGS] = { (uint64_t)client, (uint64_t)&request, 0, 0, (uint64_t)&response };
    uint64_t client_args[KEPT_ARGS] = { (uint64_t)client };
    uint64_t timeout_args[KEPT_ARGS] = { (uint64_t)client, 1000 };
    check("httpasm_client_timeout, without a connection", (const void *)httpasm_client_timeout, timeout_args, (int64_t)(uint32_t)-ENOTCONN);
    check("httpasm_client_open, where nobody listens", (const void *)httpasm_client_open, open_args, (int64_t)(uint32_t)-ECONNREFUSED);
    check("httpasm_client_open, again", (const void *)httpasm_client_open, open_args, (int64_t)(uint32_t)-EISCONN);
    check("httpasm_client_send, without a connection", (const void *)httpasm_client_send, send_args, (int64_t)(uint32_t)-ENOTCONN);
    check("httpasm_client_cancel", (const void *)httpasm_client_cancel, client_args, 0);
    check("httpasm_client_send, cancelled", (const void *)httpasm_client_send, send_args, (int64_t)(uint32_t)-ECANCELED);
    kept("httpasm_client_close", (const void *)httpasm_client_close, client_args, &failed);

    static httpasm_tls13_client_config tls;
    tls.random = httpasm_tls_random;
    tls.time = httpasm_tls_time;
    struct sockaddr_in at = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t length = sizeof at;
    pthread_t server;
    int listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (httpasm_tls13_client_config_init(&tls, NULL, NULL, 0, NULL, 0) != 0 || bind(listener, (struct sockaddr *)&at, sizeof at) != 0 || listen(listener, 1) != 0
        || getsockname(listener, (struct sockaddr *)&at, &length) != 0 || pthread_create(&server, NULL, no_tls, (void *)(intptr_t)listener) != 0) {
        printf("registers: FAILED: the client's TLS server did not start\n");
        return failed + 1;
    }
    address.port = ntohs(at.sin_port);
    client = httpasm_client_create();
    uint64_t tls_args[KEPT_ARGS] = { (uint64_t)client, (uint64_t)&address, 3000, (uint64_t)&tls, 0 };
    int refused = (int)kept("httpasm_client_open, over TLS", (const void *)httpasm_client_open, tls_args, &failed);
    if (refused > -HTTPASM_ERROR_TLS_ALERT || refused < -(HTTPASM_ERROR_TLS_ALERT + 255)) {
        printf("registers: FAILED: a handshake with a server that speaks no TLS was told as %d\n", refused);
        failed++;
    }
    httpasm_client_close(client);
    pthread_join(server, NULL);
    close(listener);
    return failed;
}

/* trailing: one streamed answer with fields behind it, as its three sides share it: the origin's thread, the worker (head(), on_body) and whoever waits. */
struct trailing {
    int listener;
    int failed;                                 /* the origin: its connection or a send failed */
    httpasm_upstream_stream *stream;            /* head()'s, valid until on_body's last call returned */
    int status;                                 /* on_body's last, or head()'s error */
    int64_t fields, uncounted, none;            /* what the calls in there answered: with a count, without, for no stream */
    uint64_t changed;                           /* the registers they did not keep, all of them together */
    uint32_t count, nobodys;
    uint8_t room[64];                           /* the body's */
    sem_t head, done;
};

/* trailing_origin: the origin's thread: one connection taken, an answer's head sent, and once head() has that - so that the rest is a body on its way, whose
 * reader asks for what came behind it - one chunk and two fields behind the last. The connection stays open: the caller closes it. Returns it, cast. */
static void *trailing_origin(void *context)
{
    static const char head[] = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", rest[] = "4\r\nbody\r\n0\r\ngrpc-status: 0\r\nx-second: 2\r\n\r\n";
    struct trailing *t = context;
    char request[1024];
    int s = accept(t->listener, NULL, NULL);
    if (recv(s, request, sizeof request, 0) <= 0 || send(s, head, sizeof head - 1, MSG_NOSIGNAL) != (ssize_t)sizeof head - 1)
        t->failed = 1;
    while (sem_wait(&t->head) != 0)
        ;
    if (send(s, rest, sizeof rest - 1, MSG_NOSIGNAL) != (ssize_t)sizeof rest - 1)
        t->failed = 1;
    return (void *)(intptr_t)s;
}

/* trailing_head: head(): the stream for the read that follows, or an error for whoever waits. */
static void trailing_head(void *context, httpasm_upstream_stream *stream, const httpasm_client_response *response, int error)
{
    struct trailing *t = context;
    (void)response;
    t->stream = stream;
    t->status = error;
    if (stream == NULL)
        sem_post(&t->done);
    sem_post(&t->head);                         /* for the origin's thread */
    sem_post(&t->head);                         /* for trailer_calls */
}

/* trailing_body: on_body, on the worker: the body's end is where the fields may be asked for. Each call leaves its registers' bits in changed: judged by
 * trailer_calls, for a check here would print from the worker. */
static int trailing_body(void *context, const uint8_t *octets, size_t length, int status)
{
    struct trailing *t = context;
    (void)octets;
    (void)length;
    if (status == 0)
        return 0;
    uint64_t changed = 0;
    const uint64_t counted[KEPT_ARGS] = { (uint64_t)t->stream, (uint64_t)&t->count }, uncounted[KEPT_ARGS] = { (uint64_t)t->stream }, nobodys[KEPT_ARGS] = { 0, (uint64_t)&t->nobodys };
    t->fields = kept_call((const void *)httpasm_upstream_trailers, counted, &changed);
    t->changed |= changed;
    t->uncounted = kept_call((const void *)httpasm_upstream_trailers, uncounted, &changed);
    t->changed |= changed;
    t->nobodys = 7;
    t->none = kept_call((const void *)httpasm_upstream_trailers, nobodys, &changed);
    t->changed |= changed;
    t->status = status;
    sem_post(&t->done);
    return 0;
}

/* trailer_calls: (M5's client, C5) httpasm_upstream_trailers under kept_call at the end of a streamed answer: two fields, the same without a count, and none of
 * no stream. Returns the failures. */
static int trailer_calls(void)
{
    static struct trailing t;
    struct sockaddr_in at = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t length = sizeof at;
    httpasm_upstream_member member;
    httpasm_upstream_options options;
    httpasm_server_options server_options;
    httpasm_request request;
    pthread_t origin;
    int error = 0;
    memset(&member, 0, sizeof member);
    memset(&options, 0, sizeof options);
    memset(&server_options, 0, sizeof server_options);
    memset(&request, 0, sizeof request);
    sem_init(&t.head, 0, 0);
    sem_init(&t.done, 0, 0);
    t.listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (bind(t.listener, (struct sockaddr *)&at, sizeof at) != 0 || listen(t.listener, 1) != 0 || getsockname(t.listener, (struct sockaddr *)&at, &length) != 0
        || pthread_create(&origin, NULL, trailing_origin, &t) != 0) {
        printf("registers: FAILED: the trailers' origin did not start\n");
        return 1;
    }
    member.address.family = AF_INET;
    member.address.port = ntohs(at.sin_port);
    member.address.address[0] = 127;
    member.address.address[3] = 1;
    options.members = &member;
    options.member_count = 1;
    options.flags = HTTPASM_UPSTREAM_FAIL_FAST;
    server_options.flags = HTTPASM_SERVER_NO_LISTEN;
    server_options.workers = 1;
    request.method = (const uint8_t *)"GET";
    request.method_length = 3;
    request.target = (const uint8_t *)"/";
    request.target_length = 1;
    request.authority = (const uint8_t *)"127.0.0.1";
    request.authority_length = 9;
    httpasm_server *server = httpasm_server_create(&server_options, &error);
    httpasm_upstream *upstream = httpasm_upstream_create(&options, &error);
    if (server == NULL || upstream == NULL || httpasm_server_start(server) != 0) {
        printf("registers: FAILED: the trailers' client did not start (%d)\n", error);
        return 1;                               /* (the origin's thread goes with the process) */
    }
    int posted = httpasm_upstream_post_streamed(server, upstream, &request, NULL, 0, HTTPASM_UPSTREAM_STREAM_PULL, trailing_head, trailing_body, &t);
    while (posted == 0 && sem_wait(&t.head) != 0)
        ;
    if (posted != 0) {                          /* (nobody connects, and no head() comes: the origin's thread goes on by this, and ends) */
        shutdown(t.listener, SHUT_RDWR);
        sem_post(&t.head);
    }
    if (posted == 0 && t.stream != NULL)
        posted = httpasm_upstream_read(server, t.stream, t.room, sizeof t.room, HTTPASM_UPSTREAM_READ_FILL);
    while (posted == 0 && sem_wait(&t.done) != 0)
        ;
    void *connection = NULL;
    pthread_join(origin, &connection);
    httpasm_server_stop(server);
    httpasm_server_destroy(server);
    httpasm_upstream_destroy(upstream);
    close((int)(intptr_t)connection);
    close(t.listener);
    if (posted == 0 && !t.failed && t.status == 1 && t.fields != 0 && t.count == 2 && t.uncounted == t.fields && t.none == 0 && t.nobodys == 0 && t.changed == 0)
        return 0;
    printf("registers: FAILED: httpasm_upstream_trailers: posted %d, status %d, %u fields at %llx, uncounted %llx, of no stream %u at %llx, changed bits 0x%llx\n", posted, t.status, t.count,
           (unsigned long long)t.fields, (unsigned long long)t.uncounted, t.nobodys, (unsigned long long)t.none, (unsigned long long)t.changed);
    return 1;
}

/* LENT: the octets of a body that is long enough to be lent (4 KiB at least; httpasm.h), and longer than a socket's first room for what is sent. */
#define LENT 100000

/* lending: what loan_calls' calls came to, as the handler, the worker that calls done() and loan_calls itself share it. */
struct lending {
    uint8_t body[LENT];
    int64_t refused, copied, flagged;           /* what the handler's three calls answered: a status that there is not, a short body, one with a flag */
    int refused_told, copied_told;              /* how often done() had been called when the first and the second of them returned */
    uint64_t changed;                           /* the registers that those calls did not keep, all of them together */
    _Atomic int told;                           /* how often done() was called */
    uint32_t flag;                              /* for a body that is lent without a function: becomes 1 (read once the server is gone) */
    httpasm_exchange *later;                    /* the exchange that loan_calls answers itself */
    sem_t deferred;                             /* it is there */
};

/* lend_told: done(): a body is the program's again. Counts, on whatever thread that is. */
static void lend_told(void *context)
{
    ((struct lending *)context)->told++;
}

/* lend: the server's handler, on its worker, for loan_calls' three requests: /short is refused first, with a status that there is not, and then answered with a
 * body that is copied all the same, so that done() is called before the call returns; /flag with one that is lent, a flag in done()'s place; /later is left to
 * loan_calls. The registers are judged there: a check here would print from the worker. */
static void lend(void *context, httpasm_exchange *exchange)
{
    struct lending *l = context;
    const httpasm_request *request = httpasm_exchange_request(exchange);
    uint64_t changed = 0;
    if (request->target_length == 6 && request->target[1] == 's') {
        const uint64_t none[KEPT_ARGS] = { (uint64_t)exchange, 600, 0, 0, (uint64_t)l->body, LENT, (uint64_t)lend_told, (uint64_t)l },
                       few[KEPT_ARGS] = { (uint64_t)exchange, 200, 0, 0, (uint64_t)l->body, 5, (uint64_t)lend_told, (uint64_t)l };
        l->refused = kept_call((const void *)httpasm_exchange_respond_borrowed, none, &changed);
        l->changed |= changed;
        l->refused_told = l->told;
        l->copied = kept_call((const void *)httpasm_exchange_respond_borrowed, few, &changed);
        l->changed |= changed;
        l->copied_told = l->told;
    } else if (request->target_length == 5) {
        const uint64_t flagged[KEPT_ARGS] = { (uint64_t)exchange, 200, 0, 0, (uint64_t)l->body, LENT, 0, (uint64_t)&l->flag };
        l->flagged = kept_call((const void *)httpasm_exchange_respond_borrowed, flagged, &changed);
        l->changed |= changed;
    } else if (httpasm_exchange_defer(exchange) == 0) {
        l->later = exchange;
        sem_post(&l->deferred);
    }
}

/* lend_asked: a GET of loan_calls' on a connection of its own, which the server closes behind the answer. A read of it waits ten seconds at the most: an answer
 * that does not come is a failure here, not a program that hangs. Returns the socket, or -1. */
static int lend_asked(uint16_t port, const char *target)
{
    char request[128];
    int length = snprintf(request, sizeof request, "GET %s HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", target);
    struct sockaddr_in at = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    struct timeval most = { .tv_sec = 10 };
    int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (s >= 0 && setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &most, sizeof most) == 0 && connect(s, (struct sockaddr *)&at, sizeof at) == 0
        && send(s, request, (size_t)length, MSG_NOSIGNAL) == length)
        return s;
    if (s >= 0)
        close(s);
    return -1;
}

/* lend_came: reads the answer on a socket of lend_asked's (-1: none) to the connection's end, and closes it. Returns 1 when it is a 200 that ends with the
 * body's first `length` octets, else 0. */
static int lend_came(int s, const uint8_t *body, size_t length)
{
    static uint8_t in[LENT + 1024];
    size_t have = 0;
    if (s < 0)
        return 0;
    for (ssize_t n; have < sizeof in && ((n = recv(s, in + have, sizeof in - have, 0)) > 0 || (n < 0 && errno == EINTR));)
        have += n > 0 ? (size_t)n : 0;
    close(s);
    return have > length + 12 && memcmp(in, "HTTP/1.1 200", 12) == 0 && memcmp(in + have - length, body, length) == 0;
}

/* loan_calls: (2026-12-30) httpasm_exchange_respond_borrowed under kept_call, in a handler (lend) and here, for an exchange that the handler deferred: each
 * answer comes whole, and done() was called once for each body that the server took and for none that it refused. Returns the failures (a check's own go
 * into `failures`). */
static int loan_calls(void)
{
    static struct lending l;
    httpasm_server_options options;
    int error = 0, came = 0;
    for (size_t i = 0; i < LENT; i++)
        l.body[i] = (uint8_t)(i * 31 + (i >> 8));
    memset(&options, 0, sizeof options);
    options.handler = lend;
    options.context = &l;
    options.workers = 1;
    options.address4 = htonl(INADDR_LOOPBACK);
    sem_init(&l.deferred, 0, 0);
    httpasm_server *server = httpasm_server_create(&options, &error);
    if (server == NULL || httpasm_server_start(server) != 0) {
        printf("registers: FAILED: the server that lends did not start (%d)\n", error);
        return 1;
    }
    uint16_t port = httpasm_server_port(server);
    came += lend_came(lend_asked(port, "/short"), l.body, 5);
    came += lend_came(lend_asked(port, "/flag"), l.body, LENT);
    int s = lend_asked(port, "/later");
    while (s >= 0 && sem_wait(&l.deferred) != 0)
        ;
    if (s >= 0) {
        const uint64_t args[KEPT_ARGS] = { (uint64_t)l.later, 200, 0, 0, (uint64_t)l.body, LENT, (uint64_t)lend_told, (uint64_t)&l };
        check("httpasm_exchange_respond_borrowed, from another thread", (const void *)httpasm_exchange_respond_borrowed, args, 0);
    }
    came += lend_came(s, l.body, LENT);
    httpasm_server_stop(server);
    httpasm_server_destroy(server);             /* (every body is this program's again now) */
    const int64_t refused = (int64_t)(uint32_t)-(HTTPASM_ERROR_RULE + HTTPASM_ERROR_STATUS);
    if (came == 3 && l.refused == refused && l.refused_told == 0 && l.copied == 0 && l.copied_told == 1 && l.flagged == 0 && l.flag == 1 && l.told == 2 && l.changed == 0)
        return 0;
    printf("registers: FAILED: httpasm_exchange_respond_borrowed: %d of 3 answers whole; a wrong status answered %lld (told %d), a short body %lld (told %d), a flag %lld (it is %u); "
           "told %d times, not 2; changed bits 0x%llx\n", came, (long long)l.refused, l.refused_told, (long long)l.copied, l.copied_told, (long long)l.flagged, l.flag, l.told,
           (unsigned long long)l.changed);
    return 1;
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
    failures += tunnel_calls();
    failures += idle_calls();
    failures += client_calls();
    failures += trailer_calls();
    failures += loan_calls();

    printf("registers: %s\n", failures == 0 ? "every call kept rbx, rbp, r12-r15, rsp and DF" : "FAILED");
    return failures == 0 ? 0 : 1;
}
