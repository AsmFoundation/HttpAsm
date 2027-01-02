/*
 * faults.c - the drivers' error paths (docs/DESIGN.md phase H step 3: "memory and connection
 * exhaustion"): allocations and system calls that fail, one at a time, at every point a whole
 * server's life reaches. No other test can reach these paths: on a healthy machine nothing fails.
 *
 * The scenario: a server created and started (one worker by default, loopback - since M4 step 6a
 * on 127.0.0.1 and ::1 both, each family's listener opened under every failure), then on it: an
 * HTTP/1.1 request; a deferred one (answered from another thread); a chunked 40 KB upload
 * with a trailer, echoed (the input and the output grow); (M4 step 6b) then HTTP over QUIC on the
 * same server's UDP side (options.quic; quic_peer.h's client of the library's own QUIC
 * connection): an hq-interop request over IPv4, and a deferred one answered with 256 KiB from
 * another thread over IPv6, then (M4 step 7c) the same two over HTTP/3 - a GET whose encoder
 * stream's instruction comes cut, a POST with a body and trailers deferred and answered with
 * 256 KiB (outcome 14 when QUIC did not serve) - and (M4 step 8b) HTTP/3's pushes on clients that
 * allow them, as HTTP/2's below (three promised in a handler, one posted from a thread); then an
 * HTTP/2 request; an HTTP/2 connection
 * carrying a deferred request and an upload whose head continues in a CONTINUATION frame, whose
 * 20 KB body comes in two DATA frames and which ends with trailers; and one asking for an answer
 * whose 64 KB head takes CONTINUATION frames and for a 256 KiB answer past its stream's first
 * window (the rest waits, copied, for the WINDOW_UPDATE that follows); (M4 step 8) and one asking
 * for pushes: two promised in its handler (one answered at once, one from a thread), one promised
 * from a thread after a defer (the promise posted to the worker). (Since 7c QUIC comes
 * before HTTP/2: the worker's decoding scratch, which HTTP/2 and HTTP/3 share, is made by the
 * worker's first connection of either - here HTTP/3's, so its allocations fail in turn there,
 * and HTTP/2's on the HTTPS server below, whose HTTP/2 over TLS is its first.) Then the
 * httpasm client's own requests (a small answer, one whose 64 KB head outgrows the client's
 * input, a 256 KiB one, and one whose own 5 KB head outgrows its output), (M4 step 9d) the same
 * client over HTTP/3 (h3_client_steps: httpasm_client_connect_quic, a POST echoed, three requests in
 * one httpasm_client_send_many, a request whose 4,100 fields outgrow its list's room; outcome 15 when
 * it went unanswered) and, in the same step, (M4 step 12c) over hq-interop (hq_client_steps: a key
 * update whose rounds poll, a 256 KiB answer, two requests in one send_many), the stop and the destroy. Then HTTPS (M2 step 5): a second server under a TLS configuration (tickets issued),
 * the httpasm client's same four requests over TLS (httpasm_client_connect_tls: the handshake,
 * the records both ways, the sessions its tickets give) and (M5's client, C5) a content of 100,000
 * octets echoed, which its TLS layer seals in a buffer of its own, an HTTP/2 request over TLS through the
 * engine as a client of its own (ALPN h2), an HTTP/1.1 request in the clear on the HTTPS port
 * (answered with an alert), and that server's stop and destroy. A sweep entry may run the HTTPS
 * steps first (scenario_https_first), so a system call's first calls are TLS paths' too.
 * Then the trust stores (M3 step 6b): a PEM file and a directory loaded (httpasm_trust_store_load)
 * and the system's (httpasm_trust_store_load_system, SSL_CERT_FILE and SSL_CERT_DIR pointed at the
 * same files by main), each store freed - the loaders' allocations (the text's growth, the
 * directory listing's buffer, the store) and their system calls (openat, read, getdents64) - and
 * the CRL stores (M3 step 7d): a DER CRL file and a directory holding the same CRL as PEM
 * (httpasm_crl_store_load: the records' growth, the PEM blocks decoded, the store sized for them),
 * first when a sweep entry asks (scenario_trust_first), so their calls are among a call's first.
 * Each directory is loaded alone too, and while only allocations fail (no system call), a load
 * that succeeds must hold every entry its files hold: memory's failure fails a load (-5), never
 * passes an entry over as an unreadable file is - a store answering without a CRL its directory
 * holds reads "unknown" where it should read "revoked" (SCENARIO_PARTIAL, a failure; found by the
 * step 7d mutation run, whose t7 - the directory loop's memory check gone - passed every test).
 * And the fetches (M3 step 7d), against the cleartext server: a GET of /big (the client's input
 * growing under httpasm_client_limit's bound and deadline: its polls), one of an empty path with a
 * query too long for the fetch's frame (its target on the heap), one through getaddrinfo
 * ("localhost": the resolver's own allocations and system calls), and an OCSP request as GET and
 * as POST. And the online verification (7d's second part), against the same server serving
 * online_pki.h's PKI: an object whose verification asks both responders (each response kept),
 * answers again from its cache, and fetches the CA from caIssuers; and one with NO_OCSP whose
 * verification fetches both CRLs into the cache's store (its room allocated, the second CRL added
 * in place) - every allocation behind them failed in turn: the object's, a fetched body's, the
 * entries' array's growth, the store's room.
 * (M5) And the upstream client (upstream_steps), its origin the cleartext server: posted GETs over
 * HTTP/1.1, a cancel, /forward sent upstream by the server's own handler, G2's proxy; then (C3d
 * step 4) its HTTP/2 - an H2C member on the same server (GETs of /, /large-head and /huge, a POST
 * echoed, /huge streamed both ways: h2c_steps) and a scripted origin of this program's own whose
 * bursts put each frame the client answers with where its output must grow (origin_steps) - and,
 * on the HTTPS server, its TLS members (tls_member_steps; C3d step 4: one speaking h2 alone, one
 * offering both protocols, downgraded and then adopted), (C5) the first two with a content of
 * 100,000 octets as well. (C4b) And its HTTP/3, right after its
 * HTTP/2: an H3 member on the same server's UDP side (h3_member_steps: GETs over both families, a
 * 64 KB head, 2 MiB bodies whole and streamed, a POST echoed, an upload in pieces small and large)
 * and a scripted QUIC origin of this program's own that answers a request while its content is
 * still on its way (h3_origin_steps: what the server had not acknowledged is copied then, so a lent
 * body can go back - the one allocation of the client's that no sound server makes it need).
 * (C4c) And its race of HTTP/3 and TCP, each side alone in turn: a raced member on the HTTPS server,
 * where nothing answers over UDP (tls_race_steps), and one on the scripted QUIC origin, where nothing
 * answers over TCP (h3_origin_race). (C4d) And a second connection beside a full one, over HTTP/2 and
 * over HTTP/3 (more_gets), whose every failure leaves its request to the first. (C4e) And HTTP/3 connections that resume the
 * session of the one before, a GET in their early data (h3_origin_early_gets). (C5) And its ways through a proxy
 * (tunnel_steps, tls_tunnel_steps): this program's own (proxy_peer.h) for tunnels - CONNECT refused twice and answered by
 * on_tunnel, SOCKS 5 with a user name, the origin's TLS inside a proxy's -, and the scenario's servers for a proxy that reads
 * the requests, in the clear and over TLS. And more upstreams at once than a worker has room for by itself (pool_steps), whose
 * table grows then. And a cookie store (cookie_steps), which asks for memory at its creation and as
 * it grows: after each refusal it must be as it was, and take the same cookie once memory is there again.
 * And last (2026-12-28) a server that delivers into a ring, whose clients send several requests without waiting for the
 * answers (pipeline_steps): the buffer in which the worker hands them over together, the answers that wait for their turn in it, one for which
 * there is no room and which ends the connection while the others are out, and a client that leaves then.
 * And (2026-12-31) a server that speaks HTTP/2 alone and a client of HTTP/1.1, who is told so (one_version_steps) or, without
 * memory for the words, is closed.
 * And (2026-12-31) a server whose program judges its clients' certificates from another thread (judge_steps): one client that is let in, and whose request has the program
 * ask for the address that it speaks to, and one that is gone by then.
 * Without memory for the question a client is refused, for nobody could judge it: none is served that nobody asked about, and what the program kept
 * with a connection comes back once (SCENARIO_JUDGED).
 * And (2026-12-31) the same over QUIC, by a server that speaks HTTP/3 alone and has the kernel choose its port (alone_steps).
 * And answers whose 256 KiB the servers send from this program's memory (2026-12-30: lend, httpasm_exchange_respond_borrowed), from a handler
 * and from another thread: in a pipeline over HTTP/1.1, over HTTP/2 past their windows, over HTTP/3, the first two over TLS as well, and from the ring, out of their order and
 * to a client that leaves. Whatever fails, each body that a server took is this program's again when that server is gone, told once (SCENARIO_LENT).
 * And (2027-01-02) answers in parts (parts_steps, httpasm_exchange_part), given by a thread of their own over every version: with a head that outgrows the room beside its request, parts that are
 * copied and lent, small and large, past the client's windows, and fields behind them; and answers that break off in the middle, or before they began. A part that is refused for memory took nothing
 * and is given again; what the worker has no memory for ends that answer, and whoever makes it goes on to its end.
 * And nothing is ever written behind a block that the library asked for, one that could not grow least of all (GUARD).
 *
 *   1. Allocation failures. This program defines malloc, calloc and realloc (they interpose on
 *      the C library's for the whole process, libhttpasm.so included) and counts the calls; the
 *      scenario runs to count them, then once per allocation in a child process where that
 *      allocation returns NULL. Every child must end by itself - the scenario succeeding, or
 *      an API call reporting the failure - never by a signal, and within 20 s. An allocation
 *      is named so that it is the same one in every run: by its thread's role - the scenario's
 *      own thread (the server's create, start, stop and destroy, the client), or any other (the
 *      worker, the threads that answer deferred requests) -, the scenario's step (each
 *      connection is one), its call site (the return address into the code that asked) and
 *      which call of that site it is. Ordinals named a different site from run to run, and some
 *      were never failed: a count shared by both roles missed the client's third (the worker
 *      accepts while the client allocates), and a count over the other threads missed the
 *      HTTP/2 answer's copy (an earlier output grew in one step or two as the socket took the
 *      octets), both 2026-11-26. The scenario's own thread kept its ordinals then, taken to
 *      allocate in one order - it does not: in 3 of 48 runs (2026-12-22, eight at once on four
 *      CPUs) the upstream client's cancel had the dynamic loader allocate once more, and every
 *      later ordinal named the next allocation, so a site one child alone reaches went unfailed
 *      in about one run of seventeen: the TLS client's block, in the coverage gate's CI run
 *      51119306531. "faults sites" prints the steps' sites, with their calls over three runs. A step ends when its
 *      request's answer comes, so what the worker allocates after an answer's done() would be named by whichever
 *      thread is quicker: the block that replaces /vast's 17 MiB input fell under the next step in some runs, and the
 *      sweep passed over it when the counting run and the child disagreed (the gate's CI run 51237615055, 2026-12-23).
 *      Such a request shares its step with the next one (upstream_steps), and "faults sites MS" finds such
 *      allocations: it enters each step after MS milliseconds of rest, and a site its listing holds under another
 *      step than the plain listing does is one.
 *      (M5's client, C4e, 2026-12-23) And nothing leaks: free is interposed too, every block the library asked for is
 *      followed (blocks), and at a scenario's end - its servers, clients, upstreams and stores destroyed - none may be
 *      left, in this part and in the others: a child that leaves one prints where it was asked for and fails.
 *   2. System-call failures, lasting. For each system call the server and the client make, a
 *      child installs a seccomp filter that fails every call of it with an errno (EMFILE,
 *      ENOMEM, ENOBUFS, ...), then runs the scenario; again it must end by itself. (M4 step 9d)
 *      Three of them with the HTTP/3 client's step first, so its own reads, polls and sends meet
 *      them (lasting_call's h3client): a client that polled again after a read it cannot take
 *      would spin past the child's CPU limit.
 *   4. System-call failures, one at a time. A filter that fails every call reaches only the
 *      first site that makes it. Here a seccomp user-notification filter (SECCOMP_RET_USER_NOTIF)
 *      hands each call of one system call to a supervisor thread of the child, which lets every
 *      call go on (SECCOMP_USER_NOTIF_FLAG_CONTINUE) but the k-th, which it fails with an errno;
 *      a first run counts the calls, then k takes every value. So each call site meets its own
 *      failure, transient ones (EINTR, EAGAIN, ECONNABORTED) included, which a lasting filter
 *      could only turn into a spin. (M5, 2026-12-22) A numbered call is no way to a site whose
 *      number the runs' timing moves: the QUIC client's key update makes three polls after 2 to
 *      26 others, so 3 to 5 of the 48 children met one of them, and now and then a run's none -
 *      so that call fails by its place instead (update_poll_check). (M5's client, C5, 2026-12-25) And so do two
 *      connects of the upstream client's, which one instruction makes for every dial there is: the one by which a
 *      dial that a proxy refused goes on over another connection, and TCP's in a race (connect_check). And over 24 counting runs of
 *      each call, 16 sites fell outside every child's number now and then - the TLS server's
 *      first recvfrom, call 1 or 2 as the client's own went before or after it, in one gate run
 *      of four -, so after the numbered calls every site the counting run met has one more
 *      child, which fails the first call from there whatever its number: the notification
 *      names the instruction that made the call, and the library makes its calls itself.
 * A child's exit status says how far its scenario got. A signal, a hang, or a child that spun
 * (more than CHILD_CPU_LIMIT seconds of CPU: a worker woken again and again by something it
 * cannot act on, such as a listener whose accept4 keeps failing) fails the test.
 *   3. Descriptor exhaustion, on each backend: a server whose process can open only 4 more
 *      descriptors, and 12 connections from another process. Accepting stops at the limit:
 *      the server must rest (its CPU over a second stays near zero, where a spinning worker
 *      uses the whole second), then take the waiting connections once descriptors free, and
 *      answer the request that waited in the backlog. And a stop that begins while the
 *      listener rests: the stop closes the listener, the rest ends during the stop (a request
 *      in progress holds it), and the resumed watch must not touch the closed listener; the
 *      request is answered and the stop returns. (M4 step 6a) The exhaustion again with both
 *      families: the server listens on 127.0.0.1 and ::1, the connections alternate between
 *      them and the waiting request comes over IPv6 - one listener meets EMFILE while the
 *      other's poll stays armed (io_uring), every listener rests, and the rest's end arms only
 *      what is not armed already; the waiting request is answered all the same.
 *
 * (M4 step 6b) The cleartext server takes two QUIC requests (IPv4, then IPv6), and (M4 step 7c) two
 * HTTP/3 ones the same way (outcome 14 when any goes unserved). A failure QUIC recovers from - one send the kernel refused, one receive
 * interrupted or out of memory, the microsecond wait missing for good - must leave them served:
 * there outcome 14 fails the child as a hang does (quic_must_serve), where elsewhere it is the
 * evidence that the failure reached the datapath.
 *   5. (M4 step 6b) The datapath's own rules, under the conditions they answer, each in one child
 *      that must serve the scenario whole: a route that cannot segment (the supervisor reads each
 *      sendmmsg call's messages and refuses every one asking for GSO with EIO, as the kernel does
 *      on a device without checksum offload: the worker must send them datagram by datagram and
 *      ask for no segmentation after the flush that met the refusal); a full send buffer on such
 *      a route (one run of messages refused with EAGAIN: its rest dropped, not sent from its next
 *      message; the next run taken in part: its rest sent again from its next message);
 *      (M5's client, C5) a kernel that does not know the option UDP_SEGMENT, as gVisor's, which refuses every train,
 *      the server's and the upstream client's, with EINVAL, and the question for the option's value too (every train
 *      must go datagram by datagram, and no worker ask for another), and a kernel that knows it and refuses each worker
 *      one train (that one alone must be cut, and the same worker's next ones asked for as before); and
 *      every deferred answer's first call refused for memory (the exchange
 *      answerable again: a second call must succeed, over HTTP/1.1, HTTP/2 and QUIC); (M5's client, C5) and
 *      clients that never get the 64 KiB into which they seal a large content (seal.asm), whose records are smaller
 *      then and more, and whose every request must be answered all the same. (Where they do get them they must not keep
 *      them: every scenario here asks, while a request waits for its answer, while an upload waits for its next piece and
 *      while a connection has no request, whether one is still out - seal_gone.) The
 *      send-path children also read every message's ECN field (its IP_TOS or IPV6_TCLASS cmsg):
 *      never CE - a sender never marks it (RFC 3168 5) - nor ECT(1) or any DSCP bit (the server
 *      marks ECT(0) alone), and ECT(0) at least once (the server's ECN testing, RFC 9000 13.4.2).
 *      (2027-01-01) And an HTTP/2 connection with more requests open than it has places for by itself, on a server whose limits allow them: without memory for more
 *      places it ends with INTERNAL_ERROR, behind every answer that came before, and the next connection is served (streams_check, on both backends). A promise of the server's that finds no
 *      place is not made, and its connection goes on. And without a random number there is no such server.
 *      (2027-01-01) And three HTTP/2 clients whose time is over just when their server gets no memory for a PING, for a 408 or for a reset (late_check, on both backends): what it cannot say it
 *      does not say, and each connection ends all the same. A judge that went on as if it had said it would hold such a client for good. The same over HTTP/3 (late_h3_child), where a request that is
 *      too slow loses its stream and nothing else: one for which there is no 408 is reset, and its client idles from then on; where there is no memory either to tell the client's encoder that a
 *      section was not read, its connection ends; and who idles is told so, for which no memory is needed.
 *
 * Exit status: 0 when every child ended by itself and the exhaustion checks held; 1 with the
 * failing ones listed. "faults exhaustion" (M4 step 6a) runs part 3 alone, in seconds: the quick
 * check of a change to the listeners' resting (mutation testing's). (M4 step 6b) "faults sweep
 * NAME" runs one entry of part 4 whole and "faults lasting NAME" one call of part 2, by the names
 * the reports print: a mutation run's judges of one datapath's failures; "faults gso", "faults
 * eagain", "faults defer-nomem" and (M5's client, C5) "faults no-option", "faults one-train" and
 * "faults seal", and (2027-01-01) "faults streams" and "faults late" run part 5's checks one by one.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <link.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "httpasm.h"
#include "online_pki.h"
#include "proxy_peer.h"                 /* (C5) the proxy that tunnel_steps' and tls_tunnel_steps' dials go through */
#include "quic_peer.h"                  /* (M4 step 6b) the scenario's QUIC client, and the server's QUIC configuration */
#include "revocation.h"

/* (2026-12-18, one address type everywhere: httpasm_client_connect and _tls took an IPv4 address and a port before)
 * 127.0.0.1 with a port, as the library's httpasm_address holds it: the family, the port in host order, the four
 * octets in network order, the rest zero. */
static httpasm_address loopback_address(uint16_t port)
{
    httpasm_address a;
    memset(&a, 0, sizeof a);
    a.family = AF_INET;
    a.port = port;
    uint32_t octets = htonl(INADDR_LOOPBACK);
    memcpy(a.address, &octets, sizeof octets);
    return a;
}

/* loopback6_address: (C4b) ::1 with a port, as loopback_address gives 127.0.0.1. */
static httpasm_address loopback6_address(uint16_t port)
{
    httpasm_address a;
    memset(&a, 0, sizeof a);
    a.family = AF_INET6;
    a.port = port;
    memcpy(a.address, &in6addr_loopback, sizeof in6addr_loopback);
    return a;
}

/* (M4 step 6b) A QUIC step's whole time (quic_peer.h's qp_get): a loopback handshake and request take milliseconds;
 * under a lasting failure that keeps QUIC from serving, each step waits this long, within the child's 20 s. */
#define QUIC_STEP_MS 2000

#ifndef SYS_epoll_pwait2
#define SYS_epoll_pwait2 441                /* (Linux 5.11; older C library headers lack its name) */
#endif
#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103                     /* (M4 step 6b) GSO's cmsg type at IPPROTO_UDP (linux/udp.h; Linux 4.18) */
#endif

/* ---- 1. The allocator: glibc's own entry points, with a countdown. */
extern void *__libc_malloc(size_t);
extern void *__libc_calloc(size_t, size_t);
extern void *__libc_realloc(void *, size_t);
extern void *__libc_memalign(size_t, size_t);
extern void __libc_free(void *);

static _Atomic long allocations;     /* every allocation so far, both roles */

/* main_thread: 1 on the thread that runs main and so the scenario (the server's create, start,
 * stop and destroy, the client), 0 on every other (the worker, the threads answering deferred
 * requests). A child inherits 1: fork copies only the calling thread, main's. */
static _Thread_local int main_thread;

/* The scenario's own thread's allocations so far, and the other threads': the count's report
 * only. Their order is no identity (an ordinal over the others named a different allocation
 * from run to run: the h2_send_out copy of the HTTP/2 window step came 80th, 81st or 82nd in
 * the instrumented build, and the three children failing those met it in none of them,
 * 2026-11-26; the scenario's own thread's moved by one when the loader allocated in the
 * cancel's step, 2026-12-22); fails() keys them by role, step and call site instead (below). */
static long main_allocations;
static _Atomic long other_allocations;

/* The roles an allocation's thread has (the first key of its name): the server's threads and
 * any other the scenario or the library starts, or the scenario's own. */
enum { ROLE_OTHERS, ROLE_SCENARIO, ROLES };

/* STEPS: the scenario steps the site tables have room for (step 0 is before the first; a step
 * past the last would share its row, and its sites would be named alike). The scenario takes 21:
 * its server's create and start, its ten raw connections, the client's, the fetches (M3 step
 * 7d), the online verification (7d's second part), its stop and destroy; the HTTPS server's
 * create and start, its client, its HTTP/2 and its cleartext connections, its stop and destroy;
 * the trust and CRL stores' loads. (M5's merge of phase G, 2026-12-12) The upstream client's five
 * (upstream_steps) took it past 24, the room before - which had silently merged the last steps'
 * sites into one row (the sites listing showed /forward's allocations under "the trust stores'
 * loads"): 40 then - the scenario took 39 with the cancel's step (2026-12-14) -; 44 since the TLS member's step
 * (2026-12-16), which makes it 40, room for four more; (C3d step 4) 56 since the client's HTTP/2 steps - the H2C
 * member's four, the scripted origin's two, the TLS members' two that speak h2 -, which make it 48; (C4b) 64 since its
 * HTTP/3 steps - the H3 member's four, the scripted QUIC origin's two -, which make it 54, room for ten more; (C4c)
 * the race's two make it 56, and 55 since /vast and the request after it are one step (2026-12-23); (C4d) 57 with one
 * connection more beside a full one, over HTTP/2 and over HTTP/3; (C4e) 58 with sessions resumed; (C5) 64 with the five
 * through proxies and the one with a pinned connection, and 80 since; 65 with the cookie store; (2026-12-28) 68 with
 * the server that has a ring; (2026-12-30) 74 with the five whose answers are lent and the ring's server for two of them;
 * (2026-12-31) 76 with the server of one version, 79 with the one whose program judges its clients' certificates, and 82 with the one that does so over
 * HTTP/3 alone: 96 since. */
#define STEPS 96

/* step: the scenario's step, moved on by its own thread alone (step_enter) and only once the
 * server's threads are done with the step before: every step is one connection, and the next
 * begins after it closed, by which time the worker allocates nothing more for it (it closed
 * the socket last) and its answering thread, if any, has handed its answer over. step_names:
 * each step's name, for the reports. */
static _Atomic int step;
static const char *step_names[STEPS];

/* step_rest_ms: ("faults sites MS", 2026-12-23) how long step_enter rests before the scenario moves on, so that every
 * worker has done what follows an answer's done(); 0, as every other run has it: none. */
static int step_rest_ms;

/* notify_gone: the errno that ended a sweep child's supervisor loop (section 4; 0 while it
 * runs, and in children without one). A supervisor gone leaves every later call of its system
 * call waiting for an answer that never comes - the hung dump (hung_dump) names it, since the
 * thread it would show is gone. */
static _Atomic int notify_gone;

/* SITES: the call sites one role's table holds in one step. The other threads allocate from about a
 * dozen, the scenario's own from up to 30 (the fetches' step: the resolver's); a call no slot can take
 * is not counted and the count run fails (sites_full). */
#define SITES 48

/* site: one call site of one role's threads in one step: its return address (0: a free slot),
 * set once by whichever thread meets it first, and how many calls came from it so far. */
struct site {
    _Atomic uintptr_t address;
    _Atomic long calls;
};
static struct site sites[ROLES][STEPS][SITES];
static _Atomic int sites_full;

/* The allocation that fails: call fail_call (1-based) from the call site fail_site, in step
 * fail_step (-1: none), on a thread of role fail_role. Set in a child before its scenario, read
 * by the server's threads, which start after it. */
static int fail_role = ROLE_OTHERS;
static int fail_step = -1;
static uintptr_t fail_site;
static long fail_call;

/* fail_next_here: (M4 step 6b) non-zero when this thread's next allocation is to fail, once -
 * armed by respond_later around a deferred answer's first call (part 5), cleared by the failure
 * or by respond_later after the call. Thread-local: only the answering thread's own allocation
 * fails, whatever the worker allocates meanwhile. */
static _Thread_local int fail_next_here;

/* starved_thread: (C4b) the thread (its kernel ID) whose next allocation is to fail, once, or 0: the one whose system call
 * the supervisor just failed under an entry marked STARVED - set before that call returns, so the thread meets it. */
static _Atomic int starved_thread;

/* seal_nomem: (M5's client, C5) non-zero in part 5's check of clients without a buffer for whole records (seal_check): every allocation of
 * SEAL_BUFFER octets is refused (malloc). Set in the parent before the child's fork, inherited. SEAL_BUFFER is seal.asm's SEAL_ROOM, and nothing
 * else in the library asks for as many: seal_check fails where nobody asked for them any more. seal_counts: in memory shared with the parent
 * while seal_check runs, how many each step asked for (STEPS). */
#define SEAL_BUFFER 65908
static int seal_nomem;
static _Atomic long *seal_counts;

/* seal_blocks: (M5's client, C5) those buffers that are out, each from its malloc to its free: one for each layer of TLS that has a large content to
 * send, a handful in this scenario. seal_kept: 1 once seal_gone found one where none may be; the scenario's answer is SCENARIO_KEPT then. */
static _Atomic uintptr_t seal_blocks[16];
static _Atomic int seal_kept;

/* SEAL_IDLE_MS: (M5's client, C5) how long a connection without a request stays open where seal_gone asks for its buffer: longer than that waits. One that
 * closes gives its buffer back with all else that it has, and by default (keepalive_ms) it did so after five seconds, just before the look gave up: a client
 * that kept the buffers of its idle connections passed. */
#define SEAL_IDLE_MS 60000

/* seal_made, seal_freed: a buffer is out; p is freed, whatever it was. */
static void seal_made(void *p)
{
    for (size_t i = 0; i < sizeof seal_blocks / sizeof seal_blocks[0]; i++) {
        uintptr_t none = 0;
        if (atomic_compare_exchange_strong(&seal_blocks[i], &none, (uintptr_t)p))
            return;
    }
    atomic_store(&seal_kept, 1);                /* (more than the scenario ever has at once) */
}

static void seal_freed(void *p)
{
    for (size_t i = 0; p != NULL && i < sizeof seal_blocks / sizeof seal_blocks[0]; i++) {
        uintptr_t held = (uintptr_t)p;
        if (atomic_compare_exchange_strong(&seal_blocks[i], &held, 0))
            return;
    }
}

/* seal_gone: waits until none of those buffers is out, five seconds at the most, and notes it where one stays (seal_kept). Called when all that a client
 * had to say has left it, which gives them back within its next few instructions: a connection that kept them would hold 64 KiB, inside a proxy's TLS
 * twice as many, for as long as its server thinks or its writer writes. (Asked here, where the program follows every block: a test in C# shares its
 * heap with .NET's compiler, and passed with buffers that were never given back.) A request that waits for its answer does so for a second at the most: it
 * ends unanswered then, and the scenario is not whole; the line after half a second says why. who: what waits, for the report. */
static void seal_gone(const char *who)
{
    for (int ms = 0; ms < 5000; ms++) {
        int out = 0;
        for (size_t i = 0; i < sizeof seal_blocks / sizeof seal_blocks[0]; i++)
            out += atomic_load(&seal_blocks[i]) != 0;
        if (out == 0)
            return;
        if (ms == 500)
            fprintf(stderr, "faults: %s has its buffer for whole records still, after half a second\n", who);
        usleep(1000);
    }
    atomic_store(&seal_kept, 1);
    fprintf(stderr, "faults: %s keeps its buffer for whole records\n", who);
}

/* site_call: counts one call from the return address `address` in the role's table of step s, and
 * returns which call of that site this is (1-based), or 0 when the table is full. Lock-free: the
 * worker and an answering thread allocate at once. A slot is claimed by compare-and-swap from 0, so
 * two threads meeting one new site share one slot, and a thread whose claim lost to another
 * site moves on to the next. Per site, calls come in one order whatever the threads' interleaving:
 * the one thread that makes them makes them in its own order. (A table a role: the scenario's
 * thread and the worker may ask from one site at once - the C library's own, above all.) */
static long site_call(int role, int s, uintptr_t address)
{
    struct site *table = sites[role][s];
    for (int i = 0; i < SITES; i++) {
        uintptr_t seen = atomic_load(&table[i].address);
        if (seen == 0) {
            uintptr_t expected = 0;
            if (atomic_compare_exchange_strong(&table[i].address, &expected, address))
                return atomic_fetch_add(&table[i].calls, 1) + 1;
            seen = expected;
        }
        if (seen == address)
            return atomic_fetch_add(&table[i].calls, 1) + 1;
    }
    atomic_store(&sites_full, 1);
    return 0;
}

/* fails: counts an allocation under its thread's role, and says whether this one is to fail
 * (errno is then ENOMEM, as a real allocator's failure leaves it: glibc's pthread_create
 * asserts that it does): call fail_call from fail_site in step fail_step on a thread of
 * fail_role, which names one allocation in every run however the worker, the answering threads
 * and the socket's pace interleave, and whatever the C library allocated before it.
 *   caller  the return address of the allocator's caller: its call site. */
static int fails(const void *caller)
{
    atomic_fetch_add(&allocations, 1);
    if (fail_next_here) {
        /* (M4 step 6b) part 5's deferred answer: its thread's next allocation fails, once (respond_later) */
        fail_next_here = 0;
        errno = ENOMEM;
        return 1;
    }
    int starved = atomic_load(&starved_thread);
    if (starved != 0 && starved == (int)syscall(SYS_gettid)) {
        atomic_store(&starved_thread, 0);
        errno = ENOMEM;
        return 1;
    }
    if (main_thread)
        main_allocations++;
    else
        atomic_fetch_add(&other_allocations, 1);
    int role = main_thread ? ROLE_SCENARIO : ROLE_OTHERS;
    int s = atomic_load(&step);
    long call = site_call(role, s, (uintptr_t)caller);
    if (role != fail_role || s != fail_step || (uintptr_t)caller != fail_site || call != fail_call)
        return 0;
    errno = ENOMEM;
    return 1;
}

/* debug_alloc: 1 in the debug modes ("faults alloc-main STEP SITE CALL", "faults alloc-other STEP
 * SITE CALL"), which print the code that made the failing allocation (failed_from). */
static int debug_alloc;

/* site_lookup: one dl_iterate_phdr walk's question and answer, for site_name (an address in,
 * the object holding it out) and for site_address (an object's file name in, its load bias
 * out). */
struct site_lookup {
    uintptr_t address;          /* site_name: the address asked about */
    const char *name;           /* site_address: the file name asked about (no directory) */
    size_t name_length;
    const char *found;          /* the object's file name, without its directory */
    uintptr_t bias;             /* its load bias: an address minus it is the object's own */
};

/* object_holding: dl_iterate_phdr's callback for site_name: whether this object's loaded
 * segments hold lookup->address (1 ends the walk). Returns 1 when found, 0 to go on. */
static int object_holding(struct dl_phdr_info *info, size_t size, void *data)
{
    (void)size;
    struct site_lookup *lookup = data;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        uintptr_t start = info->dlpi_addr + ph->p_vaddr;
        if (ph->p_type == PT_LOAD && lookup->address >= start && lookup->address < start + ph->p_memsz) {
            const char *slash = strrchr(info->dlpi_name, '/');
            lookup->found = info->dlpi_name[0] == 0 ? "faults" : slash != NULL ? slash + 1 : info->dlpi_name;
            lookup->bias = info->dlpi_addr;
            return 1;
        }
    }
    return 0;
}

/* object_named: dl_iterate_phdr's callback for site_address: whether this object's file name
 * (without its directory; the program itself is "faults") is lookup->name. Returns 1 when it
 * is (its bias in lookup->bias), 0 to go on. */
static int object_named(struct dl_phdr_info *info, size_t size, void *data)
{
    (void)size;
    struct site_lookup *lookup = data;
    const char *slash = strrchr(info->dlpi_name, '/');
    const char *name = info->dlpi_name[0] == 0 ? "faults" : slash != NULL ? slash + 1 : info->dlpi_name;
    if (strlen(name) != lookup->name_length || memcmp(name, lookup->name, lookup->name_length) != 0)
        return 0;
    lookup->bias = info->dlpi_addr;
    return 1;
}

/* site_name: writes a call site as OBJECT+OFFSET ("libhttpasm.so+0x1f2e"): its object's file
 * name and the object's own address of it, the address `nm -n` and objdump print, so the
 * function is found from it even where it is hidden (libhttpasm.so exports only its API).
 * Allocation-free, so failed_from may call it inside the allocator: dl_iterate_phdr walks the
 * loaded objects without allocating, and the text goes to the caller's buffer. */
static void site_name(uintptr_t address, char *out, size_t size)
{
    struct site_lookup lookup = { .address = address };
    if (dl_iterate_phdr(object_holding, &lookup) == 1)
        snprintf(out, size, "%s+%#lx", lookup.found, (unsigned long)(address - lookup.bias));
    else
        snprintf(out, size, "%#lx", (unsigned long)address);
}

/* site_address: the address an OBJECT+OFFSET name stands for in this process (the inverse of
 * site_name, for the debug mode's command line). Returns 0 when the text has no '+' or no
 * loaded object has that name. */
static uintptr_t site_address(const char *text)
{
    const char *plus = strchr(text, '+');
    if (plus == NULL)
        return 0;
    struct site_lookup lookup = { .name = text, .name_length = (size_t)(plus - text) };
    if (dl_iterate_phdr(object_named, &lookup) != 1)
        return 0;
    return lookup.bias + (uintptr_t)strtoul(plus + 1, NULL, 0);
}

/* failed_from: in the debug modes, prints the call site of the allocation that fails, as
 * site_name writes it. Allocation-free (it runs inside the allocator): the line is formatted on
 * the stack and written with write(2). */
static void failed_from(const void *caller)
{
    if (!debug_alloc)
        return;
    char where[160];
    char line[224];
    site_name((uintptr_t)caller, where, sizeof where);
    int n = snprintf(line, sizeof line, "faults: the failing allocation came from %s\n", where);
    if (n > 0 && write(2, line, (size_t)n) < 0)
        return;
}

/* ---- The library's blocks (M5's client, C4e): each one it asked for and has not freed yet, with where it asked. */

/* BLOCKS: the slots of the table, a power of two well past the blocks a scenario asks for in all (some 5,000): a slot freed is
 * not empty again before the next scenario (BLOCK_GONE), so that a search goes on past it. */
#define BLOCKS 65536
#define BLOCK_GONE ((uintptr_t)1)

/* GUARD: (2026-12-30) so many octets behind each block are this program's, though whoever asked for the block is not told of them: GUARDED in each from its making to its end, when they are looked at
 * (block_gone). An answer written into a buffer that did not grow shows there, and nowhere else: what lies behind a block is another's or nobody's, and mostly nothing comes of it. */
#define GUARD 32
#define GUARDED 0xA5

/* blocks: open addressing by the block's address, lock-free: the scenario's thread, the workers and the answering threads ask and free at
 * once. A block has one owner, so nothing else touches its slot between its making and its freeing. */
static struct block {
    _Atomic uintptr_t address;          /* 0: never used; BLOCK_GONE: freed; else the block */
    _Atomic uintptr_t site;             /* the return address into the library */
    _Atomic size_t octets;              /* what was asked for: the guard lies behind so many */
} blocks[BLOCKS];
static _Atomic int blocks_full;         /* non-zero: a block found no slot: raise BLOCKS */

/* The library's code, [library_start, library_end): a block asked for from there is the library's own (library_find). Others - the C
 * library's, this program's - are not followed. */
static uintptr_t library_start, library_end;

/* library_segments: dl_iterate_phdr's callback for library_find: takes the loaded extent of libhttpasm.so, and ends the walk there. */
static int library_segments(struct dl_phdr_info *info, size_t size, void *unused)
{
    (void)size;
    (void)unused;
    if (strstr(info->dlpi_name, "libhttpasm.so") == NULL)
        return 0;
    library_start = UINTPTR_MAX;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        uintptr_t start = info->dlpi_addr + ph->p_vaddr, end = start + ph->p_memsz;
        if (ph->p_type != PT_LOAD)
            continue;
        library_start = start < library_start ? start : library_start;
        library_end = end > library_end ? end : library_end;
    }
    return 1;
}

/* library_find: where the library lies, before anything is followed. Returns 0, or -1: it is not loaded under its name (nothing would
 * be followed, and every scenario pass). */
static int library_find(void)
{
    return dl_iterate_phdr(library_segments, NULL) == 1 ? 0 : -1;
}

/* block_slot: where a search for a block begins (the addresses are multiples of 16; the multiplier is 2^64 over the golden ratio). */
static size_t block_slot(uintptr_t address)
{
    return (size_t)((uint64_t)address * 0x9E3779B97F4A7C15u >> 48) & (BLOCKS - 1);
}

/* block_made: follows a block the library asked for: p, of n octets with room for a guard behind them, from caller; nothing for a NULL or another's. */
static void block_made(void *p, size_t n, const void *caller)
{
    if (p == NULL || (uintptr_t)caller < library_start || (uintptr_t)caller >= library_end)
        return;
    memset((uint8_t *)p + n, GUARDED, GUARD);
    size_t at = block_slot((uintptr_t)p);
    for (size_t tried = 0; tried < BLOCKS; tried++, at = (at + 1) & (BLOCKS - 1)) {
        uintptr_t held = atomic_load(&blocks[at].address);
        if (held > BLOCK_GONE)
            continue;
        if (atomic_compare_exchange_strong(&blocks[at].address, &held, (uintptr_t)p)) {
            atomic_store(&blocks[at].site, (uintptr_t)caller);
            atomic_store(&blocks[at].octets, n);
            return;
        }
    }
    atomic_store(&blocks_full, 1);
}

/* guard_look: a followed block of n octets, asked for from site, is about to go: says how far something was written behind it and ends the process by a signal, which every part of this program
 * judges as a failure (abort), wherever that was found; nothing where the guard is whole. */
static void guard_look(const uint8_t *p, size_t n, uintptr_t site)
{
    size_t last = GUARD;
    while (last > 0 && p[n + last - 1] == GUARDED)
        last--;
    if (last == 0)
        return;
    char where[160];
    site_name(site, where, sizeof where);
    fprintf(stderr, "faults: %zu%s octets were written behind a block of %zu, asked for at %s\n", last, last == GUARD ? " or more" : "", n, where);
    abort();
}

/* block_gone: p is about to be freed, or moved by realloc: no longer followed, and nothing was written behind it (guard_look). Returns the site it was asked for from, and its octets in *n where n is
 * not NULL, or 0: a block nobody follows. Before the free, not after: the address may be another thread's new block the moment it is free. */
static uintptr_t block_gone(void *p, size_t *n)
{
    size_t at = block_slot((uintptr_t)p);
    for (size_t tried = 0; p != NULL && tried < BLOCKS; tried++, at = (at + 1) & (BLOCKS - 1)) {
        uintptr_t held = atomic_load(&blocks[at].address);
        if (held == 0)
            break;
        if (held == (uintptr_t)p) {
            uintptr_t site = atomic_load(&blocks[at].site);
            size_t octets = atomic_load(&blocks[at].octets);
            atomic_store(&blocks[at].address, BLOCK_GONE);
            guard_look(p, octets, site);
            if (n != NULL)
                *n = octets;
            return site;
        }
    }
    return 0;
}

/* blocks_reset: a scenario begins: what was asked for before it (main's configurations, a run before) is not its to free. Only the
 * scenario's thread is running. */
static void blocks_reset(void)
{
    for (size_t i = 0; i < BLOCKS; i++)
        atomic_store(&blocks[i].address, 0);
}

/* blocks_left: a scenario ended: prints every block of the library's that is still there, by where it was asked for. Returns how many (1
 * at least when the table was too small to tell). Only the scenario's thread is running. */
static long blocks_left(void)
{
    long left = 0;
    for (size_t i = 0; i < BLOCKS; i++) {
        if (atomic_load(&blocks[i].address) <= BLOCK_GONE)
            continue;
        char where[160];
        site_name(atomic_load(&blocks[i].site), where, sizeof where);
        if (left++ < 8)
            fprintf(stderr, "faults: a block asked for at %s was never freed\n", where);
    }
    if (atomic_load(&blocks_full)) {
        fprintf(stderr, "faults: more than %d blocks: raise BLOCKS\n", BLOCKS);
        left++;
    }
    return left;
}

/* late_nomem, late_refused: (2027-01-01) while the first is set, no thread but the scenario's own gets any memory (late_child), and how often one was refused. */
static _Atomic int late_nomem;
static _Atomic long late_refused;

/* late_refuses: whether the allocation at hand is one of those: counted then, and errno set. */
static int late_refuses(void)
{
    if (main_thread || !atomic_load(&late_nomem))
        return 0;
    atomic_fetch_add(&late_refused, 1);
    errno = ENOMEM;
    return 1;
}

/* guarded: what to ask the C library for so that a guard fits behind n octets: n itself where that is past what a size can say, which no allocator has either. */
static size_t guarded(size_t n)
{
    return n > SIZE_MAX - GUARD ? n : n + GUARD;
}

/* The allocator's entry points, interposed on the C library's for the whole process (the
 * executable's definitions come first in symbol lookup, libhttpasm.so's calls included). Each
 * passes its caller's return address to fails(): the call site that keys an allocation; and what it gives
 * the library is followed until it is freed (blocks), with a guard behind it. */
void *malloc(size_t n)
{
    if (late_refuses())
        return NULL;
    if (n == SEAL_BUFFER && seal_counts != NULL) {
        atomic_fetch_add(&seal_counts[atomic_load(&step)], 1);
        if (seal_nomem) {
            errno = ENOMEM;
            return NULL;
        }
    }
    if (!fails(__builtin_return_address(0))) {
        void *p = __libc_malloc(guarded(n));
        block_made(p, n, __builtin_return_address(0));
        if (n == SEAL_BUFFER && p != NULL)
            seal_made(p);
        return p;
    }
    failed_from(__builtin_return_address(0));
    return NULL;
}

/* refused_places, places_refused: (2027-01-01) the table of an HTTP/2 connection's streams that gets no memory, by how many places it has (0: none; streams_child sets it while its server
 * rests), and how often one was refused. places_held: the last such table that was given, until it is freed. */
static _Atomic size_t refused_places;
static _Atomic long places_refused;
static _Atomic uintptr_t places_held;

/* PLACE_OCTETS: what h2_room (h2.asm) asks for with each place: the stream's address and two entries of the index behind them. Nobody else in the library asks calloc for records of 24 octets;
 * streams_child fails where nobody asks for these any more. */
#define PLACE_OCTETS 24

void *calloc(size_t count, size_t n)
{
    if (late_refuses())
        return NULL;
    if (n == PLACE_OCTETS && count != 0 && count == atomic_load(&refused_places)) {
        atomic_fetch_add(&places_refused, 1);
        errno = ENOMEM;
        return NULL;
    }
    if (!fails(__builtin_return_address(0))) {
        size_t octets;
        if (__builtin_mul_overflow(count, n, &octets))
            octets = SIZE_MAX;                  /* (none has so many: NULL, as the C library's own look at the product says) */
        void *p = __libc_calloc(1, guarded(octets));
        block_made(p, octets, __builtin_return_address(0));
        if (n == PLACE_OCTETS)
            atomic_store(&places_held, (uintptr_t)p);
        return p;
    }
    failed_from(__builtin_return_address(0));
    return NULL;
}

void *realloc(void *p, size_t n)
{
    if (late_refuses())
        return NULL;
    if (!fails(__builtin_return_address(0))) {
        size_t before = 0;
        uintptr_t site = block_gone(p, &before);
        void *q = __libc_realloc(p, n == 0 ? 0 : guarded(n));   /* (0 octets: it is freed) */
        if (q != NULL)
            block_made(q, n, __builtin_return_address(0));
        else if (site != 0 && n != 0)
            block_made(p, before, (const void *)site);  /* (it stayed as it was) */
        return q;
    }
    failed_from(__builtin_return_address(0));
    return NULL;
}

void free(void *p)
{
    uintptr_t held = (uintptr_t)p;
    if (p != NULL)
        (void)atomic_compare_exchange_strong(&places_held, &held, 0);
    block_gone(p, NULL);
    seal_freed(p);
    __libc_free(p);
}

/* posix_memalign: the TLS blocks' allocator (the server's connections, the client's), counted
 * and failed as the others: glibc's own posix_memalign never calls the malloc above, so without
 * this its failures would go untried. Returns 0 with *p set, or ENOMEM (*p left as it was, as
 * POSIX has it). */
int posix_memalign(void **p, size_t alignment, size_t n)
{
    if (fails(__builtin_return_address(0))) {
        failed_from(__builtin_return_address(0));
        return ENOMEM;
    }
    void *q = __libc_memalign(alignment, guarded(n));
    if (q == NULL)
        return ENOMEM;
    block_made(q, n, __builtin_return_address(0));
    *p = q;
    return 0;
}

/* step_reset: empties the site tables and returns to step 0 (the server's create and start), at
 * a scenario's start: a child inherits the count run's tables from the parent, and must count
 * its own calls from zero. Only the scenario's thread is running then. */
static void step_reset(void)
{
    for (int role = 0; role < ROLES; role++) {
        for (int s = 0; s < STEPS; s++) {
            for (int i = 0; i < SITES; i++) {
                atomic_store(&sites[role][s][i].address, 0);
                atomic_store(&sites[role][s][i].calls, 0);
            }
        }
    }
    step_names[0] = "the server's create and start";
    atomic_store(&step, 0);
}

/* step_enter: the scenario moves on to its next step, `name`. Called by the scenario's thread
 * only between connections (step), so no other thread is allocating for the step before - or, where a
 * connection is kept, after a request whose answer leaves the worker nothing to allocate once its done()
 * has run (upstream_steps' /vast is followed by one for that). The last table takes any step past STEPS
 * (never: STEPS has room for more than the scenario has). Rests first when asked to (step_rest_ms). */
static void step_enter(const char *name)
{
    if (step_rest_ms != 0)
        usleep((useconds_t)step_rest_ms * 1000);
    int s = atomic_load(&step) + 1;
    if (s >= STEPS)
        s = STEPS - 1;
    step_names[s] = name;
    atomic_store(&step, s);
}

/* ---- The scenario. */

/* The scenario's server options, set before a run (a child inherits them from the parent,
 * which sets them for each pass): its workers (0: one per CPU, which reads the affinity mask)
 * and HTTPASM_SERVER_* flags. */
static uint32_t scenario_workers = 1;
static uint16_t scenario_flags;

/* sealed_body: (M5's client, C5) a content of more than a client's TLS layer holds in its own output, and of more than one flush of its buffer for
 * whole records (seal.asm) takes: what each kind of client sends to /echo over TLS. Its octets are of no matter: the records' tags tell a wrong
 * one, or one out of its place. */
static const uint8_t sealed_body[100000];

/* /big's answer: large enough that the output grows and the client's input does too. */
static uint8_t big_body[256 << 10];

/* defer_nomem: (M4 step 6b) non-zero in part 5's deferred-answer check (defer_check): every
 * deferred answer's first call meets an allocation failure, and an answer refused for memory is
 * given again (respond_later). Set in the parent before the child's fork, inherited. */
static int defer_nomem;

/* defer_counts: (M4 step 6b) in memory shared with the parent during defer_check: [0] the
 * deferred answers refused for memory, [1] those the second call then gave. */
static _Atomic long *defer_counts;

/* respond_later: a deferred exchange's answer of 200, from its own thread (answer_later,
 * answer_big_later). An answer refused for memory (-ENOMEM) posted nothing and leaves the exchange
 * answerable (exchange.asm), and the exchange - its connection with it - is held until it is answered: so it is
 * given again, as whoever defers an exchange owes it an answer (until 2026-12-23 it was given up, and the leak check
 * told). (M4 step 6b) Under defer_nomem the call's first allocation fails (fail_next_here), and the second call must
 * succeed: defer_check counts both.
 *   exchange  the deferred exchange; fields, count  its fields; body, length  its body. */
static void respond_later(httpasm_exchange *exchange, const httpasm_field *fields, size_t count, const uint8_t *body,
                          size_t length)
{
    fail_next_here = defer_nomem;
    int r = httpasm_exchange_respond(exchange, 200, fields, count, body, length);
    fail_next_here = 0;                         /* (a call that allocated nothing leaves it armed) */
    if (r != -ENOMEM)
        return;
    if (defer_nomem)
        atomic_fetch_add(&defer_counts[0], 1);
    if (httpasm_exchange_respond(exchange, 200, fields, count, body, length) == 0 && defer_nomem)
        atomic_fetch_add(&defer_counts[1], 1);
}

/* lent_taken, lent_over: (2026-12-30) how many bodies this scenario's servers took by httpasm_exchange_respond_borrowed, and how often one of them said that
 * such a body is this program's again (lent_done): the same number once the servers are gone, whatever failed (scenario). */
static _Atomic long lent_taken, lent_over;

/* LENT_LEAST: so many a run lends in which nothing fails, those aside whose client leaves: two over each of HTTP/1.1, HTTP/2 and HTTP/3, two over TLS, four
 * from the ring; and (2027-01-02) as parts of an answer two over each of the three, and two over TLS. A run that lends fewer would try nothing (main). */
#define LENT_LEAST 20

/* lent_done: done(): counts into its context, lent_over. */
static void lent_done(void *context)
{
    atomic_fetch_add((_Atomic long *)context, 1);
}

/* lend: answers an exchange with big_body's first length octets, which the library is to send from where they lie. Counted before the call - the scenario may be over
 * before a thread that answered does anything more - and taken back where the call took nothing. Returns what the call did. */
static int lend(httpasm_exchange *exchange, size_t length)
{
    atomic_fetch_add(&lent_taken, 1);
    int r = httpasm_exchange_respond_borrowed(exchange, 200, NULL, 0, big_body, length, lent_done, &lent_over);
    if (r != 0)
        atomic_fetch_sub(&lent_taken, 1);
    return r;
}

/* lend_from_here: as respond_later, the body lent: given again where the first call was refused for memory, which took nothing and sent nothing (under
 * defer_nomem that is the loan's own block; the sweeps refuse the posted answer's as well). */
static void lend_from_here(httpasm_exchange *exchange, size_t length)
{
    fail_next_here = defer_nomem;
    int r = lend(exchange, length);
    fail_next_here = 0;
    if (r != -ENOMEM)
        return;
    if (defer_nomem)
        atomic_fetch_add(&defer_counts[0], 1);
    if (lend(exchange, length) == 0 && defer_nomem)
        atomic_fetch_add(&defer_counts[1], 1);
}

/* lend_later: as answer_big_later, the body lent (lend_from_here). Returns NULL. */
static void *lend_later(void *exchange)
{
    lend_from_here(exchange, sizeof big_body);
    return NULL;
}

/* answer_later: answers a deferred exchange from this thread, with a field, as a handler's
 * worker pool would (respond_later). Returns NULL. */
static void *answer_later(void *exchange)
{
    static const httpasm_field field = { (const uint8_t *)"x-later", (const uint8_t *)"yes", 7, 3, 0, 0, 0 };
    respond_later(exchange, &field, 1, (const uint8_t *)"later", 5);
    return NULL;
}

/* answer_big_later: as answer_later, with big_body: the answer outgrows the connection's
 * output when the worker appends it. Returns NULL. */
static void *answer_big_later(void *exchange)
{
    respond_later(exchange, NULL, 0, big_body, sizeof big_body);
    return NULL;
}

/* (M4 step 8) The promised requests: GET of each path (the authority and scheme the exchange's own). */
static const httpasm_request pushed = { .method = (const uint8_t *)"GET", .method_length = 3,
                                        .target = (const uint8_t *)"/pushed", .target_length = 7 };
static const httpasm_request pushed_later = { .method = (const uint8_t *)"GET", .method_length = 3,
                                              .target = (const uint8_t *)"/pushed-later", .target_length = 13 };
static const httpasm_request pushed_posted = { .method = (const uint8_t *)"GET", .method_length = 3,
                                               .target = (const uint8_t *)"/pushed-posted", .target_length = 14 };
/* (M4 step 8c) A promise /push's handler leaves unanswered, for the library to cancel - HTTP/2's RST_STREAM CANCEL,
 * HTTP/3's CANCEL_PUSH (whose chunk's allocation the sweeps then fail in turn too). */
static const httpasm_request pushed_dropped = { .method = (const uint8_t *)"GET", .method_length = 3,
                                                .target = (const uint8_t *)"/pushed-dropped", .target_length = 15 };
/* (M4 step 8) A promise whose field block outgrows everything the worker framed before it (/large-head's 64 KB head
 * included): its encoding grows the worker's scratch and its PUSH_PROMISE and CONTINUATIONs the connection's output, so
 * both allocations are h2_promise's own and fail in turn (set up by build_messages: the field's value). */
static uint8_t push_large_value[80000];
static const httpasm_field push_large_field = { (const uint8_t *)"x-large", push_large_value, 7, sizeof push_large_value, 0, 0, 0 };
static const httpasm_request pushed_large = { .method = (const uint8_t *)"GET", .method_length = 3,
                                              .target = (const uint8_t *)"/pushed-large", .target_length = 13,
                                              .fields = (httpasm_field *)&push_large_field, .field_count = 1 };

/* push_later: (M4 step 8) from a thread of its own, a deferred exchange pushes /pushed-posted - the promise posted to the
 * worker (h2.asm's ha_h2_push off the worker) - and answers the promise, then the exchange (respond_later, both). A push
 * refused under injection (NULL) leaves the exchange answerable: it is answered all the same. Returns NULL. */
static void *push_later(void *exchange)
{
    httpasm_exchange *promise = httpasm_exchange_push(exchange, &pushed_posted);
    if (promise != NULL)
        respond_later(promise, NULL, 0, (const uint8_t *)"posted", 6);
    respond_later(exchange, NULL, 0, (const uint8_t *)"ok", 2);
    return NULL;
}

/* target_is: whether the request-target (or :path) is exactly path. */
static int target_is(const httpasm_request *r, const char *path)
{
    size_t n = strlen(path);
    return r->target_length == n && memcmp(r->target, path, n) == 0;
}

/* /large-head's field value: 64,000 octets, a head past the client's 16 KiB input and the
 * connection's 16 KiB output (HTTP/1.1), and past one HTTP/2 frame (CONTINUATION follows). */
static uint8_t large_value[64000];

/* part_give: (2027-01-02) a part of an answer (httpasm_exchange_part), given again where the first call was refused for memory: that took nothing, and the exchange is as it was (under defer_nomem
 * it is the call's first allocation that fails, as with respond_later). What is lent is counted as lend counts it. Returns what the last call did. */
static int64_t part_give(httpasm_exchange *exchange, const httpasm_answer_part *given)
{
    httpasm_answer_part part = *given;
    int lent = (part.flags & HTTPASM_PART_LENT) != 0;
    if (lent) {
        part.done = lent_done;
        part.context = &lent_over;
    }
    int64_t r = -ENOMEM;
    for (int again = 0; again < 2 && r == -ENOMEM; again++) {
        if (lent)
            atomic_fetch_add(&lent_taken, 1);
        fail_next_here = again ? 0 : defer_nomem;
        r = httpasm_exchange_part(exchange, &part);
        fail_next_here = 0;
        if (lent && r < 0)
            atomic_fetch_sub(&lent_taken, 1);
        if (defer_nomem && (again ? r >= 0 : r == -ENOMEM))
            atomic_fetch_add(&defer_counts[again], 1);
    }
    return r;
}

/* part_break: (2027-01-02) ends an exchange without the rest of its answer, or without any of it (httpasm_exchange_abort): asked again where there was no memory for that, which
 * only an exchange can lack that has neither begun nor asked for an event. */
static void part_break(httpasm_exchange *exchange)
{
    fail_next_here = defer_nomem;
    int r = httpasm_exchange_abort(exchange, 2);
    fail_next_here = 0;
    if (r != -ENOMEM)
        return;
    if (defer_nomem)
        atomic_fetch_add(&defer_counts[0], 1);
    if (httpasm_exchange_abort(exchange, 2) == 0 && defer_nomem)
        atomic_fetch_add(&defer_counts[1], 1);
}

/* /parts' content: its first part's octets, so many small ones, all of big_body lent, a copied one that waits behind that, a small one, and the last, lent as well. */
#define PARTS_FIRST 5
#define PARTS_SMALL 20
#define PARTS_SMALL_COUNT 12
#define PARTS_COPIED 30000
#define PARTS_LAST 5000
#define PARTS_LENGTH ((long)(PARTS_FIRST + PARTS_SMALL_COUNT * PARTS_SMALL + sizeof big_body + PARTS_COPIED + PARTS_SMALL + PARTS_LAST))

/* parts_later: (2027-01-02) /parts' answer, from a thread of its own: everything that an answer in parts may have. Its head outgrows the room beside its request, and the fields behind its
 * content a frame. It asks for events twice: before it begins, which makes what they need here, and behind the large part, so that the worker has one to tell once that has left. Returns NULL. */
static void *parts_later(void *exchange)
{
    static const httpasm_field head = { (const uint8_t *)"x-large", large_value, 7, 5000, 0, 0, 0 };
    static const httpasm_field behind[2] = { { (const uint8_t *)"x-status", (const uint8_t *)"0", 8, 1, 0, 0, 0 },
                                             { (const uint8_t *)"x-large", large_value, 7, 20000, 0, 0, 0 } };
    httpasm_answer_part part;
    memset(&part, 0, sizeof part);
    (void)httpasm_exchange_watch(exchange, HTTPASM_EVENT_GONE, 0, NULL);     /* (without memory for that nobody hears of anything, and the answer comes all the same) */
    part.flags = HTTPASM_PART_BEGIN;
    part.status = 200;
    part.fields = &head;
    part.field_count = 1;
    part.length = HTTPASM_LENGTH_UNKNOWN;
    part.octets = big_body;
    part.size = PARTS_FIRST;
    if (part_give(exchange, &part) < 0) {
        respond_later(exchange, NULL, 0, (const uint8_t *)"none", 4);
        return NULL;
    }
    part.flags = 0;
    part.size = PARTS_SMALL;
    for (int i = 0; i < PARTS_SMALL_COUNT; i++)
        (void)part_give(exchange, &part);
    part.flags = HTTPASM_PART_LENT;
    part.size = sizeof big_body;
    (void)part_give(exchange, &part);
    (void)httpasm_exchange_watch(exchange, HTTPASM_EVENT_GONE | HTTPASM_EVENT_ROOM, 0, NULL);
    part.flags = 0;
    part.size = PARTS_COPIED;
    (void)part_give(exchange, &part);
    part.size = PARTS_SMALL;
    (void)part_give(exchange, &part);
    part.flags = HTTPASM_PART_END | HTTPASM_PART_LENT;
    part.size = PARTS_LAST;
    part.trailers = behind;
    part.trailer_count = 2;
    if (part_give(exchange, &part) < 0)
        part_break(exchange);
    return NULL;
}

/* parts_broken: (2027-01-02) /parts-broken's answer, from a thread of its own: it breaks off while what was lent to it is under way. Returns NULL. */
static void *parts_broken(void *exchange)
{
    httpasm_answer_part part;
    memset(&part, 0, sizeof part);
    part.flags = HTTPASM_PART_BEGIN | HTTPASM_PART_LENT;
    part.status = 200;
    part.length = HTTPASM_LENGTH_UNKNOWN;
    part.octets = big_body;
    part.size = sizeof big_body;
    (void)part_give(exchange, &part);
    part_break(exchange);
    return NULL;
}

/* parts_never: (2027-01-02) /parts-never's, which breaks off before it began. Returns NULL. */
static void *parts_never(void *exchange)
{
    part_break(exchange);
    return NULL;
}

/* parts_told: how many events the worker has told (parts_heard). */
static _Atomic long parts_told;

/* parts_heard: the event function of parts_steps' server, on its worker. context, event: nothing here. */
static void parts_heard(void *context, void *event)
{
    (void)context;
    (void)event;
    atomic_fetch_add(&parts_told, 1);
}

/* (M5's merge of phase G, 2026-12-12) /huge's answer: 2 MiB, past the upstream client's mapping threshold (1 MiB): the
 * input that reads it grows once, straight to the message, into a mapping of its own (upstream.asm's input_grow; since
 * 2026-12-14 a Content-Length body's input is made its size at once), which the connection keeps for its next answer
 * while it is in use (input_shrink) - the upstream steps' calls the sweeps fail in turn. */
static uint8_t huge_body[2 << 20];

/* (M5's C1 buffer study, 2026-12-14) /vast's answer: 17 MiB, past HA_UP_KEEP_INPUT (16 MiB). Asked right after /huge on
 * the same kept connection, its input is /huge's kept mapping, grown by mremap - the scenario's one mremap of an
 * upstream input, now that a Content-Length body's own input never grows in steps - and given back the moment the
 * answer is done (munmap and a fresh 16 KiB block: no idle connection holds more than 16 MiB). Under the allocation
 * sweep that block's failure closes the connection, and the next request dials again. Static, as /huge's: zeroed, its
 * length all the step checks. */
static uint8_t vast_body[17 << 20];

/* The upstream /forward sends to (upstream_steps sets it around its /forward step; NULL otherwise: /forward is then
 * answered as any other target). */
static httpasm_upstream *forward_upstream;

/* forward_done: /forward's done() (httpasm_exchange_send's), on the exchange's worker: relays the upstream's status and
 * body, or answers 502 with no answer (a failure the sweeps made, or the upstream's) - and so when the relayed answer is
 * refused for memory: the exchange is held until one is taken. */
static void forward_done(void *context, httpasm_exchange *exchange, const httpasm_client_response *response, int error)
{
    (void)context;
    (void)error;
    if (response == NULL
        || httpasm_exchange_respond(exchange, response->head.status, NULL, 0, response->body, response->body_length) == -ENOMEM)
        httpasm_exchange_respond(exchange, 502, NULL, 0, NULL, 0);
}

/* own_credentials: (M5's client, C5) an Authorization (RFC 7617 2's example, nobody's). A request that has one is wiped wherever its octets are
 * freed, by instructions that no other request runs. Three of the scenario's have it: one that a handler sends (forward), one whose HTTP/2 output
 * grows, so that it moves to a block of its own and the old one is wiped (h2c_steps: output_reserve), and one whose lent body's rest is
 * copied when the answer comes first (origin_lent: uh2_stream_head). (Nobody writes it: httpasm_request.fields is no pointer to const.) */
static httpasm_field own_credentials = {
    (const uint8_t *)"Authorization", (const uint8_t *)"Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==", 13, 34, 0, 0, 0
};

/* forward: /forward's handling - the exchange's request sent upstream as a GET of /big (its 256 KiB answer relayed by
 * forward_done), every allocation of the send (the record and its block, the worker's pool and its arrays, the timer
 * heap, the connection) failed in turn by the sweeps; a refused send is answered 502 at once, as a handler must. */
static void forward(httpasm_exchange *exchange)
{
    httpasm_request request;
    memset(&request, 0, sizeof request);
    request.method = (const uint8_t *)"GET";
    request.method_length = 3;
    request.target = (const uint8_t *)"/big";
    request.target_length = 4;
    request.authority = (const uint8_t *)"a";
    request.authority_length = 1;
    request.fields = &own_credentials;
    request.field_count = 1;
    if (httpasm_exchange_send(exchange, forward_upstream, &request, NULL, 0, forward_done, NULL) != 0)
        httpasm_exchange_respond(exchange, 502, NULL, 0, NULL, 0);
}

/* The online verification's PKI (online_pki.h), made for the cleartext server's port once it
 * listens (cleartext_steps), served by handler; 0 before. Static: making it allocates nothing. */
static on_pki online_pki;

/* local_right: (2026-12-31) whether httpasm_exchange_local says what it has to of a client over loopback: its address with the server's port, or, where the kernel
 * did not answer, -ENOTCONN and nothing written. Anything else is said, and the child ended by a signal, which judge() reports: no failure has that outcome.
 *   exchange  the request. */
static void local_right(const httpasm_exchange *exchange)
{
    httpasm_address here, none;
    memset(&here, 0, sizeof here);
    memset(&none, 0, sizeof none);
    int told = httpasm_exchange_local(exchange, &here);
    uint32_t loopback = htonl(INADDR_LOOPBACK);
    if (told == 0 ? here.family == AF_INET && here.port != 0 && memcmp(here.address, &loopback, 4) == 0 : told == -ENOTCONN && memcmp(&here, &none, sizeof here) == 0)
        return;
    fprintf(stderr, "faults: httpasm_exchange_local answered %d, with family %u, port %u\n", told, here.family, here.port);
    abort();
}

/* handler: "/echo" answers the body it got, "/big" big_body, "/large-head" "ok" under a 64 KB
 * field, "/defer" and "/defer-big" defer and answer from a thread of their own, small or
 * big_body (inline when no thread can be made: under injection pthread_create fails, and a
 * deferred exchange nobody answers would hold its connection until the stop); (2026-12-30) "/lent" and
 * "/lent-later" big_body as well, lent (without memory for that "/lent" is a 503); (2026-12-31) "/local" "ok", once the
 * program has asked which address the client speaks to (local_right); (2027-01-02) "/parts", "/parts-broken" and "/parts-never" an answer in parts, whole or not (parts_later, parts_broken, parts_never); the online PKI's
 * routes (online_pki.h: its certificates, CRLs and responses); anything else "ok". */
static void handler(void *context, httpasm_exchange *exchange)
{
    (void)context;
    const httpasm_request *r = httpasm_exchange_request(exchange);
    void *(*later)(void *) = target_is(r, "/defer") ? answer_later : target_is(r, "/defer-big") ? answer_big_later
                           : target_is(r, "/lent-later") ? lend_later : target_is(r, "/parts") ? parts_later
                           : target_is(r, "/parts-broken") ? parts_broken : target_is(r, "/parts-never") ? parts_never : NULL;
    size_t online_length = 0;
    const uint8_t *online_body = online_pki.port != 0 ? on_pki_route(&online_pki, r->target, r->target_length, &online_length) : NULL;
    if (online_body != NULL) {
        httpasm_exchange_respond(exchange, 200, NULL, 0, online_body, online_length);
    } else if (target_is(r, "/echo")) {
        size_t length = 0;
        const uint8_t *body = httpasm_exchange_body(exchange, &length);
        if (length >= sizeof sealed_body && r->version == 11)
            seal_gone("a request that waits for its answer");       /* (C5; over HTTP/2 a stream is open, and the next content may come) */
        httpasm_exchange_respond(exchange, 200, NULL, 0, body, length);
    } else if (target_is(r, "/big")) {
        httpasm_exchange_respond(exchange, 200, NULL, 0, big_body, sizeof big_body);
    } else if (target_is(r, "/lent")) {
        if (lend(exchange, sizeof big_body) == -ENOMEM)
            httpasm_exchange_respond(exchange, 503, NULL, 0, NULL, 0);
    } else if (target_is(r, "/local")) {
        local_right(exchange);
        httpasm_exchange_respond(exchange, 200, NULL, 0, (const uint8_t *)"ok", 2);
    } else if (target_is(r, "/huge")) {
        httpasm_exchange_respond(exchange, 200, NULL, 0, huge_body, sizeof huge_body);
    } else if (target_is(r, "/vast")) {
        httpasm_exchange_respond(exchange, 200, NULL, 0, vast_body, sizeof vast_body);
    } else if (target_is(r, "/forward") && forward_upstream != NULL) {
        forward(exchange);
    } else if (target_is(r, "/session")) {
        static const httpasm_field ntlm = { (const uint8_t *)"www-authenticate", (const uint8_t *)"NTLM", 16, 4, 0, 0, 0 };
        httpasm_exchange_respond(exchange, 401, &ntlm, 1, (const uint8_t *)"no", 2);
    } else if (target_is(r, "/large-head")) {
        static const httpasm_field large = { (const uint8_t *)"x-large", large_value, 7, sizeof large_value, 0, 0, 0 };
        httpasm_exchange_respond(exchange, 200, &large, 1, (const uint8_t *)"ok", 2);
    } else if (target_is(r, "/push")) {
        /* (M4 step 8) Three pushes in the handler - /pushed and /pushed-large (an 80 KB promise) answered at once,
         * /pushed-later deferred and answered from a thread of its own (inline when none can be made) - (8c) and a
         * fourth, /pushed-dropped, left neither, which the library cancels when the handler returns; then the page: a
         * refused push (NULL) changes nothing. */
        (void)httpasm_exchange_push(exchange, &pushed_dropped);
        httpasm_exchange *now = httpasm_exchange_push(exchange, &pushed);
        if (now != NULL)
            httpasm_exchange_respond(now, 200, NULL, 0, (const uint8_t *)"pushed", 6);
        httpasm_exchange *large = httpasm_exchange_push(exchange, &pushed_large);
        if (large != NULL)
            httpasm_exchange_respond(large, 200, NULL, 0, (const uint8_t *)"large", 5);
        httpasm_exchange *promise = httpasm_exchange_push(exchange, &pushed_later);
        if (promise != NULL && httpasm_exchange_defer(promise) == 0) {
            pthread_t t;
            if (pthread_create(&t, NULL, answer_later, promise) == 0)
                pthread_detach(t);
            else
                answer_later(promise);
        }
        httpasm_exchange_respond(exchange, 200, NULL, 0, (const uint8_t *)"ok", 2);
    } else if (target_is(r, "/push-later") && httpasm_exchange_defer(exchange) == 0) {
        pthread_t t;                            /* (M4 step 8) the push from another thread: push_later */
        if (pthread_create(&t, NULL, push_later, exchange) == 0)
            pthread_detach(t);
        else
            push_later(exchange);
    } else if (later != NULL && httpasm_exchange_defer(exchange) == 0) {
        pthread_t t;
        if (pthread_create(&t, NULL, later, exchange) == 0)
            pthread_detach(t);
        else
            later(exchange);
    } else {
        httpasm_exchange_respond(exchange, 200, NULL, 0, (const uint8_t *)"ok", 2);
    }
}

/* exchange_raw: one connection to the port: sends the octets, half-closes, reads to the close
 * (each wait 1 s at most: a loopback exchange takes milliseconds, and under a lasting failure -
 * every accept4 failing, say - each of the scenario's ten connections waits its full time, which
 * must stay within the child's 20 s alarm). Returns the octets read, or -1 when the connection
 * failed. */
static ssize_t exchange_raw(uint16_t port, const void *octets, size_t n)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    if (connect(fd, (struct sockaddr *)&to, sizeof to) != 0 || send(fd, octets, n, MSG_NOSIGNAL) != (ssize_t)n) {
        close(fd);
        return -1;
    }
    shutdown(fd, SHUT_WR);
    char buf[4096];
    ssize_t total = 0;
    for (;;) {
        struct pollfd p = { .fd = fd, .events = POLLIN };
        if (poll(&p, 1, 1000) <= 0)
            break;
        ssize_t r = recv(fd, buf, sizeof buf, 0);
        if (r <= 0)
            break;
        total += r;
    }
    close(fd);
    return total;
}

/* The scenario's larger messages, built once by build_messages before any run (static, so
 * building them allocates nothing a count could see; children inherit them). */
static char chunked_upload[41 << 10];
static size_t chunked_upload_length;
static char length_upload[41 << 10];        /* Content-Length: 40000: the input grows to the body */
static size_t length_upload_length;
static char too_large[101 << 10];           /* a body past max_body: 413, then the rest is drained */
static size_t too_large_length;
static unsigned char h2_more[24 << 10];
static size_t h2_more_length;
static unsigned char h2_window[256];
static size_t h2_window_length;
static unsigned char h2_push[256];          /* (M4 step 8) the HTTP/2 connection that asks for pushes */
static size_t h2_push_length;
static unsigned char h2_lent[256];          /* (2026-12-30) the one whose two answers are lent */
static size_t h2_lent_length;
static unsigned char h2_parts[256];         /* (2027-01-02) the one whose answer comes in parts, */
static size_t h2_parts_length;
static unsigned char h2_broken[256];        /* and the one whose two break off */
static size_t h2_broken_length;

/* put_frame_into: appends an HTTP/2 frame (RFC 9113 4.1) to a message being built.
 *   message, length  the message and its length so far (advanced past the frame);
 *   type, flags, stream  the frame header's fields, the stream below 65,536; payload, size  its payload (NULL: size
 *   octets of 'y'). The callers size the messages for their frames. */
static void put_frame_into(unsigned char *message, size_t *length, int type, int flags, int stream, const void *payload, size_t size)
{
    unsigned char *at = message + *length;
    at[0] = (unsigned char)(size >> 16);
    at[1] = (unsigned char)(size >> 8);
    at[2] = (unsigned char)size;
    at[3] = (unsigned char)type;
    at[4] = (unsigned char)flags;
    at[5] = 0;
    at[6] = 0;
    at[7] = (unsigned char)(stream >> 8);
    at[8] = (unsigned char)stream;
    if (payload != NULL)
        memcpy(at + 9, payload, size);
    else
        memset(at + 9, 'y', size);
    *length += 9 + size;
}

/* put_frame: appends an HTTP/2 frame (RFC 9113 4.1) to h2_more.
 *   type, flags, stream  its header's fields; payload, length  its payload (NULL: length
 *   octets of 'y'). */
static void put_frame(int type, int flags, int stream, const void *payload, size_t length)
{
    unsigned char *at = h2_more + h2_more_length;
    at[0] = (unsigned char)(length >> 16);
    at[1] = (unsigned char)(length >> 8);
    at[2] = (unsigned char)length;
    at[3] = (unsigned char)type;
    at[4] = (unsigned char)flags;
    at[5] = 0;
    at[6] = 0;
    at[7] = 0;
    at[8] = (unsigned char)stream;
    if (payload != NULL)
        memcpy(at + 9, payload, length);
    else
        memset(at + 9, 'y', length);
    h2_more_length += 9 + length;
}

/* build_messages: big_body's octets; the chunked upload (40,000 octets in one chunk, then the
 * trailer X-T); and the HTTP/2 connection's frames: the preface, SETTINGS, stream 1 GET /defer
 * (its :authority added to the dynamic table), stream 3 POST /echo whose head is split between
 * HEADERS and a CONTINUATION (:authority from the dynamic table) and has a field of 2,000 octets, so
 * that it needs a block of its own (h2stream.head), 16,384 + 3,616 octets of
 * DATA, and the trailers "x-t: 1" with END_STREAM. Field blocks are written by hand, from
 * RFC 7541's static table (2 GET, 3 POST, 4 :path, 6 http; 1 :authority as a name). */
static void build_messages(void)
{
    for (size_t i = 0; i < sizeof big_body; i++)
        big_body[i] = (uint8_t)('a' + i % 26);

    int head = snprintf(chunked_upload, sizeof chunked_upload,
                        "POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n%x\r\n", 40000);
    chunked_upload_length = (size_t)head;
    memset(chunked_upload + chunked_upload_length, 'x', 40000);
    chunked_upload_length += 40000;
    static const char tail[] = "\r\n0\r\nX-T: 1\r\n\r\n";
    memcpy(chunked_upload + chunked_upload_length, tail, sizeof tail - 1);
    chunked_upload_length += sizeof tail - 1;

    head = snprintf(length_upload, sizeof length_upload,
                    "POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 40000\r\nConnection: close\r\n\r\n");
    length_upload_length = (size_t)head;
    memset(length_upload + length_upload_length, 'z', 40000);
    length_upload_length += 40000;

    /* 2 MB announced against the scenario's max_body (1 MiB, the default): 413 at once, then
     * the server drains the 100,000 octets that follow before it closes. */
    head = snprintf(too_large, sizeof too_large, "POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 2000000\r\n\r\n");
    too_large_length = (size_t)head;
    memset(too_large + too_large_length, 'q', 100000);
    too_large_length += 100000;

    static const char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    memcpy(h2_more, preface, sizeof preface - 1);
    h2_more_length = sizeof preface - 1;
    put_frame(4, 0, 0, "", 0);                                                      /* SETTINGS */
    static const unsigned char defer[] = { 0x82, 0x86, 0x04, 6, '/', 'd', 'e', 'f', 'e', 'r', 0x41, 1, 'a' };
    put_frame(1, 0x05, 1, defer, sizeof defer);                                     /* HEADERS, END_STREAM */
    static const unsigned char echo[] = { 0x83, 0x86, 0x04, 5, '/', 'e', 'c', 'h', 'o', 0xbe };
    put_frame(1, 0x00, 3, echo, 5);                                                 /* HEADERS, the head goes on */
    static unsigned char rest[sizeof echo - 5 + 8 + 2000];
    memcpy(rest, echo + 5, sizeof echo - 5);
    memcpy(rest + sizeof echo - 5, "\0\3x-l\x7f\xd1\x0e", 8);                          /* (a literal, its name of 3 octets, its value of 2,000: 127, and 1,873 in sevens) */
    memset(rest + sizeof rest - 2000, 'v', 2000);
    put_frame(9, 0x04, 3, rest, sizeof rest);                                       /* CONTINUATION, END_HEADERS */
    put_frame(0, 0, 3, NULL, 16384);                                                /* DATA */
    put_frame(0, 0, 3, NULL, 3616);                                                 /* DATA */
    static const unsigned char trailers[] = { 0x00, 3, 'x', '-', 't', 1, '1' };
    put_frame(1, 0x05, 3, trailers, sizeof trailers);                               /* HEADERS: trailers, END_STREAM */

    /* The second HTTP/2 connection: the connection's window raised by 1 MiB; stream 1 GET
     * /large-head, whose 64 KB answer head takes HEADERS and CONTINUATION frames, each growing
     * the output from its first 16 KiB (first: an output /big's DATA had grown already would
     * take them without growing, and their allocations would never be failed); stream 3 GET
     * /big, whose 256 KiB answer outruns the stream's first window (65,535 octets: the server
     * sends that, then keeps a copy of the rest); then stream 3's window raised by 1 MiB, which
     * lets the rest of /big go. */
    for (size_t i = 0; i < sizeof large_value; i++)
        large_value[i] = 'l';
    for (size_t i = 0; i < sizeof push_large_value; i++)
        push_large_value[i] = 'p';
    static const unsigned char raise[] = { 0x00, 0x10, 0x00, 0x00 };              /* 1 MiB */
    memcpy(h2_window, preface, sizeof preface - 1);
    h2_window_length = sizeof preface - 1;
    put_frame_into(h2_window, &h2_window_length, 4, 0, 0, "", 0);                   /* SETTINGS */
    put_frame_into(h2_window, &h2_window_length, 8, 0, 0, raise, sizeof raise);     /* WINDOW_UPDATE, the connection */
    static const unsigned char large[] = { 0x82, 0x86, 0x04, 11, '/', 'l', 'a', 'r', 'g', 'e', '-', 'h', 'e', 'a', 'd', 0x41, 1, 'a' };
    put_frame_into(h2_window, &h2_window_length, 1, 0x05, 1, large, sizeof large);  /* HEADERS, END_STREAM */
    static const unsigned char big[] = { 0x82, 0x86, 0x04, 4, '/', 'b', 'i', 'g', 0xbe };
    put_frame_into(h2_window, &h2_window_length, 1, 0x05, 3, big, sizeof big);      /* HEADERS, END_STREAM */
    put_frame_into(h2_window, &h2_window_length, 8, 0, 3, raise, sizeof raise);     /* WINDOW_UPDATE, stream 3 */

    /* (M4 step 8) The HTTP/2 connection that asks for pushes: stream 1 GET /push (two promises made in the handler, the
     * second answered from a thread), stream 3 GET /push-later (deferred; its promise posted from a thread). Push is on:
     * the SETTINGS names none, and SETTINGS_ENABLE_PUSH starts at 1. */
    memcpy(h2_push, preface, sizeof preface - 1);
    h2_push_length = sizeof preface - 1;
    put_frame_into(h2_push, &h2_push_length, 4, 0, 0, "", 0);                       /* SETTINGS */
    static const unsigned char push[] = { 0x82, 0x86, 0x04, 5, '/', 'p', 'u', 's', 'h', 0x41, 1, 'a' };
    put_frame_into(h2_push, &h2_push_length, 1, 0x05, 1, push, sizeof push);        /* HEADERS, END_STREAM */
    static const unsigned char push_later_head[] = { 0x82, 0x86, 0x04, 11, '/', 'p', 'u', 's', 'h', '-', 'l', 'a', 't', 'e', 'r', 0xbe };
    put_frame_into(h2_push, &h2_push_length, 1, 0x05, 3, push_later_head, sizeof push_later_head); /* HEADERS */

    /* (2026-12-30) The HTTP/2 connection whose answers are lent: stream 1 GET /lent, from the handler, stream 3 GET /lent-later, from a thread. Each goes as far as
     * its stream's first window at once, and on with the window that comes behind both requests; the connection's is large from the start. */
    memcpy(h2_lent, preface, sizeof preface - 1);
    h2_lent_length = sizeof preface - 1;
    put_frame_into(h2_lent, &h2_lent_length, 4, 0, 0, "", 0);                       /* SETTINGS */
    put_frame_into(h2_lent, &h2_lent_length, 8, 0, 0, raise, sizeof raise);         /* WINDOW_UPDATE, the connection */
    static const unsigned char lent[] = { 0x82, 0x86, 0x04, 5, '/', 'l', 'e', 'n', 't', 0x41, 1, 'a' };
    put_frame_into(h2_lent, &h2_lent_length, 1, 0x05, 1, lent, sizeof lent);        /* HEADERS, END_STREAM */
    static const unsigned char lent_later[] = { 0x82, 0x86, 0x04, 11, '/', 'l', 'e', 'n', 't', '-', 'l', 'a', 't', 'e', 'r', 0xbe };
    put_frame_into(h2_lent, &h2_lent_length, 1, 0x05, 3, lent_later, sizeof lent_later); /* HEADERS, END_STREAM */
    put_frame_into(h2_lent, &h2_lent_length, 8, 0, 1, raise, sizeof raise);         /* WINDOW_UPDATE, stream 1 */
    put_frame_into(h2_lent, &h2_lent_length, 8, 0, 3, raise, sizeof raise);         /* WINDOW_UPDATE, stream 3 */

    /* (2027-01-02) The one whose answer comes in parts: stream 1 GET /parts. The stream's window is its first one, so parts wait for it; then it has all that it needs. And the one whose answers break off:
     * stream 1 GET /parts-broken, stream 3 GET /parts-never. */
    memcpy(h2_parts, preface, sizeof preface - 1);
    h2_parts_length = sizeof preface - 1;
    put_frame_into(h2_parts, &h2_parts_length, 4, 0, 0, "", 0);                     /* SETTINGS */
    put_frame_into(h2_parts, &h2_parts_length, 8, 0, 0, raise, sizeof raise);       /* WINDOW_UPDATE, the connection */
    static const unsigned char parts[] = { 0x82, 0x86, 0x04, 6, '/', 'p', 'a', 'r', 't', 's', 0x41, 1, 'a' };
    put_frame_into(h2_parts, &h2_parts_length, 1, 0x05, 1, parts, sizeof parts);    /* HEADERS, END_STREAM */
    put_frame_into(h2_parts, &h2_parts_length, 8, 0, 1, raise, sizeof raise);       /* WINDOW_UPDATE, stream 1 */
    memcpy(h2_broken, preface, sizeof preface - 1);
    h2_broken_length = sizeof preface - 1;
    put_frame_into(h2_broken, &h2_broken_length, 4, 0, 0, "", 0);                   /* SETTINGS */
    static const unsigned char broken[] = { 0x82, 0x86, 0x04, 13, '/', 'p', 'a', 'r', 't', 's', '-', 'b', 'r', 'o', 'k', 'e', 'n', 0x41, 1, 'a' };
    put_frame_into(h2_broken, &h2_broken_length, 1, 0x05, 1, broken, sizeof broken);    /* HEADERS, END_STREAM */
    static const unsigned char never[] = { 0x82, 0x86, 0x04, 12, '/', 'p', 'a', 'r', 't', 's', '-', 'n', 'e', 'v', 'e', 'r', 0xbe };
    put_frame_into(h2_broken, &h2_broken_length, 1, 0x05, 3, never, sizeof never);      /* HEADERS, END_STREAM */
}

/* ---- HTTPS (M2 step 5): the TLS layers under the same failures. */

/* The HTTPS server's credential: tests/fuzz/tls_server.c's Ed25519 key and its self-signed
 * certificate for "fuzz" (stack.c's too): a test pair, no secret of anyone's. */
static const uint8_t tls_key_der[48] = {
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    0x05, 0x55, 0x06, 0x5a, 0xde, 0x7a, 0x65, 0xe3, 0x96, 0x71, 0x53, 0x36, 0x26, 0x7d, 0x7b, 0x22,
    0xc8, 0x82, 0xde, 0x0a, 0xa2, 0xd4, 0x8a, 0xc0, 0x61, 0x68, 0xee, 0x4e, 0x6e, 0x82, 0xa8, 0x41,
};
static const uint8_t tls_cert_der[312] = {
    0x30, 0x82, 0x01, 0x34, 0x30, 0x81, 0xe7, 0xa0, 0x03, 0x02, 0x01, 0x02, 0x02, 0x14, 0x4b, 0xd7,
    0x09, 0x49, 0xd0, 0xc0, 0xda, 0x8f, 0x6a, 0xb7, 0x51, 0x2a, 0x28, 0x13, 0x87, 0x8a, 0x3e, 0x94,
    0x3f, 0xe2, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x30, 0x0f, 0x31, 0x0d, 0x30, 0x0b, 0x06,
    0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 0x66, 0x75, 0x7a, 0x7a, 0x30, 0x20, 0x17, 0x0d, 0x32, 0x36,
    0x31, 0x31, 0x32, 0x38, 0x30, 0x34, 0x32, 0x35, 0x34, 0x31, 0x5a, 0x18, 0x0f, 0x32, 0x31, 0x32,
    0x36, 0x31, 0x31, 0x30, 0x34, 0x30, 0x34, 0x32, 0x35, 0x34, 0x31, 0x5a, 0x30, 0x0f, 0x31, 0x0d,
    0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x04, 0x66, 0x75, 0x7a, 0x7a, 0x30, 0x2a, 0x30,
    0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x43, 0xdf, 0x9b, 0xa0, 0x7b, 0xcb, 0xf6,
    0xd3, 0x6f, 0x1f, 0x2d, 0x95, 0xe6, 0x84, 0xa4, 0xf1, 0x5e, 0x5a, 0x34, 0xa3, 0x60, 0xf8, 0x54,
    0x64, 0x3a, 0xd4, 0xc9, 0x53, 0x34, 0xcd, 0x2a, 0x19, 0xa3, 0x53, 0x30, 0x51, 0x30, 0x1d, 0x06,
    0x03, 0x55, 0x1d, 0x0e, 0x04, 0x16, 0x04, 0x14, 0xb9, 0x3c, 0xa5, 0x04, 0x44, 0xe6, 0x1f, 0x04,
    0x43, 0x15, 0xba, 0x69, 0x64, 0xd7, 0xf6, 0xeb, 0xe9, 0xba, 0x58, 0x90, 0x30, 0x1f, 0x06, 0x03,
    0x55, 0x1d, 0x23, 0x04, 0x18, 0x30, 0x16, 0x80, 0x14, 0xb9, 0x3c, 0xa5, 0x04, 0x44, 0xe6, 0x1f,
    0x04, 0x43, 0x15, 0xba, 0x69, 0x64, 0xd7, 0xf6, 0xeb, 0xe9, 0xba, 0x58, 0x90, 0x30, 0x0f, 0x06,
    0x03, 0x55, 0x1d, 0x13, 0x01, 0x01, 0xff, 0x04, 0x05, 0x30, 0x03, 0x01, 0x01, 0xff, 0x30, 0x05,
    0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x41, 0x00, 0x1f, 0xdd, 0x64, 0x30, 0x0f, 0x64, 0x6b, 0xb9,
    0xee, 0x3a, 0x8b, 0xd2, 0x47, 0x5e, 0xb4, 0x84, 0xb9, 0x80, 0xbf, 0x58, 0xe4, 0x8e, 0xaa, 0x8d,
    0x90, 0x65, 0xea, 0x58, 0xb1, 0x19, 0xce, 0x52, 0x4a, 0x5b, 0x4f, 0x95, 0x26, 0x93, 0x22, 0x4e,
    0x04, 0x59, 0x01, 0x8d, 0x30, 0x03, 0x03, 0xbd, 0x58, 0x2d, 0x9e, 0x5e, 0x72, 0x0a, 0x13, 0xf5,
    0xc7, 0x1e, 0xed, 0xc8, 0x82, 0x0c, 0x5b, 0x0b,
};
/* The configurations, built once by build_tls before any run (children inherit them): the
 * server's (the library's random source and clock, h2 and http/1.1 over ALPN, one ticket key so
 * tickets go out and the client saves sessions), the httpasm client's (http/1.1) and the engine
 * client's for HTTP/2 (h2). */
static httpasm_private_key tls_key;
static httpasm_tls13_ticket_keys tls_ticket_keys;
static httpasm_tls13_server_config tls_server_config;
static httpasm_tls13_client_config tls_client_config;
static httpasm_tls13_client_config tls_h2_config;
static uint8_t tls_server_certificate[400], tls_client_certificate[8], tls_h2_certificate[8];
static const uint8_t tls_server_protocols[] = "\x02h2\x08http/1.1";
static const uint8_t tls_client_protocols[] = "\x08http/1.1";
static const uint8_t tls_h2_protocols[] = "\x02h2";

/* (C3d step 4) Two more for the upstream client's TLS members that speak HTTP/2 (tls_adopt_steps): a server
 * configuration offering http/1.1 alone - the one faults_tls_select hands the HTTPS server's next connection once, so a
 * member offering both protocols is answered HTTP/1.1 on its first connection and h2 on the next (the member downgraded
 * on its worker, then a dial made the HTTP/1.1 way adopted as HTTP/2: ha_uh2_downgrade, ha_uh2_adopt, which no other
 * server of the scenario could make it meet) - and a client configuration offering h2 and http/1.1, as .NET's handler
 * offers them for RequestVersionOrLower. Built by build_tls with the others, under the same key, chain and ticket key. */
static httpasm_tls13_server_config tls_server_h1_config;
static httpasm_tls13_client_config tls_both_config;
static uint8_t tls_server_h1_certificate[400], tls_both_certificate[8];
static const uint8_t tls_server_h1_protocols[] = "\x08http/1.1";
static const uint8_t tls_both_protocols[] = "\x02h2\x08http/1.1";

/* (2026-12-31) Two for clients' certificates (judge_steps), under the same key and chain: a server's configuration that has each client show one, and leaves
 * it to the program what it is worth; and a client's that shows the server's own, which nobody reads here. Built by build_tls with the others. */
static httpasm_tls13_server_config tls_asking_config;
static httpasm_tls13_client_config tls_showing_config;
static uint8_t tls_asking_certificate[400], tls_showing_certificate[400];

/* The same two over QUIC (alone_steps), and the QUIC configurations over them, made from quic_peer.h's (build_quic_judged). */
static httpasm_tls13_server_config quic_tls_asking;
static httpasm_tls13_client_config quic_tls_showing;
static uint8_t quic_asking_certificate[400], quic_showing_certificate[400];
static httpasm_quic_config quic_asking, quic_showing;

/* select_h1_once: (C3d step 4) 1 makes the HTTPS server's next accepted connection start under tls_server_h1_config,
 * so its ALPN chooses http/1.1; faults_tls_select takes it back to 0 on the server's worker. Set by tls_adopt_steps
 * before its first request and cleared again after its last (a request a failure kept from dialling leaves it set, and
 * the next connection - another step's - would otherwise take it). */
static _Atomic int select_h1_once;

/* faults_tls_select: (C3d step 4) the HTTPS server's httpasm_tls_select_fn: tls_server_h1_config for the one connection
 * select_h1_once asks for, the options' configuration (NULL) for every other. One atomic exchange and no allocation, so
 * the sweeps' counts of every other connection stay as they were; thread-safe, as the library requires of it (every
 * worker calls it). context and peer are unused: the choice follows the scenario's order, not the client's address.
 * Returns the configuration the connection's handshake starts under, or NULL for the server options' tls. */
static const httpasm_tls13_server_config *faults_tls_select(void *context, const httpasm_address *peer)
{
    (void)context;
    (void)peer;
    return atomic_exchange(&select_h1_once, 0) ? &tls_server_h1_config : NULL;
}

/* scenario_https_first: 1 runs the HTTPS steps before the cleartext ones (a sweep entry's
 * choice: a system call's first SWEEP_LIMIT calls then include the TLS layers' own). */
static int scenario_https_first;

/* scenario_h3_client_first: (M4 step 9d) 1 runs the HTTP/3 client's step (h3_client_steps) right after the cleartext
 * server started, before its other steps (a sweep entry's choice, as scenario_https_first: the client's own system calls
 * - its socket's, its poll's, its datagrams' recvmsg ((M4 step 12c) recvfrom before: recvmsg brings each datagram's
 * ECN mark) and sendto - come late in a whole scenario, past a call's first
 * SWEEP_LIMIT, which then hold them). Its step's place in the order is the only change: the step after the others runs
 * as before. */
static int scenario_h3_client_first;

/* scenario_clock_wait: (M4 step 12e) 1 adds to hq_client_steps a wait only time can end - a second key update after
 * the 256 KiB answer, which the core refuses until three PTOs after the first settled, so its rounds must move the
 * client's clock by their own timeouts (qc_run's floor). Set for the lasting clock_gettime failure alone: there the
 * clock reads 0 and moves only by the floor, so a floor raised too slowly (mutation testing's M3: its milliseconds
 * taken as microseconds) hangs here, where every other wait of the scenario is ended by traffic; elsewhere the update
 * would only lengthen each of the sweep's thousands of children by its three PTOs. */
static int scenario_clock_wait;

/* scenario_update_poll: (M5, 2026-12-22) 1 makes hq_client_steps' first key update meet a failed poll: the supervisor
 * is told right before the update to fail the next call (fail_next_call), so the failure lands in the update's first
 * round whatever polls came before it, and the update must answer it (-ENOMEM, the poll's own error, not its
 * timeout's). Set by update_poll_check alone. */
static int scenario_update_poll;

/* fail_next_call: the next call of the swept system call fails, whatever its number (defined with the supervisor,
 * below: section 4). */
static void fail_next_call(void);

/* fail_call_after: as fail_next_call, once `passes` calls more have gone through (defined there too). */
static void fail_call_after(long passes);

/* scenario_connect: (M5's client, C5, 2026-12-25) the one connect of the upstream client's that is refused at once, ENETUNREACH; 0: none. The
 * scenario names it right before it is made (fail_next_call, fail_call_after): a sweep fails its first SWEEP_LIMIT connects and
 * SITE_CALLS more from the one place that makes them all, and what each dial does with a refusal differs - the coverage gate's
 * run of 2026-12-24 had neither of these:
 *   CONNECT_MOVE  the one by which a dial that its proxy refused, and closed, goes on over another connection (tunnel_asked, on the
 *                 worker that makes it next): its request must hear that error, the proxy's (tunnel_refused_move);
 *   CONNECT_RACE  TCP's side of a race, dialled behind QUIC's: refused, it has answered; QUIC fails too, and TCP's error is the one
 *                 told (race_refused_tcp).
 * Set by connect_check alone, and cleared by the step that has had its refusal. */
enum { CONNECT_MOVE = 1, CONNECT_RACE };
static int scenario_connect;

/* connect_seen: the check's ground: the request whose connect was refused ended (as: post_expect's answer) as it must, which the parent reads in notify_seen;
 * else that is said and the child ended by a signal, which judge() reports - never passed over as an outcome (defined with the
 * supervisor). */
static void connect_seen(int as);

/* build_tls: the key loaded, the ticket key added, the three configurations initialized - and (2026-12-31) judge_steps' two, (C3d step 4) the
 * adoption's two (tls_server_h1_config, tls_both_config).
 * Returns 0, or -1 when the library refused one (the program cannot test HTTPS then). */
static int build_tls(void)
{
    static const uint8_t ticket_name[16] = "faults: ticket!";
    static const uint8_t ticket_secret[32] = "faults: the ticket key's secret";
    const uint8_t *chain[1] = { tls_cert_der };
    size_t lengths[1] = { sizeof tls_cert_der };
    if (httpasm_private_key_load(&tls_key, tls_key_der, sizeof tls_key_der) != HTTPASM_KEY_ED25519
        || httpasm_tls13_ticket_keys_add(&tls_ticket_keys, ticket_name, ticket_secret) != 0)
        return -1;
    tls_server_config.key = &tls_key;
    tls_server_config.random = httpasm_tls_random;
    tls_server_config.time = httpasm_tls_time;
    tls_server_config.ticket_keys = &tls_ticket_keys;
    tls_server_config.alpn = tls_server_protocols;
    tls_server_config.alpn_length = sizeof tls_server_protocols - 1;
    if (httpasm_tls13_server_config_init(&tls_server_config, chain, lengths, 1, tls_server_certificate,
                                         sizeof tls_server_certificate) != 0)
        return -1;
    tls_client_config.random = httpasm_tls_random;
    tls_client_config.time = httpasm_tls_time;
    tls_client_config.alpn = tls_client_protocols;
    tls_client_config.alpn_length = sizeof tls_client_protocols - 1;
    tls_h2_config.random = httpasm_tls_random;
    tls_h2_config.time = httpasm_tls_time;
    tls_h2_config.alpn = tls_h2_protocols;
    tls_h2_config.alpn_length = sizeof tls_h2_protocols - 1;
    if (httpasm_tls13_client_config_init(&tls_client_config, NULL, NULL, 0, tls_client_certificate, sizeof tls_client_certificate) != 0
        || httpasm_tls13_client_config_init(&tls_h2_config, NULL, NULL, 0, tls_h2_certificate, sizeof tls_h2_certificate) != 0)
        return -1;
    /* (C3d step 4) the adoption's pair (tls_adopt_steps): the server's http/1.1-alone configuration, under the same key,
     * chain and ticket key as tls_server_config (faults_tls_select hands it out once), and the client's offering both */
    tls_server_h1_config.key = &tls_key;
    tls_server_h1_config.random = httpasm_tls_random;
    tls_server_h1_config.time = httpasm_tls_time;
    tls_server_h1_config.ticket_keys = &tls_ticket_keys;
    tls_server_h1_config.alpn = tls_server_h1_protocols;
    tls_server_h1_config.alpn_length = sizeof tls_server_h1_protocols - 1;
    tls_both_config.random = httpasm_tls_random;
    tls_both_config.time = httpasm_tls_time;
    tls_both_config.alpn = tls_both_protocols;
    tls_both_config.alpn_length = sizeof tls_both_protocols - 1;
    if (httpasm_tls13_server_config_init(&tls_server_h1_config, chain, lengths, 1, tls_server_h1_certificate,
                                         sizeof tls_server_h1_certificate) != 0
        || httpasm_tls13_client_config_init(&tls_both_config, NULL, NULL, 0, tls_both_certificate, sizeof tls_both_certificate) != 0)
        return -1;
    /* (2026-12-31) judge_steps' pair */
    tls_asking_config.key = &tls_key;
    tls_asking_config.random = httpasm_tls_random;
    tls_asking_config.time = httpasm_tls_time;
    tls_asking_config.ticket_keys = &tls_ticket_keys;
    tls_asking_config.flags = HTTPASM_TLS_CLIENT_AUTH_REQUIRE;
    tls_showing_config.key = &tls_key;
    tls_showing_config.random = httpasm_tls_random;
    tls_showing_config.time = httpasm_tls_time;
    if (httpasm_tls13_server_config_init(&tls_asking_config, chain, lengths, 1, tls_asking_certificate, sizeof tls_asking_certificate) != 0
        || httpasm_tls13_client_config_init(&tls_showing_config, chain, lengths, 1, tls_showing_certificate, sizeof tls_showing_certificate) != 0)
        return -1;
    return 0;
}

/* build_quic_judged: (2026-12-31) alone_steps' pair, once quic_peer.h's own are there (qp_setup). Returns 0, or -1 when the library refused one. */
static int build_quic_judged(void)
{
    const uint8_t *chain[1] = { qp_cert_der };
    size_t lengths[1] = { sizeof qp_cert_der };
    quic_tls_asking.key = &qp_key;
    quic_tls_asking.random = httpasm_tls_random;
    quic_tls_asking.time = httpasm_tls_time;
    quic_tls_asking.ticket_keys = qp_tls_server.ticket_keys;
    quic_tls_asking.flags = HTTPASM_TLS_QUIC | HTTPASM_TLS_CLIENT_AUTH_REQUIRE;
    quic_tls_asking.alpn = qp_alpn_h3;
    quic_tls_asking.alpn_length = sizeof qp_alpn_h3;
    quic_tls_showing.key = &qp_key;
    quic_tls_showing.random = httpasm_tls_random;
    quic_tls_showing.time = httpasm_tls_time;
    quic_tls_showing.flags = HTTPASM_TLS_QUIC;
    quic_tls_showing.alpn = qp_alpn_h3;
    quic_tls_showing.alpn_length = sizeof qp_alpn_h3;
    if (httpasm_tls13_server_config_init(&quic_tls_asking, chain, lengths, 1, quic_asking_certificate, sizeof quic_asking_certificate) != 0
        || httpasm_tls13_client_config_init(&quic_tls_showing, chain, lengths, 1, quic_showing_certificate, sizeof quic_showing_certificate) != 0)
        return -1;
    quic_asking = qp_server;
    quic_asking.tls_server = &quic_tls_asking;
    quic_showing = qp_client_h3;
    quic_showing.tls_client = &quic_tls_showing;
    return httpasm_quic_config_init(&quic_asking) != 0 || httpasm_quic_config_init(&quic_showing) != 0 ? -1 : 0;
}

/* tls_flush: sends what the engine queued. Returns 0, or -1 when the socket refused it (the
 * server closed). */
static int tls_flush(int fd, httpasm_tls13_connection *c)
{
    const uint8_t *out;
    size_t n;
    while ((n = httpasm_tls13_output(c, &out)) > 0) {
        ssize_t w = send(fd, out, n, MSG_NOSIGNAL);
        if (w <= 0)
            return -1;
        httpasm_tls13_output_done(c, (size_t)w);
    }
    return 0;
}

/* tls_exchange: one connection to the HTTPS server through the TLS engine as a client of its
 * own (httpasm_tls13_client_init, _receive, _send over the socket by hand): what the httpasm
 * client cannot send - HTTP/2 (ALPN h2). The handshake under config; then the plaintext and our
 * close_notify after it (the server answers what came before it, then closes: its close_notify,
 * then its FIN); everything read until the FIN, each wait 1 s at most as exchange_raw's.
 * Returns the plaintext octets received, or -1 when the connection or the handshake failed (an
 * injected failure's outcome: the server's side is what is under test). */
static ssize_t tls_exchange(uint16_t port, const httpasm_tls13_client_config *config, const void *plaintext, size_t n)
{
    static httpasm_tls13_connection c;          /* the scenario's thread's alone */
    static uint8_t in[64 << 10];
    uint8_t *memory = malloc(config->memory);
    if (memory == NULL)
        return -1;
    memset(&c, 0, sizeof c);                    /* a refused start writes nothing: the wipe below meets zeros */
    ssize_t received = 0;
    int connected = 0, sent = 0;
    size_t have = 0;
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    if (fd < 0 || connect(fd, (struct sockaddr *)&to, sizeof to) != 0
        || httpasm_tls13_client_init(&c, config, memory, config->memory, NULL) != 0)
        goto done;
    for (;;) {
        if (tls_flush(fd, &c) != 0)
            break;
        if (connected && !sent) {
            const uint8_t *p = plaintext;
            size_t left = n;
            while (left > 0) {
                int64_t taken = httpasm_tls13_send(&c, p, left);
                if (taken < 0 || (taken == 0 && tls_flush(fd, &c) != 0))
                    goto done;
                p += taken;
                left -= (size_t)taken;
            }
            httpasm_tls13_close(&c);
            sent = 1;
            continue;                           /* the data and close_notify go out */
        }
        struct pollfd pf = { .fd = fd, .events = POLLIN };
        if (poll(&pf, 1, 1000) <= 0)
            break;
        ssize_t r = recv(fd, in + have, sizeof in - have, 0);
        if (r <= 0)
            break;
        have += (size_t)r;
        size_t at = 0;
        while (at < have) {
            httpasm_tls13_event e;
            int64_t k = httpasm_tls13_receive(&c, in + at, have - at, &e);
            if (k == 0)
                break;                          /* the next record is not whole yet */
            if (k < 0)
                goto done;                      /* failed: its alert is queued, the end */
            at += (size_t)k;
            if (e.kind == HTTPASM_TLS_EVENT_CONNECTED)
                connected = 1;
            else if (e.kind == HTTPASM_TLS_EVENT_DATA)
                received += (ssize_t)e.length;
        }
        memmove(in, in + at, have - at);
        have -= at;
    }
done:
    httpasm_tls13_wipe(&c);
    free(memory);
    if (fd >= 0)
        close(fd);
    return connected ? received : -1;
}

/* client_get: one GET by the httpasm client. Returns httpasm_client_send's result. */
static int client_get(httpasm_client *c, const char *target)
{
    httpasm_request q;
    memset(&q, 0, sizeof q);
    q.method = (const uint8_t *)"GET";
    q.method_length = 3;
    q.target = (const uint8_t *)target;
    q.target_length = (uint32_t)strlen(target);
    q.authority = (const uint8_t *)"a";
    q.authority_length = 1;
    httpasm_client_response r;
    return httpasm_client_send(c, &q, NULL, 0, &r);
}

/* fetch_steps: the fetches (this file's header) against the cleartext server at port: /big, an
 * empty path with a 300-octet query, "localhost" through getaddrinfo, an OCSP request as GET and as
 * POST (a query on the responder URI). The room is static (the scenario allocates nothing of its
 * own: an allocation failed in it would be the harness's, not the library's). Returns 0 when every
 * fetch answered its body, -1 at the first that did not (an injected failure's report). */
static int fetch_steps(uint16_t port)
{
    static uint8_t room[512 << 10];
    static char uri[512];
    static const uint8_t request[] = { 0x30, 0x03, 0x02, 0x01, 0x05 };
    httpasm_fetch_options options;
    memset(&options, 0, sizeof options);
    options.flags = HTTPASM_FETCH_ALLOW_LOOPBACK;
    options.timeout_ms = 1000;
    options.total_ms = 3000;
    httpasm_fetch_result result;
    int n = snprintf(uri, sizeof uri, "http://127.0.0.1:%u/big", port);
    if (httpasm_fetch(&options, (const uint8_t *)uri, (size_t)n, room, sizeof room, &result) != (int64_t)sizeof big_body)
        return -1;
    n = snprintf(uri, sizeof uri, "http://127.0.0.1:%u?", port);
    memset(uri + n, 'q', 300);
    n += 300;
    if (httpasm_fetch(&options, (const uint8_t *)uri, (size_t)n, room, sizeof room, &result) != 2)
        return -1;
    n = snprintf(uri, sizeof uri, "http://localhost:%u/", port);
    if (httpasm_fetch(&options, (const uint8_t *)uri, (size_t)n, room, sizeof room, &result) != 2)
        return -1;
    n = snprintf(uri, sizeof uri, "http://127.0.0.1:%u/ocsp", port);
    if (httpasm_ocsp_fetch(&options, (const uint8_t *)uri, (size_t)n, request, sizeof request, room, sizeof room, &result) != 2)
        return -1;
    n = snprintf(uri, sizeof uri, "http://127.0.0.1:%u/ocsp?post", port);
    if (httpasm_ocsp_fetch(&options, (const uint8_t *)uri, (size_t)n, request, sizeof request, room, sizeof room, &result) != 2)
        return -1;
    return 0;
}

/* online_steps: the online verification (this file's header) against the cleartext server, whose
 * handler serves online_pki: an object asking the responders - [leaf, CA] judged hard, then again
 * from its cache, then [leaf] alone with no revocation (the CA fetched from caIssuers) - and one
 * with NO_OCSP fetching both CRLs. The rooms are static (an allocation failed in the scenario must
 * be the library's). Returns 0 when every verification was valid, -1 at the first that was not or
 * an object that could not be made (an injected failure's report: a fetch's body or the store's
 * room missing leaves a status undetermined - REVOCATION_UNKNOWN, a -1). */
static int online_steps(void)
{
    static uint8_t store_room[16384], work[1 << 20];
    httpasm_trust_store store;
    if (httpasm_trust_store_init(&store, store_room, sizeof store_room) != 0
        || httpasm_trust_store_add(&store, online_pki.root, online_pki.root_length) < 0)
        return -1;
    size_t room = httpasm_online_work(2);
    if (room > sizeof work)
        return -1;
    const uint8_t *chain[2] = { online_pki.leaf, online_pki.ca };
    size_t lengths[2] = { online_pki.leaf_length, online_pki.ca_length };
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
        /* Two fetches a verification (each object's two answers) of half a second each: under a lasting
         * failure (accept4's EMFILE: connected, never answered) the step must end within the child's
         * 20 s with the fetches' and the connections' own waits before it - one second at most here,
         * where loopback answers in milliseconds. */
        httpasm_online_options settings;
        memset(&settings, 0, sizeof settings);
        settings.fetch.flags = HTTPASM_FETCH_ALLOW_LOOPBACK;
        settings.fetch.timeout_ms = 500;
        settings.fetch.total_ms = 500;
        settings.max_fetches = 2;
        settings.flags = flags;
        int error = 0;
        httpasm_online *online = httpasm_online_create(&settings, &error);
        if (online == NULL)
            return -1;
        int status = httpasm_chain_verify_online(&result, online, &store, chain, lengths, 2, &options, work, room);
        if (status == 0 && flags == 0)
            status = httpasm_chain_verify_online(&result, online, &store, chain, lengths, 2, &options, work, room);
        if (status == 0 && flags == 0)
            status = httpasm_chain_verify_online(&result, online, &store, chain, lengths, 1, &plain, work, room);
        httpasm_online_destroy(online);
        if (status != 0)
            return -1;
    }
    return 0;
}

/* client_get_padded: a GET of "/" whose head carries a 5,000-octet field: past the client's
 * 4 KiB head buffer, which grows to write it. Returns httpasm_client_send's result. */
static int client_get_padded(httpasm_client *c)
{
    static uint8_t pad[5000];
    memset(pad, 'p', sizeof pad);
    static const uint8_t name[] = "x-pad";
    httpasm_field field = { name, pad, sizeof name - 1, sizeof pad, 0, 0, 0 };
    httpasm_request q;
    memset(&q, 0, sizeof q);
    q.method = (const uint8_t *)"GET";
    q.method_length = 3;
    q.target = (const uint8_t *)"/";
    q.target_length = 1;
    q.authority = (const uint8_t *)"a";
    q.authority_length = 1;
    q.fields = &field;
    q.field_count = 1;
    httpasm_client_response r;
    return httpasm_client_send(c, &q, NULL, 0, &r);
}

/* h3_request: (M4 step 9d) one request of h3_client_steps: method and target, no fields. */
static httpasm_request h3_request(const char *method, const char *target)
{
    httpasm_request q;
    memset(&q, 0, sizeof q);
    q.method = (const uint8_t *)method;
    q.method_length = (uint32_t)strlen(method);
    q.target = (const uint8_t *)target;
    q.target_length = (uint32_t)strlen(target);
    return q;
}

/* h3_client_steps: (M4 step 9d) the httpasm client over HTTP/3 (httpasm_client_connect_quic, quic_peer.h's client
 * configuration offering "h3") against the cleartext server's UDP side: the handshake - offered a session the engine
 * cannot offer (octets no session_save wrote: copied, then dropped at the start, the handshake going on in full), so
 * the copy's allocation is swept too -; the server's tickets saved as they come (main gives quic_peer.h's server
 * configuration ticket keys); a POST of 3,000 octets to /echo
 * (the request's block carrying its body, the answer's body grown from nothing); three requests in one
 * httpasm_client_send_many - GET /big (256 KiB: the body's room doubled from 16 KiB again and again), GET /large-head (a
 * 64,000-octet field: the section's room, its decoded block), HEAD /big (no body whatever the head says); a GET whose
 * 4,100 fields outgrow the client's request list (its room grown past the first 128 KiB), refused unsent for the server's
 * 64 KiB SETTINGS_MAX_FIELD_SECTION_SIZE; the session asked for (none: this server issues no tickets); the close. Every
 * allocation on the way (the client, its QUIC state and scratch, the slots, each request's block, a section's room and
 * its kept block, the body's growth, the list's growth) and every system call (the socket, its connect, the datagrams'
 * sends and receives, the polls) failed in turn by the sweeps: each must fail the call that met it, never the process.
 * Returns 0 when every answer was the one a healthy run gives, else 15. */
static int h3_client_steps(uint16_t port)
{
    static uint8_t upload[3000];
    static httpasm_field many[4100];
    memset(upload, 'e', sizeof upload);
    for (size_t i = 0; i < sizeof many / sizeof many[0]; i++) {
        many[i] = (httpasm_field){ 0 };
        many[i].name = (const uint8_t *)"a";
        many[i].name_length = 1;
        many[i].value = (const uint8_t *)"1";
        many[i].value_length = 1;
    }
    httpasm_address address;
    memset(&address, 0, sizeof address);
    address.family = AF_INET;
    address.port = port;
    uint32_t loopback = htonl(INADDR_LOOPBACK);
    memcpy(address.address, &loopback, 4);
    static uint8_t nonsense[64];
    for (size_t i = 0; i < sizeof nonsense; i++)
        nonsense[i] = (uint8_t)(i * 37 + 11);
    int error = 0;
    httpasm_client *c = httpasm_client_connect_quic(&address, QUIC_STEP_MS, &qp_tls_client_h3, "fuzz", nonsense,
                                                    sizeof nonsense, &error);
    if (c == NULL)
        return 15;
    httpasm_client_limit(c, 0, QUIC_STEP_MS);
    int whole = 1;
    httpasm_client_response response;
    httpasm_request echo = h3_request("POST", "/echo");
    whole &= httpasm_client_send(c, &echo, upload, sizeof upload, &response) == 0 && response.head.status == 200
             && response.body_length == sizeof upload;
    httpasm_request three[3] = { h3_request("GET", "/big"), h3_request("GET", "/large-head"), h3_request("HEAD", "/big") };
    httpasm_client_response answers[3];
    whole &= httpasm_client_send_many(c, three, 3, answers) == 0 && answers[0].body_length == sizeof big_body
             && answers[1].body_length == 2 && answers[2].body_length == 0;
    httpasm_request crowded = h3_request("GET", "/");
    crowded.fields = many;
    crowded.field_count = sizeof many / sizeof many[0];
    whole &= httpasm_client_send(c, &crowded, NULL, 0, &response) == -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_PEER_FIELD_LIMIT);
    uint8_t session[1024];
    (void)httpasm_client_session(c, session, sizeof session);
    httpasm_client_close(c);
    return whole ? 0 : 15;
}

/* hq_client_steps: (M4 step 12c) the httpasm client over hq-interop - httpasm_client_connect_quic with quic_peer.h's
 * client configuration, which offers "hq-interop" alone, so the client speaks HTTP/0.9 over QUIC (QC_HQ) - against the
 * same server's UDP side, run after h3_client_steps in the same scenario step (a step of its own would renumber every
 * later step's sites, and the tables have no row to spare): a key update right after the connect
 * (httpasm_client_update_keys - the handshake not confirmed yet, so the core refuses it at first and its rounds run,
 * whose first poll scenario_update_poll fails by its place, the update then answering that poll's error), GET /big (256 KiB: the body grown from nothing by qc_request_data's
 * appends), under the lasting clock failure alone a second key update (scenario_clock_wait: a wait only time ends), two
 * requests in one httpasm_client_send_many (each its own stream and block: qc_open_hq), the close. Every
 * allocation on the way (the client, its QUIC state and scratch, the slots, each request's block, the body's growth)
 * and every system call failed in turn by the sweeps: each must fail the call that met it, never the process - the
 * client's hq-interop paths having none of HTTP/3's on the way (no control stream, no QPACK).
 *   port  the server's (its UDP side: QUIC beside TCP).
 * Returns 0 when every answer was the one a healthy run gives, else 15 (a failure, an acceptable outcome under
 * injection). */
static int hq_client_steps(uint16_t port)
{
    httpasm_address address;
    memset(&address, 0, sizeof address);
    address.family = AF_INET;
    address.port = port;
    uint32_t loopback = htonl(INADDR_LOOPBACK);
    memcpy(address.address, &loopback, 4);
    int error = 0;
    httpasm_client *c = httpasm_client_connect_quic(&address, QUIC_STEP_MS, &qp_tls_client, "fuzz", NULL, 0, &error);
    if (c == NULL)
        return 15;
    httpasm_client_limit(c, 0, QUIC_STEP_MS);
    int whole = 1;
    /* (right after the connect the handshake is not confirmed yet - the server's HANDSHAKE_DONE answers the client's
       Finished, which the connect's return leaves to go - so the core refuses the update at first and its rounds run,
       polling, until it takes it) */
    if (scenario_update_poll)
        fail_next_call();
    int updated = httpasm_client_update_keys(c);
    if (scenario_update_poll && updated != -ENOMEM) {
        /* the check's own ground gone (the update taken without a round, or its answer another): said, and the child
         * ended by a signal, which judge() reports - never passed over as an outcome */
        fprintf(stderr, "faults: the key update whose first poll failed answered %d, not -ENOMEM\n", updated);
        abort();
    }
    whole &= updated == 0;
    httpasm_client_response response;
    httpasm_request big = h3_request("GET", "/big");
    whole &= httpasm_client_send(c, &big, NULL, 0, &response) == 0 && response.body_length == sizeof big_body;
    /* (the clock's own failure alone: a second update, refused until three PTOs after the first settled - a wait only
       time ends, scenario_clock_wait says why) */
    if (scenario_clock_wait)
        whole &= httpasm_client_update_keys(c) == 0;
    httpasm_request two[2] = { h3_request("GET", "/"), h3_request("GET", "/big") };
    httpasm_client_response answers[2];
    whole &= httpasm_client_send_many(c, two, 2, answers) == 0 && answers[1].body_length == sizeof big_body;
    httpasm_client_close(c);
    return whole ? 0 : 15;
}

/* cleartext_steps: the scenario's first half, a cleartext server's whole life (this file's
 * header lists its steps). Returns how far it got: 0 all of it, 1-4 the step that reported a
 * failure (an API's failure, which is an acceptable outcome under injection). The raw
 * connections' own failures are not counted: they are this program's, and the steps after them
 * go on. */
/* A posted request's outcome, filled by post_done on the worker and waited for by post_wait (on its stack: post_wait
 * returns only once post_done has let go of the lock). */
struct post_outcome {
    pthread_mutex_t lock;
    pthread_cond_t cond;
    int done;                   /* 1 once done() ran */
    int error;                  /* its error (0: answered) */
    int status;                 /* the answer's status, or 0 */
    size_t length;              /* the answer's body length, or 0 */
    uint64_t connection;        /* (C5) the connection it pinned, or 0 */
};

/* no_fault_of_the_servers: (M5's client, C5) INTERNAL_ERROR, HTTP/2's and HTTP/3's, is what the client tells a server when it finds no memory for
 * octets of its own: no rule that a server can break. So no request may hear it as one, -(HTTPASM_ERROR_PROTOCOL + the code); they are to hear
 * -ENOMEM. Said, and the child ended by a signal, which judge() reports: no outcome that a failure may have. error: what a callback of the client's
 * was given (0 and above: nothing failed). */
static void no_fault_of_the_servers(int error)
{
    if (error != -(HTTPASM_ERROR_PROTOCOL + 0x2) && error != -(HTTPASM_ERROR_PROTOCOL + HTTPASM_H3_INTERNAL_ERROR))
        return;
    fprintf(stderr, "faults: a request heard of an INTERNAL_ERROR as of a rule that its server broke (%d)\n", error);
    abort();
}

/* post_done: a posted request's done() (httpasm_upstream_post's), on the worker that carried it: records the outcome
 * and wakes post_wait. The answer's pointers live only during this call: only numbers are kept. */
static void post_done(void *context, httpasm_exchange *exchange, const httpasm_client_response *response, int error)
{
    (void)exchange;                                 /* NULL: a posted request has none */
    no_fault_of_the_servers(error);
    struct post_outcome *o = context;
    pthread_mutex_lock(&o->lock);
    o->error = error;
    o->status = response != NULL ? response->head.status : 0;
    o->length = response != NULL ? response->body_length : 0;
    o->connection = response != NULL ? response->head.connection : 0;
    o->done = 1;
    pthread_cond_signal(&o->cond);
    pthread_mutex_unlock(&o->lock);
}

/* post_wait: posts a GET of target (Host "a") to the server's worker and waits for its done() - with no time limit: a
 * post that returned 0 must reach done() whatever fails (httpasm.h), so a lost one holds the child until its alarm,
 * which the sweep reports. Returns 0 when the answer came whole (200, expected octets), or 16 (the step's outcome): the
 * post refused, or done() heard an error - each a failure the sweeps made, reported as the API reported it. */
static int post_wait(httpasm_server *server, httpasm_upstream *upstream, const char *target, size_t expected)
{
    struct post_outcome o = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, 0, 0, 0, 0 };
    httpasm_request request;
    memset(&request, 0, sizeof request);
    request.method = (const uint8_t *)"GET";
    request.method_length = 3;
    request.target = (const uint8_t *)target;
    request.target_length = (uint32_t)strlen(target);
    request.authority = (const uint8_t *)"a";
    request.authority_length = 1;
    if (httpasm_upstream_post(server, upstream, &request, NULL, 0, post_done, &o) != 0)
        return 16;
    pthread_mutex_lock(&o.lock);
    while (!o.done)
        pthread_cond_wait(&o.cond, &o.lock);
    pthread_mutex_unlock(&o.lock);
    return o.error == 0 && o.status == 200 && o.length == expected ? 0 : 16;
}

/* ---- (C3d step 4) The upstream client's HTTP/2 under the sweeps: an H2C member on the scenario's own cleartext server
 * (h2c_steps), a scripted origin whose bursts put each frame the client answers with where its output must grow
 * (origin_steps), and TLS members that speak h2 (https_steps: tls_h2_member_steps, tls_adopt_steps). The helpers
 * below post the requests of every kind the client streams and wait for their ends - with no time limit, as post_wait:
 * each kind's last callback must come whatever fails (httpasm.h), and one that never comes holds the child until its
 * alarm, which the sweep reports. */

/* request_of: a request of method to target, Host "a" (every step's authority), no fields of its own - the shape whose
 * HTTP/2 head the origin's arithmetic counts on (H2_ROOM). method and target must outlive the post call, which copies
 * or serializes them; flags: HTTPASM_REQUEST_* (CLOSE for the adoption's first request, EXPECT_CONTINUE for the
 * origin's upload). Returns the request by value. */
static httpasm_request request_of(const char *method, const char *target, uint32_t flags)
{
    httpasm_request request;
    memset(&request, 0, sizeof request);
    request.method = (const uint8_t *)method;
    request.method_length = (uint32_t)strlen(method);
    request.target = (const uint8_t *)target;
    request.target_length = (uint32_t)strlen(target);
    request.authority = (const uint8_t *)"a";
    request.authority_length = 1;
    request.flags = flags;
    return request;
}

/* post_expect: posts request with body[0..length) copied (httpasm_upstream_post) to server's worker and waits for its
 * done(), as post_wait does. upstream: the upstream it goes to; error: the end expected - 0 an answer, whose status
 * and body octets (expected) are then compared too, or done()'s error (< 0; status and expected unread: a failure
 * carries no answer). Returns 0 when done() heard what was expected, else 16 - the post refused, or another end: a
 * failure the sweeps made, reported as the API reported it (outcome 16, the upstream client's). */
static int post_expect(httpasm_server *server, httpasm_upstream *upstream, const httpasm_request *request,
                       const uint8_t *body, size_t length, int error, int status, size_t expected)
{
    struct post_outcome o = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, 0, 0, 0, 0 };
    if (httpasm_upstream_post(server, upstream, request, body, length, post_done, &o) != 0)
        return 16;
    pthread_mutex_lock(&o.lock);
    while (!o.done)
        pthread_cond_wait(&o.cond, &o.lock);
    pthread_mutex_unlock(&o.lock);
    if (o.error != error)
        return 16;
    return error != 0 || (o.status == status && o.length == expected) ? 0 : 16;
}

/* post_begin: posts request (no body) as post_expect does, without waiting: the caller waits with post_finish once the
 * request's frames must be on their way (a marker the origin waits for: the worker takes its posts in the order they
 * came, so this request's HEADERS leave after everything posted before it was taken). o: the outcome, on the caller's
 * stack until post_finish returned. Returns 0 (posted: post_finish must follow), or 16 (refused: done() never comes). */
static int post_begin(httpasm_server *server, httpasm_upstream *upstream, const httpasm_request *request,
                      struct post_outcome *o)
{
    return httpasm_upstream_post(server, upstream, request, NULL, 0, post_done, o) == 0 ? 0 : 16;
}

/* post_finish: waits for the done() of a request post_begin posted. o: its outcome; status, expected: the answer
 * expected (an error never is, here). Returns 0 when it came as expected, else 16. */
static int post_finish(struct post_outcome *o, int status, size_t expected)
{
    pthread_mutex_lock(&o->lock);
    while (!o->done)
        pthread_cond_wait(&o->cond, &o->lock);
    pthread_mutex_unlock(&o->lock);
    return o->error == 0 && o->status == status && o->length == expected ? 0 : 16;
}

/* A streamed post's or an upload's progress: stream_head, stream_body and stream_sent fill it on the worker, the
 * scenario's thread waits on it. On the caller's stack, as post_outcome: every wait below returns only once the
 * callbacks are done with it (a streamed body's final status is its last call; an upload's pieces all come back
 * first, httpasm.h). */
struct stream_outcome {
    pthread_mutex_t lock;
    pthread_cond_t cond;
    httpasm_upstream_stream *stream;    /* head()'s handle, or NULL (nothing streams: the answer came whole, or failed) */
    int headed;                         /* 1 once head() ran */
    int status;                         /* the answer's status (head()'s response), or 0 */
    int calls;                          /* on_body's calls so far (pulled: one for each read) */
    int final;                          /* 1 once the end came: on_body's status != 0, or head() without a stream */
    int final_status;                   /* that end: 1 the body whole, < 0 its failure (head()'s error, or the body's) */
    size_t total;                       /* the body's octets: on_body's, or a whole answer's */
    int sent;                           /* an upload's pieces given back (on_sent with a piece) */
    int sent_failed;                    /* 1 once a piece came back with a status other than 0 */
};
#define STREAM_OUTCOME { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, NULL, 0, 0, 0, 0, 0, 0, 0, 0 }

/* stream_head: httpasm_upstream_head of the steps' streamed posts and uploads, on the worker: records the head - its
 * status, and the stream when a body follows -; an answer that came whole (stream NULL) ends here with its body
 * counted, as does a failure (response NULL, error < 0). context: the stream_outcome; stream, response, error: as
 * httpasm.h gives them. */
static void stream_head(void *context, httpasm_upstream_stream *stream, const httpasm_client_response *response, int error)
{
    no_fault_of_the_servers(error);
    struct stream_outcome *o = context;
    pthread_mutex_lock(&o->lock);
    o->headed = 1;
    o->stream = stream;
    if (response != NULL) {
        o->status = response->head.status;
        if (stream == NULL)
            o->total = response->body_length;
    }
    if (stream == NULL) {
        o->final = 1;
        o->final_status = response != NULL ? 1 : error;
    }
    pthread_cond_signal(&o->cond);
    pthread_mutex_unlock(&o->lock);
}

/* stream_body: httpasm_upstream_body of the same, on the worker: counts the octets (a pushed body's as they come, a
 * pulled one's read by read) and records the end - status 1, or a failure < 0. Never pauses: the steps take every
 * body whole as it comes. context: the stream_outcome; octets: only counted (valid during the call alone); length,
 * status: as httpasm.h gives them. Returns 0 (go on). */
static int stream_body(void *context, const uint8_t *octets, size_t length, int status)
{
    struct stream_outcome *o = context;
    (void)octets;
    no_fault_of_the_servers(status);
    pthread_mutex_lock(&o->lock);
    o->total += length;
    o->calls++;
    if (status != 0) {
        o->final = 1;
        o->final_status = status;
    }
    pthread_cond_signal(&o->cond);
    pthread_mutex_unlock(&o->lock);
    return 0;
}

/* stream_sent: httpasm_upstream_sent of the upload, on the worker: counts the pieces given back and whether one came
 * back failed (status != 0: the upload ended without its octets). A call without a piece - Expect: 100-continue's
 * go-ahead (uh2_continue) - is not counted. context: the stream_outcome; piece, status: as httpasm.h gives them. */
static void stream_sent(void *context, httpasm_upstream_piece *piece, int status)
{
    struct stream_outcome *o = context;
    pthread_mutex_lock(&o->lock);
    if (piece != NULL) {
        o->sent++;
        if (status != 0)
            o->sent_failed = 1;
    }
    pthread_cond_signal(&o->cond);
    pthread_mutex_unlock(&o->lock);
}

/* stream_wait_head: waits for o's head() and returns the stream it named (NULL: nothing streams - the answer came whole,
 * or failed). */
static httpasm_upstream_stream *stream_wait_head(struct stream_outcome *o)
{
    pthread_mutex_lock(&o->lock);
    while (!o->headed)
        pthread_cond_wait(&o->cond, &o->lock);
    httpasm_upstream_stream *stream = o->stream;
    pthread_mutex_unlock(&o->lock);
    return stream;
}

/* stream_wait_final: waits for o's end and for its pieces (an upload's: every one lent comes back, a failure's too,
 * before the final status; 0 for a post). Returns the final status: 1 the body whole, < 0 its failure. */
static int stream_wait_final(struct stream_outcome *o, int pieces)
{
    pthread_mutex_lock(&o->lock);
    while (!o->final || o->sent < pieces)
        pthread_cond_wait(&o->cond, &o->lock);
    int status = o->final_status;
    pthread_mutex_unlock(&o->lock);
    return status;
}

/* stream_read_lent: lends buffer[0..capacity) for a pulled body's next octets (httpasm_upstream_read) unless the body
 * already ended - checked and lent under o's lock, which on_body takes too, so no read follows the final status
 * (httpasm.h: one racing it may touch the record after its free): either the read is queued before on_body's final call
 * takes the lock - the record then waits for it -, or the final status is seen here and nothing is lent. Returns the
 * on_body calls so far (what the read's answer adds to), or -1 when the body had ended. A read refused (-EBUSY,
 * -ECANCELED: only a caller's mistake makes either, and the steps make none) aborts: carrying on would leave a stream
 * whose callbacks may still come into this stack's o. */
static int stream_read_lent(httpasm_server *server, struct stream_outcome *o, uint8_t *buffer, size_t capacity)
{
    pthread_mutex_lock(&o->lock);
    int calls = o->final ? -1 : o->calls;
    if (calls >= 0 && httpasm_upstream_read(server, o->stream, buffer, capacity, 0) != 0) {
        fprintf(stderr, "faults: httpasm_upstream_read refused a read of an open stream\n");
        abort();
    }
    pthread_mutex_unlock(&o->lock);
    return calls;
}

/* stream_read_wait: one read lent (stream_read_lent), and its on_body waited for. server: the stream's; o: its outcome,
 * whose stream head() named; buffer, capacity: the read's room. Returns 1 when the body ended (o's final_status says
 * how), 0 when the read was answered and more may come. */
static int stream_read_wait(httpasm_server *server, struct stream_outcome *o, uint8_t *buffer, size_t capacity)
{
    int calls = stream_read_lent(server, o, buffer, capacity);
    if (calls < 0)
        return 1;
    pthread_mutex_lock(&o->lock);
    while (o->calls == calls && !o->final)
        pthread_cond_wait(&o->cond, &o->lock);
    int final = o->final;
    pthread_mutex_unlock(&o->lock);
    return final;
}

/* stream_get: a GET of target posted streamed (httpasm_upstream_post_streamed) - pushed (flags 0: buffer unused), or
 * pulled (HTTPASM_UPSTREAM_STREAM_PULL: read whole in reads of buffer[0..capacity), one at a time) - its body counted
 * to its end. server, upstream: as post_expect's; status, expected: the answer's status and body octets expected.
 * Returns 0 when the answer was status with expected octets and its end was whole, else 16 (the post refused too). */
static int stream_get(httpasm_server *server, httpasm_upstream *upstream, const char *target, uint32_t flags, uint8_t *buffer,
                      size_t capacity, int status, size_t expected)
{
    struct stream_outcome o = STREAM_OUTCOME;
    httpasm_request request = request_of("GET", target, 0);
    if (httpasm_upstream_post_streamed(server, upstream, &request, NULL, 0, flags, stream_head, stream_body, &o) != 0)
        return 16;
    if (stream_wait_head(&o) != NULL && (flags & HTTPASM_UPSTREAM_STREAM_PULL) != 0)
        while (stream_read_wait(server, &o, buffer, capacity) == 0)
            ;
    int end = stream_wait_final(&o, 0);
    return end == 1 && o.status == status && o.total == expected ? 0 : 16;
}

/* session_steps: (C5) a pinned connection (httpasm.h): two challenges of a session scheme over one connection, the second request
 * naming what the first one's answer pinned, then the connection given back and a request of nobody's in particular over it.
 * Under the sweeps the look at the pinned connection fails (the request that names it then hears -ENOTCONN, which this
 * reports as the step's failure), or the unpin has no memory: the connection waits its window out, and the last request dials.
 * client, upstream: upstream_steps'. Returns 0, or 16. */
static int session_steps(httpasm_server *client, httpasm_upstream *upstream)
{
    struct post_outcome first = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, 0, 0, 0, 0 };
    struct post_outcome second = first;
    httpasm_request get = request_of("GET", "/session", HTTPASM_REQUEST_PIN);
    if (post_begin(client, upstream, &get, &first) != 0 || post_finish(&first, 401, 2) != 0 || first.connection == 0)
        return 16;
    get.connection = first.connection;
    if (post_begin(client, upstream, &get, &second) != 0 || post_finish(&second, 401, 2) != 0 || second.connection == 0)
        return 16;
    int unpinned = httpasm_upstream_unpin(client, second.connection);
    if (unpinned != 0 && unpinned != -ENOMEM)
        return 16;
    return post_wait(client, upstream, "/", 2);
}

/* h2c_steps: the upstream client's HTTP/2 against the scenario's own cleartext server (port): an upstream of one H2C
 * member (HTTP/2 by prior knowledge), posted from client (upstream_steps' server that never listens), in four steps:
 *   - the upstream, and a GET of /: the dial with its block (ha_uh2_take, uh2_create: the structure and HPACK's tables
 *     in one calloc, the input grown to 64 KiB), the preface and the first HEADERS (the output's two growths:
 *     ha_uh2_connected, uh2_headers_out under uh2_start), the answer's head kept (uh2_keep) and its body (uh2_body_append);
 *   - /large-head, its 64 KB head in a HEADERS and CONTINUATION frames, gathered (uh2_gather's growths), and /huge (2 MiB:
 *     the body in one block of its content-length, the stream's window raised to 1 MiB and granted at half);
 *   - a POST of 200,000 octets to /echo: the body's DATA frames within the server's windows (the output growing for
 *     them: uh2_send_data under uh2_start and uh2_pump; (C5) with credentials of the request's own in it, so that it moves to a
 *     block of its own and the old one is wiped: output_reserve), the echo read back;
 *   - /huge streamed - pushed (each DATA frame's octets to on_body where they lie), then pulled in 64 KiB reads (the
 *     octets that come between reads held in the stream's input: uh2_hold's first block; granted back as read).
 * Every allocation and system call on the way - the server's own HTTP/2 included - fails in turn under the sweeps.
 * Each step is entered whether it runs or not (the steps after keep their numbers); each runs only while run is set
 * and every request before it was answered (as upstream_steps': under a failure that keeps the server from answering,
 * each would wait its whole window). Returns 0, or 16 when an API refused or a request ended otherwise than expected. */
static int h2c_steps(uint16_t port, int run, httpasm_server *client)
{
    static uint8_t echo_body[200000];
    static uint8_t pull_buffer[65536];
    step_enter("the upstream client's H2C member: an upstream, and a posted GET of / over HTTP/2 by prior knowledge");
    httpasm_upstream *h2c = NULL;
    int result = run ? 0 : 16;
    if (run) {
        httpasm_upstream_member member;
        memset(&member, 0, sizeof member);
        member.address = loopback_address(port);
        member.flags = HTTPASM_UPSTREAM_MEMBER_H2C;
        httpasm_upstream_options uo;
        memset(&uo, 0, sizeof uo);
        uo.members = &member;
        uo.member_count = 1;
        uo.connect_timeout_ms = 500;            /* the windows upstream_steps' upstream has, for the same reason */
        uo.response_timeout_ms = 1000;
        uo.try_duration_ms = 300;
        int error = 0;
        h2c = httpasm_upstream_create(&uo, &error);
        result = h2c != NULL ? post_wait(client, h2c, "/", 2) : 16;
    }
    step_enter("the H2C member: /large-head (a 64 KB head in CONTINUATION frames) and /huge (2 MiB) over HTTP/2");
    if (result == 0)
        result = post_wait(client, h2c, "/large-head", 2);
    if (result == 0)
        result = post_wait(client, h2c, "/huge", sizeof huge_body);
    step_enter("the H2C member: a POST of 200,000 octets to /echo (DATA frames within the server's windows)");
    if (result == 0) {
        if (echo_body[0] == 0)
            memset(echo_body, 'e', sizeof echo_body);
        httpasm_request post = request_of("POST", "/echo", 0);
        post.fields = &own_credentials;
        post.field_count = 1;
        result = post_expect(client, h2c, &post, echo_body, sizeof echo_body, 0, 200, sizeof echo_body);
    }
    step_enter("the H2C member: /huge streamed, pushed and then pulled in 64 KiB reads (held between them)");
    if (result == 0)
        result = stream_get(client, h2c, "/huge", 0, NULL, 0, 200, sizeof huge_body);
    if (result == 0)
        result = stream_get(client, h2c, "/huge", HTTPASM_UPSTREAM_STREAM_PULL, pull_buffer, sizeof pull_buffer, 200,
                            sizeof huge_body);
    httpasm_upstream_destroy(h2c);              /* (NULL does nothing; its idle connection closes at the worker's turn) */
    return result;
}

/* ---- The scripted origin: an HTTP/2 server of this program's own, one connection at a time, playing a script. */

/* An HTTP/2 client's output (conn.wbuf) is allocated as it grows and never shrinks. On a fresh connection to an H2C
 * member it grows twice - for the 64-octet preface (to 64 octets), then for the first request's HEADERS: room for the
 * encoder's bound (httpasm_hpack_encode_bound: 12, plus each field's name and value and 18) and a frame header, at
 * least twice what it held - and each turn's flush empties it. A frame the client writes later (a SETTINGS or PING
 * ACK, a WINDOW_UPDATE, an RST_STREAM, a GOAWAY) needs a new allocation only when the frames written before it in the
 * same turn - one read of the server's octets, every frame in it answered before the turn's flush - filled the room:
 * and the sweeps can fail an allocation only where one is made. H2_ROOM is the room a GET of "/" with Host "a"
 * (request_of) leaves: 64 + 9 + 12 + (7 + 3 + 18) + (7 + 4 + 18) + (10 + 1 + 18) + (5 + 1 + 18) = 195 octets (:method
 * GET, :scheme http, :authority a, :path /). Each burst below sends, after its first SETTINGS (whose ACK is 9 octets),
 * enough PINGs (17-octet ACKs) and SETTINGS (9) that the answers before its target frame end within H2_ROOM and the
 * target's own would pass it. A change to those sizes moves the targets off the growth: the coverage gate then finds
 * their failure paths unrun - which is this arithmetic's check. */
#define H2_ROOM 195

/* The frames' types and flags the scripts use (RFC 9113 6). */
#define OF_DATA        0
#define OF_HEADERS     1
#define OF_SETTINGS    4
#define OF_PING        6
#define OF_END_STREAM  0x1                      /* DATA, HEADERS */
#define OF_ACK         0x1                      /* SETTINGS, PING */
#define OF_END_HEADERS 0x4                      /* HEADERS */

/* origin_chunk: octets the origin sends in one write, once the client's frames so far (counted from its preface on)
 * hold wait_count frames of wait_type whose flags include wait_flags. One write, so one read of the client's takes the
 * burst whole and answers it in one turn (a few hundred octets on loopback arrive together). */
struct origin_chunk {
    uint8_t wait_type;
    uint8_t wait_flags;
    uint8_t wait_count;
    const uint8_t *octets;
    size_t length;
};

/* origin_script: one connection's chunks, in order. Every connection that comes while the script is set plays it from
 * its start: a request a local failure sent again (a new dial) meets the same octets. */
struct origin_script {
    struct origin_chunk chunks[3];
    int count;
    const struct origin_script *beside; /* (C4d) what a connection plays that comes while this one waits for its client,
                                         * and stays open; NULL: it waits in the backlog until this one is over */
};

/* The origin's state: its listener and the script the scenario's thread set for its next connection, under lock.
 * cancel: an eventfd every wait of the origin's polls beside its socket - the scenario's thread writes it once its
 * requests ended (origin_end), so a connection a failure left half-played never holds the step. */
static struct {
    pthread_mutex_t lock;
    pthread_cond_t cond;
    int listener;                       /* 127.0.0.1, any port, non-blocking; -1: none */
    int cancel;                         /* the eventfd; -1: none */
    uint16_t port;
    const struct origin_script *script; /* the script being played, or NULL */
    int busy;                           /* 1 from origin_begin until the origin let the script go */
    int quit;                           /* 1: the thread ends (origin_stop) */
} origin = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, -1, -1, 0, NULL, 0, 0 };

/* ORIGIN_WAIT_MS: the longest the origin waits for a connection or for the client's next octets before it gives the
 * connection up - only a client a failure stopped is that slow, and the cancel ends most such waits first. */
#define ORIGIN_WAIT_MS 2000

/* origin_reader: the client's octets as the origin reads them - the preface's magic skipped, then each frame's type and
 * flags logged (its payload skipped), for origin_wait's counts. */
struct origin_reader {
    int fd;
    const struct origin_script *beside; /* (C4d) its script's: what another connection plays meanwhile, or NULL */
    size_t magic;                       /* the magic's octets still to skip (24 at first: RFC 9113 3.4) */
    uint8_t header[9];
    size_t header_have;
    size_t skip;                        /* the frame's payload octets still to skip */
    int logged;
    uint8_t types[512];                 /* a connection of the scripts' sends a few dozen frames: room to spare */
    uint8_t flags[512];
};

/* origin_parse: n octets of the client's, p[0..n), into r: past the magic, frame headers logged (their type and flags,
 * while the log has room) and payloads skipped - across reads that cut a header or a payload anywhere. */
static void origin_parse(struct origin_reader *r, const uint8_t *p, size_t n)
{
    while (n > 0) {
        size_t k;
        if (r->magic > 0) {
            k = n < r->magic ? n : r->magic;
            r->magic -= k;
        } else if (r->skip > 0) {
            k = n < r->skip ? n : r->skip;
            r->skip -= k;
        } else {
            k = n < 9 - r->header_have ? n : 9 - r->header_have;
            memcpy(r->header + r->header_have, p, k);
            r->header_have += k;
            if (r->header_have == 9) {
                r->skip = (size_t)r->header[0] << 16 | (size_t)r->header[1] << 8 | r->header[2];
                if (r->logged < (int)sizeof r->types) {
                    r->types[r->logged] = r->header[3];
                    r->flags[r->logged] = r->header[4];
                    r->logged++;
                }
                r->header_have = 0;
            }
        }
        p += k;
        n -= k;
    }
}

/* origin_poll: waits until fd - the listener, or a connection - is readable (a hang-up or an error counts: the read
 * after it says which), or the cancel came, or (C4d), beside non-zero, another connection. Returns 1 readable, 2 another
 * connection in the backlog, 0 cancelled or ORIGIN_WAIT_MS passed (or the poll failed: under the sweeps, a failed poll
 * gives the connection up, as a cancel does). */
static int origin_poll(int fd, int beside)
{
    struct pollfd p[3] = { { fd, POLLIN, 0 }, { origin.cancel, POLLIN, 0 }, { origin.listener, POLLIN, 0 } };
    if (poll(p, beside ? 3 : 2, ORIGIN_WAIT_MS) <= 0 || (p[1].revents & POLLIN) != 0)
        return 0;
    if ((p[0].revents & (POLLIN | POLLHUP | POLLERR)) != 0)
        return 1;
    return beside && (p[2].revents & POLLIN) != 0 ? 2 : 0;
}

static void origin_play(int fd, const struct origin_script *script);

/* origin_wait: reads the client's octets into r until its frames hold count frames of type whose flags include flags.
 * Returns 0 once they do; -1 when the client closed, the read failed, or origin_poll gave up. (C4d) A connection that
 * comes meanwhile is played to its end first, where the script says what: what this client sends waits in its socket. */
static int origin_wait(struct origin_reader *r, uint8_t type, uint8_t flags, uint8_t count)
{
    uint8_t buffer[16384];
    for (;;) {
        int seen = 0;
        for (int i = 0; i < r->logged; i++)
            if (r->types[i] == type && (r->flags[i] & flags) == flags)
                seen++;
        if (seen >= count)
            return 0;
        int readable = origin_poll(r->fd, r->beside != NULL);
        if (readable == 2) {
            int other = accept4(origin.listener, NULL, NULL, SOCK_CLOEXEC);
            if (other >= 0)
                origin_play(other, r->beside);
            else if (errno != EAGAIN && errno != EINTR && errno != ECONNABORTED)
                return -1;                      /* (the sweeps' own failure: origin_main says why the script ends) */
            continue;
        }
        if (readable == 0)
            return -1;
        ssize_t n = recv(r->fd, buffer, sizeof buffer, 0);
        if (n <= 0)
            return -1;
        origin_parse(r, buffer, (size_t)n);
    }
}

/* origin_send: octets[0..length) to fd whole (MSG_NOSIGNAL: a client gone makes it fail, not the process). Returns 0, or
 * -1 when the socket refused them. */
static int origin_send(int fd, const uint8_t *octets, size_t length)
{
    while (length > 0) {
        ssize_t w = send(fd, octets, length, MSG_NOSIGNAL);
        if (w <= 0)
            return -1;
        octets += w;
        length -= (size_t)w;
    }
    return 0;
}

/* origin_play: one accepted connection (fd) under script: each chunk once its wait is met, then the client's octets read
 * and dropped until it closes or the origin gives up (the cancel). Closes fd. Its reader is on this thread's stack, not
 * the heap: the origin allocates nothing, so the sweeps' children fail only the library's allocations in its steps. */
static void origin_play(int fd, const struct origin_script *script)
{
    struct origin_reader r;
    memset(&r, 0, sizeof r);
    r.fd = fd;
    r.beside = script->beside;
    r.magic = 24;
    int played = 1;
    for (int i = 0; i < script->count && played; i++) {
        const struct origin_chunk *c = &script->chunks[i];
        played = origin_wait(&r, c->wait_type, c->wait_flags, c->wait_count) == 0 && origin_send(fd, c->octets, c->length) == 0;
    }
    /* the rest of the client's octets, to its close: what it answers the last chunk with, unread (a frame type that
     * never comes: read until the close, the cancel or ORIGIN_WAIT_MS of silence) */
    if (played)
        (void)origin_wait(&r, 0xff, 0, 1);
    close(fd);
}

/* origin_main: the origin's thread. For each script set (origin_begin, which closed the connections an earlier script's
 * retries left in the backlog), every connection that comes is played until the cancel (or ORIGIN_WAIT_MS without
 * one); then the script is let go (busy 0) - the cancel stays readable until the next origin_begin takes it back.
 * Ends at origin.quit. unused: pthread's argument. Returns NULL. */
static void *origin_main(void *unused)
{
    (void)unused;
    pthread_mutex_lock(&origin.lock);
    for (;;) {
        while (origin.script == NULL && !origin.quit)
            pthread_cond_wait(&origin.cond, &origin.lock);
        if (origin.quit)
            break;
        const struct origin_script *script = origin.script;
        pthread_mutex_unlock(&origin.lock);
        while (origin_poll(origin.listener, 0)) {
            int fd = accept4(origin.listener, NULL, NULL, SOCK_CLOEXEC);
            if (fd >= 0) {
                origin_play(fd, script);
            } else if (errno != EAGAIN && errno != EINTR && errno != ECONNABORTED) {
                /* this side's failure (EMFILE, ENOBUFS, ... - the sweeps' own): the connection stays in the backlog and
                 * the listener readable, so polling again would spin until the cancel - the script is given up instead
                 * (the request fails on its own window; the next script closes the connection unread) */
                break;
            }
        }
        pthread_mutex_lock(&origin.lock);
        origin.script = NULL;
        origin.busy = 0;
        pthread_cond_broadcast(&origin.cond);
    }
    pthread_mutex_unlock(&origin.lock);
    return NULL;
}

/* origin_start: the origin's listener (127.0.0.1, a port of the kernel's), its eventfd and its thread (into *thread).
 * Returns 0, or -1 when any of them could not be made (a failure the sweeps made: the steps that need it do not run),
 * everything made released. */
static int origin_start(pthread_t *thread)
{
    origin.listener = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    origin.cancel = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t length = sizeof a;
    origin.quit = 0;
    if (origin.listener >= 0 && origin.cancel >= 0 && bind(origin.listener, (struct sockaddr *)&a, sizeof a) == 0
        && listen(origin.listener, 16) == 0 && getsockname(origin.listener, (struct sockaddr *)&a, &length) == 0
        && pthread_create(thread, NULL, origin_main, NULL) == 0) {
        origin.port = ntohs(a.sin_port);
        return 0;
    }
    if (origin.listener >= 0)
        close(origin.listener);
    if (origin.cancel >= 0)
        close(origin.cancel);
    origin.listener = origin.cancel = -1;
    return -1;
}

/* origin_stop: the origin's thread (thread, origin_start's) ended - it waits for no script then: every origin_end
 * returned - and joined, its listener and eventfd closed. */
static void origin_stop(pthread_t thread)
{
    pthread_mutex_lock(&origin.lock);
    origin.quit = 1;
    pthread_cond_broadcast(&origin.cond);
    pthread_mutex_unlock(&origin.lock);
    pthread_join(thread, NULL);
    close(origin.listener);
    close(origin.cancel);
    origin.listener = origin.cancel = -1;
}

/* origin_begin: script plays for the connections that come from now until origin_end. Called on the scenario's thread
 * while the origin is idle (every origin_end returned) and before this script's request is posted, so two things an
 * earlier script left are cleared here, where nothing races them: its cancel, taken back so it cannot end this
 * script's waits; and the connections its retries left in the backlog (a request a local failure sent again after
 * the origin had let its script go), closed unread - the origin's thread must not do it once the script is set, when
 * this script's own connection may already be among them (it did: the client met ECONNRESET in 6 runs of 25 under the
 * Coverage build, 2026-12-19). */
static void origin_begin(const struct origin_script *script)
{
    uint64_t taken;
    (void)!read(origin.cancel, &taken, sizeof taken);  /* (EAGAIN when none came: the eventfd is non-blocking) */
    int stale;
    while ((stale = accept4(origin.listener, NULL, NULL, SOCK_CLOEXEC)) >= 0)   /* (the listener is non-blocking) */
        close(stale);
    pthread_mutex_lock(&origin.lock);
    origin.script = script;
    origin.busy = 1;
    pthread_cond_broadcast(&origin.cond);
    pthread_mutex_unlock(&origin.lock);
}

/* origin_end: the requests of the script's connection ended: the origin gives the connection up (the cancel) and lets
 * the script go; returns once it did, so the next script meets no octet of this one. */
static void origin_end(void)
{
    uint64_t one = 1;
    (void)!write(origin.cancel, &one, sizeof one);
    pthread_mutex_lock(&origin.lock);
    while (origin.busy)
        pthread_cond_wait(&origin.cond, &origin.lock);
    pthread_mutex_unlock(&origin.lock);
}

/* The scripts' octets (origin_build): frames written one after another into origin_octets, each chunk a range of it. */
static uint8_t origin_octets[192 << 10];
static size_t origin_used;

/* origin_frame: one frame appended to origin_octets: its 9-octet header (RFC 9113 4.1: the payload's length, type,
 * flags and stream) and length octets of payload - payload's, or zeros when payload is NULL (PING's opaque data,
 * DATA's content). The scripts' sum stays below origin_octets' room (origin_build's frames: about 130 KB). */
static void origin_frame(uint8_t type, uint8_t flags, uint32_t stream, const void *payload, uint32_t length)
{
    uint8_t *p = origin_octets + origin_used;
    p[0] = (uint8_t)(length >> 16);
    p[1] = (uint8_t)(length >> 8);
    p[2] = (uint8_t)length;
    p[3] = type;
    p[4] = flags;
    p[5] = (uint8_t)(stream >> 24);
    p[6] = (uint8_t)(stream >> 16);
    p[7] = (uint8_t)(stream >> 8);
    p[8] = (uint8_t)stream;
    if (payload != NULL)
        memcpy(p + 9, payload, length);
    else
        memset(p + 9, 0, length);
    origin_used += 9 + (size_t)length;
}

/* origin_frames: count copies of one frame (origin_frame's arguments). */
static void origin_frames(int count, uint8_t type, uint8_t flags, uint32_t stream, const void *payload, uint32_t length)
{
    for (int i = 0; i < count; i++)
        origin_frame(type, flags, stream, payload, length);
}

/* origin_chunk_end: closes the chunk begun at mark (origin_used when it began) into c: its octets the frames written
 * since, sent once the client's frames hold count frames of type whose flags include flags. */
static void origin_chunk_end(struct origin_chunk *c, size_t mark, uint8_t type, uint8_t flags, uint8_t count)
{
    c->wait_type = type;
    c->wait_flags = flags;
    c->wait_count = count;
    c->octets = origin_octets + mark;
    c->length = origin_used - mark;
}

/* The scripts (origin_build). Their field blocks are HPACK's literals without indexing (RFC 7541 6.2.2), every name
 * the static table's: :status 200 (index 8, indexed), content-length (index 28: 0x0f 0x0d), :status 100 (name 8). */
static struct origin_script os_acks, os_goaway, os_reset, os_raise;         /* origin_steps' first step */
static struct origin_script os_whole, os_grant, os_hold, os_lent, os_upload; /* its second */
static struct origin_script os_held;                                        /* (C4h) its second too */
static struct origin_script os_full, os_more;                                /* (C4d) its third */

/* origin_build: every script's frames, once (the first origin_steps run: the count runs' parent makes them, and the
 * children it forks inherit them). The arithmetic of each burst's target is in its comment; H2_ROOM's says why. */
static void origin_build(void)
{
    static const uint8_t status_200[] = { 0x88 };
    static const uint8_t status_200_length_1[] = { 0x88, 0x0f, 0x0d, 0x01, '1' };
    static const uint8_t status_200_length_40000[] = { 0x88, 0x0f, 0x0d, 0x05, '4', '0', '0', '0', '0' };
    static const uint8_t status_100[] = { 0x08, 0x03, '1', '0', '0' };
    static const uint8_t one_stream[] = { 0, 3, 0, 0, 0, 1 };   /* SETTINGS_MAX_CONCURRENT_STREAMS 1 (RFC 9113 6.5.2) */
    if (origin_used != 0)
        return;
    size_t mark;
    /* acks: the 11th PING's ACK passes the room (9 + 11 * 17 = 196 > 195: uh2_ping's), and the room doubled to 390, the
     * 5th SETTINGS' after the 20 PINGs (9 + 340 + 5 * 9 = 394 > 390: uh2_settings'); then the answer, whole */
    mark = origin_used;
    origin_frame(OF_SETTINGS, 0, 0, NULL, 0);
    origin_frames(20, OF_PING, 0, 0, NULL, 8);
    origin_frames(20, OF_SETTINGS, 0, 0, NULL, 0);
    origin_frame(OF_HEADERS, OF_END_HEADERS | OF_END_STREAM, 1, status_200, sizeof status_200);
    origin_chunk_end(&os_acks.chunks[0], mark, OF_HEADERS, 0, 1);
    os_acks.count = 1;
    /* goaway: after 10 PINGs (9 + 170 = 179) a DATA frame on stream 0 is a connection error: the GOAWAY's 17 octets
     * pass the room (196 > 195: uh2_conn_error's own room) */
    mark = origin_used;
    origin_frame(OF_SETTINGS, 0, 0, NULL, 0);
    origin_frames(10, OF_PING, 0, 0, NULL, 8);
    origin_frame(OF_DATA, 0, 0, NULL, 1);
    origin_chunk_end(&os_goaway.chunks[0], mark, OF_HEADERS, 0, 1);
    os_goaway.count = 1;
    /* reset: after 10 PINGs and a SETTINGS (9 + 170 + 9 = 188) a body past its content-length resets the stream: the
     * RST_STREAM's 13 octets pass the room (201 > 195: uh2_control's, under uh2_stream_error) */
    mark = origin_used;
    origin_frame(OF_SETTINGS, 0, 0, NULL, 0);
    origin_frames(10, OF_PING, 0, 0, NULL, 8);
    origin_frame(OF_SETTINGS, 0, 0, NULL, 0);
    origin_frame(OF_HEADERS, OF_END_HEADERS, 1, status_200_length_1, sizeof status_200_length_1);
    origin_frame(OF_DATA, 0, 1, "ab", 2);
    origin_chunk_end(&os_reset.chunks[0], mark, OF_HEADERS, 0, 1);
    os_reset.count = 1;
    /* raise: the same 188, then a head without a content-length, held whole: the WINDOW_UPDATE raising its window to 1 MiB
     * passes the room (201 > 195: uh2_section's); then one octet ends the answer */
    mark = origin_used;
    origin_frame(OF_SETTINGS, 0, 0, NULL, 0);
    origin_frames(10, OF_PING, 0, 0, NULL, 8);
    origin_frame(OF_SETTINGS, 0, 0, NULL, 0);
    origin_frame(OF_HEADERS, OF_END_HEADERS, 1, status_200, sizeof status_200);
    origin_frame(OF_DATA, OF_END_STREAM, 1, "x", 1);
    origin_chunk_end(&os_raise.chunks[0], mark, OF_HEADERS, 0, 1);
    os_raise.count = 1;
    /* whole: an answer of 40,000 octets (within the stream's 64 KiB: no raise), 32,384 of them first - the first 16,384 are a
     * quarter of the window, whose WINDOW_UPDATE finds room (9 + 13), the 16,000 behind them are not -; once the client's
     * SETTINGS ACK says that turn was flushed, 10 PINGs and 2 SETTINGS (170 + 18 = 188) and 1,000 octets more: 17,000 taken
     * since pass the quarter, and the stream's WINDOW_UPDATE passes the room (201 > 195: uh2_data's own); then the rest, the end */
    mark = origin_used;
    origin_frame(OF_SETTINGS, 0, 0, NULL, 0);
    origin_frame(OF_HEADERS, OF_END_HEADERS, 1, status_200_length_40000, sizeof status_200_length_40000);
    origin_frame(OF_DATA, 0, 1, NULL, 16384);
    origin_frame(OF_DATA, 0, 1, NULL, 16000);
    origin_chunk_end(&os_whole.chunks[0], mark, OF_HEADERS, 0, 1);
    mark = origin_used;
    origin_frames(10, OF_PING, 0, 0, NULL, 8);
    origin_frames(2, OF_SETTINGS, 0, 0, NULL, 0);
    origin_frame(OF_DATA, 0, 1, NULL, 1000);
    origin_frame(OF_DATA, OF_END_STREAM, 1, NULL, 40000 - 16384 - 16000 - 1000);
    origin_chunk_end(&os_whole.chunks[1], mark, OF_SETTINGS, OF_ACK, 1);
    os_whole.count = 2;
    /* grant: a streamed body (pushed) - 16,000 octets taken, under a quarter of its window (16 KiB): nothing granted -; then, its
     * turn flushed, the same 188 and 1,000 octets more: the WINDOW_UPDATE granting 17,000 passes the room (201 > 195:
     * uh2_stream_grant's); then an empty DATA ends the body */
    mark = origin_used;
    origin_frame(OF_SETTINGS, 0, 0, NULL, 0);
    origin_frame(OF_HEADERS, OF_END_HEADERS, 1, status_200, sizeof status_200);
    origin_frame(OF_DATA, 0, 1, NULL, 16000);
    origin_chunk_end(&os_grant.chunks[0], mark, OF_HEADERS, 0, 1);
    mark = origin_used;
    origin_frames(10, OF_PING, 0, 0, NULL, 8);
    origin_frames(2, OF_SETTINGS, 0, 0, NULL, 0);
    origin_frame(OF_DATA, 0, 1, NULL, 1000);
    origin_frame(OF_DATA, OF_END_STREAM, 1, NULL, 0);
    origin_chunk_end(&os_grant.chunks[1], mark, OF_SETTINGS, OF_ACK, 1);
    os_grant.count = 2;
    /* hold: a pulled body's head; once the second request's HEADERS came - posted after the first read, so the worker
     * took that read before it (its posts go in order) -, 1,000 octets and the end: the read takes 100 and the rest is
     * the stream's first held, from a read's frame (uh2_deliver's .pull, its uh2_hold block); the second answered */
    mark = origin_used;
    origin_frame(OF_SETTINGS, 0, 0, NULL, 0);
    origin_frame(OF_HEADERS, OF_END_HEADERS, 1, status_200, sizeof status_200);
    origin_chunk_end(&os_hold.chunks[0], mark, OF_HEADERS, 0, 1);
    mark = origin_used;
    origin_frame(OF_DATA, OF_END_STREAM, 1, NULL, 1000);
    origin_frame(OF_HEADERS, OF_END_HEADERS | OF_END_STREAM, 3, status_200, sizeof status_200);
    origin_chunk_end(&os_hold.chunks[1], mark, OF_HEADERS, 0, 2);
    os_hold.count = 2;
    /* held: (C4h) what waits for a reader outgrows its first room of 64 KiB (uh2_hold's second allocation). The first read's 200,000
     * octets of room are the server's to fill (uh2_credit); it gets 100, once the second request's HEADERS came. Then, with no read
     * taken, 70,000 more in one write, once the third's came, and the end; the second and third answered */
    mark = origin_used;
    origin_frame(OF_SETTINGS, 0, 0, NULL, 0);
    origin_frame(OF_HEADERS, OF_END_HEADERS, 1, status_200, sizeof status_200);
    origin_chunk_end(&os_held.chunks[0], mark, OF_HEADERS, 0, 1);
    mark = origin_used;
    origin_frame(OF_DATA, 0, 1, NULL, 100);
    origin_frame(OF_HEADERS, OF_END_HEADERS | OF_END_STREAM, 3, status_200, sizeof status_200);
    origin_chunk_end(&os_held.chunks[1], mark, OF_HEADERS, 0, 2);
    mark = origin_used;
    origin_frames(4, OF_DATA, 0, 1, NULL, 16384);
    origin_frame(OF_DATA, OF_END_STREAM, 1, NULL, 70000 - 4 * 16384);
    origin_frame(OF_HEADERS, OF_END_HEADERS | OF_END_STREAM, 5, status_200, sizeof status_200);
    origin_chunk_end(&os_held.chunks[2], mark, OF_HEADERS, 0, 3);
    os_held.count = 3;
    /* lent: a POST whose 100,000 lent octets pass the default windows (65,535 sent, then it waits): the answer's head
     * comes first, so the rest is copied before head() hands the body back (uh2_stream_head's block); "ok" ends it */
    mark = origin_used;
    origin_frame(OF_SETTINGS, 0, 0, NULL, 0);
    origin_frame(OF_HEADERS, OF_END_HEADERS, 1, status_200, sizeof status_200);
    origin_frame(OF_DATA, OF_END_STREAM, 1, "ok", 2);
    origin_chunk_end(&os_lent.chunks[0], mark, OF_HEADERS, 0, 1);
    os_lent.count = 1;
    /* upload: Expect: 100-continue holds both pieces (16,384 octets, then an empty last one) until the 100, sent once the
     * second request's HEADERS came (posted after both pieces: the worker held them first); in that turn the first
     * piece's DATA frame grows the output to exactly what it holds (twice the room is less than 16,393 more), so the
     * empty last piece's empty DATA frame passes it (uh2_send_data's room for it); both answered once the client's
     * DATA ended the stream */
    mark = origin_used;
    origin_frame(OF_SETTINGS, 0, 0, NULL, 0);
    origin_frame(OF_HEADERS, OF_END_HEADERS, 1, status_100, sizeof status_100);
    origin_chunk_end(&os_upload.chunks[0], mark, OF_HEADERS, 0, 2);
    mark = origin_used;
    origin_frame(OF_HEADERS, OF_END_HEADERS | OF_END_STREAM, 1, status_200, sizeof status_200);
    origin_frame(OF_HEADERS, OF_END_HEADERS | OF_END_STREAM, 3, status_200, sizeof status_200);
    origin_chunk_end(&os_upload.chunks[1], mark, OF_DATA, OF_END_STREAM, 1);
    os_upload.count = 2;
    /* full: (C4d) one stream at a time, and the first answered by a head alone: it stays open until its client cancels it.
     * The second request, if it comes here - its own connection was not to be had -, is answered whole. more: that other
     * connection's, its request answered whole */
    mark = origin_used;
    origin_frame(OF_SETTINGS, 0, 0, one_stream, sizeof one_stream);
    origin_frame(OF_HEADERS, OF_END_HEADERS, 1, status_200, sizeof status_200);
    origin_chunk_end(&os_full.chunks[0], mark, OF_HEADERS, 0, 1);
    mark = origin_used;
    origin_frame(OF_HEADERS, OF_END_HEADERS | OF_END_STREAM, 3, status_200, sizeof status_200);
    origin_chunk_end(&os_full.chunks[1], mark, OF_HEADERS, 0, 2);
    os_full.count = 2;
    os_full.beside = &os_more;
    mark = origin_used;
    origin_frame(OF_SETTINGS, 0, 0, NULL, 0);
    origin_frame(OF_HEADERS, OF_END_HEADERS | OF_END_STREAM, 1, status_200, sizeof status_200);
    origin_chunk_end(&os_more.chunks[0], mark, OF_HEADERS, 0, 1);
    os_more.count = 1;
}

/* origin_upstream: an upstream of one H2C member - the origin - for one scripted connection: its own, so the dial is
 * fresh (its output's room H2_ROOM after the first GET) and its idle connection closes when it is destroyed. FAIL_FAST:
 * a dial a failure refused fails its request at once instead of resting the member for the steps after. more: (C4d)
 * non-zero, it may have a second connection beside a full one. Returns it, or NULL (a failure the sweeps made). */
static httpasm_upstream *origin_upstream(int more)
{
    httpasm_upstream_member member;
    memset(&member, 0, sizeof member);
    member.address = loopback_address(origin.port);
    member.flags = HTTPASM_UPSTREAM_MEMBER_H2C;
    httpasm_upstream_options uo;
    memset(&uo, 0, sizeof uo);
    uo.members = &member;
    uo.member_count = 1;
    uo.connect_timeout_ms = 500;
    uo.response_timeout_ms = 1000;
    uo.try_duration_ms = 300;
    uo.flags = HTTPASM_UPSTREAM_FAIL_FAST | (more ? HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS : 0);
    uo.max_connections = more ? 2 : 0;
    int error = 0;
    return httpasm_upstream_create(&uo, &error);
}

/* origin_get: one scripted connection carrying one GET of "/" (post_expect's error, status and expected): the script set,
 * the upstream made, the request posted and waited for, the upstream released, the script let go. Returns post_expect's
 * 0 or 16 (16 too when the upstream could not be made). */
static int origin_get(httpasm_server *client, const struct origin_script *script, int error, int status, size_t expected)
{
    origin_begin(script);
    httpasm_upstream *upstream = origin_upstream(0);
    int result = 16;
    if (upstream != NULL) {
        httpasm_request get = request_of("GET", "/", 0);
        result = post_expect(client, upstream, &get, NULL, 0, error, status, expected);
        httpasm_upstream_destroy(upstream);
    }
    origin_end();
    return result;
}

/* origin_hold: the hold script's connection: a pulled GET of "/" whose head comes first; a read of 100 octets lent,
 * then a second GET posted - the origin's mark that the worker took the read - and the body read to its end (100, then
 * the 900 held), the second GET's answer waited for. Returns 0 when the body was 1,000 octets ended whole and the
 * second answered 200 with no body, else 16. */
static int origin_hold(httpasm_server *client)
{
    static uint8_t buffer[100];
    origin_begin(&os_hold);
    httpasm_upstream *upstream = origin_upstream(0);
    int result = 16;
    if (upstream != NULL) {
        struct stream_outcome o = STREAM_OUTCOME;
        httpasm_request get = request_of("GET", "/", 0);
        if (httpasm_upstream_post_streamed(client, upstream, &get, NULL, 0, HTTPASM_UPSTREAM_STREAM_PULL, stream_head,
                                           stream_body, &o) == 0) {
            struct post_outcome second = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, 0, 0, 0, 0 };
            int posted = 16;
            if (stream_wait_head(&o) != NULL) {
                /* the first read, then the marker: not stream_read_wait, which waits for the read's answer - the
                 * answer comes only after the origin saw the marker */
                int calls = stream_read_lent(client, &o, buffer, sizeof buffer);
                if (calls >= 0) {
                    posted = post_begin(client, upstream, &get, &second);
                    pthread_mutex_lock(&o.lock);
                    while (o.calls == calls && !o.final)
                        pthread_cond_wait(&o.cond, &o.lock);
                    pthread_mutex_unlock(&o.lock);
                    while (stream_read_wait(client, &o, buffer, sizeof buffer) == 0)
                        ;
                }
            }
            int end = stream_wait_final(&o, 0);
            int answered = posted == 0 ? post_finish(&second, 200, 0) : 16;
            result = end == 1 && o.status == 200 && o.total == 1000 && answered == 0 ? 0 : 16;
        }
        httpasm_upstream_destroy(upstream);
    }
    origin_end();
    return result;
}

/* origin_held: (C4h) the held script's connection: a pulled GET of "/" whose head comes first; a read of 200,000 octets lent, and a second GET
 * posted, the origin's mark that the worker took the read; the read's 100 octets waited for; then a third GET, whose answer comes behind the
 * 70,000 that wait for the next read; and those read to the body's end. Returns 0 when the body was 70,100 octets ended whole and the others answered
 * 200 with no body, else 16. */
static int origin_held(httpasm_server *client)
{
    static uint8_t buffer[200000];
    origin_begin(&os_held);
    httpasm_upstream *upstream = origin_upstream(0);
    int result = 16;
    if (upstream != NULL) {
        struct stream_outcome o = STREAM_OUTCOME;
        httpasm_request get = request_of("GET", "/", 0);
        if (httpasm_upstream_post_streamed(client, upstream, &get, NULL, 0, HTTPASM_UPSTREAM_STREAM_PULL, stream_head,
                                           stream_body, &o) == 0) {
            struct post_outcome second = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, 0, 0, 0, 0 };
            struct post_outcome third = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, 0, 0, 0, 0 };
            int marked = 16, held = 16;
            if (stream_wait_head(&o) != NULL) {
                int calls = stream_read_lent(client, &o, buffer, sizeof buffer);
                if (calls >= 0) {
                    marked = post_begin(client, upstream, &get, &second);
                    pthread_mutex_lock(&o.lock);
                    while (o.calls == calls && !o.final)
                        pthread_cond_wait(&o.cond, &o.lock);
                    pthread_mutex_unlock(&o.lock);
                    if (post_begin(client, upstream, &get, &third) == 0)
                        held = post_finish(&third, 200, 0);
                    while (stream_read_wait(client, &o, buffer, sizeof buffer) == 0)
                        ;
                }
            }
            int end = stream_wait_final(&o, 0);
            int answered = marked == 0 ? post_finish(&second, 200, 0) : 16;
            result = end == 1 && o.status == 200 && o.total == 70100 && answered == 0 && held == 0 ? 0 : 16;
        }
        httpasm_upstream_destroy(upstream);
    }
    origin_end();
    return result;
}

/* origin_lent: the lent script's connection: a POST of "/", (C5) with credentials of its own, posted streamed with its 100,000 octets lent
 * (HTTPASM_UPSTREAM_STREAM_LENT), answered before they all left. Returns 0 when the answer was 200 with its 2 octets,
 * ended whole, else 16. */
static int origin_lent(httpasm_server *client)
{
    static uint8_t body[100000];
    origin_begin(&os_lent);
    httpasm_upstream *upstream = origin_upstream(0);
    int result = 16;
    if (upstream != NULL) {
        struct stream_outcome o = STREAM_OUTCOME;
        httpasm_request post = request_of("POST", "/", 0);
        post.fields = &own_credentials;
        post.field_count = 1;
        if (httpasm_upstream_post_streamed(client, upstream, &post, body, sizeof body, HTTPASM_UPSTREAM_STREAM_LENT,
                                           stream_head, stream_body, &o) == 0) {
            int end = stream_wait_final(&o, 0);
            result = end == 1 && o.status == 200 && o.total == 2 ? 0 : 16;
        }
        httpasm_upstream_destroy(upstream);
    }
    origin_end();
    return result;
}

/* origin_upload: the upload script's connection: a POST of "/" (Expect: 100-continue, content-length 16,384) uploaded
 * in two pieces - 16,384 octets, then an empty last one - both lent at once, then a second GET posted (the origin's mark
 * that the worker holds both). Returns 0 when both pieces came back sent, the upload's answer was 200 (whole, with its
 * head) and the second's 200, else 16. */
static int origin_upload(httpasm_server *client)
{
    static uint8_t first[16384];
    origin_begin(&os_upload);
    httpasm_upstream *upstream = origin_upstream(0);
    int result = 16;
    if (upstream != NULL) {
        struct stream_outcome o = STREAM_OUTCOME;
        httpasm_request post = request_of("POST", "/", HTTPASM_REQUEST_EXPECT_CONTINUE);
        httpasm_upstream_stream *stream = NULL;
        if (httpasm_upstream_post_upload(client, upstream, &post, sizeof first, 0, stream_head, stream_body, stream_sent, &o,
                                         &stream) == 0) {
            httpasm_upstream_piece pieces[2];
            memset(pieces, 0, sizeof pieces);
            pieces[0].octets = first;
            pieces[0].length = sizeof first;
            pieces[1].flags = HTTPASM_UPSTREAM_PIECE_LAST;
            /* Lent under o's lock, which head() takes too, and only while the upload has not ended: a failure the sweeps
             * made (a pool's allocation, say) may end it - head()'s error, its final status - before this thread gets
             * here, and no send may follow that (httpasm.h: the record is freed). A send that wins the lock is counted
             * as lent before head()'s return frees anything, so the record waits for it and gives it back. (2026-12-19:
             * CI's machine ran the worker first, and the send after the end was the footgun's double free.) */
            int lent = 0;
            pthread_mutex_lock(&o.lock);
            for (int i = 0; i < 2 && !o.final; i++)
                if (httpasm_upstream_send(client, stream, &pieces[i]) == 0)
                    lent++;
            pthread_mutex_unlock(&o.lock);
            struct post_outcome second = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, 0, 0, 0, 0 };
            httpasm_request get = request_of("GET", "/", 0);
            int posted = post_begin(client, upstream, &get, &second);
            int end = stream_wait_final(&o, lent);
            int answered = posted == 0 ? post_finish(&second, 200, 0) : 16;
            result = lent == 2 && !o.sent_failed && end == 1 && o.status == 200 && answered == 0 ? 0 : 16;
        }
        httpasm_upstream_destroy(upstream);
    }
    origin_end();
    return result;
}

/* origin_stream: the grant script's connection: a GET of "/" posted streamed, pushed, its body counted to its end.
 * Returns 0 when the answer was 200 with 17,000 octets ended whole, else 16. */
static int origin_stream(httpasm_server *client)
{
    origin_begin(&os_grant);
    httpasm_upstream *upstream = origin_upstream(0);
    int result = 16;
    if (upstream != NULL) {
        result = stream_get(client, upstream, "/", 0, NULL, 0, 200, 17000);
        httpasm_upstream_destroy(upstream);
    }
    origin_end();
    return result;
}

/* MORE_MS: how long more_gets waits for its second request before it cancels the first: far more than a dial over loopback and
 * its answer take, and what each child waits whose second dial fails. */
#define MORE_MS 100

/* post_wait_ms: waits until a request post_begin posted is done, ms milliseconds at most (its outcome is post_finish's to
 * read, which waits for it for good). o: its outcome. */
static void post_wait_ms(struct post_outcome *o, int ms)
{
    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    long nanoseconds = until.tv_nsec + (long)ms * 1000000;
    until.tv_sec += nanoseconds / 1000000000;
    until.tv_nsec = nanoseconds % 1000000000;
    pthread_mutex_lock(&o->lock);
    while (!o->done && pthread_cond_timedwait(&o->cond, &o->lock, &until) == 0)
        ;
    pthread_mutex_unlock(&o->lock);
}

/* more_gets: (C4d) two GETs of "/" over a fresh upstream that may have two connections, to an origin that allows one stream
 * at a time and answers the first with a head alone, so that the second finds the only connection full: another is dialled
 * for it, and the origin answers it there. Where that dial fails - at once, for want of memory or a descriptor, or later -
 * the second waits for a stream on the first connection, and has it when the first request is cancelled, which it is once
 * the second was answered or MORE_MS passed (sooner, the stream that frees would take the second from the connection still
 * dialling): no failure of the dial's may cost it its answer. together non-zero: both are posted before the
 * first connection opened (what its server's limit leaves waiting is placed again then: uh2_spread); zero: the second
 * once the first's head came (ha_uh2_take). length: the second answer's octets. Returns 0 when the first ended cancelled
 * after its head and the second was answered 200, else 16. */
static int more_gets(httpasm_server *client, httpasm_upstream *upstream, int together, size_t length)
{
    struct stream_outcome first = STREAM_OUTCOME;
    struct post_outcome second = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, 0, 0, 0, 0 };
    httpasm_request get = request_of("GET", "/", 0);
    if (httpasm_upstream_post_streamed(client, upstream, &get, NULL, 0, 0, stream_head, stream_body, &first) != 0)
        return 16;
    int posted = together ? post_begin(client, upstream, &get, &second) : 16;
    int headed = stream_wait_head(&first) != NULL;
    if (!together && headed)
        posted = post_begin(client, upstream, &get, &second);
    if (posted == 0)
        post_wait_ms(&second, MORE_MS);
    /* (a cancel the sweeps refused leaves the first to its response window: it ends all the same) */
    (void)httpasm_upstream_cancel(client, &first);
    int end = stream_wait_final(&first, 0);
    int answered = posted == 0 ? post_finish(&second, 200, length) : 16;
    return headed && end == -ECANCELED && answered == 0 ? 0 : 16;
}

/* origin_more: (C4d) the full and more scripts' connections: more_gets, the second GET posted once the first's head came.
 * Returns more_gets' 0 or 16 (16 too when the upstream could not be made). */
static int origin_more(httpasm_server *client)
{
    origin_begin(&os_full);
    httpasm_upstream *upstream = origin_upstream(1);
    int result = 16;
    if (upstream != NULL) {
        result = more_gets(client, upstream, 0, 0);
        httpasm_upstream_destroy(upstream);
    }
    origin_end();
    return result;
}

/* origin_steps: the scripted origin's three steps, posted from client (upstream_steps' server that never listens), each
 * scripted connection a fresh upstream's:
 *   - the frames the client answers with, each where its output must grow: SETTINGS and PING ACKs (uh2_settings,
 *     uh2_ping), the GOAWAY of a connection error (uh2_conn_error), the RST_STREAM of a stream's (uh2_control under
 *     uh2_stream_error), the WINDOW_UPDATE raising an answer held whole (uh2_section);
 *   - the windows granted - an answer held whole's (uh2_data's), a streamed body's (uh2_stream_grant) -, a pulled body's
 *     octets held past its read (uh2_deliver's .pull) and (C4h) more of them than their first room takes, a lent body's rest copied when the answer came first
 *     (uh2_stream_head), and an upload's empty last piece (its empty DATA frame's room, uh2_send_data);
 *   - (C4d) one connection more beside a full one (origin_more).
 * The origin (its listener, eventfd and thread) is made in the first step and ended in the last (whatever ran).
 * Each step is entered whether it runs or not; each connection runs only while run is set and every one before it ended
 * as expected. Returns 0, or 16 when the origin could not be made or a request ended otherwise than expected. */
static int origin_steps(int run, httpasm_server *client)
{
    step_enter("a scripted HTTP/2 origin: the client's ACKs, GOAWAY, RST_STREAM and window raise where its output grows");
    pthread_t thread;
    int started = 0, result = run ? 0 : 16;
    if (run) {
        origin_build();
        started = origin_start(&thread) == 0;
        if (!started)
            result = 16;
    }
    if (result == 0)
        result = origin_get(client, &os_acks, 0, 200, 0);
    if (result == 0)
        result = origin_get(client, &os_goaway, -(HTTPASM_ERROR_PROTOCOL + 1), 0, 0);  /* PROTOCOL_ERROR: DATA on stream 0 */
    if (result == 0)
        result = origin_get(client, &os_reset, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_CONTENT_LENGTH), 0, 0);
    if (result == 0)
        result = origin_get(client, &os_raise, 0, 200, 1);
    step_enter("a scripted HTTP/2 origin: windows granted, a pulled body held, a lent body's rest, an upload's empty last piece");
    if (result == 0)
        result = origin_get(client, &os_whole, 0, 200, 40000);
    if (result == 0)
        result = origin_stream(client);
    if (result == 0)
        result = origin_hold(client);
    if (result == 0)
        result = origin_held(client);
    if (result == 0)
        result = origin_lent(client);
    if (result == 0)
        result = origin_upload(client);
    step_enter("a scripted HTTP/2 origin: one stream at a time, so a second GET gets a connection of its own, or waits for the first's");
    if (result == 0)
        result = origin_more(client);
    if (started)
        origin_stop(thread);
    return result;
}

/* ---- (C4b) The upstream client's HTTP/3 under the sweeps: an H3 member on the scenario's own server's UDP side
 * (h3_member_steps), and a scripted QUIC origin that answers while a request's content is still on its way
 * (h3_origin_steps). */

/* h3_upstream_quic: the H3 members' QUIC configuration: the library's own choices for such a client
 * (httpasm_quic_config_h3_client) over quic_peer.h's TLS client that offers "h3". h3_upstream_tls: the handshakes' TLS
 * options, the test certificate's name. An upstream keeps both by pointer: built once by main (build_h3_upstream),
 * before anything is counted, and never changed after. */
static httpasm_quic_config h3_upstream_quic;
static httpasm_tls13_client_options h3_upstream_tls;

/* What the scripted QUIC origin does with a request: answers it; (C4c) resets it with H3_VERSION_FALLBACK (RFC 9114 8.1: "The
 * peer should retry over HTTP/1.1"); or answers it and closes the connection; (C4d) or answers it by a head alone, its stream
 * left open, and those after it whole. */
enum { H3O_ANSWER, H3O_LOWER, H3O_CLOSE, H3O_HOLD };

/* What an HTTP/3 upstream of the steps is (h3_upstream): HTTP/3 by prior knowledge; (C4c) raced against TCP; (C4d) prior
 * knowledge again, a second connection allowed beside a full one; (C4e) or requests allowed in early data. */
enum { H3U_PLAIN, H3U_RACED, H3U_MORE, H3U_EARLY };

/* h3_origin: the scripted QUIC origin's state (h3_origin_main says what it does). The scenario's thread sets it up while
 * no thread of the origin runs, but for wait and how, which each request's step sets before it posts. */
static struct {
    int fd;                             /* its UDP socket: 127.0.0.1, any port, non-blocking; -1: none */
    int cancel;                         /* an eventfd: written, the thread ends; -1: none */
    uint16_t port;
    _Atomic int wait;                   /* the requests that must have begun on the connection before any is answered */
    _Atomic int how;                    /* H3O_*: what is done with each of them */
    _Atomic(const httpasm_quic_config *) config;    /* (C4d) of the connections accepted from now on: one of these, or
                                         * NULL: quic_peer.h's */
    uint8_t *memory;                    /* its connection's memory (qp_server.memory octets), made by main */
} h3_origin = { -1, -1, 0, 0, H3O_ANSWER, NULL, NULL };

/* The scripted origin's other configurations (h3_origin.config), made by main; their connections need no more memory than
 * quic_peer.h's. h3_origin_one: (C4d) one request stream at a time. h3_origin_early: (C4e) [0] gives session tickets and takes
 * early data with them, [1] honours the same tickets and takes none. */
static httpasm_quic_config h3_origin_one, h3_origin_early[2];

/* build_h3_early: (C4e) h3_origin_early and what they keep by pointer: TLS as quic_peer.h's server has it, with ticket keys and - early
 * data's - a replay filter, which begins two generations ago, for a filter takes none in its first. Returns 0, or -1. */
static int build_h3_early(void)
{
    static httpasm_tls13_server_config tls[2];
    static uint8_t certificates[2][sizeof qp_certificate];
    static httpasm_tls13_ticket_keys keys;
    static union { httpasm_tls13_replay filter; uint8_t octets[4096]; } replay;
    static const uint8_t *chain[1] = { qp_cert_der };
    static const size_t lengths[1] = { sizeof qp_cert_der };
    const uint64_t tolerance = 10000;
    uint8_t secret[48];
    if (httpasm_tls_random(NULL, secret, sizeof secret) != 0 || httpasm_tls13_ticket_keys_add(&keys, secret, secret + 16) != 0
        || httpasm_tls13_replay_init(&replay.filter, sizeof replay, tolerance, httpasm_tls_time(NULL) - 4 * tolerance) != 0)
        return -1;
    for (int i = 0; i < 2; i++) {
        tls[i].key = &qp_key;
        tls[i].random = httpasm_tls_random;
        tls[i].time = httpasm_tls_time;
        tls[i].flags = HTTPASM_TLS_QUIC;
        tls[i].alpn = qp_alpn_server;
        tls[i].alpn_length = sizeof qp_alpn_server;
        tls[i].ticket_keys = &keys;
        tls[i].replay = &replay.filter;
        tls[i].max_early_data = i == 0 ? 0xFFFFFFFF : 0;
        h3_origin_early[i] = *qp_server_config();
        h3_origin_early[i].tls_server = &tls[i];
        if (httpasm_tls13_server_config_init(&tls[i], chain, lengths, 1, certificates[i], sizeof certificates[i]) != 0
            || httpasm_quic_config_init(&h3_origin_early[i]) != 0)
            return -1;
    }
    return 0;
}

/* build_h3_upstream: h3_upstream_quic, h3_upstream_tls, the origin's configurations and its memory, made once by main after
 * qp_setup and before any count (children inherit them; the memory lives as long as the process). Returns 0, or -1: a
 * configuration the library refused, or no memory. */
static int build_h3_upstream(void)
{
    static const char name[] = "fuzz";
    h3_upstream_tls.server_name = name;
    h3_upstream_tls.server_name_length = sizeof name - 1;
    h3_origin_one = *qp_server_config();
    h3_origin_one.params.initial_max_streams_bidi = 1;
    h3_origin.memory = malloc(qp_server_config()->memory);
    return h3_origin.memory != NULL && httpasm_quic_config_init(&h3_origin_one) == 0 && build_h3_early() == 0
        && httpasm_quic_config_h3_client(&h3_upstream_quic, &qp_tls_client_h3) == 0 ? 0 : -1;
}

/* h3_upstream: an upstream of one member at address, what kind says (H3U_*): H3 (HTTP/3 by prior knowledge), (C4d) with a
 * second connection beside a full one, (C4e) with requests in early data, or (C4c) TLS | H3 - HTTP/3, or what TLS over TCP
 * chooses of h2 and http/1.1 -, whose HTTP/3 may be tried again 1 ms after it failed. Its
 * dial's window holds one QUIC probe timeout (1 s before a round trip is known), so a flight a failure kept from going out
 * goes again inside it and the steps after still run; FAIL_FAST, as origin_upstream's: a dial that fails fails its request
 * at once. Returns it, or NULL (a failure the sweeps made). */
static httpasm_upstream *h3_upstream(httpasm_address address, int kind)
{
    httpasm_upstream_member member;
    memset(&member, 0, sizeof member);
    member.address = address;
    member.flags = HTTPASM_UPSTREAM_MEMBER_H3 | (kind == H3U_RACED ? HTTPASM_UPSTREAM_MEMBER_TLS : 0);
    httpasm_upstream_options uo;
    memset(&uo, 0, sizeof uo);
    uo.members = &member;
    uo.member_count = 1;
    uo.connect_timeout_ms = 1500;
    uo.response_timeout_ms = 1000;
    uo.try_duration_ms = 300;
    uo.flags = HTTPASM_UPSTREAM_FAIL_FAST | (kind == H3U_MORE ? HTTPASM_UPSTREAM_MULTIPLE_HTTP3_CONNECTIONS : 0)
        | (kind == H3U_EARLY ? HTTPASM_UPSTREAM_EARLY_DATA : 0);
    uo.max_connections = kind == H3U_MORE ? 2 : 0;
    uo.quic = &h3_upstream_quic;
    uo.quic_rest_ms = 1;
    uo.tls = kind == H3U_RACED ? &tls_both_config : NULL;
    uo.tls_options = &h3_upstream_tls;
    int error = 0;
    return httpasm_upstream_create(&uo, &error);
}

/* upload_lend: lends an upload's pieces[0..count) in order (httpasm_upstream_send), under o's lock, which head() and
 * on_body take too, and only while the upload has not ended: origin_upload says why no piece may follow its final status.
 * Returns the pieces lent - stream_wait_final waits for as many to come back. */
static int upload_lend(httpasm_server *server, httpasm_upstream_stream *stream, struct stream_outcome *o,
                       httpasm_upstream_piece *pieces, int count)
{
    int lent = 0;
    pthread_mutex_lock(&o->lock);
    for (int i = 0; i < count && !o->final; i++)
        if (httpasm_upstream_send(server, stream, &pieces[i]) == 0)
            lent++;
    pthread_mutex_unlock(&o->lock);
    return lent;
}

/* h3_member_upload: an upload of unknown length to /echo, in three pieces: two of 100 octets - copied by the client and
 * given back at once: its first block of copies - and one of 30,000, the last - lent until the server acknowledged it,
 * its DATA frame's head in the piece itself. Returns 0 when every piece came back sent and the echo was whole, else 16. */
static int h3_member_upload(httpasm_server *client, httpasm_upstream *upstream)
{
    static uint8_t octets[30000];
    struct stream_outcome o = STREAM_OUTCOME;
    httpasm_request post = request_of("POST", "/echo", 0);
    httpasm_upstream_stream *stream = NULL;
    if (httpasm_upstream_post_upload(client, upstream, &post, HTTPASM_UPSTREAM_LENGTH_UNKNOWN, 0, stream_head, stream_body,
                                     stream_sent, &o, &stream) != 0)
        return 16;
    httpasm_upstream_piece pieces[3];
    memset(pieces, 0, sizeof pieces);
    for (int i = 0; i < 3; i++) {
        pieces[i].octets = octets;
        pieces[i].length = i < 2 ? 100 : sizeof octets;
    }
    pieces[2].flags = HTTPASM_UPSTREAM_PIECE_LAST;
    int lent = upload_lend(client, stream, &o, pieces, 3);
    int end = stream_wait_final(&o, lent);
    return lent == 3 && !o.sent_failed && end == 1 && o.status == 200 && o.total == sizeof octets + 200 ? 0 : 16;
}

/* h3_member_steps: the upstream client's HTTP/3 against the scenario's own server's UDP side (port): upstreams of one H3
 * member, posted from client (upstream_steps' server that never listens), in four steps:
 *   - an upstream over IPv6 and a GET of / on it, posted from a server of its own that never listens, so that its dial is that
 *     worker's first of all (the millisecond timers' heap made for it: ha_up_heap_reserve; from client earlier steps made
 *     it); then the upstream over IPv4 every step after uses, and a GET of /: a worker's HTTP/3 side at its first such dial
 *     (uh3_worker: its rooms and QPACK codecs, the microsecond timers' heap), each dial's socket, options, registration and
 *     blocks (ha_uh3_dial), the request's block (uh3_take), the first flight's sends and the answer's reads;
 *   - /large-head, its 64 KB section cut between datagrams and gathered (uh3_section), and /huge (2 MiB);
 *   - a POST of 200,000 octets to /echo - trains of datagrams (uh3_send's sendmsg) that a full socket holds back
 *     (ha_uh3_flush) -, the echo read back; then an upload in pieces (h3_member_upload);
 *   - /huge streamed - pushed, then pulled in 64 KiB reads, what comes between them held.
 * Every allocation and system call on the way fails in turn under the sweeps. Each step is entered whether it runs or not,
 * and runs only while run is set and every request before it was answered (as h2c_steps'). Returns 0, or 16 when an API
 * refused or a request ended otherwise than expected. */
static int h3_member_steps(uint16_t port, int run, httpasm_server *client)
{
    static uint8_t echo_body[200000];
    static uint8_t pull_buffer[65536];
    step_enter("the upstream client's H3 member: an upstream over IPv6 and one over IPv4, a posted GET of / on each over HTTP/3");
    httpasm_upstream *h3 = NULL;
    int result = run ? 0 : 16;
    if (run) {
        httpasm_server_options o;
        memset(&o, 0, sizeof o);
        o.flags = HTTPASM_SERVER_NO_LISTEN | (scenario_flags & HTTPASM_SERVER_URING);
        o.workers = 1;
        int error = 0;
        httpasm_upstream *six = h3_upstream(loopback6_address(port), H3U_PLAIN);
        httpasm_server *own = six != NULL ? httpasm_server_create(&o, &error) : NULL;
        result = 16;
        if (own != NULL && httpasm_server_start(own) == 0) {
            result = post_wait(own, six, "/", 2);
            httpasm_server_stop(own);           /* (its connection closes in the stop: H3_NO_ERROR) */
        }
        if (own != NULL)
            httpasm_server_destroy(own);
        httpasm_upstream_destroy(six);          /* (NULL does nothing) */
    }
    if (result == 0) {
        h3 = h3_upstream(loopback_address(port), H3U_PLAIN);
        result = h3 != NULL ? post_wait(client, h3, "/", 2) : 16;
    }
    step_enter("the H3 member: /large-head (a 64 KB section cut between datagrams) and /huge (2 MiB) over HTTP/3");
    if (result == 0)
        result = post_wait(client, h3, "/large-head", 2);
    if (result == 0)
        result = post_wait(client, h3, "/huge", sizeof huge_body);
    step_enter("the H3 member: a POST of 200,000 octets to /echo, then an upload in pieces small (copied) and large (lent)");
    if (result == 0) {
        if (echo_body[0] == 0)
            memset(echo_body, 'e', sizeof echo_body);
        httpasm_request post = request_of("POST", "/echo", 0);
        result = post_expect(client, h3, &post, echo_body, sizeof echo_body, 0, 200, sizeof echo_body);
    }
    if (result == 0)
        result = h3_member_upload(client, h3);
    step_enter("the H3 member: /huge streamed, pushed and then pulled in 64 KiB reads (held between them)");
    if (result == 0)
        result = stream_get(client, h3, "/huge", 0, NULL, 0, 200, sizeof huge_body);
    if (result == 0)
        result = stream_get(client, h3, "/huge", HTTPASM_UPSTREAM_STREAM_PULL, pull_buffer, sizeof pull_buffer, 200,
                            sizeof huge_body);
    httpasm_upstream_destroy(h3);               /* (NULL does nothing) */
    return result;
}

/* h3_origin_send: what the origin's connection may send now, datagram by datagram to its client (a send refused is a
 * datagram lost, which QUIC sends again). On the origin's thread alone. */
static void h3_origin_send(httpasm_quic_connection *c, const struct sockaddr_in *to)
{
    static uint8_t out[65536];
    httpasm_quic_burst burst;
    int64_t n;
    while ((n = httpasm_quic_send(c, out, sizeof out, qp_now(), &burst)) > 0) {
        for (uint64_t at = 0; at < (uint64_t)n; at += burst.size) {
            size_t size = (uint64_t)n - at < burst.size ? (size_t)((uint64_t)n - at) : (size_t)burst.size;
            (void)sendto(h3_origin.fd, out + at, size, 0, (const struct sockaddr *)to, sizeof *to);
        }
    }
}

/* h3_origin_main: the scripted QUIC origin: an HTTP/3 server on the library's own QUIC core, one connection at a time (a
 * new client's Initial takes the place of the one before). Once h3_origin.wait requests have begun on the connection - any
 * octet of theirs came - it answers each: a HEADERS frame (:status 200, QPACK's static index 25) in a datagram, two octets of
 * DATA and the FIN in the next, whatever of the request's content is still on its way; the content is then taken as it
 * comes, and acknowledged - (C4c) or does with it what h3_origin.how says. The step's request thus ends while the client
 * has octets the server never acknowledged - only a lost acknowledgment does that against a server that reads a request
 * before it answers. (C4d) A stream left open by H3O_HOLD ends when its client asks for that (STOP_SENDING, which the core
 * answers itself), and the next is allowed then. It allocates nothing (its
 * memory is main's), so the sweeps fail only the library's allocations. Ends at the cancel, or when a poll or a read of its own
 * fails for good (the sweeps': tried again at once it would spin; its requests then end on their windows). unused:
 * pthread's argument. Returns NULL. */
static void *h3_origin_main(void *unused)
{
    static const uint8_t head[] = { 0x01, 0x03, 0x00, 0x00, 0xD9 };
    static const uint8_t body[] = { 0x00, 0x02, 'o', 'k' };
    static httpasm_quic_connection c __attribute__((aligned(16)));
    static uint8_t in[65536];
    static httpasm_quic_event events[64];
    struct sockaddr_in client;                  /* the connection's */
    int live = 0;                               /* 1 while c is a connection */
    int begun = 0, answered = 0;                /* its request streams that began, and those answered */
    (void)unused;
    memset(&client, 0, sizeof client);
    for (;;) {
        int wait_ms = -1;
        if (live) {
            h3_origin_send(&c, &client);
            uint64_t now = qp_now(), deadline = httpasm_quic_deadline(&c);
            uint64_t left = deadline > now ? deadline - now : 0;
            wait_ms = left > 1000000 ? 1000 : (int)((left + 999) / 1000);   /* (a longer one is asked for again) */
        }
        struct pollfd p[2] = { { h3_origin.fd, POLLIN, 0 }, { h3_origin.cancel, POLLIN, 0 } };
        int ready = poll(p, 2, wait_ms);
        if ((ready < 0 && errno != EINTR) || (ready > 0 && (p[1].revents & POLLIN) != 0))
            break;
        int64_t count = 0;
        if (ready > 0) {
            struct sockaddr_in from;
            socklen_t from_length = sizeof from;
            ssize_t n = recvfrom(h3_origin.fd, in, sizeof in, 0, (struct sockaddr *)&from, &from_length);
            if (n < 0 && errno != EAGAIN && errno != EINTR)
                break;
            if (n <= 0)
                continue;
            httpasm_quic_path path;
            memset(&path, 0, sizeof path);
            path.local = loopback_address(h3_origin.port);
            path.remote = loopback_address(ntohs(from.sin_port));
            if (live && from.sin_port == client.sin_port) {
                count = httpasm_quic_receive(&c, in, (size_t)n, &path, 0, qp_now(), events, sizeof events / sizeof events[0]);
            } else if (n >= 1200 && (in[0] & 0xF0) == 0xC0) {
                /* a version 1 Initial from another client: the connection before it is over (each upstream is released
                 * before the next is made; (C4d) or its one request had its head), and what else comes from an old one is
                 * dropped */
                const httpasm_quic_config *config = atomic_load(&h3_origin.config);
                if (config == NULL)
                    config = qp_server_config();
                if (live)
                    httpasm_quic_wipe(&c);
                memset(&c, 0, sizeof c);
                live = httpasm_quic_accept(&c, config, h3_origin.memory, config->memory, in, (size_t)n, &path, 0, qp_now()) == 0;
                client = from;
                begun = answered = 0;
            }
        } else if (live) {
            count = httpasm_quic_expire(&c, qp_now(), events, sizeof events / sizeof events[0]);
        }
        for (int64_t i = 0; i < count; i++) {
            httpasm_quic_event *e = &events[i];
            if (e->kind == HTTPASM_QUIC_EVENT_STREAM) {
                (void)httpasm_quic_stream_consumed(&c, e->a, e->length);    /* (its window moves on: the content all comes) */
                if ((e->a & 3) == 0 && (int)(e->a / 4) >= begun)
                    begun = (int)(e->a / 4) + 1;
            } else if (e->kind == HTTPASM_QUIC_EVENT_CLOSED) {
                httpasm_quic_wipe(&c);
                live = 0;
                break;
            }
        }
        for (; live && begun >= atomic_load(&h3_origin.wait) && answered < begun; answered++) {
            int how = atomic_load(&h3_origin.how);
            if (how == H3O_LOWER) {
                (void)httpasm_quic_stream_reset(&c, (uint64_t)answered * 4, HTTPASM_H3_VERSION_FALLBACK);
                continue;
            }
            (void)httpasm_quic_stream_write(&c, (uint64_t)answered * 4, head, sizeof head, 0);
            h3_origin_send(&c, &client);
            if (how == H3O_HOLD) {
                atomic_store(&h3_origin.how, H3O_ANSWER);
                continue;
            }
            (void)httpasm_quic_stream_write(&c, (uint64_t)answered * 4, body, sizeof body, 1);
            if (how == H3O_CLOSE) {
                h3_origin_send(&c, &client);            /* (the answer first: a close leaves nothing after it) */
                (void)httpasm_quic_close(&c, HTTPASM_H3_NO_ERROR, 1, NULL, 0);
            }
        }
    }
    if (live)
        httpasm_quic_wipe(&c);
    return NULL;
}

/* h3_origin_start: the origin's socket, eventfd and thread (into *thread), as origin_start's. Returns 0, or -1 when any of
 * them could not be made (a failure the sweeps made), everything made released. */
static int h3_origin_start(pthread_t *thread)
{
    h3_origin.fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    h3_origin.cancel = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t length = sizeof a;
    if (h3_origin.fd >= 0 && h3_origin.cancel >= 0 && bind(h3_origin.fd, (struct sockaddr *)&a, sizeof a) == 0
        && getsockname(h3_origin.fd, (struct sockaddr *)&a, &length) == 0) {
        h3_origin.port = ntohs(a.sin_port);
        if (pthread_create(thread, NULL, h3_origin_main, NULL) == 0)
            return 0;
    }
    if (h3_origin.fd >= 0)
        close(h3_origin.fd);
    if (h3_origin.cancel >= 0)
        close(h3_origin.cancel);
    h3_origin.fd = h3_origin.cancel = -1;
    return -1;
}

/* h3_origin_stop: the origin's thread (h3_origin_start's) ended and joined, its socket and eventfd closed. */
static void h3_origin_stop(pthread_t thread)
{
    uint64_t one = 1;
    (void)!write(h3_origin.cancel, &one, sizeof one);
    pthread_join(thread, NULL);
    close(h3_origin.fd);
    close(h3_origin.cancel);
    h3_origin.fd = h3_origin.cancel = -1;
}

/* h3_origin_lent: a POST of 100,000 octets lent, answered while nearly all of them are on their way: whole
 * (httpasm_upstream_post_borrowed: the body goes back in done(), so what is not acknowledged is copied as the answer ends) or,
 * streamed non-zero, streamed (HTTPASM_UPSTREAM_STREAM_LENT: it goes back in head(), copied before it). Without the memory for
 * the copy the first request's rest is cancelled, and the second fails (-ENOMEM): the lent octets are never read after they
 * went back. Returns 0 when the answer was 200 with its 2 octets, else 16. */
static int h3_origin_lent(httpasm_server *client, httpasm_upstream *upstream, int streamed)
{
    static uint8_t body[100000];
    httpasm_request post = request_of("POST", "/", 0);
    if (!streamed) {
        struct post_outcome whole = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, 0, 0, 0, 0 };
        if (httpasm_upstream_post_borrowed(client, upstream, &post, body, sizeof body, post_done, &whole) != 0)
            return 16;
        return post_finish(&whole, 200, 2);
    }
    struct stream_outcome o = STREAM_OUTCOME;
    if (httpasm_upstream_post_streamed(client, upstream, &post, body, sizeof body, HTTPASM_UPSTREAM_STREAM_LENT, stream_head,
                                       stream_body, &o) != 0)
        return 16;
    int end = stream_wait_final(&o, 0);
    return end == 1 && o.status == 200 && o.total == 2 ? 0 : 16;
}

/* h3_origin_upload: an upload of 80,000 octets in two pieces, both lent (past the size the client copies) and both given to
 * QUIC when its answer comes: a GET posted after them is the origin's mark (wait 2), for the worker takes its posts in the
 * order they came. The answer's end copies what is not acknowledged and gives the pieces back sent - or, without the
 * memory, cancels the rest and gives them back -ECANCELED. Returns 0 when both came back sent and both requests were
 * answered 200 with their 2 octets, else 16. */
static int h3_origin_upload(httpasm_server *client, httpasm_upstream *upstream)
{
    static uint8_t octets[40000];
    struct stream_outcome o = STREAM_OUTCOME;
    httpasm_request post = request_of("POST", "/", 0), get = request_of("GET", "/", 0);
    httpasm_upstream_stream *stream = NULL;
    if (httpasm_upstream_post_upload(client, upstream, &post, 2 * sizeof octets, 0, stream_head, stream_body, stream_sent, &o,
                                     &stream) != 0)
        return 16;
    httpasm_upstream_piece pieces[2];
    memset(pieces, 0, sizeof pieces);
    pieces[0].octets = pieces[1].octets = octets;
    pieces[0].length = pieces[1].length = sizeof octets;
    pieces[1].flags = HTTPASM_UPSTREAM_PIECE_LAST;
    int lent = upload_lend(client, stream, &o, pieces, 2);
    struct post_outcome mark = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, 0, 0, 0, 0 };
    int posted = post_begin(client, upstream, &get, &mark);
    int end = stream_wait_final(&o, lent);
    int answered = posted == 0 ? post_finish(&mark, 200, 2) : 16;
    return lent == 2 && !o.sent_failed && end == 1 && o.status == 200 && o.total == 2 && answered == 0 ? 0 : 16;
}

/* h3_origin_race: (C4c) a raced member on the scripted origin's port, where TCP is refused at once, so HTTP/3's side is the only
 * one that can open; and so is each request that must leave it. In turn: a GET the origin sends lower, whose TCP dial is refused
 * (ha_race_lower: a dial's ECONNREFUSED is its end); a GET answered on the same connection, which the origin then closes; and, the
 * origin gone (*running cleared, its thread joined), a GET whose dial is HTTP/3's alone - it worked last time -, refused, and
 * TCP's after it, refused too (ha_race_failed). Every allocation of these dials fails in turn, the TCP side's among them:
 * this process's own failures, which must neither count against the origin nor lose a request. Returns 0 when each ended so,
 * else 16. */
static int h3_origin_race(httpasm_server *client, httpasm_upstream *upstream, pthread_t thread, int *running)
{
    httpasm_request get = request_of("GET", "/", 0);
    atomic_store(&h3_origin.wait, 1);
    atomic_store(&h3_origin.how, H3O_LOWER);
    int result = post_expect(client, upstream, &get, NULL, 0, -(HTTPASM_ERROR_CONNECT + ECONNREFUSED), 0, 0);
    atomic_store(&h3_origin.how, H3O_CLOSE);
    if (result == 0)
        result = post_expect(client, upstream, &get, NULL, 0, 0, 200, 2);
    h3_origin_stop(thread);
    *running = 0;
    if (result == 0)
        result = post_expect(client, upstream, &get, NULL, 0, -(HTTPASM_ERROR_CONNECT + ECONNREFUSED), 0, 0);
    return result;
}

/* race_refused_tcp: (scenario_connect's CONNECT_RACE) a GET to a raced member nothing is known of, the origin gone from its port: both sides are dialled at once, QUIC's connect
 * first, and TCP's is refused there and then. QUIC's own refusal comes from the kernel a moment later, and the error told is the one TCP had. client: as h3_origin_race's. */
static void race_refused_tcp(httpasm_server *client)
{
    httpasm_upstream *upstream = h3_upstream(loopback_address(h3_origin.port), H3U_RACED);
    httpasm_request get = request_of("GET", "/", 0);
    fail_call_after(1);
    connect_seen(upstream != NULL ? post_expect(client, upstream, &get, NULL, 0, -(HTTPASM_ERROR_CONNECT + ENETUNREACH), 0, 0) : 16);
    httpasm_upstream_destroy(upstream);
}

/* h3_origin_early_gets: (C4e) three GETs in turn, each on a connection of its own, for the origin closes each after its answer: a full
 * handshake, whose tickets and address token are kept (ha_kept_keep's blocks); one that resumes with the GET in its early
 * data; and one whose early data the origin refuses, so that its GET goes again after the handshake. What cannot be kept, or offered,
 * makes a handshake a full one and no request fail. Returns 0 when each was answered 200 with its 2 octets, else 16. */
static int h3_origin_early_gets(httpasm_server *client, httpasm_upstream *upstream)
{
    httpasm_request get = request_of("GET", "/", 0);
    int result = 0;
    atomic_store(&h3_origin.wait, 1);
    atomic_store(&h3_origin.how, H3O_CLOSE);
    for (int i = 0; i < 3 && result == 0; i++) {
        atomic_store(&h3_origin.config, &h3_origin_early[i == 2]);
        result = post_expect(client, upstream, &get, NULL, 0, 0, 200, 2);
    }
    atomic_store(&h3_origin.config, NULL);
    return result;
}

/* h3_origin_steps: the scripted QUIC origin's five steps, posted from client (upstream_steps' server that never listens),
 * each on an upstream of its own: a lent body answered early, whole and then streamed (h3_origin_lent); an upload answered
 * early (h3_origin_upload); (C4d) one connection more beside a full one (more_gets, both posted together); (C4e) connections
 * that resume, with early data (h3_origin_early_gets); (C4c) a raced member (h3_origin_race). The origin is made in the first
 * step and ended in the last, whatever ran; each step is entered whether it runs or not. Returns 0, or 16 when the origin
 * could not be made or a request ended otherwise than expected. */
static int h3_origin_steps(int run, httpasm_server *client)
{
    step_enter("a scripted HTTP/3 origin: a lent body answered before its acknowledgment, whole and streamed (its rest copied)");
    pthread_t thread;
    int started = run && h3_origin_start(&thread) == 0;
    int result = started ? 0 : 16;
    if (result == 0) {
        atomic_store(&h3_origin.wait, 1);
        httpasm_upstream *upstream = h3_upstream(loopback_address(h3_origin.port), H3U_PLAIN);
        result = upstream != NULL ? h3_origin_lent(client, upstream, 0) : 16;
        if (result == 0)
            result = h3_origin_lent(client, upstream, 1);
        httpasm_upstream_destroy(upstream);
    }
    step_enter("a scripted HTTP/3 origin: an upload answered before its pieces' acknowledgment (their rest copied)");
    if (result == 0) {
        atomic_store(&h3_origin.wait, 2);
        httpasm_upstream *upstream = h3_upstream(loopback_address(h3_origin.port), H3U_PLAIN);
        result = upstream != NULL ? h3_origin_upload(client, upstream) : 16;
        httpasm_upstream_destroy(upstream);
    }
    step_enter("a scripted HTTP/3 origin: one stream at a time, so the second of two GETs gets a connection of its own, or waits for the "
               "first's");
    if (result == 0) {
        atomic_store(&h3_origin.wait, 1);
        atomic_store(&h3_origin.how, H3O_HOLD);
        atomic_store(&h3_origin.config, &h3_origin_one);
        httpasm_upstream *upstream = h3_upstream(loopback_address(h3_origin.port), H3U_MORE);
        result = upstream != NULL ? more_gets(client, upstream, 1, 2) : 16;
        httpasm_upstream_destroy(upstream);
        atomic_store(&h3_origin.config, NULL);
    }
    step_enter("a scripted HTTP/3 origin: a connection after another resumes its session, the GET in its early data, taken and then refused");
    if (result == 0) {
        httpasm_upstream *upstream = h3_upstream(loopback_address(h3_origin.port), H3U_EARLY);
        result = upstream != NULL ? h3_origin_early_gets(client, upstream) : 16;
        httpasm_upstream_destroy(upstream);
    }
    step_enter("a scripted HTTP/3 origin: a raced member - a GET sent lower, one answered, one once the origin is gone (TCP refused)");
    if (result == 0) {
        httpasm_upstream *upstream = h3_upstream(loopback_address(h3_origin.port), H3U_RACED);
        result = upstream != NULL ? h3_origin_race(client, upstream, thread, &started) : 16;
        httpasm_upstream_destroy(upstream);
        if (result == 0 && scenario_connect == CONNECT_RACE)
            race_refused_tcp(client);
    }
    if (started)
        h3_origin_stop(thread);
    atomic_store(&h3_origin.how, H3O_ANSWER);
    return result;
}

/* ---- (M5's client, C5) The upstream client through proxies under the sweeps: its members are proxies - this program's own
 * (proxy_peer.h), which tunnels to the scenario's servers, or one of those servers itself, which answers a request for a whole
 * URI as a proxy's origin would. */

/* tunnel_asked: on_tunnel of the steps below. A dial's first CONNECT goes as the options say (0); each refused one is answered from
 * inside the call with a value; how its way ended (tunnel 0) changes nothing. context: the server whose worker asks; upstream: unused; tunnel, refusal: as
 * httpasm.h gives them. Returns 1 when the answer was posted, 0 when none comes: the refusal stands then (an answer refused for memory). */
static int tunnel_asked(void *context, httpasm_upstream *upstream, uint64_t tunnel, const httpasm_client_response *refusal)
{
    static const char value[] = "Basic ZmF1bHRzOmZhdWx0cw==";
    (void)upstream;
    if (scenario_connect == CONNECT_MOVE && tunnel != 0 && refusal != NULL && (refusal->head.flags & HTTPASM_RESPONSE_HEAD_KEEP_ALIVE) == 0)
        fail_next_call();                       /* (this worker's: nothing else of the scenario connects meanwhile) */
    return tunnel != 0 && refusal != NULL && httpasm_upstream_tunnel_authorize(context, tunnel, (const uint8_t *)value, sizeof value - 1) == 0;
}

/* proxied: an upstream of one member, a proxy at port of 127.0.0.1, with upstream_steps' short windows and for the same reason.
 * proxy: how it leads to the origin (copied, but for its TLS pointers); flags: what is spoken with the origin, under tls and
 * options where that is TLS (kept by pointer until the upstream goes), else NULL. (For scenario_connect it fails fast: a dial's own error is told by no other upstream, whose
 * requests wait for a member's rest to end.) Returns it, or NULL (a failure the sweeps made). */
static httpasm_upstream *proxied(uint16_t port, const httpasm_upstream_proxy *proxy, uint32_t flags,
                                 const httpasm_tls13_client_config *tls, const httpasm_tls13_client_options *options)
{
    httpasm_upstream_member member;
    memset(&member, 0, sizeof member);
    member.address = loopback_address(port);
    member.flags = flags;
    httpasm_upstream_options uo;
    memset(&uo, 0, sizeof uo);
    uo.members = &member;
    uo.member_count = 1;
    uo.connect_timeout_ms = 500;
    uo.response_timeout_ms = 1000;
    uo.try_duration_ms = 300;
    uo.keepalive_ms = SEAL_IDLE_MS;             /* (C5: tunnel_get looks at an idle one) */
    uo.flags = scenario_connect != 0 ? HTTPASM_UPSTREAM_FAIL_FAST : 0;
    uo.proxy = proxy;
    uo.tls = tls;
    uo.tls_options = options;
    int error = 0;
    return httpasm_upstream_create(&uo, &error);
}

static int post_sealed(httpasm_server *client, httpasm_upstream *upstream);     /* (with the TLS members' steps) */

/* tunnel_get: this program's proxy started as script says, an upstream that goes through it as proxied's arguments say, GETs of / and
 * then of target (expected octets) over the tunnel, posted from client - and where TLS is spoken inside a content of its own (post_sealed), sealed twice -;
 * the upstream released, the proxy stopped. Returns 0, or 16 when
 * the proxy could not be made, create refused, or an answer was another. */
static int tunnel_get(httpasm_server *client, const pp_script *script, const httpasm_upstream_proxy *proxy, uint32_t flags,
                      const httpasm_tls13_client_config *tls, const httpasm_tls13_client_options *options, const char *target,
                      size_t expected)
{
    int at = pp_start(script);
    if (at < 0)
        return 16;
    httpasm_upstream *upstream = proxied((uint16_t)at, proxy, flags, tls, options);
    int result = upstream != NULL && post_wait(client, upstream, "/", 2) == 0 && post_wait(client, upstream, target, expected) == 0 ? 0 : 16;
    if (tls != NULL && result == 0) {
        result = post_sealed(client, upstream);
        seal_gone("a connection through a proxy without a request");
    }
    httpasm_upstream_destroy(upstream);
    pp_stop();
    return result;
}

/* tunnel_refused_move: (scenario_connect's CONNECT_MOVE) a GET through this program's proxy, whose script refuses its CONNECT and closes: the connect to go on over is refused in its
 * turn, and the GET must hear so. client, script, proxy: as tunnel_get's. */
static void tunnel_refused_move(httpasm_server *client, const pp_script *script, const httpasm_upstream_proxy *proxy)
{
    int at = pp_start(script);
    httpasm_upstream *upstream = at >= 0 ? proxied((uint16_t)at, proxy, HTTPASM_UPSTREAM_MEMBER_PLAIN, NULL, NULL) : NULL;
    httpasm_request get = request_of("GET", "/", 0);
    connect_seen(upstream != NULL ? post_expect(client, upstream, &get, NULL, 0, -(HTTPASM_ERROR_PROXY + ENETUNREACH), 0, 0) : 16);
    httpasm_upstream_destroy(upstream);
    pp_stop();
}

/* tunnel_steps: the scenario's cleartext server (port) through proxies, posted from client (upstream_steps' server that never listens), in
 * three steps:
 *   - CONNECT, whose own field makes its head longer than create's first room (ha_tunnel_create, twice over), refused twice, on_tunnel
 *     answering (tunnel_asked: httpasm_upstream_tunnel_authorize's record): once by a 407 whose connection carries the next CONNECT, once by one
 *     whose 20,000 octets of fields outgrow the input (tunnel_read under tunnel_steps, input_grow) and whose connection closes, so that the
 *     dial moves to another (tunnel_move); then / and /big over HTTP/1.1 through it;
 *   - SOCKS 5 with a user name and a password, then / and /huge over HTTP/2 through it;
 *   - this server as an HTTP proxy that reads the requests (FORWARD): one whose own 5,000-octet field and the proxy's credentials outgrow the
 *     head's first room, and one that brings a Proxy-Authorization of its own.
 * Every allocation and system call on the way fails in turn under the sweeps. Each step is entered whether it runs or not; each runs only while
 * run is set and every request before it was answered. Returns 0, or 16 when an API refused or a request failed. */
static int tunnel_steps(uint16_t port, int run, httpasm_server *client)
{
    static char wide_refusal[20200];
    static uint8_t wide_value[5000];
    if (wide_refusal[0] == 0) {
        int n = snprintf(wide_refusal, sizeof wide_refusal, "HTTP/1.1 407 Again\r\nContent-Length: 0\r\nConnection: close\r\nX-Wide: ");
        memset(wide_refusal + n, 'w', 20000);
        memcpy(wide_refusal + n + 20000, "\r\n\r\n", 5);
        memset(wide_value, 'v', sizeof wide_value);
    }
    const pp_refusal refusals[2] = {
        { "HTTP/1.1 407 No\r\nProxy-Authenticate: Basic realm=\"f\"\r\nContent-Length: 2\r\n\r\nno",
          sizeof "HTTP/1.1 407 No\r\nProxy-Authenticate: Basic realm=\"f\"\r\nContent-Length: 2\r\n\r\nno" - 1, 0 },
        { wide_refusal, strlen(wide_refusal), 1 },
    };
    int result = run ? 0 : 16;
    step_enter("the upstream client: a tunnel through a proxy that refuses twice (CONNECT, answered by on_tunnel), GETs of / and /big");
    if (result == 0) {
        const httpasm_field agent = { (const uint8_t *)"User-Agent", wide_value, 10, 2500, 0, 0, 0 };
        httpasm_upstream_proxy proxy;
        memset(&proxy, 0, sizeof proxy);
        proxy.kind = HTTPASM_UPSTREAM_PROXY_CONNECT;
        proxy.host = (const uint8_t *)"origin.test";
        proxy.host_length = 11;
        proxy.port = 80;
        proxy.fields = &agent;
        proxy.field_count = 1;
        proxy.on_tunnel = tunnel_asked;
        proxy.tunnel_context = client;
        const pp_script script = { .origin = port, .refusals = refusals, .refusal_count = 2 };
        if (scenario_connect == CONNECT_MOVE)
            tunnel_refused_move(client, &script, &proxy);
        result = tunnel_get(client, &script, &proxy, HTTPASM_UPSTREAM_MEMBER_PLAIN, NULL, NULL, "/big", sizeof big_body);
    }
    step_enter("the upstream client: HTTP/2 through a SOCKS 5 server that asks for a user name, GETs of / and /huge");
    if (result == 0) {
        httpasm_upstream_proxy proxy;
        memset(&proxy, 0, sizeof proxy);
        proxy.kind = HTTPASM_UPSTREAM_PROXY_SOCKS5;
        proxy.host = (const uint8_t *)"origin.test";
        proxy.host_length = 11;
        proxy.port = 80;
        proxy.user = (const uint8_t *)"faults";
        proxy.user_length = 6;
        proxy.password = (const uint8_t *)"password";
        proxy.password_length = 8;
        const pp_script script = { .origin = port, .socks = 1 };
        result = tunnel_get(client, &script, &proxy, HTTPASM_UPSTREAM_MEMBER_H2C, NULL, NULL, "/huge", sizeof huge_body);
    }
    step_enter("the upstream client: requests to a proxy that reads them (this server), the options' credentials in one, its own in the next");
    if (result == 0) {
        static const char secret[] = "Basic ZmF1bHRzOmZhdWx0cw==";
        httpasm_upstream_proxy proxy;
        memset(&proxy, 0, sizeof proxy);
        proxy.kind = HTTPASM_UPSTREAM_PROXY_FORWARD;
        proxy.authorization = (const uint8_t *)secret;
        proxy.authorization_length = sizeof secret - 1;
        httpasm_upstream *upstream = proxied(port, &proxy, HTTPASM_UPSTREAM_MEMBER_PLAIN, NULL, NULL);
        httpasm_field fields[2] = {
            { (const uint8_t *)"X-Wide", wide_value, 6, sizeof wide_value, 0, 0, 0 },
            { (const uint8_t *)"Proxy-Authorization", (const uint8_t *)secret, 19, sizeof secret - 1, 0, 0, 0 },
        };
        httpasm_request get = request_of("GET", "/", 0);        /* (its target there is a whole URI: any but the handler's own is "ok") */
        get.fields = fields;
        result = 16;
        if (upstream != NULL) {
            get.field_count = 1;
            result = post_expect(client, upstream, &get, NULL, 0, 0, 200, 2);
            get.field_count = 2;
            if (result == 0)
                result = post_expect(client, upstream, &get, NULL, 0, 0, 200, 2);
        }
        httpasm_upstream_destroy(upstream);
    }
    return result;
}

/* pool_steps: (C5) ten upstreams at once on the client's one worker, a connection idling to each: more than it has slots of its own for its pools (pools.asm), so
 * the table grows - and where there is no memory for that, it goes on with longer chains: every request is answered all the same, and found again are the
 * first pool and the last. Then one of them is retired, asked once more, and all are released: their connections close at the worker's next turn, and the pools
 * go. port: the cleartext server's, their origin; run: whether to do any of it (the step is entered either way); client: the server that never listens. Returns 0, or
 * 16 when an API refused or a request failed. */
static int pool_steps(uint16_t port, int run, httpasm_server *client)
{
    enum { UPSTREAMS = 10 };
    step_enter("the upstream client: a GET of / over each of ten upstreams, then over the first and the last again, one of them retired");
    if (!run)
        return 0;
    httpasm_upstream_member member;
    memset(&member, 0, sizeof member);
    member.address = loopback_address(port);
    httpasm_upstream_options uo;
    memset(&uo, 0, sizeof uo);
    uo.members = &member;
    uo.member_count = 1;
    uo.connect_timeout_ms = 500;
    uo.response_timeout_ms = 1000;
    uo.try_duration_ms = 300;
    httpasm_upstream *upstreams[UPSTREAMS];
    int made = 0, result = 0;
    while (made < UPSTREAMS && result == 0) {
        int error = 0;
        upstreams[made] = httpasm_upstream_create(&uo, &error);
        if (upstreams[made] == NULL) {
            result = 16;
            break;
        }
        result = post_wait(client, upstreams[made++], "/", 2);
    }
    if (result == 0)
        result = post_wait(client, upstreams[0], "/", 2);
    if (result == 0 && httpasm_upstream_retire(client, upstreams[UPSTREAMS - 1]) != 0)
        result = 16;
    if (result == 0)
        result = post_wait(client, upstreams[UPSTREAMS - 1], "/", 2);
    while (made > 0)
        httpasm_upstream_destroy(upstreams[--made]);
    return result;
}

/* upstream_steps: (M5's merge of phase G, 2026-12-12: the coverage gate's allocation and system-call paths of
 * upstream.asm) phase G's upstream client, its origin this same cleartext server (port): an upstream (its three
 * allocations; short windows, so a request a failure keeps from going out ends within the child's budget); a server
 * that never listens (HTTPASM_SERVER_NO_LISTEN, M5's client engine) and requests posted to it - /huge, whose 2 MiB answer
 * grows its input once into a mapping, kept (in use); /vast on the same connection, 17 MiB, the kept mapping grown by
 * mremap and given back at once past 16 MiB (its fresh block's failure closes the connection); then / (on the kept
 * connection, or a new dial after that failure); then (C5) a pinned connection (session_steps); then /forward, which the cleartext server's own handler sends upstream (httpasm_exchange_send: the record, the
 * exchange's worker's pool, its timer heap, the dial); then G2's proxy, its default route the same upstream, run by a
 * server of its own - its create, a request needing the handler's heap area, a live update; then (C3d step 4) the
 * client's HTTP/2, from the same server that never listens: an H2C member on this server (h2c_steps) and a scripted
 * origin's frames (origin_steps); then (C4b) its HTTP/3: an H3 member on this server's UDP side (h3_member_steps) and a
 * scripted QUIC origin (h3_origin_steps), only while quic says that side served every step before; then (C5) proxies between it and
 * this server (tunnel_steps), and many upstreams at once (pool_steps). Every allocation and
 * system call on the way fails in turn under the sweeps. Each step is entered whether it runs or not, so the steps after keep their numbers; only run (run != 0)
 * while the server answered every step before (as the fetches: under a failure that keeps it from answering, each wait
 * would run its whole window). Returns 0, or 16 when an API refused or a request failed. */
static int upstream_steps(uint16_t port, int run, int quic)
{
    static const char h1_forward[] = "GET /forward HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    step_enter("the upstream client: an upstream, and a server that never listens");
    httpasm_upstream *upstream = NULL;
    httpasm_server *client = NULL;
    int result = 0;
    if (run) {
        httpasm_upstream_member member;
        memset(&member, 0, sizeof member);
        member.address = loopback_address(port);
        httpasm_upstream_options uo;
        memset(&uo, 0, sizeof uo);
        uo.members = &member;
        uo.member_count = 1;
        uo.connect_timeout_ms = 500;
        uo.response_timeout_ms = 1000;
        uo.try_duration_ms = 300;
        int error = 0;
        upstream = httpasm_upstream_create(&uo, &error);
        httpasm_server_options o;
        memset(&o, 0, sizeof o);
        o.flags = HTTPASM_SERVER_NO_LISTEN | (scenario_flags & HTTPASM_SERVER_URING);
        o.workers = 1;
        client = upstream != NULL ? httpasm_server_create(&o, &error) : NULL;
        if (client != NULL && httpasm_server_start(client) != 0) {
            httpasm_server_destroy(client);
            client = NULL;
        }
        if (client == NULL)
            result = 16;
    }
    step_enter("the upstream client: a posted GET of /huge (2 MiB: a mapped input)");
    if (client != NULL && result == 0)
        result = post_wait(client, upstream, "/huge", sizeof huge_body);
    /* One step for both: the worker gives the mapping back after /vast's done() - a fresh small block, this scenario's only
     * failure of input_shrink's -, by when this thread may have gone on. The worker takes the next post once it is done with that,
     * and /'s own answer leaves nothing to give back. */
    step_enter("the upstream client: a posted GET of /vast (17 MiB: the kept mapping grown by mremap, then given back), then of / on "
               "the kept connection");
    if (client != NULL && result == 0)
        result = post_wait(client, upstream, "/vast", sizeof vast_body);
    if (client != NULL && result == 0)
        result = post_wait(client, upstream, "/", 2);
    step_enter("the upstream client: a pinned connection, named by a second request, then given back (httpasm_upstream_unpin)");
    if (client != NULL && result == 0)
        result = session_steps(client, upstream);
    /* (M5's C1, 2026-12-14: the owner's "Cancel in the worker, now") httpasm_upstream_cancel to a server of two workers
     * that never listens: one record a worker, both allocated before either is pushed - so the sweep fails the first
     * (nothing to give back) and the second (the first given back), and the cancel answers -ENOMEM with nothing pushed;
     * otherwise each worker takes its record and finds no request with the context. The server's own create, start and
     * stop fail in turn too; a server that could not start is the step's failure, as the client's is above. (M5's client, C5) Then
     * two requests, one after the other: the first one's worker makes the counts of what idles where, and without memory for them both are
     * answered all the same, only perhaps over two connections. */
    step_enter("the upstream client: a cancel (httpasm_upstream_cancel) to a server of two workers, then GETs of / there");
    if (run && result == 0) {
        httpasm_server_options co;
        memset(&co, 0, sizeof co);
        co.flags = HTTPASM_SERVER_NO_LISTEN | (scenario_flags & HTTPASM_SERVER_URING);
        co.workers = 2;
        int error = 0;
        httpasm_server *two = httpasm_server_create(&co, &error);
        if (two != NULL && httpasm_server_start(two) == 0) {
            int cancelled = httpasm_upstream_cancel(two, &error);   /* a context nothing was posted with */
            if (cancelled != 0 && cancelled != -ENOMEM)
                result = 16;
            for (int i = 0; i < 2 && result == 0; i++)
                result = post_wait(two, upstream, "/", 2);
            httpasm_server_stop(two);
        } else {
            result = 16;
        }
        if (two != NULL)
            httpasm_server_destroy(two);
    }
    step_enter("the upstream client: /forward, sent upstream by the server's handler");
    if (upstream != NULL && result == 0) {
        forward_upstream = upstream;
        ssize_t n = exchange_raw(port, h1_forward, sizeof h1_forward - 1);
        forward_upstream = NULL;
        if (n < (ssize_t)sizeof big_body)
            result = 16;                            /* no answer, or a 502 instead of /big's 256 KiB */
    }
    /* (G2's proxy, made instrumentable by the merge) A proxy whose default route is the same upstream, run by a server
     * of its own: create (the table's block, the proxy's aligned block), a request whose 4,100-octet cookie needs the
     * handler's heap area for the upstream request's records and strings, and a live update (a second table) - each
     * allocation failed in turn, the answer relayed or the failure answered (502, 503) whatever fails. */
    step_enter("the upstream client: a proxy (httpasm_proxy_create) and a server that runs it");
    httpasm_proxy_route route;
    memset(&route, 0, sizeof route);
    route.upstream = upstream;                      /* host NULL: the default route, every host */
    httpasm_proxy_options po;
    memset(&po, 0, sizeof po);
    po.routes = &route;
    po.route_count = 1;
    httpasm_proxy *proxy = NULL;
    httpasm_server *front = NULL;
    if (upstream != NULL && result == 0) {
        int error = 0;
        proxy = httpasm_proxy_create(&po, &error);
        if (proxy != NULL) {
            httpasm_server_options fo;
            memset(&fo, 0, sizeof fo);
            fo.handler = httpasm_proxy_handler;
            fo.context = proxy;
            fo.workers = 1;
            fo.flags = scenario_flags & HTTPASM_SERVER_URING;
            fo.address4 = htonl(INADDR_LOOPBACK);
            front = httpasm_server_create(&fo, &error);
            if (front != NULL && httpasm_server_start(front) != 0) {
                httpasm_server_destroy(front);
                front = NULL;
            }
        }
        if (front == NULL)
            result = 16;
    }
    step_enter("the upstream client: /big through the proxy (a 4,100-octet cookie: the handler's heap area)");
    if (front != NULL && result == 0) {
        static char proxied[4300];
        if (proxied[0] == 0) {
            int n = snprintf(proxied, sizeof proxied, "GET /big HTTP/1.1\r\nHost: a\r\nConnection: close\r\nCookie: c=");
            memset(proxied + n, 'c', 4096);
            memcpy(proxied + n + 4096, "\r\n\r\n", 5);
        }
        if (exchange_raw(httpasm_server_port(front), proxied, strlen(proxied)) < (ssize_t)sizeof big_body)
            result = 16;                            /* no answer, or the proxy's own instead of /big's 256 KiB */
    }
    step_enter("the upstream client: the proxy's live update (httpasm_proxy_update: a new table)");
    if (proxy != NULL && result == 0 && httpasm_proxy_update(proxy, &po) != 0)
        result = 16;
    /* (C3d step 4) The client's HTTP/2: an H2C member on this server (h2c_steps), then the scripted origin's frames
     * (origin_steps) - posted from the same server that never listens, their steps entered whether they run or not. */
    int h2 = h2c_steps(port, client != NULL && result == 0, client);
    if (result == 0)
        result = h2;
    h2 = origin_steps(client != NULL && result == 0, client);
    if (result == 0)
        result = h2;
    /* (C4b) Its HTTP/3, the same way: skipped, and no failure of this client's, when QUIC did not serve before. */
    int h3 = h3_member_steps(port, client != NULL && result == 0 && quic, client);
    if (result == 0 && quic)
        result = h3;
    h3 = h3_origin_steps(client != NULL && result == 0 && quic, client);
    if (result == 0 && quic)
        result = h3;
    /* (C5) Its ways through a proxy, the same way. */
    int tunnels = tunnel_steps(port, client != NULL && result == 0, client);
    if (result == 0)
        result = tunnels;
    int pools = pool_steps(port, client != NULL && result == 0, client);
    if (result == 0)
        result = pools;
    step_enter("the upstream client: the servers' stop and destroy, the proxy and the upstream released");
    if (front != NULL) {
        httpasm_server_stop(front);
        httpasm_server_destroy(front);
    }
    httpasm_proxy_destroy(proxy);
    if (client != NULL) {
        httpasm_server_stop(client);
        httpasm_server_destroy(client);
    }
    httpasm_upstream_destroy(upstream);
    return result;
}

static int cleartext_steps(void)
{
    static const char h1[] = "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    static const char h1_defer[] = "GET /defer HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    static const char h1_defer_big[] = "GET /defer-big HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    /* Two answers of 256 KiB asked for at once: the second is written while the first still
     * fills the output. */
    static const char h1_pipelined[] = "GET /big HTTP/1.1\r\nHost: a\r\n\r\nGET /big HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    /* And two that are lent: the second request waits until the first's content has left. */
    static const char h1_lent[] = "GET /lent HTTP/1.1\r\nHost: a\r\n\r\nGET /lent-later HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    static const unsigned char h2[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
                                      "\x00\x00\x00\x04\x00\x00\x00\x00\x00"                              /* SETTINGS */
                                      "\x00\x00\x06\x01\x05\x00\x00\x00\x01\x82\x86\x84\x41\x01\x61";    /* HEADERS: GET / a */
    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.handler = handler;
    o.workers = scenario_workers;
    o.flags = scenario_flags;
    o.address4 = htonl(INADDR_LOOPBACK);
    /* (M4 step 6a) ::1 too: both families listen, so every failure the sweeps make reaches the IPv6
     * listener's socket, options, bind and listen as well as IPv4's. (No step asks over IPv6: accepting
     * is the same code for both families, and under a lasting accept4 failure each connection waits its
     * second - the scenario's waits are already near the child's 20 s alarm.) */
    o.address6[15] = 1;
    /* (M4 step 6b) QUIC beside TCP: every failure the sweeps make reaches the UDP sockets' opening, the steering
     * program's attach, the QUIC state's allocations, the datagrams' receives and sends, and the microsecond waits too. */
    o.quic = qp_server_config();
    /* (2027-01-01) More requests on one HTTP/2 connection than by default: the create draws a number for the index that finds them (server.h2_ids), and without one there is no server. No
     * step here opens so many; streams_check does. */
    o.h2.max_streams = 1000;
    /* Each connection below is a step of its own (step_enter before it): the other threads'
     * allocations are keyed by step and call site (fails), and exchange_raw returns only once
     * the server closed the connection, so a step's allocations never spill into the next. */
    step_enter("the server's create and start");
    int error = 0;
    httpasm_server *s = httpasm_server_create(&o, &error);
    if (s == NULL)
        return 1;
    if (httpasm_server_start(s) != 0) {
        httpasm_server_destroy(s);
        return 2;
    }
    uint16_t port = httpasm_server_port(s);
    (void)httpasm_server_io(s);                     /* what the workers run on: MIXED under some failures */
    /* (M4 step 9d) the HTTP/3 client's step first when a sweep entry asks (scenario_h3_client_first): its own system
     * calls then among each one's first SWEEP_LIMIT; its answer is reported where the step after the others reports it */
    int h3_client_first = 0;
    if (scenario_h3_client_first) {
        step_enter("HTTP/3 and hq-interop: the client's requests, first (httpasm_client_connect_quic)");
        /* (two statements: the HTTP/3 half before the hq-interop one, an order `|` would leave to the compiler) */
        h3_client_first = h3_client_steps(port);
        h3_client_first |= hq_client_steps(port);
    }
    step_enter("HTTP/1.1 GET /");
    exchange_raw(port, h1, sizeof h1 - 1);
    step_enter("HTTP/1.1 GET /defer");
    exchange_raw(port, h1_defer, sizeof h1_defer - 1);
    step_enter("HTTP/1.1 GET /defer-big");
    exchange_raw(port, h1_defer_big, sizeof h1_defer_big - 1);
    step_enter("HTTP/1.1 two pipelined GET /big");
    ssize_t pipelined = exchange_raw(port, h1_pipelined, sizeof h1_pipelined - 1);
    /* (2026-12-30) Content that is lent, from the handler and from a thread: one sendmsg for the head and it, or several (its failures are sendmsg's in the
     * sweeps). Not asked for where nothing came before: a connection more that waits its whole second in a child that has none to spare. */
    step_enter("HTTP/1.1 pipelined GET /lent and /lent-later: content sent from the program's memory");
    if (pipelined > 0)
        exchange_raw(port, h1_lent, sizeof h1_lent - 1);
    step_enter("HTTP/1.1 a Content-Length upload");
    exchange_raw(port, length_upload, length_upload_length);
    step_enter("HTTP/1.1 a body past max_body");
    exchange_raw(port, too_large, too_large_length);
    step_enter("HTTP/1.1 a chunked upload");
    exchange_raw(port, chunked_upload, chunked_upload_length);
    /* (M4 step 6b) HTTP over QUIC (hq-interop), the same server's UDP side (quic_peer.h's client): a request answered
     * at once over IPv4, then - only when that one was served, as the online steps below: under a failure that keeps QUIC
     * from serving, each would wait its whole QUIC_STEP_MS within the child's 20 s - one deferred and answered with
     * big_body from another thread over IPv6 (the answer posted to the worker, sent past the initial window). */
    static uint8_t quic_answer[sizeof big_body];
    /* (the IPv4 request's target is 300 octets, past a QUIC stream's own room for its request line - HQ_INLINE, 192 -,
     * so its buffer grows (hq.asm): an allocation the sweeps fail in turn, as every other; answered "ok" as "/" is) */
    static char long_target[301];
    if (long_target[0] == 0) {
        long_target[0] = '/';
        memset(long_target + 1, 'q', sizeof long_target - 2);
    }
    step_enter("QUIC GET a 300-octet target over IPv4");
    long quic = qp_get(0, port, long_target, quic_answer, sizeof quic_answer, QUIC_STEP_MS, NULL);
    step_enter("QUIC GET /defer-big over IPv6");
    if (quic == 2)
        quic = qp_get(1, port, "/defer-big", quic_answer, sizeof quic_answer, QUIC_STEP_MS, NULL);
    /* (M4 step 7c) HTTP/3 on the same UDP side (quic_peer.h's qp_h3), only when hq-interop was served (as above: under
     * a failure that keeps QUIC from serving each would wait its whole QUIC_STEP_MS): a GET of the 300-octet target -
     * its control stream and an encoder-stream instruction cut across two datagrams, its :path past QPACK's one-octet
     * lengths - then a POST of 3,000 octets with trailers to /defer-big over IPv6, answered with big_body from another
     * thread: every allocation of HTTP/3's engine on the way (the connection's state, the streams, a section, the body,
     * the kept head and trailers, the encoder stream's tail, the decoder stream's chunk, the answer's block and the
     * posted answer) failed in turn by the sweeps - the worker's decoding scratch too: this is the worker's first
     * HTTP/2-or-3 connection (the HTTP/2 steps come after), so ha_h3_open makes it, and its two allocations fail here.
     * The GET's encoder stream comes before its request, so its first decoder stream chunk is made at that instruction's
     * flush; the POST's request comes first (qp_h3's request_first), so its chunk is made at the flush after its HEADERS'
     * decode - failed there, the connection's failure must keep the decoded request from going on (h3_section_done's
     * H3C_FAILED test: no other test can fail an allocation, and no other order makes that flush the one that
     * allocates). */
    static uint8_t h3_upload[3000];
    if (h3_upload[0] == 0)
        memset(h3_upload, 'u', sizeof h3_upload);
    long h3 = -1;
    step_enter("HTTP/3 GET a 300-octet target over IPv4");
    if (quic == (long)sizeof big_body)
        h3 = qp_h3(0, port, long_target, NULL, 0, quic_answer, sizeof quic_answer, QUIC_STEP_MS, NULL, 0);
    step_enter("HTTP/3 POST /defer-big with trailers over IPv6");
    if (h3 == 2)
        h3 = qp_h3(1, port, "/defer-big", h3_upload, sizeof h3_upload, quic_answer, sizeof quic_answer, QUIC_STEP_MS, NULL, 1);
    /* (M4 step 8b) HTTP/3's pushes, on clients that allow them (MAX_PUSH_ID): /push - three promises in its handler, one
     * answered at once, an 80 KB one (its PUSH_PROMISE grows the request stream's promise chunk past its first room), one
     * deferred and answered from a thread - then /push-later, whose promise is posted from a thread after a defer: every
     * allocation behind them failed in turn (the promised requests' blocks and streams, the promise chunk, a push
     * stream's answer, the posted promise's completion, a cancelled promise's CANCEL_PUSH chunk). Only when the step
     * before was served, as the HTTP/3 POST is (the answers are not judged: a refused push changes nothing they carry,
     * and a failure that keeps HTTP/3 from serving was the steps before's to report). */
    step_enter("HTTP/3 /push and /push-later: promises in the handler and from a thread");
    if (h3 == (long)sizeof big_body) {
        qp_h3_push = 1;
        (void)qp_h3(0, port, "/push", NULL, 0, quic_answer, sizeof quic_answer, QUIC_STEP_MS, NULL, 0);
        (void)qp_h3(0, port, "/push-later", NULL, 0, quic_answer, sizeof quic_answer, QUIC_STEP_MS, NULL, 0);
        qp_h3_push = 0;
    }
    /* (2026-12-30) Lent content over HTTP/3, a write of its own behind its head's: from the handler, then from a thread. Judged as the POST above is. */
    step_enter("HTTP/3 GET /lent and /lent-later: content sent from the program's memory");
    if (h3 == (long)sizeof big_body)
        h3 = qp_h3(0, port, "/lent", NULL, 0, quic_answer, sizeof quic_answer, QUIC_STEP_MS, NULL, 0);
    if (h3 == (long)sizeof big_body)
        h3 = qp_h3(0, port, "/lent-later", NULL, 0, quic_answer, sizeof quic_answer, QUIC_STEP_MS, NULL, 0);
    /* (reported after the steps below, which run whatever QUIC did: their outcomes stay the TCP side's) */
    int quic_result = quic == (long)sizeof big_body && h3 == (long)sizeof big_body ? 0 : 14;
    step_enter("HTTP/2 GET /");
    exchange_raw(port, h2, sizeof h2 - 1);
    step_enter("HTTP/2 /defer, a CONTINUATION, DATA and trailers");
    exchange_raw(port, h2_more, h2_more_length);
    step_enter("HTTP/2 /large-head and /big past its window");
    ssize_t windowed = exchange_raw(port, h2_window, h2_window_length);
    /* (M4 step 8; entered whatever came before, so the steps after keep their numbers) Run only when the step before it
     * was answered: under a failure that keeps the server from answering - accept4's EMFILE, lasting - its connection
     * would wait its whole second too, and the scenario's waits are what the child's 20 s alarm allows already (the
     * push step's second was what first passed it). */
    step_enter("HTTP/2 /push and /push-later: promises in the handler and from a thread");
    if (windowed > 0)
        exchange_raw(port, h2_push, h2_push_length);
    step_enter("HTTP/2 /lent and /lent-later past their windows: content sent from the program's memory");
    if (windowed > 0)
        exchange_raw(port, h2_lent, h2_lent_length);
    step_enter("the client's requests");
    int result = 0;
    httpasm_address at = loopback_address(port);
    httpasm_client *c = httpasm_client_connect(&at, 3000, &error);
    if (c == NULL) {
        result = 3;
    } else {
        /* /large-head before /big: /big's body grows the client's input to 512 KiB, after
         * which the 64 KB head would fit without the growth (and its allocations) it is here
         * to cause. */
        if (client_get(c, "/") != 0 || client_get(c, "/large-head") != 0 || client_get(c, "/big") != 0 || client_get_padded(c) != 0)
            result = 4;
        httpasm_client_close(c);
    }
    /* (M4 step 9d) The client over HTTP/3 (h3_client_steps), only when QUIC served the steps above: under a failure that
     * keeps QUIC from serving, its connect would wait its whole QUIC_STEP_MS within the child's 20 s. Outcome 15 when it
     * went unanswered, reported after the TCP side's outcomes as QUIC's 14 is. */
    step_enter("HTTP/3 and hq-interop: the client's requests (httpasm_client_connect_quic)");
    int h3_client = scenario_h3_client_first ? h3_client_first : 0;
    if (!scenario_h3_client_first && quic_result == 0) {
        /* (the HTTP/3 half, then the hq-interop one: an order `|` would leave to the compiler) */
        h3_client = h3_client_steps(port);
        h3_client |= hq_client_steps(port);
    }
    /* (M5's merge of phase G, 2026-12-12) Phase G's upstream client, this server its origin (upstream_steps): run only
     * while the server answered every step before it, its steps entered either way - (C4b) its HTTP/3 steps only when
     * QUIC served its own. Outcome 16 when it failed, reported after the others as QUIC's 14 is. */
    int upstream = upstream_steps(port, result == 0, quic_result == 0 && h3_client == 0);
    step_enter("the fetches");
    if (fetch_steps(port) != 0 && result == 0)
        result = 12;
    /* (entered whatever came before, so the steps after keep their numbers - the other threads'
     * allocations are named by step; run only while the server answered every step before it:
     * under a failure that keeps the server from answering - accept4's EMFILE, lasting - each
     * fetch would wait its whole time, and the scenario's waits already near the child's 20 s) */
    step_enter("the online verification");
    on_pki_make(&online_pki, port);
    if (result == 0 && online_steps() != 0)
        result = 13;
    step_enter("the server's stop and destroy");
    httpasm_server_stop(s);
    httpasm_server_destroy(s);
    return result != 0 ? result : quic_result != 0 ? quic_result : h3_client != 0 ? h3_client : upstream;
}

/* client_echo: (M5's client, C5) sealed_body by the httpasm client, a POST whose answer must be as long. Returns 0 when it was, else -1. */
static int client_echo(httpasm_client *c)
{
    httpasm_request q = request_of("POST", "/echo", 0);
    httpasm_client_response r;
    return httpasm_client_send(c, &q, sealed_body, sizeof sealed_body, &r) == 0 && r.head.status == 200 && r.body_length == sizeof sealed_body ? 0 : -1;
}

/* post_sealed: (M5's client, C5) the same by the upstream client: posted to client's worker for upstream. Returns 0, or post_expect's 16. */
static int post_sealed(httpasm_server *client, httpasm_upstream *upstream)
{
    httpasm_request q = request_of("POST", "/echo", 0);
    return post_expect(client, upstream, &q, sealed_body, sizeof sealed_body, 0, 200, sizeof sealed_body);
}

/* tls_member_upload: (M5's client, C5) an upload in two pieces, the second lent once the first came back and the connection waits for more. Returns 0
 * when both came back sent and the echo was whole, else 16. */
static int tls_member_upload(httpasm_server *client, httpasm_upstream *upstream)
{
    struct stream_outcome o = STREAM_OUTCOME;
    httpasm_request post = request_of("POST", "/echo", 0);
    httpasm_upstream_stream *stream = NULL;
    if (httpasm_upstream_post_upload(client, upstream, &post, sizeof sealed_body + 1, 0, stream_head, stream_body, stream_sent, &o, &stream) != 0)
        return 16;
    httpasm_upstream_piece pieces[2];
    memset(pieces, 0, sizeof pieces);
    pieces[0].octets = pieces[1].octets = sealed_body;
    pieces[0].length = sizeof sealed_body;
    pieces[1].length = 1;
    pieces[1].flags = HTTPASM_UPSTREAM_PIECE_LAST;
    int lent = upload_lend(client, stream, &o, pieces, 1);
    pthread_mutex_lock(&o.lock);
    while (o.sent < lent)                       /* (a failure gives it back too) */
        pthread_cond_wait(&o.cond, &o.lock);
    pthread_mutex_unlock(&o.lock);
    seal_gone("an upload that waits for its next piece");
    lent += upload_lend(client, stream, &o, pieces + 1, 1);
    int end = stream_wait_final(&o, lent);
    return lent == 2 && !o.sent_failed && end == 1 && o.status == 200 && o.total == sizeof sealed_body + 1 ? 0 : 16;
}

/* tls_member_steps: (M5's C1, 2026-12-16) the upstream client's TLS members, the coverage gate's allocation and system-call
 * paths of upstream.asm's utls_* functions: an upstream of one TLS member - the HTTPS server at port, under the
 * configuration the blocking client used (no trust store: any certificate is taken) and its server name (options, kept
 * by pointer until the upstream goes, here) - and a server that never listens posting / and then /big (256 KiB: many
 * records) on the kept connection, (C5) and a content of its own, in one piece and in two (post_sealed, tls_member_upload). On the way: the TLS block (posix_memalign), the handshake in the worker's loop (its
 * sends and reads), the request sealed, the answers' records opened as they come, and at the end the close_notify of
 * the stop. Every allocation and system call fails in turn under the sweeps. Returns 0, or 17 when an API refused or a
 * request failed. */
static int tls_member_steps(uint16_t port, const httpasm_tls13_client_options *options)
{
    httpasm_upstream_member member;
    memset(&member, 0, sizeof member);
    member.address = loopback_address(port);
    member.flags = HTTPASM_UPSTREAM_MEMBER_TLS;
    httpasm_upstream_options uo;
    memset(&uo, 0, sizeof uo);
    uo.members = &member;
    uo.member_count = 1;
    /* short windows, as upstream_steps': a request a failure keeps from going out ends within the child's budget */
    uo.connect_timeout_ms = 500;
    uo.response_timeout_ms = 1000;
    uo.try_duration_ms = 300;
    uo.tls = &tls_client_config;
    uo.tls_options = options;
    int error = 0;
    httpasm_upstream *upstream = httpasm_upstream_create(&uo, &error);
    if (upstream == NULL)
        return 17;
    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.flags = HTTPASM_SERVER_NO_LISTEN | (scenario_flags & HTTPASM_SERVER_URING);
    o.workers = 1;
    int result = 17;
    httpasm_server *client = httpasm_server_create(&o, &error);
    if (client != NULL) {
        if (httpasm_server_start(client) == 0) {
            if (post_wait(client, upstream, "/", 2) == 0 && post_wait(client, upstream, "/big", sizeof big_body) == 0
                && post_sealed(client, upstream) == 0 && tls_member_upload(client, upstream) == 0)
                result = 0;
            httpasm_server_stop(client);
        }
        httpasm_server_destroy(client);
    }
    httpasm_upstream_destroy(upstream);
    return result;
}

/* tls_h2_client: (C3d step 4) an upstream of one member at the HTTPS server's port (flags: TLS, TLS | H2C, or - C4c - TLS |
 * H3, raced: its HTTP/3 tried again 1 ms after it failed) under the client configuration tls and options (the server name,
 * kept by pointer until the upstream goes), with upstream_steps' short windows; and a server that never listens, started,
 * into *client. Returns the upstream, or NULL with nothing left made (a failure the sweeps made: the step's outcome 17). */
static httpasm_upstream *tls_h2_client(uint16_t port, uint32_t flags, const httpasm_tls13_client_config *tls,
                                       const httpasm_tls13_client_options *options, httpasm_server **client)
{
    httpasm_upstream_member member;
    memset(&member, 0, sizeof member);
    member.address = loopback_address(port);
    member.flags = flags;
    httpasm_upstream_options uo;
    memset(&uo, 0, sizeof uo);
    uo.members = &member;
    uo.member_count = 1;
    uo.connect_timeout_ms = 500;
    uo.response_timeout_ms = 1000;
    uo.try_duration_ms = 300;
    uo.keepalive_ms = SEAL_IDLE_MS;             /* (C5: tls_h2_member_steps looks at an idle one) */
    uo.tls = tls;
    uo.tls_options = options;
    uo.quic = (flags & HTTPASM_UPSTREAM_MEMBER_H3) != 0 ? &h3_upstream_quic : NULL;
    uo.quic_rest_ms = 1;
    int error = 0;
    httpasm_upstream *upstream = httpasm_upstream_create(&uo, &error);
    if (upstream == NULL)
        return NULL;
    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.flags = HTTPASM_SERVER_NO_LISTEN | (scenario_flags & HTTPASM_SERVER_URING);
    o.workers = 1;
    *client = httpasm_server_create(&o, &error);
    if (*client != NULL && httpasm_server_start(*client) == 0)
        return upstream;
    if (*client != NULL)
        httpasm_server_destroy(*client);
    *client = NULL;
    httpasm_upstream_destroy(upstream);
    return NULL;
}

/* tls_h2_member_steps: (C3d step 4) the upstream client's HTTP/2 over TLS: a member of TLS | H2C (HTTP/2 alone, under
 * tls_h2_config offering h2) at the HTTPS server's port, options its server name: its block made at the dial
 * (ha_uh2_take), the handshake, the connection opened as HTTP/2 (ha_uh2_tls_open: the preface, then the records that
 * came behind the server's Finished read), / and then /big (256 KiB: many records, many DATA frames) posted on it, (2026-12-30) /lent, the same
 * from where it lies, (C5) and a content of its own (post_sealed).
 * Every allocation and system call on the way fails in turn under the sweeps. Returns 0, or 17 when an API refused or
 * a request failed. */
static int tls_h2_member_steps(uint16_t port, const httpasm_tls13_client_options *options)
{
    httpasm_server *client = NULL;
    httpasm_upstream *upstream = tls_h2_client(port, HTTPASM_UPSTREAM_MEMBER_TLS | HTTPASM_UPSTREAM_MEMBER_H2C, &tls_h2_config,
                                               options, &client);
    if (upstream == NULL)
        return 17;
    int result = post_wait(client, upstream, "/", 2) == 0 && post_wait(client, upstream, "/big", sizeof big_body) == 0
                 && post_wait(client, upstream, "/lent", sizeof big_body) == 0 && post_sealed(client, upstream) == 0 ? 0 : 17;
    seal_gone("an HTTP/2 connection without a stream");
    httpasm_server_stop(client);
    httpasm_server_destroy(client);
    httpasm_upstream_destroy(upstream);
    return result;
}

/* tls_adopt_steps: (C3d step 4) a TLS member offering h2 and http/1.1 (tls_both_config) at the HTTPS server's port: its
 * first connection started under tls_server_h1_config (select_h1_once: faults_tls_select), so http/1.1 is chosen - the
 * connection dialled for the member's HTTP/2 list leaves it, the member marked HTTP/1.1 on its worker (ha_uh2_downgrade)
 * - and / (Connection: close) answered over HTTP/1.1; and / again, which waited for the same dial: it is dialled the HTTP/1.1
 * way for the marked member, and
 * the server, under its own configuration again, chooses h2: the connection adopted as HTTP/2 (ha_uh2_adopt: its block
 * made then, the request its queue's first) and opened (ha_uh2_tls_open). (C5) Both are posted before either is waited for: with its last
 * connection a worker lets go of the member's pool, the mark in it, and a second request that came behind the first one's end met a member
 * that offers both again; adopted was what came sooner than that, one run in many. select_h1_once is cleared at the end whatever
 * came (a dial a failure kept from the server leaves it set). Returns 0, or 17 when an API refused or a request failed. */
static int tls_adopt_steps(uint16_t port, const httpasm_tls13_client_options *options)
{
    httpasm_server *client = NULL;
    httpasm_upstream *upstream = tls_h2_client(port, HTTPASM_UPSTREAM_MEMBER_TLS, &tls_both_config, options, &client);
    if (upstream == NULL)
        return 17;
    atomic_store(&select_h1_once, 1);
    httpasm_request close_get = request_of("GET", "/", HTTPASM_REQUEST_CLOSE);
    httpasm_request get = request_of("GET", "/", 0);
    struct post_outcome first = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, 0, 0, 0, 0 };
    struct post_outcome second = { PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0, 0, 0, 0, 0 };
    int result = 17;
    if (post_begin(client, upstream, &close_get, &first) == 0) {
        int posted = post_begin(client, upstream, &get, &second);
        /* (each is waited for, however the other ended: its outcome is on this stack) */
        int one = post_finish(&first, 200, 2), other = posted == 0 ? post_finish(&second, 200, 2) : 16;
        result = one == 0 && other == 0 ? 0 : 17;
    }
    atomic_store(&select_h1_once, 0);
    httpasm_server_stop(client);
    httpasm_server_destroy(client);
    httpasm_upstream_destroy(upstream);
    return result;
}

/* tls_race_steps: (C4c) a raced member (TLS | H3, offering h2 and http/1.1) at the HTTPS server's port, where nothing listens
 * over UDP: the first GET dials both ways at once - HTTP/3's side refused, TCP's held handshake let go (ha_race_failed) -,
 * and each GET after it, its rest over, dials HTTP/3 again in the background beside TCP's connection (race_background),
 * refused again. Every allocation and system call of both sides fails in turn: whatever becomes of HTTP/3's, TCP must
 * answer. Returns 0, or 17 when an API refused or a request failed. */
static int tls_race_steps(uint16_t port, const httpasm_tls13_client_options *options)
{
    httpasm_server *client = NULL;
    httpasm_upstream *upstream = tls_h2_client(port, HTTPASM_UPSTREAM_MEMBER_TLS | HTTPASM_UPSTREAM_MEMBER_H3, &tls_both_config,
                                               options, &client);
    if (upstream == NULL)
        return 17;
    int result = post_wait(client, upstream, "/", 2) == 0 && post_wait(client, upstream, "/big", sizeof big_body) == 0
                 && post_wait(client, upstream, "/", 2) == 0 ? 0 : 17;
    httpasm_server_stop(client);
    httpasm_server_destroy(client);
    httpasm_upstream_destroy(upstream);
    return result;
}

/* tls_tunnel_steps: (C5) the upstream client's TLS layers through a proxy, the HTTPS server's (port, options its server name) the origin or the
 * proxy itself, in two steps, posted from a server of their own that never listens:
 *   - forward: that server as a proxy spoken to over TLS that reads the requests: its layer is all of a dial's way (ha_tunnel_start);
 *   - else this program's proxy over TLS, under the HTTPS server's own configuration for http/1.1 alone, which refuses one CONNECT and
 *     grants the next: the origin's TLS inside the proxy's, two layers on one socket, with HTTP/1.1 (/ and /big) and then HTTP/2 over them.
 * Every allocation - each layer's block among them - and every system call fails in turn under the sweeps. Returns 0, or 17 when an API refused or a
 * request failed. */
static int tls_tunnel_steps(uint16_t port, const httpasm_tls13_client_options *options, int forward)
{
    static const char refused[] = "HTTP/1.1 407 No\r\nContent-Length: 2\r\n\r\nno";
    static const pp_refusal refusal = { refused, sizeof refused - 1, 0 };
    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.flags = HTTPASM_SERVER_NO_LISTEN | (scenario_flags & HTTPASM_SERVER_URING);
    o.workers = 1;
    int error = 0, result = 17;
    httpasm_server *client = httpasm_server_create(&o, &error);
    if (client == NULL)
        return 17;
    if (httpasm_server_start(client) == 0) {
        httpasm_upstream_proxy proxy;
        memset(&proxy, 0, sizeof proxy);
        proxy.tls = &tls_client_config;
        proxy.tls_options = options;
        if (forward) {
            proxy.kind = HTTPASM_UPSTREAM_PROXY_FORWARD;
            httpasm_upstream *upstream = proxied(port, &proxy, HTTPASM_UPSTREAM_MEMBER_PLAIN, NULL, NULL);
            if (upstream != NULL && post_wait(client, upstream, "/", 2) == 0 && post_wait(client, upstream, "/again", 2) == 0)
                result = 0;
            httpasm_upstream_destroy(upstream);
        } else {
            proxy.kind = HTTPASM_UPSTREAM_PROXY_CONNECT;
            proxy.host = (const uint8_t *)"origin.test";
            proxy.host_length = 11;
            proxy.port = 443;
            proxy.on_tunnel = tunnel_asked;
            proxy.tunnel_context = client;
            const pp_script script = { .tls = &tls_server_h1_config, .origin = port, .refusals = &refusal, .refusal_count = 1 };
            if (tunnel_get(client, &script, &proxy, HTTPASM_UPSTREAM_MEMBER_TLS, &tls_client_config, options, "/big", sizeof big_body) == 0
                && tunnel_get(client, &script, &proxy, HTTPASM_UPSTREAM_MEMBER_TLS, &tls_h2_config, options, "/big", sizeof big_body) == 0)
                result = 0;
        }
        httpasm_server_stop(client);
    }
    httpasm_server_destroy(client);
    return result;
}

/* https_steps: the scenario's HTTPS half (this file's header): a server under
 * tls_server_config and the connections to it, each a step. Returns 0, or how far it got as
 * scenario() reports it: 5 the server's create refused, 6 its start, 7 the client's TLS
 * connect (the handshake included), 8 a request over it, (M5's C1) 17 the upstream client's TLS
 * member (tls_member_steps) - (C3d step 4) or its members that speak h2 (tls_h2_member_steps,
 * tls_adopt_steps; the server's tls_select is faults_tls_select for the latter), or (C4c) the
 * raced one (tls_race_steps), or (C5) its layers through a proxy (tls_tunnel_steps). */
static int https_steps(void)
{
    static const char h1[] = "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    static const unsigned char h2[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
                                      "\x00\x00\x00\x04\x00\x00\x00\x00\x00"                              /* SETTINGS */
                                      "\x00\x00\x06\x01\x05\x00\x00\x00\x01\x82\x87\x84\x41\x01\x61";    /* HEADERS: GET https / a */
    static const char name[] = "fuzz";         /* the certificate's name, as server_name */
    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.handler = handler;
    o.workers = scenario_workers;
    o.flags = scenario_flags;
    o.address4 = htonl(INADDR_LOOPBACK);
    o.tls = &tls_server_config;
    o.tls_select = faults_tls_select;           /* (C3d step 4) the options' tls, but once for tls_adopt_steps */
    step_enter("the HTTPS server's create and start");
    int error = 0;
    httpasm_server *s = httpasm_server_create(&o, &error);
    if (s == NULL)
        return 5;
    if (httpasm_server_start(s) != 0) {
        httpasm_server_destroy(s);
        return 6;
    }
    uint16_t port = httpasm_server_port(s);
    step_enter("HTTPS: the client's requests");
    int result = 0;
    httpasm_tls13_client_options options;
    memset(&options, 0, sizeof options);
    options.server_name = name;
    options.server_name_length = sizeof name - 1;
    httpasm_address at = loopback_address(port);
    httpasm_client *c = httpasm_client_connect_tls(&at, 3000, &tls_client_config, &options, &error);
    if (c == NULL) {
        result = 7;
    } else {
        /* the same four as in the clear: the records carry a 64 KB head, a 256 KiB body and a
         * 5 KB request head; the tickets that came are saved as sessions on the way; (C5) and a large content; (2026-12-30) and
         * one that is lent, which the records are made of where it lies; (2027-01-02) and one in parts, by a server that has nobody to tell of events */
        if (client_get(c, "/") != 0 || client_get(c, "/large-head") != 0 || client_get(c, "/big") != 0 || client_get_padded(c) != 0
            || client_echo(c) != 0 || client_get(c, "/lent") != 0 || client_get(c, "/parts") != 0)
            result = 8;
        uint8_t session[1024];
        (void)httpasm_client_session(c, session, sizeof session);
        httpasm_client_close(c);
    }
    /* (M5's C1) entered whatever came before, so the steps after keep their numbers; run only while the server answered
     * the client above (under a failure that keeps it from answering, the posts would wait their whole windows) */
    step_enter("HTTPS: the upstream client's TLS member (posted GETs of / and /big, a large content)");
    if (result == 0 && tls_member_steps(port, &options) != 0)
        result = 17;
    /* (C3d step 4) the client's HTTP/2 over TLS: entered, and run, as the TLS member's step above */
    step_enter("HTTPS: the upstream client's TLS member speaking h2 alone (posted GETs of /, /big and /lent over HTTP/2, a large content)");
    if (result == 0 && tls_h2_member_steps(port, &options) != 0)
        result = 17;
    step_enter("HTTPS: a TLS member offering h2 and http/1.1, downgraded (http/1.1 chosen), then a connection adopted (h2)");
    if (result == 0 && tls_adopt_steps(port, &options) != 0)
        result = 17;
    step_enter("HTTPS: a raced member whose origin has no HTTP/3 (posted GETs of /, /big and / over TCP, HTTP/3 refused each time)");
    if (result == 0 && tls_race_steps(port, &options) != 0)
        result = 17;
    step_enter("HTTPS: the upstream client's requests to a proxy over TLS that reads them (this server)");
    if (result == 0 && tls_tunnel_steps(port, &options, 1) != 0)
        result = 17;
    step_enter("HTTPS: TLS to the origin through a tunnel through a proxy over TLS (two layers): GETs of / and /big over HTTP/1.1 and HTTP/2");
    if (result == 0 && tls_tunnel_steps(port, &options, 0) != 0)
        result = 17;
    step_enter("HTTPS: HTTP/2 GET / over TLS");
    tls_exchange(port, &tls_h2_config, h2, sizeof h2 - 1);
    step_enter("HTTPS: HTTP/1.1 in the clear (an alert)");
    exchange_raw(port, h1, sizeof h1 - 1);
    step_enter("the HTTPS server's stop and destroy");
    httpasm_server_stop(s);
    httpasm_server_destroy(s);
    return result;
}

/* ---- Trust stores (M3 step 6b): the loaders' files and their step. */

/* The files main makes once (children inherit the names): a PEM file holding the HTTPS
 * certificate, and a directory holding it again (the loads read both; the store holds it once). */
static char trust_root[64], trust_file[96], trust_dir[96], trust_entry[128], trust_link[128];

/* The CRL stores' files (M3 step 7d), under trust_root as well: revocation.h's CRL as DER in a
 * file, and as PEM ("X509 CRL") in a directory of its own - the block written over and over to
 * about 190 KiB, so that turning it into records grows the loader's text (build_trust says why). */
static char crl_file[96], crl_dir[96], crl_entry[128];

/* trust_owner: the process that made them, the one that removes them (remove_trust is an atexit
 * handler, and the children, which end with exit(), inherit it). */
static pid_t trust_owner;

/* scenario_trust_first: 1 runs the trust stores' step before the others (a sweep entry's choice:
 * openat, read and getdents64's first SWEEP_LIMIT calls are then the loaders'). */
static int scenario_trust_first;

/* syscalls_fail: 1 in a child whose system calls are failed (a lasting filter, set_syscall, or the
 * supervised k-th call, start_supervised): a directory's entry may then be passed over as an
 * unreadable file is, so trust_steps judges a load's wholeness only while it is 0 (allocations
 * alone fail, which must fail a load instead). */
static int syscalls_fail;

/* SCENARIO_PARTIAL: trust_steps' answer for a load that succeeded without an entry its files hold
 * while only allocations failed - judged a failure (judge), never an outcome. */
#define SCENARIO_PARTIAL 99

/* SCENARIO_LEAK: (M5's client, C4e) scenario's answer when a block the library asked for in it is left at its end: a failure (judge)
 * whatever was failing, never an outcome. */
#define SCENARIO_LEAK 98

/* SCENARIO_KEPT: (M5's client, C5) scenario's answer when a client kept a buffer for whole records while it waited (seal_gone): a failure (judge). */
#define SCENARIO_KEPT 97

/* SCENARIO_LENT: (2026-12-30) scenario's answer when the servers took another number of lent bodies than they gave back (lent_taken, lent_over): a failure
 * (judge). A program would keep such a body for ever, or free it twice. */
#define SCENARIO_LENT 96

/* SCENARIO_JUDGED: (2026-12-31) scenario's answer when a client was served whose certificate nobody was asked about, or when a state that the program kept with a
 * connection did not come back, or more than once (judge_steps, alone_steps): a failure (judge). */
#define SCENARIO_JUDGED 95

/* trust_pem: der as one PEM block labelled label (RFC 7468: base64, 64 characters a line) into
 * out. Returns its length. */
static size_t trust_pem(char *out, const uint8_t *der, size_t der_length, const char *label)
{
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = (size_t)sprintf(out, "-----BEGIN %s-----\n", label), line = 0;
    for (size_t i = 0; i < der_length; i += 3) {
        uint32_t v = (uint32_t)der[i] << 16;
        size_t n = der_length - i < 3 ? der_length - i : 3;
        if (n > 1)
            v |= (uint32_t)der[i + 1] << 8;
        if (n > 2)
            v |= der[i + 2];
        out[o++] = alphabet[v >> 18 & 63];
        out[o++] = alphabet[v >> 12 & 63];
        out[o++] = n > 1 ? alphabet[v >> 6 & 63] : '=';
        out[o++] = n > 2 ? alphabet[v & 63] : '=';
        if ((line += 4) == 64) {
            out[o++] = '\n';
            line = 0;
        }
    }
    if (line != 0)
        out[o++] = '\n';
    return o + (size_t)sprintf(out + o, "-----END %s-----\n", label);
}

/* build_trust: the trust stores' files under a fresh /tmp directory, and SSL_CERT_FILE and
 * SSL_CERT_DIR naming them (for load_system). Returns 0, or -1 (printed) when a file cannot be made. */
static int build_trust(void)
{
    char pem[1024], crl_pem[1024];
    size_t length = trust_pem(pem, tls_cert_der, sizeof tls_cert_der, "CERTIFICATE");
    size_t crl_length = trust_pem(crl_pem, rv_crl_der, sizeof rv_crl_der, "X509 CRL");
    strcpy(trust_root, "/tmp/httpasm-faults-XXXXXX");
    trust_owner = getpid();
    if (mkdtemp(trust_root) == NULL) {
        perror("faults: mkdtemp");
        return -1;
    }
    snprintf(trust_file, sizeof trust_file, "%s/bundle.pem", trust_root);
    snprintf(trust_dir, sizeof trust_dir, "%s/certs", trust_root);
    snprintf(trust_entry, sizeof trust_entry, "%s/certs/fuzz.pem", trust_root);
    snprintf(trust_link, sizeof trust_link, "%s/certs/0a1b2c3d.0", trust_root);
    snprintf(crl_file, sizeof crl_file, "%s/root.crl", trust_root);
    snprintf(crl_dir, sizeof crl_dir, "%s/crls", trust_root);
    snprintf(crl_entry, sizeof crl_entry, "%s/crls/root.pem", trust_root);
    FILE *f = NULL;
    if (mkdir(trust_dir, 0700) != 0 || (f = fopen(trust_file, "w")) == NULL || fwrite(pem, 1, length, f) != length
        || fclose(f) != 0 || (f = fopen(trust_entry, "w")) == NULL || fwrite(pem, 1, length, f) != length || fclose(f) != 0) {
        perror("faults: the trust stores' files");
        return -1;
    }
    /* (M5's client, C5) A link to that entry by another name, as a Debian's directory has one for each root by its hash: where it leads is asked
     * (readlinkat), and it is passed over - or read, where that cannot be had: the same certificate again. */
    if (symlink("fuzz.pem", trust_link) != 0) {
        perror("faults: a link in the trust stores' directory");
        return -1;
    }
    if (mkdir(crl_dir, 0700) != 0 || (f = fopen(crl_file, "w")) == NULL || fwrite(rv_crl_der, 1, sizeof rv_crl_der, f) != sizeof rv_crl_der
        || fclose(f) != 0 || (f = fopen(crl_entry, "w")) == NULL) {
        perror("faults: the CRL stores' files");
        return -1;
    }
    /* The directory's PEM holds the block over and over, to about 190 KiB (held once): each read
     * wants 64 KiB of room, so the text ends 256 KiB with 66 KiB free, and the blocks' records
     * want about 142 KiB - the take grows the text, an allocation to fail inside a directory's
     * entry (one block's records always fit in the room the reads leave: that path untaken, the
     * step 7d mutation run's t7 passed this sweep too). */
    for (size_t written = 0; written + crl_length <= (190u << 10); written += crl_length) {
        if (fwrite(crl_pem, 1, crl_length, f) != crl_length) {
            fclose(f);
            perror("faults: the CRL stores' files");
            return -1;
        }
    }
    if (fclose(f) != 0) {
        perror("faults: the CRL stores' files");
        return -1;
    }
    if (setenv("SSL_CERT_FILE", trust_file, 1) != 0 || setenv("SSL_CERT_DIR", trust_dir, 1) != 0) {
        perror("faults: setenv");
        return -1;
    }
    return 0;
}

/* remove_trust: build_trust's files removed (best effort: a leftover only costs /tmp a few octets),
 * by the process that made them alone - a child ending with exit() runs this handler too, and
 * would take the files from every later child. */
static void remove_trust(void)
{
    if (trust_root[0] == 0 || getpid() != trust_owner)
        return;
    (void)unlink(trust_entry);
    (void)unlink(trust_link);
    (void)unlink(trust_file);
    (void)rmdir(trust_dir);
    (void)unlink(crl_entry);
    (void)unlink(crl_file);
    (void)rmdir(crl_dir);
    (void)rmdir(trust_root);
}

/* trust_steps: the trust stores' loads - the file and the directory named, the directory alone,
 * then the system's - and the CRL store's (the DER file and the PEM directory, then the directory
 * alone), each store freed. Every file holds the same one certificate or CRL, so a whole load
 * holds 1; a directory loaded alone is the load in which an entry passed over shows (beside the
 * file, the file's copy would hide it). Returns 0; 9 when httpasm_trust_store_load reported a
 * failure, 10 when httpasm_trust_store_load_system did, 11 when httpasm_crl_store_load did (the
 * reasons an injected failure gives: -3, -5); SCENARIO_PARTIAL when a load succeeded holding
 * other than 1 while no system call fails (syscalls_fail 0: allocations alone, whose failure
 * must fail the load). */
static int trust_steps(void)
{
    step_enter("the trust stores' loads");
    int whole = !syscalls_fail;
    const char *paths[2] = { trust_file, trust_dir };
    int error = 0;
    httpasm_trust_store *store = httpasm_trust_store_load(paths, 2, &error);
    if (store == NULL)
        return 9;
    uint32_t held = store->count;
    httpasm_trust_store_free(store);
    if (whole && held != 1)
        return SCENARIO_PARTIAL;
    store = httpasm_trust_store_load(&paths[1], 1, &error);
    if (store == NULL)
        return 9;
    held = store->count;
    httpasm_trust_store_free(store);
    if (whole && held != 1)
        return SCENARIO_PARTIAL;
    store = httpasm_trust_store_load_system(&error);
    if (store == NULL)
        return 10;
    held = store->count;
    httpasm_trust_store_free(store);
    if (whole && held != 1)
        return SCENARIO_PARTIAL;
    const char *crl_paths[2] = { crl_file, crl_dir };
    httpasm_crl_store *crls = httpasm_crl_store_load(crl_paths, 2, &error);
    if (crls == NULL)
        return 11;
    held = crls->count;
    httpasm_crl_store_free(crls);
    if (whole && held != 1)
        return SCENARIO_PARTIAL;
    crls = httpasm_crl_store_load(&crl_paths[1], 1, &error);
    if (crls == NULL)
        return 11;
    held = crls->count;
    httpasm_crl_store_free(crls);
    if (whole && held != 1)
        return SCENARIO_PARTIAL;
    return 0;
}

/* cookie_steps: (M5's client, C5) a cookie store's life: created, twelve cookies received from as many hosts, destroyed. They make it ask for
 * memory in each way it does: for its first piece (4 KiB), for one when a cookie does not fit what is left (the longer ones), and for one
 * when the cookie did and its domain does not: a small cookie takes 128 octets and its domain 320, the eighth cookie 256, so that the ninth
 * finds 320 octets left and its domain 192. A refusal (-ENOMEM) must leave the store as it was, and the cookie must be taken when it comes again. Returns 0; 18 when
 * a call told of a failure; SCENARIO_PARTIAL when the store was not what it said. */
static int cookie_steps(void)
{
    static uint8_t value[4100];
    step_enter("the cookie store");
    memset(value, 'v', sizeof value);
    memcpy(value, "a=", 2);
    int error = 0, refused = 0, wrong = 0;
    httpasm_cookies *store = httpasm_cookies_create(NULL, &error);
    if (store == NULL)
        return error < 0 ? 18 : SCENARIO_PARTIAL;
    for (int i = 0; i < 12; i++) {
        char host[16];
        size_t length = i == 7 ? 150 : i < 9 ? 10 : 1000 * (size_t)(i - 8);
        httpasm_cookie_request request = { .host = (const uint8_t *)host, .target = (const uint8_t *)"/", .target_length = 1 };
        request.host_length = (uint32_t)snprintf(host, sizeof host, "h%d.example", i);
        int answer = httpasm_cookies_receive(store, &request, value, length);
        if (answer == -ENOMEM) {
            refused = 1;
            wrong |= httpasm_cookies_count(store) != (uint32_t)i || httpasm_cookies_write(store, &request, NULL, 0) != 0;
            answer = httpasm_cookies_receive(store, &request, value, length);
        }
        wrong |= answer != HTTPASM_SET_COOKIE_KEPT || httpasm_cookies_count(store) != (uint32_t)i + 1
              || httpasm_cookies_write(store, &request, NULL, 0) != (int64_t)length;
    }
    httpasm_cookies_destroy(store);
    return wrong ? SCENARIO_PARTIAL : refused ? 18 : 0;
}

/* PIPELINE_BODY: the octets of each answer of pipeline_steps' server: one fits the buffer that an output begins with (16 KiB and 4 KiB more), and the
 * second makes it grow. */
#define PIPELINE_BODY 20000

/* pipeline_ask: a connection to the port, and count GETs on it in one send, none of which waits for an answer. Returns its descriptor, or -1. */
static int pipeline_ask(uint16_t port, int count)
{
    static const char get[] = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    char octets[4 * sizeof get];
    size_t length = 0;
    for (int i = 0; i < count; i++, length += sizeof get - 1)
        memcpy(octets + length, get, sizeof get - 1);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    if (connect(fd, (struct sockaddr *)&to, sizeof to) != 0 || send(fd, octets, length, MSG_NOSIGNAL) != (ssize_t)length) {
        close(fd);
        return -1;
    }
    return fd;
}

/* pipeline_take: the exchanges that one turn of the worker published, into taken (4 of them at the most), waiting for them for 300 ms at the most.
 * Returns how many: fewer than the client sent where the worker had no memory to hand them over together, 0 where a failure kept the client out. */
static int pipeline_take(httpasm_server *server, httpasm_exchange **taken)
{
    httpasm_ring_entry entries[4];
    for (int ms = 0; ms < 300; ms++) {
        int n = httpasm_ring_take(server, 0, entries, 4, 0);
        for (int i = 0; i < n; i++)
            taken[i] = entries[i].exchange;     /* (nobody asks for events here) */
        if (n != 0)
            return n < 0 ? 0 : n;
        usleep(1000);
    }
    return 0;
}

/* pipeline_read: reads from a connection until so many octets came, or its end, or nothing for a second. */
static void pipeline_read(int fd, size_t octets)
{
    char buf[4096];
    while (octets > 0) {
        struct pollfd p = { .fd = fd, .events = POLLIN };
        ssize_t n = poll(&p, 1, 1000) > 0 ? recv(fd, buf, octets < sizeof buf ? octets : sizeof buf, 0) : 0;
        if (n <= 0)
            return;
        octets -= (size_t)n;
    }
}

/* pipeline_answer: answers one request of a pipeline with so many octets of big_body, copied or lent. Of the lent ones the worker copies those that are as short as
 * PIPELINE_BODY into its output, or lends them all the same where that finds no memory to grow. */
static void pipeline_answer(httpasm_exchange *exchange, int lent, size_t length)
{
    if (lent)
        lend_from_here(exchange, length);
    else
        respond_later(exchange, NULL, 0, big_body, length);
}

/* pipeline_answers: takes and answers the next count requests of the client fd (pipeline_answer), and reads what comes: of each turn's the first by itself, so that its answer
 * is in the output, or found no room there, while the others are out (lent: all of big_body, which leaves by itself); then the last ones first, so that they wait for
 * the second. It ends early where none comes any more. */
static void pipeline_answers(httpasm_server *server, int fd, int count, int lent)
{
    httpasm_exchange *taken[4];
    while (count > 0) {
        int n = pipeline_take(server, taken);
        if (n == 0)
            return;
        count -= n;
        size_t first = lent ? sizeof big_body : PIPELINE_BODY;
        pipeline_answer(taken[0], lent, first);
        pipeline_read(fd, first);
        while (n > 1)
            pipeline_answer(taken[--n], lent, PIPELINE_BODY);
    }
}

/* pipeline_steps: (2026-12-28) a server with a ring, whose taker is this thread, and two clients that send all their requests at once
 * (connection.asm's struc ahead): one whose four are answered, the first by itself and the last two before the second, which they follow into an output
 * that grows (pipeline_answers); and one that resets the connection when the last two of its four were answered. lent: (2026-12-30) whether the
 * answers are lent: then the first client's others wait until the first one's content has left, and are in one output then, which may not grow for them, or there is none for the first one's head,
 * which ends the connection while the others are still to come; those of the client
 * that went, long ones, are this program's again. (Each has a server of its own: a worker keeps the buffers that nobody needs for a second, and behind the first pass it would ask for none that could be refused.)
 * Whatever fails, every exchange that came out of the ring is answered, and nothing may be left behind (blocks_left). answered: whether the servers before this one answered; else its
 * steps are entered, and nobody asks: a failure that keeps a server from answering keeps this one too, and each client would wait its whole time in a child
 * that needs 19 of its 20 seconds already (accept4's EMFILE, lasting). Returns 0, or 19 when the server could not be created or started. */
static int pipeline_steps(int answered, int lent)
{
    httpasm_exchange *taken[4];
    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.ring_slots = 16;
    o.workers = 1;                                  /* (one ring, whatever the pass asks of the scenario's other servers) */
    o.flags = scenario_flags;
    o.address4 = htonl(INADDR_LOOPBACK);
    step_enter(lent ? "a server with a ring, whose answers are lent: its create and start" : "a server with a ring: its create and start");
    int error = 0;
    httpasm_server *s = httpasm_server_create(&o, &error);
    if (s == NULL)
        return 19;
    if (httpasm_server_start(s) != 0) {
        httpasm_server_destroy(s);
        return 19;
    }
    uint16_t port = httpasm_server_port(s);

    step_enter(lent ? "four pipelined GETs, answered with lent content out of their order" : "four pipelined GETs, answered out of their order");
    int fd = answered ? pipeline_ask(port, 4) : -1;
    if (fd >= 0) {
        if (!lent)
            shutdown(fd, SHUT_WR);              /* (so that the server ends the connection behind the answers) */
        pipeline_answers(s, fd, 4, lent);
        if (lent)
            shutdown(fd, SHUT_WR);              /* (not before: a connection that found no memory for its first answer waits for this then, open, while the others' come and go nowhere) */
        pipeline_read(fd, SIZE_MAX);
        close(fd);
    }

    step_enter(lent ? "four pipelined GETs, whose client leaves behind two lent answers" : "four pipelined GETs, whose client leaves behind two answers");
    fd = answered ? pipeline_ask(port, 4) : -1;
    if (fd >= 0) {
        int n = pipeline_take(s, taken), kept = n < 2 ? n : 2;
        size_t length = lent ? sizeof big_body : PIPELINE_BODY;
        for (int i = n - 1; i >= kept; i--)
            pipeline_answer(taken[i], lent, length);
        struct linger at_once = { .l_onoff = 1, .l_linger = 0 };
        setsockopt(fd, SOL_SOCKET, SO_LINGER, &at_once, sizeof at_once);
        close(fd);                              /* a reset */
        usleep(2000);                           /* (the worker hears of it first, mostly) */
        for (int i = kept - 1; i >= 0; i--)
            pipeline_answer(taken[i], lent, length);
        while (n < 4 && pipeline_take(s, taken) > 0) {
            pipeline_answer(taken[0], lent, length);    /* one at a time: the next one came before the worker met the reset */
            n++;
        }
    }

    httpasm_server_stop(s);
    httpasm_server_destroy(s);
    return 0;
}

/* one_version_steps: (2026-12-31) a server that speaks HTTP/2 alone in the clear (HTTPASM_SERVER_HTTP2_ONLY), and a client of HTTP/1.1, who is told
 * so in that version. The words go straight into the connection's output (connection.asm's .last_words), its first; where there is no
 * memory for one, the client is closed without them. A server of its own, for what the scenario's other servers speak is both versions. answered: as
 * pipeline_steps has it. Returns 0, or 20 when the server could not be created or started, or the client heard something else than all of the words. */
static int one_version_steps(int answered)
{
    static const char get[] = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    static const char told[] = "HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: 56\r\n\r\n"
                               "An HTTP/1.x request was sent to an HTTP/2 only endpoint.";
    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.handler = handler;
    o.workers = 1;
    o.flags = scenario_flags | HTTPASM_SERVER_HTTP2_ONLY;
    o.address4 = htonl(INADDR_LOOPBACK);
    step_enter("a server of HTTP/2 alone: its create and start");
    int error = 0;
    httpasm_server *s = httpasm_server_create(&o, &error);
    if (s == NULL)
        return 20;
    if (httpasm_server_start(s) != 0) {
        httpasm_server_destroy(s);
        return 20;
    }
    step_enter("a server of HTTP/2 alone: an HTTP/1.1 request, whose client is told so");
    ssize_t heard = answered ? exchange_raw(httpasm_server_port(s), get, sizeof get - 1) : (ssize_t)sizeof told - 1;
    httpasm_server_stop(s);
    httpasm_server_destroy(s);
    return heard == (ssize_t)sizeof told - 1 ? 0 : 20;
}

/* judge_asked: the question that judge_steps' server asked last, until somebody takes it to answer it. */
static _Atomic(httpasm_tls_question *) judge_asked;

/* judge_over: 1 once the scenario's thread takes no more questions: the server is about to stop. */
static _Atomic int judge_over;

/* judge_states: how many states judge_steps gave with its answers, less how many came back. */
static _Atomic long judge_states;

/* judge_answer: lets a client in, with a state for its connection. flags: HTTPASM_TLS_FORGET, HTTPASM_TLS_TICKETS. From any thread; inside the server's question, too. */
static void judge_answer(httpasm_tls_question *question, uint32_t flags)
{
    atomic_fetch_add(&judge_states, 1);
    if (httpasm_tls_answer(question, 0, flags, &judge_states) != 0)
        atomic_fetch_sub(&judge_states, 1);
}

/* judge_later: judge_steps' server's tls_judge, on its worker. The scenario's thread is the one that answers; what it has not taken when the next question comes, or as it takes no more, is
 * answered here: a client whose connect failed may have shown its certificate all the same, and a question that nobody answers keeps its connection, which would pass for a leak. The
 * parameters are httpasm_tls_judge_fn's; the question alone is of use here. Returns HTTPASM_TLS_LATER. */
static int judge_later(void *context, httpasm_tls_question *question, const httpasm_tls13_connection *tls, const httpasm_tls13_server_config *config)
{
    (void)context;
    (void)tls;
    (void)config;
    httpasm_tls_question *left = atomic_exchange(&judge_asked, question);
    if (left != NULL)
        judge_answer(left, 0);
    /* (in this order: either this sees that nobody takes any more, or whoever said so finds the question) */
    if (atomic_load(&judge_over) && (left = atomic_exchange(&judge_asked, NULL)) != NULL)
        judge_answer(left, 0);
    return HTTPASM_TLS_LATER;
}

/* judge_back: its connection_end: a state that was kept with a connection is the program's again. context: nothing; state: what judge_answer gave. */
static void judge_back(void *context, void *state)
{
    (void)context;
    if (state == (void *)&judge_states)
        atomic_fetch_sub(&judge_states, 1);
}

/* judge_take: the next question, waited for for 300 ms at the most. Returns it, or NULL: a failure kept the client out, or the question from being made. */
static httpasm_tls_question *judge_take(void)
{
    for (int ms = 0; ms < 300; ms++) {
        httpasm_tls_question *question = atomic_exchange(&judge_asked, NULL);
        if (question != NULL)
            return question;
        usleep(1000);
    }
    return NULL;
}

/* judge_end: the end of a server whose program judged its clients: what nobody took is answered - a client whose connect failed left it (judge_later) -, and the server stops and goes.
 *   s  the server; unasked  1 when a client was served whose certificate nobody was asked about; result  the steps' own.
 * Returns result, or SCENARIO_JUDGED (its words). */
static int judge_end(httpasm_server *s, int unasked, int result)
{
    atomic_store(&judge_over, 1);
    httpasm_tls_question *left = atomic_exchange(&judge_asked, NULL);
    if (left != NULL)
        judge_answer(left, 0);
    httpasm_server_stop(s);
    httpasm_server_destroy(s);
    long states = atomic_load(&judge_states);
    if (unasked || states != 0) {
        fprintf(stderr, "faults: %s; %ld states of the program's kept with connections, less those that came back\n",
                unasked ? "a client was served whose certificate nobody was asked about" : "each client that was served had been judged", states);
        return SCENARIO_JUDGED;
    }
    return result;
}

/* judge_steps: (2026-12-31) a server whose program judges the certificates of its clients (options.tls_judge), from the scenario's thread, and two clients that show one: the first is let
 * in and asks for something, the second has left when its answer comes. Both speak TLS 1.3, where a client's handshake is over before the server's program is asked. answered: as
 * pipeline_steps has it. Returns 0; 21 when the server could not be created or started, or a client did not get what it came for; or SCENARIO_JUDGED (its words). */
static int judge_steps(int answered)
{
    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.handler = handler;
    o.workers = 1;
    o.flags = scenario_flags;
    o.address4 = htonl(INADDR_LOOPBACK);
    o.tls = &tls_asking_config;
    o.tls_judge = judge_later;
    o.connection_end = judge_back;
    atomic_store(&judge_asked, NULL);
    atomic_store(&judge_over, 0);
    atomic_store(&judge_states, 0);
    step_enter("a server whose program judges its clients' certificates: its create and start");
    int error = 0, result = 0, unasked = 0;
    httpasm_server *s = httpasm_server_create(&o, &error);
    if (s == NULL)
        return 21;
    if (httpasm_server_start(s) != 0) {
        httpasm_server_destroy(s);
        return 21;
    }
    httpasm_address at = loopback_address(httpasm_server_port(s));
    httpasm_tls13_client_options options;
    memset(&options, 0, sizeof options);

    step_enter("a client whose certificate the program judges, let in");
    httpasm_client *c = answered ? httpasm_client_connect_tls(&at, 3000, &tls_showing_config, &options, &error) : NULL;
    if (c != NULL) {
        httpasm_tls_question *question = judge_take();
        if (question != NULL)
            judge_answer(question, HTTPASM_TLS_FORGET | HTTPASM_TLS_TICKETS);
        int served = client_get(c, "/local") == 0;
        unasked = served && question == NULL;
        if (!served)
            result = 21;
        httpasm_client_close(c);
    } else if (answered) {
        result = 21;
    }

    step_enter("a client whose certificate the program judges, gone by the answer");
    c = answered ? httpasm_client_connect_tls(&at, 3000, &tls_showing_config, &options, &error) : NULL;
    if (c != NULL) {
        httpasm_tls_question *question = judge_take();
        httpasm_client_close(c);
        usleep(2000);                           /* (the worker does not hear of it: it reads nothing of a client that is judged) */
        if (question != NULL)
            judge_answer(question, 0);
    } else if (answered) {
        result = 21;
    }

    return judge_end(s, unasked, result);
}

/* judge_inside: 1 while judge_quic answers what it is asked by itself, within the question; 0: it keeps the question, as judge_later does. judge_heard: how many it was asked.
 * judge_kept: 1 once it has kept one, which is when the client that it is about goes (qp_h3_leave). */
static _Atomic int judge_inside, judge_heard, judge_kept;

/* judge_quic: alone_steps' server's tls_judge, on its worker. The scenario's thread is the client's, which waits for its answer: so the program says yes within the question here, or keeps
 * it until that client is gone. The parameters are httpasm_tls_judge_fn's. Returns HTTPASM_TLS_LATER. */
static int judge_quic(void *context, httpasm_tls_question *question, const httpasm_tls13_connection *tls, const httpasm_tls13_server_config *config)
{
    atomic_fetch_add(&judge_heard, 1);
    if (atomic_load(&judge_inside)) {
        judge_answer(question, HTTPASM_TLS_FORGET | HTTPASM_TLS_TICKETS);
        return HTTPASM_TLS_LATER;
    }
    int later = judge_later(context, question, tls, config);
    atomic_store(&judge_kept, 1);
    return later;
}

/* alone_steps: (2026-12-31) a server of HTTP/3 alone (HTTPASM_SERVER_HTTP3_ONLY) on both families, with a port of the kernel's choice, whose program judges the certificates of its
 * clients; and two clients that show one: the first is let in and asks for something, the second has left when its answer comes. answered: as pipeline_steps has it. Returns 0; 22
 * when the server could not be created or started, or a client did not get what it came for; or SCENARIO_JUDGED (its words). */
static int alone_steps(int answered)
{
    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.handler = handler;
    o.workers = 1;
    o.flags = scenario_flags | HTTPASM_SERVER_HTTP3_ONLY;
    o.address4 = htonl(INADDR_LOOPBACK);
    o.address6[15] = 1;
    o.quic = &quic_asking;
    o.tls_judge = judge_quic;
    o.connection_end = judge_back;
    atomic_store(&judge_asked, NULL);
    atomic_store(&judge_over, 0);
    atomic_store(&judge_states, 0);
    atomic_store(&judge_heard, 0);
    atomic_store(&judge_kept, 0);
    atomic_store(&judge_inside, 1);
    step_enter("a server of HTTP/3 alone whose program judges its clients' certificates: its create and start");
    int error = 0, result = 0, unasked = 0;
    httpasm_server *s = httpasm_server_create(&o, &error);
    if (s == NULL)
        return 22;
    if (httpasm_server_start(s) != 0) {
        httpasm_server_destroy(s);
        return 22;
    }
    uint16_t at = httpasm_server_port(s);
    uint8_t got[64];
    qp_h3_as = &quic_showing;

    step_enter("HTTP/3 alone, over IPv4: a client whose certificate the program judges, let in");
    if (answered) {
        int served = qp_h3(0, at, "/", NULL, 0, got, sizeof got, QUIC_STEP_MS, NULL, 0) == 2;       /* "ok" */
        unasked = served && atomic_load(&judge_heard) == 0;
        if (!served)
            result = 22;
    }

    step_enter("HTTP/3 alone, over IPv6: a client whose certificate the program judges, gone by the answer");
    atomic_store(&judge_inside, 0);
    qp_h3_leave = &judge_kept;
    if (answered) {
        if (qp_h3(1, at, "/", NULL, 0, got, sizeof got, QUIC_STEP_MS, NULL, 0) >= 0)
            unasked = 1;                        /* (nobody has let it in) */
        httpasm_tls_question *question = atomic_load(&judge_kept) ? judge_take() : NULL;
        if (question != NULL)
            judge_answer(question, 0);
        else
            result = 22;
    }
    qp_h3_leave = NULL;
    qp_h3_as = NULL;
    return judge_end(s, unasked, result);
}

/* parts_steps: (2027-01-02) a server with an event function, over TCP and QUIC, and the clients of its answers in parts: one that comes whole over each version, and two that break off. answered: as
 * pipeline_steps has it. Returns 0; or 23 when the server could not be created or started, or an answer did not come as it should. */
static int parts_steps(int answered)
{
    static const char whole[] = "GET /parts HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
    static const char broken[] = "GET /parts-broken HTTP/1.1\r\nHost: a\r\n\r\n", never[] = "GET /parts-never HTTP/1.1\r\nHost: a\r\n\r\n";
    static uint8_t got[PARTS_LENGTH + 16];
    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.handler = handler;
    o.event = parts_heard;
    o.workers = 1;
    o.flags = scenario_flags;
    o.address4 = htonl(INADDR_LOOPBACK);
    o.quic = qp_server_config();
    step_enter("a server with an event function: its create and start");
    int error = 0, result = 0;
    httpasm_server *s = httpasm_server_create(&o, &error);
    if (s == NULL)
        return 23;
    if (httpasm_server_start(s) != 0) {
        httpasm_server_destroy(s);
        return 23;
    }
    uint16_t port = httpasm_server_port(s);

    step_enter("HTTP/1.1 GET /parts: an answer in parts, copied and lent");
    if (answered && exchange_raw(port, whole, sizeof whole - 1) <= PARTS_LENGTH)
        result = 23;
    step_enter("HTTP/1.1 GET /parts-broken and /parts-never: answers that break off");
    if (answered) {
        (void)exchange_raw(port, broken, sizeof broken - 1);
        (void)exchange_raw(port, never, sizeof never - 1);
    }
    step_enter("HTTP/2 GET /parts past its window: an answer in parts, copied and lent, and fields behind it");
    if (answered && exchange_raw(port, (const char *)h2_parts, h2_parts_length) <= PARTS_LENGTH)
        result = 23;
    step_enter("HTTP/2 GET /parts-broken and /parts-never: answers that break off");
    if (answered)
        (void)exchange_raw(port, (const char *)h2_broken, h2_broken_length);
    step_enter("HTTP/3 GET /parts: an answer in parts, copied and lent, and fields behind it");
    if (answered && qp_h3(0, port, "/parts", NULL, 0, got, sizeof got, QUIC_STEP_MS, NULL, 0) != PARTS_LENGTH)
        result = 23;
    step_enter("HTTP/3 GET /parts-broken and /parts-never: answers that break off");
    for (int i = 0; answered && result == 0 && i < 2; i++) {
        uint64_t reset = 0;
        if (qp_h3(0, port, i == 0 ? "/parts-broken" : "/parts-never", NULL, 0, got, sizeof got, QUIC_STEP_MS, &reset, 0) != QP_RESET || reset != 2)
            result = 23;
    }
    httpasm_server_stop(s);
    httpasm_server_destroy(s);
    return result;
}

/* scenario: both halves, cleartext then HTTPS (HTTPS first when scenario_https_first is set),
 * then the trust stores' step (first when scenario_trust_first is set), (C5) the cookie store's, (2026-12-28) the ring's and (2026-12-31) the one
 * version's, the judge's and that of HTTP/3 alone, and (2027-01-02) that of answers in parts, from step 0. Returns 0
 * when all went whole, else the first failure code (1-4, 12 and 13 the cleartext steps' - 12 the
 * fetches', 13 the online verification's -, 5-8 and 17 the HTTPS steps', 9-11 the trust and CRL
 * stores', 18 the cookie store's, 19 a server's with a ring, 20 one's of one version, 21 one's whose program judges, 22 one's that does so over HTTP/3 alone, 23 one's whose answers come in parts), as cleartext_steps,
 * https_steps, trust_steps, cookie_steps, pipeline_steps, one_version_steps, judge_steps, alone_steps and parts_steps report them - but
 * SCENARIO_PARTIAL from the last goes before what came before it, and (M5's client, C4e) SCENARIO_LEAK before all of them
 * when a block the library asked for is left (blocks_left prints which), and (C5) SCENARIO_KEPT, (2026-12-30) SCENARIO_LENT and (2026-12-31) SCENARIO_JUDGED behind that one. */
static int scenario(void)
{
    step_reset();
    blocks_reset();
    atomic_store(&seal_kept, 0);
    atomic_store(&lent_taken, 0);
    atomic_store(&lent_over, 0);
    int trusted = scenario_trust_first ? trust_steps() : 0;
    int first = scenario_https_first ? https_steps() : cleartext_steps();
    int second = scenario_https_first ? cleartext_steps() : https_steps();
    if (!scenario_trust_first)
        trusted = trust_steps();
    int cookies = cookie_steps();
    int answered = first == 0 && second == 0;
    int pipelines = pipeline_steps(answered, 0), lent_too = pipeline_steps(answered && pipelines == 0, 1);
    int versions = one_version_steps(answered && pipelines == 0 && lent_too == 0);
    int judged = judge_steps(answered && pipelines == 0 && lent_too == 0 && versions == 0);
    int alone = alone_steps(answered && pipelines == 0 && lent_too == 0 && versions == 0 && judged == 0);
    int parts = parts_steps(answered && pipelines == 0 && lent_too == 0 && versions == 0 && judged == 0 && alone == 0);
    if (blocks_left() != 0)
        return SCENARIO_LEAK;
    if (atomic_load(&seal_kept) != 0)
        return SCENARIO_KEPT;
    if (atomic_load(&lent_taken) != atomic_load(&lent_over)) {
        fprintf(stderr, "faults: %ld bodies lent, given back %ld times\n", atomic_load(&lent_taken), atomic_load(&lent_over));
        return SCENARIO_LENT;
    }
    if (judged == SCENARIO_JUDGED || alone == SCENARIO_JUDGED)
        return SCENARIO_JUDGED;
    if (cookies == SCENARIO_PARTIAL)
        return SCENARIO_PARTIAL;
    return first != 0 ? first : second != 0 ? second : trusted != 0 ? trusted : cookies != 0 ? cookies : pipelines != 0 ? pipelines : lent_too != 0 ? lent_too
        : versions != 0 ? versions : judged != 0 ? judged : alone != 0 ? alone : parts;
}

/* ---- 2. System calls: a seccomp filter failing one, with an errno. */

/* fail_syscall: installs a filter on this process that fails syscall nr with err. Returns 0, or
 * -1 when the kernel refuses the filter. */
static int fail_syscall(int nr, int err)
{
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (unsigned)nr, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ((unsigned)err & SECCOMP_RET_DATA)),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = { .len = sizeof filter / sizeof filter[0], .filter = filter };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        return -1;
    return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_TSYNC, &program);
}

/* outcomes[k]: how many children ended with scenario() returning k (0: the whole scenario,
 * 1-4: the cleartext step whose API reported the failure, 5-8: the HTTPS step's, 9-10: the trust
 * stores' load and load_system, 11: the CRL store's load, 12: a fetch, 13: an online
 * verification, 14: (M4 step 6b) a QUIC request, 15: (M4 step 9d) the HTTP/3 client's step, 16: (M5's merge of phase G)
 * the upstream client's step, 17: (M5's C1) the upstream client's TLS member's step, 18: (C5) the cookie store, 19: the server with a ring, 20: the one of one version, 21: the one whose program judges, 22: the one of HTTP/3 alone, 23: the one whose answers come in parts, 100: the filter could not be
 * installed) - the evidence that the injected failures reach
 * the library
 * rather than passing unnoticed. SCENARIO_PARTIAL (99) is never counted: judge fails it. */
static long outcomes[101];

/* CHILD_CPU_LIMIT: the most CPU seconds a child may use. A whole scenario takes about a quarter of a
 * second (a Xeon of 2013); one whose waits time out (a server that never accepts, say) lives about ten
 * seconds, nearly all of them asleep. A worker that spins instead - woken again and again by
 * a listener or a connection it cannot act on - uses a core for all of them. */
#define CHILD_CPU_LIMIT 1.5

/* child_cpu_most: the most CPU seconds any child used, reported as the margin under the limit. */
static double child_cpu_most;

/* quic_must_serve: (M4 step 6b) non-zero while the children being judged fail a call QUIC must
 * recover from - a sweep entry's or a lasting call's quic (a send the kernel refused once, a
 * receive interrupted, the microsecond wait missing): a child whose QUIC steps then went unserved
 * (outcome 14) fails, as a hang does, where any other run counts outcome 14 as the evidence
 * that its failure reached the datapath. Set by sweep(), the lasting loop and "faults call"; the
 * one reader is judge(). */
static int quic_must_serve;

/* judge: a child's end, from wait4. Returns 0 when it ended by itself (any exit status but
 * SCENARIO_PARTIAL and the other failures of its kind, counted in outcomes; outcome 14 only while quic_must_serve is clear) within
 * the CPU limit, else -1 with *how describing it. */
static int judge(int status, const struct rusage *usage, char *how, size_t how_size)
{
    if (WIFSIGNALED(status)) {
        snprintf(how, how_size, WTERMSIG(status) == SIGALRM ? "hung (20 s)" : "killed by signal %d", WTERMSIG(status));
        return -1;
    }
    if (WEXITSTATUS(status) == SCENARIO_PARTIAL) {
        snprintf(how, how_size, "a store lacks what its call said it holds: a trust or CRL load's, or the cookies' (memory's failure passed over)");
        return -1;
    }
    if (WEXITSTATUS(status) == SCENARIO_LEAK) {
        snprintf(how, how_size, "it left memory of the library's behind (its own lines say from where)");
        return -1;
    }
    if (WEXITSTATUS(status) == SCENARIO_KEPT) {
        snprintf(how, how_size, "a client that waited kept its buffer for whole records (its own lines say which)");
        return -1;
    }
    if (WEXITSTATUS(status) == SCENARIO_LENT) {
        snprintf(how, how_size, "a lent body was not given back, or more than once (its own line says how many)");
        return -1;
    }
    if (WEXITSTATUS(status) == SCENARIO_JUDGED) {
        snprintf(how, how_size, "a client was served unjudged, or what was kept with a connection did not come back once (its own line says which)");
        return -1;
    }
    double cpu = (double)(usage->ru_utime.tv_sec + usage->ru_stime.tv_sec) + (usage->ru_utime.tv_usec + usage->ru_stime.tv_usec) / 1e6;
    if (cpu > child_cpu_most)
        child_cpu_most = cpu;
    if (cpu > CHILD_CPU_LIMIT) {
        snprintf(how, how_size, "spun: %.2f s of CPU (the limit is %.1f s)", cpu, CHILD_CPU_LIMIT);
        return -1;
    }
    /* (M4 step 6b) a failure QUIC recovers from must leave its steps served (quic_must_serve) - (M4 step 9d) the HTTP/3
     * client's too: the same failures meet its own socket and connection */
    if (quic_must_serve && WEXITSTATUS(status) == 14) {
        snprintf(how, how_size, "QUIC did not recover from the failure: its steps went unserved (outcome 14)");
        return -1;
    }
    if (quic_must_serve && WEXITSTATUS(status) == 15) {
        snprintf(how, how_size, "the HTTP/3 client did not recover from the failure: its step went unanswered (outcome 15)");
        return -1;
    }
    if (WEXITSTATUS(status) <= 100)
        outcomes[WEXITSTATUS(status)]++;
    return 0;
}

/* ---- A hung child's report. */

/* dump_put: appends a NUL-terminated string to a line being built, within its room.
 *   line, used, room  the line, its octets so far (advanced), its size; text  what to append. */
static void dump_put(char *line, size_t *used, size_t room, const char *text)
{
    while (*text != '\0' && *used + 1 < room)
        line[(*used)++] = *text++;
}

/* dump_file: appends a /proc file's first line (its newline dropped) to a line being built.
 *   line, used, room  as dump_put's; path  the file. Async-signal-safe: open, read, close. */
static void dump_file(char *line, size_t *used, size_t room, const char *path)
{
    char buffer[256];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        dump_put(line, used, room, "?");
        return;
    }
    ssize_t got = read(fd, buffer, sizeof buffer - 1);
    close(fd);
    if (got <= 0) {
        dump_put(line, used, room, "?");
        return;
    }
    buffer[got] = '\0';
    for (ssize_t i = 0; i < got; i++)
        if (buffer[i] == '\n')
            buffer[i] = '\0';
    dump_put(line, used, room, buffer);
}

/* hung_dump: a child's SIGALRM handler (spawn): its 20 s are up, and before the alarm's default
 * action ends it - judge's "hung (20 s)" - it writes where it was to stderr: the scenario's step,
 * the errno a sweep's supervisor ended on when it did (notify_gone), then for each of its
 * threads (/proc/self/task) the thread's name (comm), the system call it waits in (syscall: the
 * number and the arguments, "running" when none) and the kernel function it sleeps in (wchan).
 * So a hang a CI runner meets and a desktop does not still names its place (M2 step 6: two
 * sweep runs hung on the CI alone - their dumps showed the supervisor missing). Footgun: the
 * thread the handler runs on (the alarm's, usually the scenario's) shows the handler's own
 * read of a /proc file (syscall 0, 255 octets, wchan 0), not the call it was interrupted in.
 * Async-signal-safe: open, read, write, close, getdents64, signal and raise alone - no stdio,
 * no allocation.
 *   sig  SIGALRM. */
static void hung_dump(int sig)
{
    char line[1024];
    size_t used = 0;
    int at = atomic_load(&step);
    dump_put(line, &used, sizeof line, "faults: hung in step: ");
    dump_put(line, &used, sizeof line, at >= 0 && at < STEPS && step_names[at] != NULL ? step_names[at] : "?");
    dump_put(line, &used, sizeof line, "\n");
    (void)!write(STDERR_FILENO, line, used);
    int gone = atomic_load(&notify_gone);
    if (gone != 0) {
        /* the sweep's supervisor ended: its system call's callers wait for it forever */
        char digits[16];
        size_t n = 0;
        for (unsigned v = (unsigned)gone; n == 0 || v != 0; v /= 10)
            digits[n++] = (char)('0' + v % 10);
        used = 0;
        dump_put(line, &used, sizeof line, "faults:   the supervisor ended on errno ");
        while (n > 0 && used + 1 < sizeof line)
            line[used++] = digits[--n];
        dump_put(line, &used, sizeof line, "\n");
        (void)!write(STDERR_FILENO, line, used);
    }
    int dir = open("/proc/self/task", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir >= 0) {
        _Alignas(8) char entries[4096];
        long got;
        while ((got = syscall(SYS_getdents64, dir, entries, sizeof entries)) > 0) {
            for (long off = 0; off < got;) {
                /* struct linux_dirent64: d_ino (8), d_off (8), d_reclen (2), d_type (1), d_name */
                unsigned short reclen;
                memcpy(&reclen, entries + off + 16, sizeof reclen);
                const char *tid = entries + off + 19;
                off += reclen;
                if (tid[0] == '.')
                    continue;
                char path[64];
                size_t p = 0;
                used = 0;
                dump_put(line, &used, sizeof line, "faults:   thread ");
                dump_put(line, &used, sizeof line, tid);
                dump_put(line, &used, sizeof line, " (");
                dump_put(path, &p, sizeof path, "/proc/self/task/");
                dump_put(path, &p, sizeof path, tid);
                size_t base = p;
                dump_put(path, &p, sizeof path, "/comm");
                path[p] = '\0';
                dump_file(line, &used, sizeof line, path);
                dump_put(line, &used, sizeof line, "): syscall ");
                p = base;
                dump_put(path, &p, sizeof path, "/syscall");
                path[p] = '\0';
                dump_file(line, &used, sizeof line, path);
                dump_put(line, &used, sizeof line, "; wchan ");
                p = base;
                dump_put(path, &p, sizeof path, "/wchan");
                path[p] = '\0';
                dump_file(line, &used, sizeof line, path);
                dump_put(line, &used, sizeof line, "\n");
                (void)!write(STDERR_FILENO, line, used);
            }
        }
        close(dir);
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

/* spawn: forks a child that runs the scenario after setup(arg), with a 20 s alarm. Returns its
 * pid, or -1. The parent's stdio is flushed first, so a child's exit() cannot print it again.
 * The child ends with exit(), not _exit(): the coverage build's library writes the markers it
 * ran from its .fini_array (tests/coverage/coverage_rt.asm), which _exit skips, and with _exit
 * every error path this program exists to reach was missing from the coverage report. (2026-12-25) That
 * is a step by its own name: on a machine whose disk others kept busy the writing took more than the alarm's
 * 20 s, and the children counted as hung in the scenario's last step. */
static pid_t spawn(void (*setup)(long), long arg)
{
    fflush(NULL);
    pid_t pid = fork();
    if (pid == 0) {
        signal(SIGALRM, hung_dump);             /* (where it hung, before the alarm ends it) */
        alarm(20);
        setup(arg);
        int result = scenario();
        step_enter("none any more: the child ends (a coverage build writes its marks then, to a disk that may be busy)");
        exit(result);
    }
    return pid;
}

/* in_child: runs the scenario in one child process (spawn) and waits for it. Returns 0 when it
 * ended by itself within the CPU limit, else -1 with *how describing it (judge). */
static int in_child(void (*setup)(long), long arg, char *how, size_t how_size)
{
    pid_t pid = spawn(setup, arg);
    int status = 0;
    struct rusage usage;
    if (pid < 0 || wait4(pid, &status, 0, &usage) != pid) {
        snprintf(how, how_size, "fork/wait failed");
        return -1;
    }
    return judge(status, &usage, how, how_size);
}

/* PARALLEL: the children run_parallel keeps running at once. Their scenarios are independent
 * (each server on a port of its own), mostly asleep (waiting on loopback), and the judgment
 * is per child (its own CPU time from wait4), so running them side by side changes no verdict
 * and divides the time: run one by one, the sweeps took most of an hour. */
#define PARALLEL 8

/* run_parallel: runs `total` children, PARALLEL at a time. Child i is configured in this
 * process by configure(i) just before its fork (it inherits that state), then runs setup(i) and
 * the scenario. Each child that did not end by itself is reported with report(i, how).
 * Returns how many those were. */
static int run_parallel(long total, void (*configure)(long), void (*setup)(long), void (*report)(long, const char *))
{
    struct { pid_t pid; long index; } running[PARALLEL];
    int active = 0;
    int failed = 0;
    long next = 0;
    while (next < total || active > 0) {
        while (active < PARALLEL && next < total) {
            configure(next);
            pid_t pid = spawn(setup, next);
            if (pid < 0) {
                report(next, "fork failed");
                failed++;
            } else {
                running[active].pid = pid;
                running[active].index = next;
                active++;
            }
            next++;
        }
        if (active == 0)
            continue;
        int status = 0;
        struct rusage usage;
        pid_t done = wait4(-1, &status, 0, &usage);
        if (done < 0) {
            perror("faults: wait4");
            return failed + active;
        }
        for (int i = 0; i < active; i++) {
            if (running[i].pid != done)
                continue;
            char how[128];
            if (judge(status, &usage, how, sizeof how) != 0) {
                report(running[i].index, how);
                failed++;
            }
            running[i] = running[--active];
            break;
        }
    }
    return failed;
}

/* ---- 3. Descriptor exhaustion. */

/* EXHAUST_ROOM: the descriptors the server's process may still open once the limit is set,
 * and EXHAUST_CONNECTIONS: the connections the other process makes, three times as many. */
#define EXHAUST_ROOM 4
#define EXHAUST_CONNECTIONS 12

/* exhaustion_server: the server's process. It starts a server on the backend `flags` asks
 * for (idle_ms: its idle timeout, 0 the default; dual: (M4 step 6a) on ::1 too, both families),
 * lowers RLIMIT_NOFILE so only EXHAUST_ROOM more descriptors can be opened, writes the
 * port to `out`, then answers commands read from `in`: 'c' writes the process's CPU time so far
 * (microseconds, a uint64_t); anything else, or the parent's end, stops and destroys the server
 * and exits 0. Exits 2 when the server cannot start, 3 when the limit cannot be set. */
static void exhaustion_server(int in, int out, uint16_t flags, uint32_t idle_ms, int dual)
{
    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.handler = handler;
    o.workers = 1;
    o.address4 = htonl(INADDR_LOOPBACK);
    if (dual)
        o.address6[15] = 1;                     /* ::1 beside 127.0.0.1: both addresses, both families */
    o.flags = flags;
    o.idle_timeout_ms = idle_ms;
    int error = 0;
    httpasm_server *s = httpasm_server_create(&o, &error);
    if (s == NULL || httpasm_server_start(s) != 0)
        exit(2);
    uint16_t port = httpasm_server_port(s);
    /* The highest open descriptor, the server's own included. The holes below it (the pipe
     * ends this process closed) would add to the room, so they are filled first: the kernel
     * always hands out the lowest free descriptor, and once one lands above the top, every
     * descriptor up to the top is open. A limit of top + 1 + EXHAUST_ROOM then leaves exactly
     * EXHAUST_ROOM for the connections the worker accepts. */
    int top = -1;
    for (int fd = 0; fd < 4096; fd++) {
        if (fcntl(fd, F_GETFD) != -1)
            top = fd;
    }
    for (;;) {
        int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
        if (fd < 0)
            exit(3);
        if (fd > top) {
            close(fd);
            break;
        }
    }
    struct rlimit limit;
    if (getrlimit(RLIMIT_NOFILE, &limit) != 0)
        exit(3);
    limit.rlim_cur = (rlim_t)top + 1 + EXHAUST_ROOM;
    if (setrlimit(RLIMIT_NOFILE, &limit) != 0)
        exit(3);
    if (write(out, &port, sizeof port) != sizeof port)
        exit(3);
    char command;
    while (read(in, &command, 1) == 1 && command == 'c') {
        struct rusage u;
        getrusage(RUSAGE_SELF, &u);
        uint64_t us = (uint64_t)(u.ru_utime.tv_sec + u.ru_stime.tv_sec) * 1000000u + (uint64_t)(u.ru_utime.tv_usec + u.ru_stime.tv_usec);
        if (write(out, &us, sizeof us) != sizeof us)
            break;
    }
    httpasm_server_stop(s);
    httpasm_server_destroy(s);
    exit(0);
}

/* server_cpu: the server process's CPU time so far, in microseconds (or UINT64_MAX when it
 * does not answer). */
static uint64_t server_cpu(int to, int from)
{
    uint64_t us;
    if (write(to, "c", 1) != 1 || read(from, &us, sizeof us) != sizeof us)
        return UINT64_MAX;
    return us;
}

/* exhaustion: the descriptor-exhaustion check on one backend (see this file's header).
 * idle_ms 0 keeps the default idle timeout, so the accepted connections hold their descriptors
 * through the check and the waiting request must not be answered early. A short one (50 ms)
 * closes them while the listener rests: the earliest deadline then comes before the pause's
 * end (100 ms), which the worker's wait must take first; the waiting request may then be
 * answered at any time, so only the rest (no spin) and the answer are checked. dual (M4 step
 * 6a): the server listens on both families, the connections alternate between 127.0.0.1 and
 * ::1, and the last one - the request that waits - is IPv6's.
 * Returns 0 when it held, else 1 with the failure printed. */
static int exhaustion(uint16_t flags, const char *backend, uint32_t idle_ms, int dual)
{
    int down[2], up[2];
    if (pipe(down) != 0 || pipe(up) != 0)
        return fprintf(stderr, "faults: exhaustion (%s): no pipe\n", backend), 1;
    fflush(NULL);                               /* the child ends with exit(): see in_child */
    pid_t pid = fork();
    if (pid == 0) {
        alarm(30);
        close(down[1]);
        close(up[0]);
        exhaustion_server(down[0], up[1], flags, idle_ms, dual);
    }
    close(down[0]);
    close(up[1]);
    int failed = 0;
    int fds[EXHAUST_CONNECTIONS];
    int made = 0;
    uint16_t port = 0;
    if (pid < 0 || read(up[0], &port, sizeof port) != sizeof port) {
        fprintf(stderr, "faults: exhaustion (%s): the server did not start\n", backend);
        failed = 1;
        goto done;
    }
    /* Every connect completes (the kernel finishes the handshake into the backlog); the server
     * takes EXHAUST_ROOM of them, and its next accept4 fails with EMFILE. With both families
     * (dual), an odd connection goes to ::1: EXHAUST_CONNECTIONS is even, so the last is IPv6's. */
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    struct sockaddr_in6 to6 = { .sin6_family = AF_INET6, .sin6_port = htons(port), .sin6_addr = IN6ADDR_LOOPBACK_INIT };
    for (; made < EXHAUST_CONNECTIONS; made++) {
        int six = dual && (made & 1);
        fds[made] = socket(six ? AF_INET6 : AF_INET, SOCK_STREAM, 0);
        if (fds[made] < 0 || connect(fds[made], six ? (struct sockaddr *)&to6 : (struct sockaddr *)&to,
                                     six ? (socklen_t)sizeof to6 : (socklen_t)sizeof to) != 0) {
            fprintf(stderr, "faults: exhaustion (%s): connection %d failed: %s\n", backend, made, strerror(errno));
            if (fds[made] >= 0)
                close(fds[made]);
            failed = 1;
            goto done;
        }
    }
    static const char request[] = "GET / HTTP/1.1\r\nHost: a\r\n\r\n";
    int last = fds[EXHAUST_CONNECTIONS - 1];
    if (send(last, request, sizeof request - 1, MSG_NOSIGNAL) != (ssize_t)(sizeof request - 1)) {
        fprintf(stderr, "faults: exhaustion (%s): the request was not sent\n", backend);
        failed = 1;
        goto done;
    }
    usleep(200000);                         /* the worker has met EMFILE by now */
    uint64_t before = server_cpu(down[1], up[0]);
    usleep(1000000);
    uint64_t after = server_cpu(down[1], up[0]);
    struct pollfd p = { .fd = last, .events = POLLIN };
    int answered_early = poll(&p, 1, 0);
    printf("faults: exhaustion (%s): %d connections against %d descriptors; the server used %.1f ms of CPU in the second after\n",
           backend, EXHAUST_CONNECTIONS, EXHAUST_ROOM, (double)(after - before) / 1000.0);
    if (before == UINT64_MAX || after == UINT64_MAX || after - before > 150000) {
        fprintf(stderr, "faults: exhaustion (%s): the server spun while out of descriptors (%.1f ms of CPU in 1 s)\n", backend,
                (double)(after - before) / 1000.0);
        failed = 1;
    }
    if (answered_early != 0 && idle_ms == 0) {
        fprintf(stderr, "faults: exhaustion (%s): the last connection was answered while the descriptors were short\n", backend);
        failed = 1;
    }
    /* Recovery: the first 8 connections close; the server reads their end and frees its
     * descriptors, takes the waiting connections once its pause is over, and answers. */
    for (int i = 0; i < 8; i++)
        close(fds[i]);
    char reply[64] = { 0 };
    if (poll(&p, 1, 3000) != 1 || recv(last, reply, sizeof reply - 1, 0) < 12 || memcmp(reply, "HTTP/1.1 200", 12) != 0) {
        fprintf(stderr, "faults: exhaustion (%s): the request that waited was not answered after descriptors freed\n", backend);
        failed = 1;
    }
    for (int i = 8; i < made; i++)
        close(fds[i]);
    made = 0;
done:
    for (int i = 0; i < made; i++)
        close(fds[i]);
    close(down[1]);                         /* the server's process stops and exits */
    int status = 0;
    if (pid > 0 && (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0)) {
        fprintf(stderr, "faults: exhaustion (%s): the server's process ended badly (status 0x%x)\n", backend, status);
        failed = 1;
    }
    close(up[0]);
    return failed;
}

/* stop_while_resting: a stop that begins while the listener rests (see this file's header).
 * The server's process takes EXHAUST_ROOM of the connections, the first with a request head
 * in progress (so the stop waits for it: it is not idle), and rests; the stop then begins
 * ("s": exhaustion_server stops on any command but 'c'), closing the listener; the rest's end
 * (HA_ACCEPT_PAUSE_MS, 100 ms) comes during the stop and must leave the closed listener alone;
 * the head is finished 300 ms in, and its request is answered; then the stop returns and the
 * process exits 0. Returns 0 when it held, else 1 with the failure printed. */
static int stop_while_resting(uint16_t flags, const char *backend)
{
    int down[2], up[2];
    if (pipe(down) != 0 || pipe(up) != 0)
        return fprintf(stderr, "faults: stop while resting (%s): no pipe\n", backend), 1;
    fflush(NULL);                               /* the child ends with exit(): see in_child */
    pid_t pid = fork();
    if (pid == 0) {
        alarm(30);
        close(down[1]);
        close(up[0]);
        exhaustion_server(down[0], up[1], flags, 0, 0);
    }
    close(down[0]);
    close(up[1]);
    int failed = 0;
    int fds[EXHAUST_CONNECTIONS];
    int made = 0;
    uint16_t port = 0;
    if (pid < 0 || read(up[0], &port, sizeof port) != sizeof port) {
        fprintf(stderr, "faults: stop while resting (%s): the server did not start\n", backend);
        failed = 1;
        goto done;
    }
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    for (; made < EXHAUST_CONNECTIONS; made++) {
        fds[made] = socket(AF_INET, SOCK_STREAM, 0);
        if (fds[made] < 0 || connect(fds[made], (struct sockaddr *)&to, sizeof to) != 0) {
            fprintf(stderr, "faults: stop while resting (%s): connection %d failed: %s\n", backend, made, strerror(errno));
            if (fds[made] >= 0)
                close(fds[made]);
            failed = 1;
            goto done;
        }
    }
    /* The first connection is among those accepted (the backlog is taken in order). */
    static const char start[] = "GET / HTTP/1.1\r\nHo", rest[] = "st: a\r\n\r\n";
    if (send(fds[0], start, sizeof start - 1, MSG_NOSIGNAL) != (ssize_t)(sizeof start - 1)) {
        fprintf(stderr, "faults: stop while resting (%s): the head was not sent\n", backend);
        failed = 1;
        goto done;
    }
    usleep(200000);                         /* accepted, the head read, and resting since EMFILE */
    if (write(down[1], "s", 1) != 1) {
        fprintf(stderr, "faults: stop while resting (%s): the stop was not asked for\n", backend);
        failed = 1;
        goto done;
    }
    usleep(300000);                         /* the rest ends during the stop */
    char reply[64] = { 0 };
    struct pollfd p = { .fd = fds[0], .events = POLLIN };
    if (send(fds[0], rest, sizeof rest - 1, MSG_NOSIGNAL) != (ssize_t)(sizeof rest - 1) || poll(&p, 1, 3000) != 1
        || recv(fds[0], reply, sizeof reply - 1, 0) < 12 || memcmp(reply, "HTTP/1.1 200", 12) != 0) {
        fprintf(stderr, "faults: stop while resting (%s): the request in progress was not answered during the stop\n", backend);
        failed = 1;
    }
    printf("faults: stop while resting (%s): the listener closed and the rest ended during the stop; the request in "
           "progress was answered\n", backend);
done:
    for (int i = 0; i < made; i++)
        close(fds[i]);
    close(down[1]);
    int status = 0;
    if (pid > 0 && (waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0)) {
        fprintf(stderr, "faults: stop while resting (%s): the server's process ended badly (status 0x%x)\n", backend, status);
        failed = 1;
    }
    close(up[0]);
    return failed;
}

static void set_syscall(long packed)
{
    syscalls_fail = 1;                          /* (trust_steps: entries may be passed over now) */
    if (fail_syscall((int)(packed >> 16), (int)(packed & 0xFFFF)) != 0)
        exit(100);
}

/* ---- 4. System calls: the k-th call failing, through a supervisor thread.
 *
 * A seccomp filter returning SECCOMP_RET_USER_NOTIF hands each call of one system call to the
 * listener the filter returned (SECCOMP_FILTER_FLAG_NEW_LISTENER); the supervisor thread reads
 * each (SECCOMP_IOCTL_NOTIF_RECV) and answers it (SECCOMP_IOCTL_NOTIF_SEND): the k-th with an
 * errno, every other with SECCOMP_USER_NOTIF_FLAG_CONTINUE, which lets the kernel run it as if
 * no filter were there (Linux 5.5). The supervisor is created before the filter is installed,
 * and the filter goes on the scenario's thread alone (no TSYNC): the threads that thread makes
 * afterwards - the server's workers, the threads that answer deferred requests - inherit it,
 * while the supervisor never meets it. So it can answer calls of any system call, thread
 * creation (clone3) and write included, without calling them in the middle of its own work. */

static int notify_nr = -1;                  /* the system call handed to the supervisor */
static int notify_also[2] = { -1, -1 };     /* (M5's client, C5) two more of them, -1 for none (no call has that number) */
static int notify_err;                      /* the errno of the call that fails */

/* TWICE, STARVED: (C4b) or-ed to a sweep entry's errno (sweep_entry.err): what fails besides, for paths that only two
 * failures reach. TWICE: the next call from the same place too - a socket full again when it is tried again. STARVED: the
 * caller's next allocation too - no memory to keep what a full socket did not take. */
#define TWICE   0x10000
#define STARVED 0x20000
static int notify_besides;                  /* the entry's TWICE and STARVED */
static uintptr_t notify_again;              /* TWICE: the place whose next call fails too, once its first did; the
                                             * supervisor's alone */
static _Atomic long notify_fail_at;         /* that call (1-based); 0: none fails, they are counted; -1: none
                                               fails until fail_next_call names one (the scenario's thread
                                               writes it while the supervisor reads: atomic) */
static _Atomic int notify_fd = -1;          /* the filter's listener, once installed */
static _Atomic long notify_calls;           /* calls seen by this process's supervisor */
/* fail_next_call: (M5, 2026-12-22) the next call the supervisor sees fails (its errno notify_err). For a site whose
 * number the runs' timing moves; the caller makes that call next, no other thread making one meanwhile (the QUIC
 * client's polls: the server's workers wait in epoll_wait). */
static void fail_next_call(void)
{
    atomic_store(&notify_fail_at, atomic_load(&notify_calls) + 1);
}

/* fail_call_after: (M5's client, C5) the same, `passes` calls later: for a call that another always comes before. */
static void fail_call_after(long passes)
{
    atomic_store(&notify_fail_at, atomic_load(&notify_calls) + 1 + passes);
}

static _Atomic long *notify_seen;           /* a counting run's calls, in memory shared with the
                                               parent (failing runs run side by side, so each
                                               counts in its own notify_calls); connect_check's child, which counts none:
                                               the connect it was refused, once its request ended as it must */

/* connect_seen: (M5's client, C5) as declared above: as: 0, the request ended as it must. The child goes on with the rest of the scenario, nothing failing any more. */
static void connect_seen(int as)
{
    if (as != 0) {
        fprintf(stderr, "faults: a request whose connect was refused ended otherwise (scenario_connect %d)\n", scenario_connect);
        abort();
    }
    atomic_store(notify_seen, scenario_connect);
    scenario_connect = 0;
}

/* CALL_SITES: the places one system call is made from that a counting run records: the library's own
 * instructions, a few of the C library's. More than these fail the sweep (call_sites_over). */
#define CALL_SITES 64

/* call_sites: (M5, 2026-12-22) in memory shared with the parent, as notify_seen: the places the counting run's calls
 * came from, in the order it met them - each the address after its syscall instruction, which every child
 * shares, forked with the same mappings - and how many there are ([CALL_SITES], past the table when it
 * overflowed); (C4b) then, by the same index, how many calls came from each ([CALL_SITES + 1 + i]) and the number of its
 * first ([2 * CALL_SITES + 1 + i]), for "faults places". NULL: not recorded (part 5's checks, which count nothing by
 * place). */
static _Atomic long *call_sites;
#define CALL_SITES_LONGS (3 * CALL_SITES + 1)

/* notify_site: the place one of whose calls fails (its errno notify_err), once; 0: none. notify_site_passes: how many of its calls go
 * through before that one. Set in a child before its scenario, then the supervisor's alone. */
static uintptr_t notify_site;
static long notify_site_passes;

/* call_site_seen: records a counting run's k-th call, from the address `from`: a new place, or one call more from its
 * own. The supervisor's alone. */
static void call_site_seen(uintptr_t from, long k)
{
    if (call_sites == NULL)
        return;
    long n = atomic_load(&call_sites[CALL_SITES]);
    for (long i = 0; i < n && i < CALL_SITES; i++)
        if ((uintptr_t)atomic_load(&call_sites[i]) == from) {
            atomic_fetch_add(&call_sites[CALL_SITES + 1 + i], 1);
            return;
        }
    if (n < CALL_SITES) {
        atomic_store(&call_sites[n], (long)from);
        atomic_store(&call_sites[CALL_SITES + 1 + n], 1);
        atomic_store(&call_sites[2 * CALL_SITES + 1 + n], k);
    }
    atomic_store(&call_sites[CALL_SITES], n + 1);
}

/* (M4 step 6b) Part 5's send-path checks: the supervisor answers sendmmsg by a rule instead of by
 * count. notify_gso: which rule, 0 when none is in force. ROUTE_CANNOT: a call whose first message carries
 * UDP_SEGMENT fails with EIO, as a route that cannot segment refuses it (the kernel's udp_send_skb: a device without
 * checksum offload, or IPsec), and a call holding such a message further on sends the messages before it - the
 * supervisor makes that call itself, for its caller, as the kernel sends what precedes a refused
 * message and returns their count; (M5's client, C5) the upstream client's trains, a sendmsg each, meet the same
 * (client_answer). (C5) KERNEL_CANNOT: the same with EINVAL, and whoever asks for the option's value hears
 * ENOPROTOOPT (option_answer): so
 * does gVisor answer, which knows neither. ONE_TRAIN: EINVAL for the first train of each of the servers' and of the
 * clients' workers, everything else let through, the question for the option too: so does Linux refuse a train whose
 * datagrams no longer fit their link (up to 6.13). notify_eagain (with ROUTE_CANNOT): the first call of two
 * messages or more that the GSO rule lets through fails with EAGAIN instead, as a full socket
 * buffer refuses a run; and the next such call (none asking for GSO) is taken in part - its first
 * message alone, as by a buffer that fills after it. */
enum { ROUTE_CANNOT = 1, KERNEL_CANNOT, ONE_TRAIN };
static int notify_gso;
static int notify_eagain;

/* gso_counts: in memory shared with the parent during a send-path check (datapath_check), by
 * GSO_*: the calls refused for GSO; those refused once their worker had flushed its send area again since
 * its first refusal (it kept asking for segmentation); the runs refused with EAGAIN;
 * the calls made inside a run refused with EAGAIN (its rest sent, not dropped); the runs the
 * kernel took in part (notify_eagain's second run of two messages or more: its first message
 * alone); the calls after such a partial send that did not go on from the next message (the
 * run's rest not sent again); over every message of every call whatever its answer, those
 * whose ECN cmsg asks for ECT(0), and those asking for anything but ECT(0) or Not-ECT (ecn_of); (M5's client, C5) the
 * servers' calls with a train that ONE_TRAIN let through after the one it refused, made by the worker that met it; the
 * client's trains refused, those of them from a worker that had met a refusal before (it kept asking), and those let
 * through to a worker that had; the questions for the option's value; and the octets of the servers' trains refused,
 * with those that the same socket sent one datagram at a time (a train that is lost instead comes again too, but only once
 * QUIC has waited for its acknowledgment: a second in a handshake, which no count of requests served shows). */
enum { GSO_REFUSED, GSO_LATE, GSO_EAGAIN, GSO_INSIDE, GSO_PARTIAL, GSO_RESUMED_ELSEWHERE, GSO_ECT0, GSO_ECN_WRONG,
       GSO_AFTER, GSO_CLIENT_REFUSED, GSO_CLIENT_LATE, GSO_CLIENT_AFTER, GSO_ASKED, GSO_OWED, GSO_PAID, GSO_COUNTS };
static _Atomic long *gso_counts;

/* The GSO rule's memory of the calls before, the supervisor's alone (one thread answers them all,
 * in order): for each of the servers' workers with QUIC, by its thread's ID, its last call's message vector (the
 * library's flush sends its send area's messages in order, every call past the one before, so a call at or below the
 * last one's address begins a new flush); whether a train of its was refused, and the socket (plus 1; 0: none yet) on
 * which that one's datagrams have to go then, one by one; and settled, once the flush of its first refusal is over: from
 * then on it has seen the refusal and must ask for no segmentation. Each keeps for itself whether it may ask, so each is
 * judged by its own sends alone (one memory did for all until 2027-01-01, when the scenario got its second server with
 * QUIC). worker 0: a free place. */
static struct sender {
    uint32_t worker;
    int refused, settled;
    uintptr_t last;
    uint64_t socket;
} senders[16];
/* The EAGAIN-refused run's vector, from eagain_from to eagain_to, while the call after it is still to be judged (eagain_open). */
static uintptr_t eagain_from, eagain_to;
static int eagain_open;
/* (and the partially sent run's next message, where the call after it must begin, while that call is still to be
 * judged: partial_open) */
static uintptr_t partial_next;
static int partial_open;
/* (M5's client, C5) The clients' workers whose train was refused (client_answer), by their IDs: each keeps for itself
 * whether it may ask again. */
static uint32_t client_refused[256];
static unsigned client_refused_count;

/* sender_of: what is remembered of one of the servers' workers. A process with more of them than there are places ends
 * with 100, as client_answer has it.
 *   worker  its thread's ID.
 *   add     non-zero: it gets a place where it has none yet. Returns its place, or NULL where it has none. */
static struct sender *sender_of(uint32_t worker, int add)
{
    for (size_t i = 0; i < sizeof senders / sizeof senders[0]; i++) {
        if (senders[i].worker == 0 && add)
            senders[i].worker = worker;         /* (the places are taken in order: nobody lies behind the first free one) */
        if (senders[i].worker == worker)
            return &senders[i];
        if (senders[i].worker == 0)
            return NULL;
    }
    if (add)
        exit(100);
    return NULL;
}

/* carries_segment: whether a message's control holds a UDP_SEGMENT cmsg (a GSO send). Reads the
 * caller's memory directly: the supervisor is a thread of the process whose call it answers, and
 * that call waits for the answer, so its messages stay as they are.
 *   m  the message's header. Returns 1 when it asks for segmentation, else 0. */
static int carries_segment(struct msghdr *m)
{
    for (struct cmsghdr *c = CMSG_FIRSTHDR(m); c != NULL; c = CMSG_NXTHDR(m, c))
        if (c->cmsg_level == IPPROTO_UDP && c->cmsg_type == UDP_SEGMENT)
            return 1;
    return 0;
}

/* ecn_of: the TOS / traffic class a message's control asks for - its IP_TOS or IPV6_TCLASS cmsg's
 * int, whose low two bits are the datagram's ECN field (RFC 3168 5: 0 Not-ECT, 2 ECT(0), 1 ECT(1),
 * 3 CE) and whose other six the DSCP. Reads the caller's memory directly, as carries_segment does.
 *   m  the message's header. Returns the int whole, or -1 when the message carries neither cmsg
 *      (the socket's own TOS then: udp.asm writes one into every message, so none is expected). */
static int ecn_of(struct msghdr *m)
{
    for (struct cmsghdr *c = CMSG_FIRSTHDR(m); c != NULL; c = CMSG_NXTHDR(m, c)) {
        if ((c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TOS)
            || (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == IPV6_TCLASS)) {
            int value;
            memcpy(&value, CMSG_DATA(c), sizeof value);     /* (CMSG_DATA need not be aligned for an int) */
            return value;
        }
    }
    return -1;
}

/* client_answer: (M5's client, C5) the supervisor's answer to one sendmsg call under notify_gso, written into *response
 * (its id already set): the rule's error, EIO or EINVAL, for a message asking for segmentation, which the upstream
 * client's HTTP/3 connections alone send this way (uh3_send) - under ONE_TRAIN for a worker's first alone -, else the
 * call let through: among them the server's datagrams one by one, which go this way as well (split_send). Counts into
 * gso_counts. A process with more workers than client_refused has room for ends with 100: a worker that kept asking
 * could not be told from a new one then.
 *   request  the notification (args: the socket, the message, the flags; pid: the calling thread's ID). */
static void client_answer(const struct seccomp_notif *request, struct seccomp_notif_resp *response)
{
    struct msghdr *m = (struct msghdr *)(uintptr_t)request->data.args[1];
    response->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
    if (m == NULL)
        return;
    if (!carries_segment(m)) {
        const struct sender *server = sender_of(request->pid, 0);
        if (server != NULL && request->data.args[0] + 1 == server->socket && m->msg_iovlen == 1)
            atomic_fetch_add(&gso_counts[GSO_PAID], (long)m->msg_iov[0].iov_len);
        return;
    }
    int before = 0;
    for (unsigned i = 0; i < client_refused_count; i++)
        before |= client_refused[i] == request->pid;
    if (notify_gso == ONE_TRAIN && before) {
        atomic_fetch_add(&gso_counts[GSO_CLIENT_AFTER], 1);
        return;
    }
    atomic_fetch_add(&gso_counts[GSO_CLIENT_REFUSED], 1);
    if (before)
        atomic_fetch_add(&gso_counts[GSO_CLIENT_LATE], 1);
    else if (client_refused_count < sizeof client_refused / sizeof client_refused[0])
        client_refused[client_refused_count++] = request->pid;
    else
        exit(100);
    response->flags = 0;                        /* (an error and CONTINUE exclude each other) */
    response->error = notify_gso == ROUTE_CANNOT ? -EIO : -EINVAL;
}

/* option_answer: (M5's client, C5) the supervisor's answer to one getsockopt call under KERNEL_CANNOT and ONE_TRAIN,
 * written into *response (its id already set): the question for UDP_SEGMENT's value is counted, and under KERNEL_CANNOT
 * refused with ENOPROTOOPT, as a kernel refuses an option it does not have; every other call is the kernel's.
 *   request  the notification (args: the socket, the level, the option, its room, the room's length). */
static void option_answer(const struct seccomp_notif *request, struct seccomp_notif_resp *response)
{
    response->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
    if ((int)request->data.args[1] != IPPROTO_UDP || (int)request->data.args[2] != UDP_SEGMENT)
        return;
    atomic_fetch_add(&gso_counts[GSO_ASKED], 1);
    if (notify_gso == KERNEL_CANNOT) {
        response->flags = 0;
        response->error = -ENOPROTOOPT;
    }
}

/* gso_answer: the supervisor's answer to one sendmmsg call under notify_gso (and notify_eagain),
 * written into *response (its id already set): the rule's error - EIO, or (M5's client, C5) EINVAL - for a first message
 * asking for GSO, EAGAIN for the one run notify_eagain refuses, the count the supervisor's own call sent for the messages
 * before one asking for GSO, else the call let through (SECCOMP_USER_NOTIF_FLAG_CONTINUE). Counts
 * into gso_counts, and judges each call against the ones before (the flush rule, the run's rest).
 *   request  the notification (args: the socket, the vector, its length, the flags). */
static void gso_answer(const struct seccomp_notif *request, struct seccomp_notif_resp *response)
{
    struct mmsghdr *vec = (struct mmsghdr *)(uintptr_t)request->data.args[1];
    unsigned vlen = (unsigned)request->data.args[2];
    uintptr_t at = (uintptr_t)vec;
    struct sender *server = sender_of(request->pid, 1);
    /* every message's ECN field, read before any answer: a refused call's messages are built as the others are, and a
     * mark the kernel would never send is still the worker's choice (the U7 survivor of step 6b's mutation run marked
     * every datagram CE, and loopback carried it to a client whose congestion response only slowed the tests) */
    for (unsigned i = 0; i < vlen; i++) {
        int tos = ecn_of(&vec[i].msg_hdr);
        if (tos == 2)
            atomic_fetch_add(&gso_counts[GSO_ECT0], 1);
        else if (tos != 0 && tos != -1)
            atomic_fetch_add(&gso_counts[GSO_ECN_WRONG], 1);    /* CE, ECT(1), or a DSCP bit */
    }
    if (server->refused && at <= server->last)
        server->settled = 1;                    /* a flush after its first refusal's */
    if (eagain_open) {
        /* the call after the refused run: the flush must go on past the run (ha_udp_flush's .drop_run), not
         * from the run's next message */
        if (at > eagain_from && at < eagain_to)
            atomic_fetch_add(&gso_counts[GSO_INSIDE], 1);
        eagain_open = 0;
    }
    if (partial_open) {
        /* the call after a run the kernel took in part: the rest of that run, from its next message (ha_udp_flush
         * sends again what a short count left) */
        if (at != partial_next)
            atomic_fetch_add(&gso_counts[GSO_RESUMED_ELSEWHERE], 1);
        partial_open = 0;
    }
    server->last = at;
    unsigned first = vlen;
    for (unsigned i = 0; i < vlen; i++) {
        if (carries_segment(&vec[i].msg_hdr)) {
            first = i;
            break;
        }
    }
    if (notify_gso == ONE_TRAIN && server->refused) {
        /* (C5) this worker's one train was refused: the kernel takes this call as it is */
        if (first < vlen)
            atomic_fetch_add(&gso_counts[GSO_AFTER], 1);
        response->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        return;
    }
    if (first == 0) {
        atomic_fetch_add(&gso_counts[GSO_REFUSED], 1);
        if (server->settled)
            atomic_fetch_add(&gso_counts[GSO_LATE], 1);
        server->refused = 1;
        server->socket = request->data.args[0] + 1;
        atomic_fetch_add(&gso_counts[GSO_OWED], (long)vec[0].msg_hdr.msg_iov[0].iov_len);
        response->error = notify_gso == ROUTE_CANNOT ? -EIO : -EINVAL;
        return;
    }
    if (notify_eagain && vlen >= 2 && atomic_load(&gso_counts[GSO_EAGAIN]) == 0) {
        atomic_fetch_add(&gso_counts[GSO_EAGAIN], 1);
        eagain_from = at;
        eagain_to = at + (uintptr_t)vlen * sizeof *vec;
        eagain_open = 1;
        response->error = -EAGAIN;
        return;
    }
    if (notify_eagain && vlen >= 2 && first == vlen && atomic_load(&gso_counts[GSO_PARTIAL]) == 0) {
        /* the next run of two messages or more: the kernel takes its first message alone (the buffer full after it) -
         * the supervisor's own call sends it and the count answers */
        int sent = sendmmsg((int)request->data.args[0], vec, 1, (int)request->data.args[3]);
        if (sent < 0) {
            response->error = -errno;
            return;
        }
        atomic_fetch_add(&gso_counts[GSO_PARTIAL], 1);
        partial_next = at + sizeof *vec;
        partial_open = 1;
        response->val = sent;
        return;
    }
    if (first < vlen) {
        /* the messages before the one asking for GSO go, as the kernel sends them before its refusal: this thread
         * is not under the filter (start_supervised), so its own call reaches the kernel */
        int sent = sendmmsg((int)request->data.args[0], vec, first, (int)request->data.args[3]);
        if (sent < 0)
            response->error = -errno;
        else
            response->val = sent;
        return;
    }
    response->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
}

/* supervise: the supervisor's loop: waits for the listener (installing the filter takes
 * nothing from this thread), then answers every notification until the listener ends with the
 * process. Its two records are static: an allocation here would be counted with the
 * scenario's, and the notification sizes are the kernel's (SECCOMP_GET_NOTIF_SIZES).
 *   unused  pthread's argument. Returns NULL. */
static void *supervise(void *unused)
{
    (void)unused;
    int fd;
    while ((fd = atomic_load(&notify_fd)) < 0)
        usleep(50);
    struct seccomp_notif_sizes sizes;
    static _Alignas(16) unsigned char request_space[512], response_space[128];
    if (syscall(SYS_seccomp, SECCOMP_GET_NOTIF_SIZES, 0, &sizes) != 0 || sizes.seccomp_notif > sizeof request_space
        || sizes.seccomp_notif_resp > sizeof response_space) {
        fprintf(stderr, "faults: the kernel's notification records do not fit\n");
        exit(100);
    }
    struct seccomp_notif *request = (struct seccomp_notif *)request_space;
    struct seccomp_notif_resp *response = (struct seccomp_notif_resp *)response_space;
    for (;;) {
        memset(request, 0, sizes.seccomp_notif);    /* RECV requires a zeroed record */
        if (ioctl(fd, SECCOMP_IOCTL_NOTIF_RECV, request) != 0) {
            /* ENOENT: the notification that woke us was withdrawn before we took it - its
             * caller's wait was interrupted (a signal, or io_uring's task work, which wakes a
             * thread's interruptible sleeps as a signal does) and its call restarts as a new
             * notification (seccomp_unotify(2)). Ending here on it left that new one, and every
             * later call, unanswered for good: the hangs the step 5 and 6a CI runs met in
             * "recvfrom EINTR (HTTPS first, io_uring)", even in its counting run, each dump
             * listing no supervisor thread (2026-12-01). */
            if (errno == EINTR || errno == ENOENT)
                continue;
            atomic_store(&notify_gone, errno);
            return NULL;                            /* the listener is gone: the process ends */
        }
        if (request->data.nr == SYS_epoll_ctl && (int)request->data.args[1] == EPOLL_CTL_MOD) {
            /* (2026-12-31) Never failed, nor counted: no kernel fails it. A descriptor that epoll has gets other events without any
             * memory (ep_modify answers 0 whatever happens), and the library, which knows that it has it, reads no answer
             * (ha_set_interest). Refused all the same, a worker went on hearing of what it no longer waited for, over and over until the
             * connection's window ended: a second of CPU, which took such a child near CHILD_CPU_LIMIT, and past it on a busy machine. */
            memset(response, 0, sizes.seccomp_notif_resp);
            response->id = request->id;
            response->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
            ioctl(fd, SECCOMP_IOCTL_NOTIF_SEND, response);
            continue;
        }
        long k = atomic_fetch_add(&notify_calls, 1) + 1;
        uintptr_t from = (uintptr_t)request->data.instruction_pointer;
        if (notify_fail_at == 0) {
            atomic_store(notify_seen, k);           /* counting: the parent reads it */
            call_site_seen(from, k);
        }
        memset(response, 0, sizes.seccomp_notif_resp);
        response->id = request->id;
        if (notify_gso && request->data.nr == SYS_sendmsg)
            client_answer(request, response);       /* (M5's client, C5) part 5: the client's trains */
        else if (notify_gso && request->data.nr == SYS_getsockopt)
            option_answer(request, response);
        else if (notify_gso)
            gso_answer(request, response);          /* (M4 step 6b) part 5: by the send-path rule */
        else if (k == notify_fail_at || (notify_site != 0 && from == notify_site && notify_site_passes-- == 0)) {
            response->error = -notify_err;
            notify_site = 0;                        /* (one call of the site's alone) */
            if (notify_besides & TWICE)
                notify_again = from;
            if (notify_besides & STARVED)
                atomic_store(&starved_thread, (int)request->pid);   /* (the calling thread's ID; it still waits here) */
        }
        else if (notify_again != 0 && from == notify_again) {
            response->error = -notify_err;
            notify_again = 0;
        }
        else
            response->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
        /* ENOENT when the caller was interrupted meanwhile: its call is gone, nothing to do. */
        ioctl(fd, SECCOMP_IOCTL_NOTIF_SEND, response);
    }
}

/* start_supervised: a child's setup for the sweep: the supervisor thread, then the filter on
 * this thread, handing notify_nr's calls (and notify_also's) to it. Exits with 100 (counted apart) when the kernel
 * refuses either. */
static void start_supervised(long unused)
{
    (void)unused;
    pthread_t t;
    syscalls_fail = 1;                          /* (trust_steps: entries may be passed over now) */
    atomic_store(&notify_fd, -1);
    if (pthread_create(&t, NULL, supervise, NULL) != 0)
        exit(100);
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (unsigned)notify_nr, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (unsigned)notify_also[0], 1, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (unsigned)notify_also[1], 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog program = { .len = sizeof filter / sizeof filter[0], .filter = filter };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        exit(100);
    int fd = (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &program);
    if (fd < 0)
        exit(100);
    atomic_store(&notify_fd, fd);
}

/* shared_longs: count longs in memory this process shares with the children it forks after (a
 * check's counts, written by a child's threads, read here once it ended). Returns them zeroed, or
 * NULL (printed) when the kernel refuses the mapping. */
static _Atomic long *shared_longs(int count)
{
    void *p = mmap(NULL, sizeof(_Atomic long) * (size_t)count, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
        perror("faults: mmap");
        return NULL;
    }
    return p;                                   /* (an anonymous mapping starts zeroed) */
}

/* SWEEP_LIMIT: the most calls of one system call failed in turn. A scenario makes some calls
 * hundreds of times (recvfrom, sendto); their sites are nearly all among the first ones (the rest fail by
 * place, sweep), and every child costs a whole scenario. */
#define SWEEP_LIMIT 48

/* sweep_entry: one system call, the errno its failing call returns - (C4b) or-ed with TWICE or STARVED, what fails besides
 * (above) -, and the scenario's server
 * options for it (thread creation is swept with two workers, so the second one's failure
 * leaves a server partly started; the CPU count with workers 0; io_uring's calls on a server
 * asking for io_uring), whether the HTTPS steps run first (https: a call the cleartext
 * steps make more than SWEEP_LIMIT times would otherwise never fail inside the TLS layers), and
 * whether the trust stores' step does (trust: their file reads are read's calls too); (M4 step
 * 6b) and whether the QUIC steps must still be served under the failure (quic: a transient
 * failure of the UDP datapath - a send the kernel refused, a receive interrupted - is QUIC's to
 * recover from, by its retransmissions or the server's own retry: a child whose QUIC steps then
 * failed - outcome 14 - fails the sweep, as a hang does); (M4 step 9d) and whether the HTTP/3
 * client's step runs first (h3client: scenario_h3_client_first - its own calls among each one's
 * first SWEEP_LIMIT; with quic set its step must then be answered too, outcome 15 failing the child); (M5's client, C4g)
 * and whether every call from each place fails, a run each, up to EVERY_CALLS of them (every: what a failed call does then
 * hangs on the one before it - a clock's read between a deadline and the wait for it - and no sample need hit that one). */
struct sweep_entry {
    int nr;
    int err;
    uint32_t workers;
    uint16_t flags;
    const char *name;
    int https;
    int trust;
    int quic;
    int h3client;
    int every;
};

/* The entry sweep() is running, and its count: for configure_call and report_call. */
static const struct sweep_entry *sweep_entry_now;
static long sweep_count_now;

/* notify_entry: the supervisor's call and errno for an entry, before its runs' forks. */
static void notify_entry(const struct sweep_entry *entry)
{
    notify_nr = entry->nr;
    notify_err = entry->err & 0xFFFF;
    notify_besides = entry->err & (TWICE | STARVED);
}

/* configure_call: before failing run i's fork: its call to fail is the (i + 1)-th. */
static void configure_call(long i)
{
    notify_fail_at = i + 1;
    notify_site = 0;
}

/* SITE_CALLS: the most calls from one place that fail, a run each, where the entry's calls are more than SWEEP_LIMIT: spread evenly
 * from the first to the last. What the library does at a place depends on how far a connection has come: a dial that has a
 * session to resume is neither the scenario's first nor its last (M5's client, C4e: a session leaked there, and a sweep of first calls
 * alone passed). Eight cost some 2,000 runs more over the whole table, a third of the sweep's time. */
#define SITE_CALLS 8

/* EVERY_CALLS: the most calls from one place that fail for an entry that asks for every one (sweep_entry.every): the blocking QUIC
 * client reads its clock some 400 times in a scenario; one that reads it more often has them spread, as SITE_CALLS' are. */
#define EVERY_CALLS 600

/* site_plan: the current entry's runs by place (plan_sites): the place's index in call_sites, and which of its calls fails, from 1. */
static struct { long place; long call; } site_plan[CALL_SITES * EVERY_CALLS];

/* plan_sites: fills site_plan from the counting run's places: each one's first call - a place whose number moves from run to run, or
 * past SWEEP_LIMIT, fails there -, and up to SITE_CALLS spread over all of them where the numbered runs fail not every call.
 *   places  the counting run's places; count  its calls; most  SITE_CALLS, or EVERY_CALLS. Returns the plan's runs. */
static long plan_sites(long places, long count, long most)
{
    long runs = 0;
    for (long i = 0; i < places; i++) {
        long calls = atomic_load(&call_sites[CALL_SITES + 1 + i]);
        long failing = count <= SWEEP_LIMIT ? 1 : calls < most ? calls : most;
        for (long j = 0; j < failing; j++) {
            site_plan[runs].place = i;
            site_plan[runs++].call = failing == 1 ? 1 : 1 + j * (calls - 1) / (failing - 1);
        }
    }
    return runs;
}

/* configure_site: before failing run i's fork: its call to fail is site_plan[i]'s, by its place, whatever its number; a run whose
 * scenario makes fewer calls there fails none. */
static void configure_site(long i)
{
    notify_fail_at = -1;
    notify_site = (uintptr_t)atomic_load(&call_sites[site_plan[i].place]);
    notify_site_passes = site_plan[i].call - 1;
}

/* report_call: prints failing run i of the current entry, which did not end by itself. */
static void report_call(long i, const char *how)
{
    fprintf(stderr, "faults: %s, call %ld of %ld failing: %s; again: faults call '%s' %ld\n", sweep_entry_now->name, i + 1,
            sweep_count_now, how, sweep_entry_now->name, i + 1);
}

/* report_site: prints failing run i of the current entry's runs by place, which did not end by itself. */
static void report_site(long i, const char *how)
{
    char where[160];
    site_name((uintptr_t)atomic_load(&call_sites[site_plan[i].place]), where, sizeof where);
    fprintf(stderr, "faults: %s, call %ld from %s failing: %s; again: faults call-from '%s' %s %ld\n", sweep_entry_now->name,
            site_plan[i].call, where, how, sweep_entry_now->name, where, site_plan[i].call);
}

/* sweep: counts entry's calls in one supervised run, then fails each of the first
 * SWEEP_LIMIT in a run of its own (run_parallel), then calls by the places the counting run met them from
 * (plan_sites). Returns the runs whose
 * child did not end by itself (each printed; with the entry's quic set, one whose QUIC steps went unserved
 * too), and adds the runs made to *runs. */
static int sweep(const struct sweep_entry *entry, long *runs)
{
    char how[128];
    scenario_workers = entry->workers;
    scenario_flags = entry->flags;
    scenario_https_first = entry->https;
    scenario_trust_first = entry->trust;
    scenario_h3_client_first = entry->h3client;
    /* the counting run fails nothing, so its QUIC steps must be served whatever the entry */
    quic_must_serve = entry->quic;
    notify_entry(entry);
    notify_fail_at = 0;
    notify_site = 0;
    atomic_store(notify_seen, 0);
    if (call_sites == NULL && (call_sites = shared_longs(CALL_SITES_LONGS)) == NULL)
        return 1;
    atomic_store(&call_sites[CALL_SITES], 0);
    int failed = 0;
    if (in_child(start_supervised, 0, how, sizeof how) != 0) {
        fprintf(stderr, "faults: %s, counting: %s\n", entry->name, how);
        failed++;
    }
    long count = atomic_load(notify_seen);
    long last = count < SWEEP_LIMIT ? count : SWEEP_LIMIT;
    long places = atomic_load(&call_sites[CALL_SITES]);
    if (places > CALL_SITES) {
        fprintf(stderr, "faults: %s: its calls came from more than %d places (raise CALL_SITES: one would go unfailed)\n",
                entry->name, CALL_SITES);
        places = CALL_SITES;
        failed++;
    }
    sweep_entry_now = entry;
    sweep_count_now = count;
    failed += run_parallel(last, configure_call, start_supervised, report_call);
    long by_place = plan_sites(places, count, entry->every ? EVERY_CALLS : SITE_CALLS);
    failed += run_parallel(by_place, configure_site, start_supervised, report_site);
    *runs += 1 + last + by_place;
    notify_site = 0;
    notify_site_passes = 0;
    notify_besides = 0;
    scenario_workers = 1;
    scenario_flags = 0;
    scenario_https_first = 0;
    scenario_trust_first = 0;
    scenario_h3_client_first = 0;
    quic_must_serve = 0;
    return failed;
}

/* configure_nothing: the allocation runs need no state set before their fork. */
static void configure_nothing(long i)
{
    (void)i;
}

/* COUNT_RUNS: the whole runs of the scenario whose sites make the sweep's plan, each site at the
 * most calls it made in any of them: a site whose calls follow the socket's pace (an output grown
 * once more when the peer happened to read later) shows its most in one of them more surely than in
 * one run. */
#define COUNT_RUNS 3

/* SITE_MARGIN: the calls past each site's most that the sweep fails too: a pace no count run
 * met may grow a buffer once or twice more. A child whose extra call never comes runs whole. */
#define SITE_MARGIN 2

/* seen_site: one call site of one step of one role's threads over the count runs: the fewest
 * and the most calls it made in a run, and in how many runs it was met. */
struct seen_site {
    int role;
    int step;
    uintptr_t site;
    long least;
    long most;
    int runs;
};

/* SEEN: the step sites the count runs may meet in all (the scenario meets about 600 since C4b's HTTP/3 steps). */
#define SEEN 1024
static struct seen_site seen[SEEN];
static long seen_count;

/* merge_sites: adds one count run's tables (sites) to seen: a site met before takes the fewest
 * and the most of its calls, a new one is appended. Returns 0, or -1 when a table or seen
 * overflowed (raise SITES or SEEN: a site left out would never be failed). */
static int merge_sites(void)
{
    int last = atomic_load(&step);
    for (int role = 0; role < ROLES; role++) {
        for (int s = 0; s <= last; s++) {
            for (int i = 0; i < SITES; i++) {
                uintptr_t address = atomic_load(&sites[role][s][i].address);
                if (address == 0)
                    continue;
                long calls = atomic_load(&sites[role][s][i].calls);
                long k = 0;
                while (k < seen_count && (seen[k].role != role || seen[k].step != s || seen[k].site != address))
                    k++;
                if (k == seen_count) {
                    if (seen_count == SEEN)
                        return -1;
                    seen[seen_count++] = (struct seen_site){ role, s, address, calls, calls, 0 };
                }
                if (calls < seen[k].least)
                    seen[k].least = calls;
                if (calls > seen[k].most)
                    seen[k].most = calls;
                seen[k].runs++;
            }
        }
    }
    return atomic_load(&sites_full) ? -1 : 0;
}

/* count_runs: runs the scenario `runs` times in this process, merging each run's sites (seen).
 * Returns 0; the first run's result when a run did not go whole (the plan needs whole runs);
 * or -1 when the tables overflowed. The scenario's own thread's allocations of the last run
 * go to *main_count, for the report (the first makes the C library's own one-time ones too: the
 * resolver's, the loader's). */
static int count_runs(int runs, long *main_count)
{
    for (int run = 0; run < runs; run++) {
        long main_before = main_allocations;
        int r = scenario();
        *main_count = main_allocations - main_before;
        if (r != 0)
            return r;
        if (merge_sites() != 0)
            return -1;
    }
    return 0;
}

/* planned_call: one child of the allocations' sweep: call `call` from `site` in `step`, on a thread of
 * `role`, fails. */
struct planned_call {
    int role;
    int step;
    uintptr_t site;
    long call;
};

/* PLANNED: the children the sweep has room for (the scenario needs about 2,300: the calls of its 600 step
 * sites, and SITE_MARGIN past each one's). */
#define PLANNED 4096
static struct planned_call plan[PLANNED];
static long planned;

/* plan_calls: the sweep from seen: every call of every step site, up to its most plus SITE_MARGIN.
 * Returns 0, or -1 when the plan overflowed (raise PLANNED). */
static int plan_calls(void)
{
    planned = 0;
    for (long k = 0; k < seen_count; k++) {
        for (long call = 1; call <= seen[k].most + SITE_MARGIN; call++) {
            if (planned == PLANNED)
                return -1;
            plan[planned++] = (struct planned_call){ seen[k].role, seen[k].step, seen[k].site, call };
        }
    }
    return 0;
}

/* set_fail_call: a failing allocation run's setup in the child: plan[i]'s call fails. The
 * child's scenario counts its own calls from zero (step_reset), so the call is that run's. */
static void set_fail_call(long i)
{
    fail_role = plan[i].role;
    fail_step = plan[i].step;
    fail_site = plan[i].site;
    fail_call = plan[i].call;
}

/* report_allocation: prints failing allocation run i, which did not end by itself: its thread's
 * role, its step, call and site, and the command that repeats it in one process (for a debugger). */
static void report_allocation(long i, const char *how)
{
    char where[160];
    int own = plan[i].role == ROLE_SCENARIO;
    site_name(plan[i].site, where, sizeof where);
    fprintf(stderr, "faults: call %ld from %s on %s in step %d (%s) failing: %s; in one process: faults %s %d %s %ld\n",
            plan[i].call, where, own ? "the scenario's thread" : "the other threads", plan[i].step, step_names[plan[i].step], how,
            own ? "alloc-main" : "alloc-other", plan[i].step, where, plan[i].call);
}

/* print_sites: the count runs' step sites (seen), by step: each site as OBJECT+OFFSET with its
 * fewest and most calls in a run (0 fewest: a run that never met it), one of the scenario's own thread
 * marked so, for "faults sites". */
static void print_sites(int runs)
{
    int last = atomic_load(&step);
    for (int s = 0; s <= last; s++) {
        printf("step %d: %s\n", s, step_names[s]);
        for (long k = 0; k < seen_count; k++) {
            if (seen[k].step != s)
                continue;
            char where[160];
            site_name(seen[k].site, where, sizeof where);
            long least = seen[k].runs < runs ? 0 : seen[k].least;
            const char *who = seen[k].role == ROLE_SCENARIO ? " (the scenario's thread)" : "";
            if (least == seen[k].most)
                printf("  %s: %ld%s\n", where, seen[k].most, who);
            else
                printf("  %s: %ld to %ld%s\n", where, least, seen[k].most, who);
        }
    }
}

/* main: counts the scenario's allocations, fails each, then each system call for good, then
 * each call of each system call in turn, then exhausts the descriptors. Exit status: 0 when
 * every child ended by itself and every check held, 1 otherwise.
 * Debug modes, each in this one process (no child; for a debugger, or to see a site's code):
 *   "faults alloc-main STEP SITE N"    call N from SITE (OBJECT+OFFSET) on the scenario's thread in step
 *                                      STEP fails, as a failing child's report names it;
 *   "faults alloc-other STEP SITE N"   the same on the other threads;
 *   "faults sites"                     the count runs' step sites, with their calls;
 *   "faults sites MS"                  the same with each step entered after MS milliseconds of rest (2026-12-23): a site
 *                                      under another step here than there is an allocation named by the machine's timing.
 * Modes that run children as the whole run does, one part's piece alone:
 *   "faults call NAME K"               part 4's entry NAME with its K-th call failing;
 *   "faults call-from NAME SITE [K]"   (M5) part 4's entry NAME with the first call from SITE (OBJECT+OFFSET), or the
 *                                      K-th from there, failing;
 *   "faults sweep NAME"                (M4 step 6b) part 4's entry NAME whole;
 *   "faults places NAME"               (C4b) part 4's entry NAME counted, nothing failing: each place its calls come from, how
 *                                      many, and the number of the first;
 *   "faults lasting NAME"              (M4 step 6b) part 2's call NAME;
 *   "faults update-poll"               (M5, 2026-12-22) part 4's key update alone, its first poll failing;
 *   "faults connects"                  (M5's client, C5) part 4's two connects refused by their place alone;
 *   "faults gso", "faults eagain"      (M4 step 6b) part 5's send-path checks: a route that cannot segment;
 *   "faults no-option", "faults one-train"   (M5's client, C5) its two others: a kernel that does not know UDP_SEGMENT,
 *                                      and one that refuses each worker one train;
 *   "faults defer-nomem"               (M4 step 6b) part 5's deferred-answer check;
 *   "faults seal"                      (M5's client, C5) part 5's check of the clients' buffers for whole records, had and not had;
 *   "faults exhaustion"                (M4 step 6a) part 3 whole. */
/* update_poll_check: (M5, 2026-12-22) section 4's one call failed by its place: the scenario, the QUIC client's step
 * first, with the first poll of the hq client's key update failing (ENOMEM). The update must answer that error at once
 * - httpasm_client_update_keys' "poll's own failure" -, and the scenario end by itself after it. CI's coverage run of
 * 2026-12-19 is why: the sweep's "poll ENOMEM (the HTTP/3 client first)" reaches this site only in the children whose
 * own count puts one of the update's three polls at their number (3 to 5 of 48, measured on four CPUs; the polls before
 * them 2 to 26), and that run's had none. Returns 0, or -1 with the reason printed. */
static int update_poll_check(void)
{
    char how[96];
    scenario_h3_client_first = 1;
    scenario_update_poll = 1;
    notify_nr = SYS_poll;
    notify_err = ENOMEM;
    notify_fail_at = -1;                        /* nothing fails, and nothing is counted, until the update names it */
    int result = in_child(start_supervised, 0, how, sizeof how);
    if (result != 0)
        fprintf(stderr, "faults: the key update's first poll failing: %s\n", how);
    notify_fail_at = 0;
    notify_nr = -1;
    scenario_update_poll = 0;
    scenario_h3_client_first = 0;
    return result;
}

/* connect_check: (M5's client, C5, 2026-12-25) section 4's two connects refused by their place (scenario_connect): the whole scenario in a child,
 * the connect refused in the step that names it. Its request must end as that step says, and the scenario go on to its end by itself. which: CONNECT_MOVE or
 * CONNECT_RACE. Returns 0, or -1 with the reason printed. */
static int connect_check(int which)
{
    char how[96];
    const char *name = which == CONNECT_MOVE ? "a refused dial's connect to its proxy" : "TCP's connect in a race";
    if (notify_seen == NULL && (notify_seen = shared_longs(1)) == NULL)
        return -1;
    atomic_store(notify_seen, 0);
    scenario_connect = which;
    notify_nr = SYS_connect;
    notify_err = ENETUNREACH;
    notify_fail_at = -1;                        /* nothing fails, and nothing is counted, until the scenario names it */
    int result = in_child(start_supervised, 0, how, sizeof how);
    if (result != 0) {
        fprintf(stderr, "faults: %s refused at once: %s\n", name, how);
    } else if (atomic_load(notify_seen) != which) {
        fprintf(stderr, "faults: %s: the scenario did not come to it\n", name);
        result = -1;
    }
    notify_fail_at = 0;
    notify_nr = -1;
    scenario_connect = 0;
    return result;
}

/* sweep_entries: section 4 of main's run, the k-th call of each system call the server, the
 * client and the scenario make, with the errnos those calls can see: the transient ones (EINTR,
 * EAGAIN, a peer gone) as well as the lasting ones section 2 tries. At file scope so that
 * `faults call NAME K` (main) can repeat one of their runs by its name. */
static const struct sweep_entry sweep_entries[] = {
    { SYS_socket, EMFILE, 1, 0, "socket EMFILE", 0, 0, 0, 0, 0 },
    { SYS_setsockopt, ENOMEM, 1, 0, "setsockopt ENOMEM", 0, 0, 0, 0, 0 },
    { SYS_bind, EADDRINUSE, 1, 0, "bind EADDRINUSE", 0, 0, 0, 0, 0 },
    { SYS_listen, ENOBUFS, 1, 0, "listen ENOBUFS", 0, 0, 0, 0, 0 },
    { SYS_getsockname, ENOBUFS, 1, 0, "getsockname ENOBUFS", 0, 0, 0, 0, 0 },
    { SYS_epoll_create1, EMFILE, 1, 0, "epoll_create1 EMFILE", 0, 0, 0, 0, 0 },
    { SYS_epoll_ctl, ENOMEM, 1, 0, "epoll_ctl ENOMEM", 0, 0, 0, 0, 0 },
    { SYS_epoll_wait, EINTR, 1, 0, "epoll_wait EINTR", 0, 0, 0, 0, 0 },
    { SYS_eventfd2, EMFILE, 1, 0, "eventfd2 EMFILE", 0, 0, 0, 0, 0 },
    { SYS_accept4, ECONNABORTED, 1, 0, "accept4 ECONNABORTED", 0, 0, 0, 0, 0 },
    { SYS_accept4, EINTR, 1, 0, "accept4 EINTR", 0, 0, 0, 0, 0 },
    { SYS_accept4, ENFILE, 1, 0, "accept4 ENFILE", 0, 0, 0, 0, 0 },
    { SYS_accept4, ENOBUFS, 1, 0, "accept4 ENOBUFS", 0, 0, 0, 0, 0 },
    { SYS_accept4, ENOMEM, 1, 0, "accept4 ENOMEM", 0, 0, 0, 0, 0 },
    { SYS_recvfrom, EINTR, 1, 0, "recvfrom EINTR", 0, 0, 0, 0, 0 },
    { SYS_recvfrom, EAGAIN, 1, 0, "recvfrom EAGAIN", 0, 0, 0, 0, 0 },
    { SYS_recvfrom, ECONNRESET, 1, 0, "recvfrom ECONNRESET", 0, 0, 0, 0, 0 },
    { SYS_sendto, EINTR, 1, 0, "sendto EINTR", 0, 0, 0, 0, 0 },
    { SYS_sendto, EAGAIN, 1, 0, "sendto EAGAIN", 0, 0, 0, 0, 0 },
    { SYS_sendto, EPIPE, 1, 0, "sendto EPIPE", 0, 0, 0, 0, 0 },
    { SYS_sendmsg, EINTR, 1, 0, "sendmsg EINTR", 0, 0, 0, 0, 0 },
    { SYS_sendmsg, EAGAIN, 1, 0, "sendmsg EAGAIN", 0, 0, 0, 0, 0 },
    { SYS_sendmsg, EPIPE, 1, 0, "sendmsg EPIPE", 0, 0, 0, 0, 0 },
    /* (C4b) What the upstream client's connected UDP socket answers besides (uh3.asm's uh3_send): an ICMP refusal of an
     * earlier datagram, reported by the send that meets it - noted, and the same datagrams sent again -, a route that
     * cannot segment (EIO, as sendmmsg's below: every train goes datagram by datagram from then on) and (C5) a train that
     * the kernel refuses for itself (EINVAL, from one that knows UDP_SEGMENT: that train alone does; part 5 has the kernel
     * that does not). */
    { SYS_sendto, ECONNREFUSED, 1, 0, "sendto ECONNREFUSED", 0, 0, 0, 0, 0 },
    { SYS_sendmsg, ECONNREFUSED, 1, 0, "sendmsg ECONNREFUSED", 0, 0, 0, 0, 0 },
    { SYS_sendmsg, EIO, 1, 0, "sendmsg EIO (a route without GSO)", 0, 0, 0, 0, 0 },
    { SYS_sendmsg, EINVAL, 1, 0, "sendmsg EINVAL (a train refused)", 0, 0, 0, 0, 0 },
    /* and a train a full socket holds back meeting it full again, or no memory to hold it (dropped, as a queue on the way
     * would drop it): the client's HTTP/3 trains are among the scenario's first 48 sendmsg calls ("faults places") */
    { SYS_sendmsg, EAGAIN | TWICE, 1, 0, "sendmsg EAGAIN twice", 0, 0, 0, 0, 0 },
    { SYS_sendmsg, EAGAIN | STARVED, 1, 0, "sendmsg EAGAIN and no memory", 0, 0, 0, 0, 0 },
    { SYS_connect, ECONNREFUSED, 1, 0, "connect ECONNREFUSED", 0, 0, 0, 0, 0 },
    { SYS_poll, EINTR, 1, 0, "poll EINTR", 0, 0, 0, 0, 0 },
    { SYS_poll, ENOMEM, 1, 0, "poll ENOMEM", 0, 0, 0, 0, 0 },
    { SYS_clock_gettime, EINVAL, 1, 0, "clock_gettime EINVAL (the system call: the library's deadlines)", 0, 0, 0, 0, 1 },
    { SYS_getsockopt, ENOBUFS, 1, 0, "getsockopt ENOBUFS", 0, 0, 0, 0, 0 },
    { SYS_shutdown, ENOTCONN, 1, 0, "shutdown ENOTCONN", 0, 0, 0, 0, 0 },
    { SYS_read, EAGAIN, 1, 0, "read EAGAIN", 0, 0, 0, 0, 0 },
    { SYS_clone3, EAGAIN, 2, 0, "clone3 EAGAIN (two workers)", 0, 0, 0, 0, 0 },
    { SYS_sched_getaffinity, EINVAL, 0, 0, "sched_getaffinity EINVAL (one worker per CPU)", 0, 0, 0, 0, 0 },
    { SYS_io_uring_setup, ENOMEM, 1, HTTPASM_SERVER_URING, "io_uring_setup ENOMEM", 0, 0, 0, 0, 0 },
    { SYS_io_uring_setup, ENOMEM, 2, HTTPASM_SERVER_URING, "io_uring_setup ENOMEM (two workers: one on epoll)", 0, 0, 0, 0, 0 },
    { SYS_mmap, ENOMEM, 1, HTTPASM_SERVER_URING, "mmap ENOMEM (io_uring)", 0, 0, 0, 0, 0 },
    /* (M5's merge of phase G, 2026-12-12) the upstream client's mapped input growing (upstream.asm's input_grow: since
     * 2026-12-14 /vast's 17 MiB answer growing /huge's kept 2 MiB mapping, upstream_steps) - the one mremap the scenario
     * makes itself; glibc's realloc may make others for its own mapped blocks, whose failure it answers by moving the
     * block */
    { SYS_mremap, ENOMEM, 1, 0, "mremap ENOMEM (the upstream client's mapped input)", 0, 0, 0, 0, 0 },
    /* (M4 step 6b) QUIC's datapath: the UDP sockets' batched receives and sends (udp.asm: EINTR retried, EAGAIN the
     * socket drained or full, ENOBUFS a full queue dropped, EIO a route without GSO - its message sent again datagram
     * by datagram and segmentation off for the start -, EMSGSIZE one message dropped), the workers' microsecond waits
     * (EINTR no events, ENOSYS epoll_wait from then on), and two workers' steering program attached to their groups */
    { SYS_recvmmsg, EINTR, 1, 0, "recvmmsg EINTR", 0, 0, 1, 0, 0 },
    { SYS_recvmmsg, EAGAIN, 1, 0, "recvmmsg EAGAIN", 0, 0, 1, 0, 0 },
    { SYS_recvmmsg, ENOMEM, 1, 0, "recvmmsg ENOMEM", 0, 0, 1, 0, 0 },
    { SYS_sendmmsg, EINTR, 1, 0, "sendmmsg EINTR", 0, 0, 1, 0, 0 },
    { SYS_sendmmsg, EAGAIN, 1, 0, "sendmmsg EAGAIN", 0, 0, 1, 0, 0 },
    { SYS_sendmmsg, ENOBUFS, 1, 0, "sendmmsg ENOBUFS", 0, 0, 1, 0, 0 },
    { SYS_sendmmsg, EIO, 1, 0, "sendmmsg EIO (a route without GSO)", 0, 0, 1, 0, 0 },
    { SYS_sendmmsg, EMSGSIZE, 1, 0, "sendmmsg EMSGSIZE", 0, 0, 1, 0, 0 },
    { SYS_epoll_pwait2, EINTR, 1, 0, "epoll_pwait2 EINTR", 0, 0, 1, 0, 0 },
    { SYS_epoll_pwait2, ENOSYS, 1, 0, "epoll_pwait2 ENOSYS (a kernel before 5.11)", 0, 0, 1, 0, 0 },
    { SYS_setsockopt, ENOMEM, 2, 0, "setsockopt ENOMEM (two workers: the steering program)", 0, 0, 0, 0, 0 },
    { SYS_recvmmsg, EINTR, 1, HTTPASM_SERVER_URING, "recvmmsg EINTR (io_uring)", 0, 0, 1, 0, 0 },
    { SYS_recvmmsg, ENOMEM, 1, HTTPASM_SERVER_URING, "recvmmsg ENOMEM (io_uring)", 0, 0, 1, 0, 0 },
    /* HTTPS first: the TLS layers' own calls among each one's first SWEEP_LIMIT (records read
     * into tlsc.tin and the client's, sent from tout and the engine's output, close_notify's
     * shutdown, the handshakes' draws) */
    { SYS_recvfrom, EINTR, 1, 0, "recvfrom EINTR (HTTPS first)", 1, 0, 0, 0, 0 },
    { SYS_recvfrom, EAGAIN, 1, 0, "recvfrom EAGAIN (HTTPS first)", 1, 0, 0, 0, 0 },
    { SYS_recvfrom, ECONNRESET, 1, 0, "recvfrom ECONNRESET (HTTPS first)", 1, 0, 0, 0, 0 },
    { SYS_sendto, EINTR, 1, 0, "sendto EINTR (HTTPS first)", 1, 0, 0, 0, 0 },
    { SYS_sendto, EAGAIN, 1, 0, "sendto EAGAIN (HTTPS first)", 1, 0, 0, 0, 0 },
    { SYS_sendto, EPIPE, 1, 0, "sendto EPIPE (HTTPS first)", 1, 0, 0, 0, 0 },
    { SYS_shutdown, ENOTCONN, 1, 0, "shutdown ENOTCONN (HTTPS first)", 1, 0, 0, 0, 0 },
    { SYS_getrandom, EINTR, 1, 0, "getrandom EINTR", 1, 0, 0, 0, 0 },
    { SYS_getrandom, EIO, 1, 0, "getrandom EIO", 1, 0, 0, 0, 0 },
    { SYS_recvfrom, EINTR, 1, HTTPASM_SERVER_URING, "recvfrom EINTR (HTTPS first, io_uring)", 1, 0, 0, 0, 0 },
    /* the trust stores' loaders (M3 step 6b), their step first */
    { SYS_openat, EMFILE, 1, 0, "openat EMFILE (trust stores first)", 0, 1, 0, 0, 0 },
    { SYS_openat, ENOENT, 1, 0, "openat ENOENT (trust stores first)", 0, 1, 0, 0, 0 },
    { SYS_read, EINTR, 1, 0, "read EINTR (trust stores first)", 0, 1, 0, 0, 0 },
    { SYS_read, EIO, 1, 0, "read EIO (trust stores first)", 0, 1, 0, 0, 0 },
    { SYS_getdents64, EINTR, 1, 0, "getdents64 EINTR (trust stores first)", 0, 1, 0, 0, 0 },
    { SYS_getdents64, EIO, 1, 0, "getdents64 EIO (trust stores first)", 0, 1, 0, 0, 0 },
    /* (M5's client, C5) what an entry is, and where a link leads */
    { SYS_fstat, EIO, 1, 0, "fstat EIO (trust stores first)", 0, 1, 0, 0, 0 },
    { SYS_readlinkat, EIO, 1, 0, "readlinkat EIO (trust stores first)", 0, 1, 0, 0, 0 },
    /* (M4 step 9d) The HTTP/3 client's own calls (client_quic.asm), its step first: its socket's opening (socket,
     * setsockopt's don't-fragment, connect, getsockname: each a connect's failure, -errno), its waits (poll EINTR made
     * again; ENOMEM ends the wait with its error), its datagrams' reads (recvmsg EINTR read again; ENOMEM gives the
     * connection up: the socket would stay readable) and sends (sendto EINTR sent again; ENOBUFS a datagram lost, which
     * QUIC sends again). The transient ones must leave its step answered (quic 1). (M4 step 12c: the reads are recvmsg,
     * which brings each datagram's ECN mark - recvfrom's entries here met nothing of the client's after that change, and
     * only the coverage gate's unrun .drain and .socket_failed told; no other code of the library calls recvmsg, and
     * the harness's own recv() is recvfrom.) */
    { SYS_socket, EMFILE, 1, 0, "socket EMFILE (the HTTP/3 client first)", 0, 0, 0, 1, 0 },
    { SYS_setsockopt, ENOMEM, 1, 0, "setsockopt ENOMEM (the HTTP/3 client first)", 0, 0, 0, 1, 0 },
    { SYS_connect, ENETUNREACH, 1, 0, "connect ENETUNREACH (the HTTP/3 client first)", 0, 0, 0, 1, 0 },
    { SYS_getsockname, ENOBUFS, 1, 0, "getsockname ENOBUFS (the HTTP/3 client first)", 0, 0, 0, 1, 0 },
    { SYS_poll, EINTR, 1, 0, "poll EINTR (the HTTP/3 client first)", 0, 0, 1, 1, 0 },
    { SYS_poll, ENOMEM, 1, 0, "poll ENOMEM (the HTTP/3 client first)", 0, 0, 0, 1, 0 },
    { SYS_recvmsg, EINTR, 1, 0, "recvmsg EINTR (the HTTP/3 client first)", 0, 0, 1, 1, 0 },
    { SYS_recvmsg, ENOMEM, 1, 0, "recvmsg ENOMEM (the HTTP/3 client first)", 0, 0, 0, 1, 0 },
    { SYS_sendto, EINTR, 1, 0, "sendto EINTR (the HTTP/3 client first)", 0, 0, 1, 1, 0 },
    { SYS_sendto, ENOBUFS, 1, 0, "sendto ENOBUFS (the HTTP/3 client first)", 0, 0, 1, 1, 0 },
};

/* lasting_call: one system call failed on every call for a whole child's scenario (part 2 of
 * the run): nr and err as sweep_entry's, name as the report prints it, and (M4 step 6b) quic
 * non-zero when QUIC must still be served under it (quic_must_serve) - a datapath that cannot
 * read or send at all ends the QUIC steps unserved, and outcome 14 is then the evidence - and
 * flags the scenario's server options (HTTPASM_SERVER_URING: the call under io_uring). */
struct lasting_call {
    int nr;
    int err;
    const char *name;
    int quic;
    uint16_t flags;
    int h3client; /* (M4 step 9d part 2) 1: the HTTP/3 client's step first (scenario_h3_client_first), so its own
                   * calls are the ones the failure meets: the scenario's earlier steps would otherwise end it first */
    int clock;    /* (M4 step 12e) 1: the hq-interop half adds a wait only time can end (scenario_clock_wait) - for the
                   * clock's own failure, the one entry where that wait proves something */
};

/* lasting_calls: part 2's list, at file scope so "faults lasting NAME" can run one alone. */
static const struct lasting_call lasting_calls[] = {
    { SYS_socket, EMFILE, "socket EMFILE", 0, 0, 0, 0 },         { SYS_bind, EADDRINUSE, "bind EADDRINUSE", 0, 0, 0, 0 },
    { SYS_listen, ENOBUFS, "listen ENOBUFS", 0, 0, 0, 0 },       { SYS_setsockopt, ENOMEM, "setsockopt ENOMEM", 0, 0, 0, 0 },
    { SYS_epoll_create1, EMFILE, "epoll_create1 EMFILE", 0, 0, 0, 0 }, { SYS_epoll_ctl, ENOMEM, "epoll_ctl ENOMEM", 0, 0, 0, 0 },
    { SYS_eventfd2, EMFILE, "eventfd2 EMFILE", 0, 0, 0, 0 },     { SYS_accept4, EMFILE, "accept4 EMFILE", 0, 0, 0, 0 },
    { SYS_recvfrom, ENOMEM, "recvfrom ENOMEM", 0, 0, 0, 0 },     { SYS_sendto, ENOBUFS, "sendto ENOBUFS", 0, 0, 0, 0 },
    { SYS_sendmsg, ENOBUFS, "sendmsg ENOBUFS", 0, 0, 0, 0 },     { SYS_connect, ECONNREFUSED, "connect ECONNREFUSED", 0, 0, 0, 0 },
    { SYS_clone3, EAGAIN, "clone3 EAGAIN", 0, 0, 0, 0 },         { SYS_clone, EAGAIN, "clone EAGAIN", 0, 0, 0, 0 },
    { SYS_shutdown, ENOTCONN, "shutdown ENOTCONN", 0, 0, 0, 0 }, { SYS_timerfd_create, EMFILE, "timerfd_create EMFILE", 0, 0, 0, 0 },
    { SYS_poll, ENOMEM, "poll ENOMEM", 0, 0, 0, 0 },             { SYS_clock_gettime, EINVAL, "clock_gettime EINVAL", 0, 0, 0, 1 },
    { SYS_getrandom, ENOSYS, "getrandom ENOSYS (no TLS handshake can draw)", 0, 0, 0, 0 },
    { SYS_openat, EACCES, "openat EACCES (no trust store reads)", 0, 0, 0, 0 },
    { SYS_getdents64, EIO, "getdents64 EIO (no directory lists)", 0, 0, 0, 0 },
    { SYS_fstat, EIO, "fstat EIO (no file says what it is)", 0, 0, 0, 0 },
    /* (M4 step 6b) QUIC's: no datagram ever read, none ever sent (both end the QUIC steps unserved), and no
     * microsecond wait - epoll_wait in milliseconds instead, under which QUIC must still be served. The reads
     * again under io_uring, whose polls a resting socket must not arm (worker_main's .uring_udp): one armed
     * at once would complete at once, its read fail at once, a core spun for the whole scenario */
    { SYS_recvmmsg, ENOMEM, "recvmmsg ENOMEM", 0, 0, 0, 0 },     { SYS_sendmmsg, ENOBUFS, "sendmmsg ENOBUFS", 0, 0, 0, 0 },
    { SYS_epoll_pwait2, ENOSYS, "epoll_pwait2 ENOSYS", 1, 0, 0, 0 },
    { SYS_recvmmsg, ENOMEM, "recvmmsg ENOMEM (io_uring)", 0, HTTPASM_SERVER_URING, 0, 0 },
    /* (M4 step 9d part 2, mutation testing's R4) The HTTP/3 client's own calls, its step first: a datagram it can
     * never take (recvmsg ENOMEM - (M4 step 12c) recvfrom before -: the socket stays readable, so polling again would
     * spin - it must give the connection up, qc_run's .socket_failed), a poll that always fails, sends the kernel
     * always refuses (each loss to QUIC: the client's timers end the connect). The client's step unanswered is no
     * failure here (quic 0):
     * that it ended, within the child's CPU limit, is what each must show. */
    { SYS_recvmsg, ENOMEM, "recvmsg ENOMEM (the HTTP/3 client first)", 0, 0, 1, 0 },
    { SYS_poll, ENOMEM, "poll ENOMEM (the HTTP/3 client first)", 0, 0, 1, 0 },
    { SYS_sendto, ENOBUFS, "sendto ENOBUFS (the HTTP/3 client first)", 0, 0, 1, 0 },
};

/* exhaustion_all: part 3 (this file's header) whole - the exhaustion on both backends, with the default and a
 * 50 ms idle timeout and (M4 step 6a) with both families, and the stop while the listeners rest.
 * Returns the checks that failed (each printed). */
static int exhaustion_all(void)
{
    return exhaustion(0, "epoll", 0, 0) + exhaustion(HTTPASM_SERVER_URING, "io_uring", 0, 0)
           + exhaustion(0, "epoll, 50 ms idle", 50, 0) + exhaustion(HTTPASM_SERVER_URING, "io_uring, 50 ms idle", 50, 0)
           + exhaustion(0, "epoll, both families", 0, 1) + exhaustion(HTTPASM_SERVER_URING, "io_uring, both families", 0, 1)
           + stop_while_resting(0, "epoll") + stop_while_resting(HTTPASM_SERVER_URING, "io_uring");
}

/* datapath_check: (M4 step 6b) part 5's send-path check: the scenario whole in one supervised
 * child whose sends meet a route that cannot segment (ROUTE_CANNOT: every message asking
 * for GSO refused with EIO, as the kernel refuses it) - and with eagain, one run of two messages
 * or more refused with EAGAIN as a full socket buffer refuses it, and the next taken in part
 * (notify_eagain). Every step must be served all the same (udp.asm sends a refused message's
 * datagrams one by one, QUIC's recovery sends a dropped run again), the worker must stop asking
 * for segmentation once it met the refusal (QW_GSO_OFF: only messages already queued in that
 * flush may meet it after), a refused run's rest must be dropped, not sent from its next message
 * (.drop_run: the rest would meet the same full buffer), and a partly taken run's rest sent again
 * from its next message. (M5's client, C5) The upstream client's workers must stop asking just so. Or the sends of both
 * meet another kernel: one that does not know UDP_SEGMENT (KERNEL_CANNOT) - everything served, each worker asking for
 * no train once it met the refusal -, or one that refuses each worker one train (ONE_TRAIN) - everything served, and the
 * same workers' later trains asked for as before: an address that has gone, or a link that got smaller, must not cost a
 * program its trains for the rest of its life. Those two kernels must have been asked whether they know the option.
 * Needs notify_seen mapped (the supervisor counts into it).
 *   rule    ROUTE_CANNOT, KERNEL_CANNOT or ONE_TRAIN.
 *   eagain  non-zero: the full buffer's run too (ROUTE_CANNOT's alone). Returns 0 when it held, else -1 (printed). */
static int datapath_check(int rule, int eagain)
{
    char how[128];
    const char *name = rule == KERNEL_CANNOT ? "a kernel that does not know UDP_SEGMENT"
                     : rule == ONE_TRAIN ? "a kernel that refuses each worker one train"
                     : eagain ? "a full send buffer on a route that cannot segment" : "a route that cannot segment";
    gso_counts = shared_longs(GSO_COUNTS);
    if (gso_counts == NULL)
        return -1;
    notify_nr = SYS_sendmmsg;
    notify_also[0] = SYS_sendmsg;
    notify_also[1] = rule == ROUTE_CANNOT ? -1 : SYS_getsockopt;
    notify_err = 0;
    notify_fail_at = 0;
    atomic_store(notify_seen, 0);
    notify_gso = rule;
    notify_eagain = eagain;
    quic_must_serve = 1;
    long whole = outcomes[0];
    int r = in_child(start_supervised, 0, how, sizeof how);
    notify_gso = 0;
    notify_eagain = 0;
    quic_must_serve = 0;
    notify_nr = notify_also[0] = notify_also[1] = -1;
    long refused = atomic_load(&gso_counts[GSO_REFUSED]), late = atomic_load(&gso_counts[GSO_LATE]);
    long after = atomic_load(&gso_counts[GSO_AFTER]), client = atomic_load(&gso_counts[GSO_CLIENT_REFUSED]);
    long client_late = atomic_load(&gso_counts[GSO_CLIENT_LATE]), client_after = atomic_load(&gso_counts[GSO_CLIENT_AFTER]);
    long asked = atomic_load(&gso_counts[GSO_ASKED]);
    long owed = atomic_load(&gso_counts[GSO_OWED]), paid = atomic_load(&gso_counts[GSO_PAID]);
    long runs = atomic_load(&gso_counts[GSO_EAGAIN]), inside = atomic_load(&gso_counts[GSO_INSIDE]);
    long partial = atomic_load(&gso_counts[GSO_PARTIAL]), elsewhere = atomic_load(&gso_counts[GSO_RESUMED_ELSEWHERE]);
    long ect0 = atomic_load(&gso_counts[GSO_ECT0]), wrong_ecn = atomic_load(&gso_counts[GSO_ECN_WRONG]);
    munmap((void *)gso_counts, sizeof(_Atomic long) * GSO_COUNTS);
    gso_counts = NULL;
    if (r != 0) {
        fprintf(stderr, "faults: %s: %s\n", name, how);
        return -1;
    }
    if (outcomes[0] == whole) {
        fprintf(stderr, "faults: %s: the scenario did not run whole\n", name);
        return -1;
    }
    if (refused == 0) {
        fprintf(stderr, "faults: %s: no send asked for GSO - nothing was tried\n", name);
        return -1;
    }
    if (late != 0) {
        fprintf(stderr, "faults: %s: %ld of the %ld sends refused for GSO came in a later flush than their worker's first "
                "refusal (it kept asking for segmentation)\n", name, late, refused);
        return -1;
    }
    if (paid != owed) {
        fprintf(stderr, "faults: %s: of %ld octets in the servers' trains refused, %ld went one datagram at a time on the same "
                "socket (the rest was lost)\n", name, owed, paid);
        return -1;
    }
    if (client == 0) {
        fprintf(stderr, "faults: %s: no send of the client's asked for GSO - nothing of it was tried\n", name);
        return -1;
    }
    if (client_late != 0) {
        fprintf(stderr, "faults: %s: %ld of the client's %ld trains refused came from a worker that had met a refusal "
                "before (it kept asking for segmentation)\n", name, client_late, client);
        return -1;
    }
    if (rule == ONE_TRAIN && (after == 0 || client_after == 0)) {
        fprintf(stderr, "faults: %s: after the one refused, the servers' workers sent %ld trains and the client's %ld (whoever "
                "sent none gave segmentation up for one train)\n", name, after, client_after);
        return -1;
    }
    if (rule != ROUTE_CANNOT && asked < 2) {
        fprintf(stderr, "faults: %s: the kernel was asked %ld times whether it knows the option, not by the server and the "
                "client both\n", name, asked);
        return -1;
    }
    if (eagain && runs == 0) {
        fprintf(stderr, "faults: %s: no send of two messages or more - no run was refused\n", name);
        return -1;
    }
    if (inside != 0) {
        fprintf(stderr, "faults: %s: the flush went on inside the run refused with EAGAIN (its rest sent, not dropped)\n",
                name);
        return -1;
    }
    if (eagain && partial == 0) {
        fprintf(stderr, "faults: %s: no second send of two messages or more - no run was taken in part\n", name);
        return -1;
    }
    if (elsewhere != 0) {
        fprintf(stderr, "faults: %s: the send after a run the kernel took in part did not go on from its next message "
                "(the run's rest not sent again)\n", name);
        return -1;
    }
    if (wrong_ecn != 0) {
        fprintf(stderr, "faults: %s: %ld messages asked for an ECN field other than Not-ECT or ECT(0), or for DSCP bits "
                "(a sender never marks CE, RFC 3168 5; the server marks ECT(0) alone)\n", name, wrong_ecn);
        return -1;
    }
    if (ect0 == 0) {
        fprintf(stderr, "faults: %s: no message asked for ECT(0) - the server's ECN testing (RFC 9000 13.4.2) never "
                "marked\n", name);
        return -1;
    }
    printf("faults: %s: the scenario served whole; %ld sends refused for GSO, each in the flush of its worker's first%s; "
           "%ld messages marked ECT(0), none CE, ECT(1) or DSCP\n", name, refused,
           eagain ? "; one run refused with EAGAIN, its rest dropped; one taken in part, its rest sent again" : "", ect0);
    printf("faults: %s: the client's trains refused: %ld, one to a worker; the kernel asked %ld times whether it knows "
           "the option; let through after a refusal: %ld of the servers', %ld of the client's\n", name, client, asked, after,
           client_after);
    return 0;
}

/* defer_check: (M4 step 6b) part 5's deferred-answer check: the scenario whole in one child
 * whose every deferred answer's first call meets an allocation failure and is given again
 * (defer_nomem, respond_later) - HTTP/1.1's, HTTP/2's and QUIC's /defer and /defer-big. A refusal
 * that posted nothing must leave the exchange answerable (exchange.asm), so every second call must
 * succeed and every step be served. Returns 0 when it held, else -1 (printed). */
static int defer_check(void)
{
    char how[128];
    defer_counts = shared_longs(2);
    if (defer_counts == NULL)
        return -1;
    defer_nomem = 1;
    quic_must_serve = 1;
    long whole = outcomes[0];
    int r = in_child(configure_nothing, 0, how, sizeof how);
    defer_nomem = 0;
    quic_must_serve = 0;
    long refused = atomic_load(&defer_counts[0]), answered = atomic_load(&defer_counts[1]);
    munmap((void *)defer_counts, sizeof(_Atomic long) * 2);
    defer_counts = NULL;
    if (r != 0) {
        fprintf(stderr, "faults: deferred answers refused for memory: %s\n", how);
        return -1;
    }
    if (outcomes[0] == whole) {
        fprintf(stderr, "faults: deferred answers refused for memory: the scenario did not run whole\n");
        return -1;
    }
    if (refused == 0 || answered != refused) {
        fprintf(stderr, "faults: deferred answers refused for memory: %ld refused, %ld of them answered by a second call\n",
                refused, answered);
        return -1;
    }
    printf("faults: deferred answers refused for memory: the scenario served whole; %ld refused, each answered by a second "
           "call\n", refused);
    return 0;
}

/* seal_child: (M5's client, C5) the scenario whole in one child, and how many steps of it asked for a buffer for whole records, into *steps, and how often all of
 * them, into *asked. refused: none ever gets one (seal_nomem). Returns 0 when the scenario was served whole, else -1 (printed). */
static int seal_child(int refused, int *steps, long *asked)
{
    char how[128];
    const char *name = refused ? "clients without a buffer for whole records" : "clients with a buffer for whole records";
    seal_counts = shared_longs(STEPS);
    if (seal_counts == NULL)
        return -1;
    seal_nomem = refused;
    quic_must_serve = 1;
    long whole = outcomes[0];
    int r = in_child(configure_nothing, 0, how, sizeof how);
    seal_nomem = 0;
    quic_must_serve = 0;
    *steps = 0;
    *asked = 0;
    for (int i = 0; i < STEPS; i++) {
        long here = atomic_load(&seal_counts[i]);
        *asked += here;
        *steps += here != 0;
    }
    munmap((void *)seal_counts, sizeof(_Atomic long) * STEPS);
    seal_counts = NULL;
    if (r != 0) {
        fprintf(stderr, "faults: %s: %s\n", name, how);
        return -1;
    }
    if (outcomes[0] == whole) {
        fprintf(stderr, "faults: %s: the scenario did not run whole\n", name);
        return -1;
    }
    return 0;
}

/* seal_check: (M5's client, C5) part 5's check of the clients' buffers for whole records: the scenario whole with them and - its requests answered all the same, for
 * the engine's own output does as well, in smaller records - without them. Four steps must have asked for one: the httpasm client's, the upstream client's
 * over HTTP/1.1, over HTTP/2, and through a proxy, or nothing was tried. Returns 0 when it held, else -1 (printed). */
static int seal_check(void)
{
    int steps, steps_without;
    long asked, refused;
    if (seal_child(0, &steps, &asked) != 0 || seal_child(1, &steps_without, &refused) != 0)
        return -1;
    if (steps < 4 || steps_without < 4) {
        fprintf(stderr, "faults: buffers for whole records: %d and %d steps asked for one, not four (is it still %d octets?)\n", steps, steps_without, SEAL_BUFFER);
        return -1;
    }
    printf("faults: buffers for whole records: %ld in %d steps, none kept by a client that waits; with all of them refused, %ld times, the scenario was served whole too\n", asked, steps, refused);
    return 0;
}

/* (2027-01-01) ---- An HTTP/2 connection with many requests open. */

/* STREAMS_OWN: so many active streams a connection has places for by itself (driver.inc's HA_H2_SLOTS: 100 requests and 32 pushes), and STREAMS_LARGE: so many in the first table that takes
 * their place (HA_H2_SLOTS_LARGE), each further one having twice as many. */
enum { STREAMS_OWN = 132, STREAMS_LARGE = 512 };

/* streams_heard: what a client of streams_child's has read: the answers' heads, the ends of their contents, the server's promises, a GOAWAY's code (-1: none came), and whether the server closed. */
struct streams_heard {
    int heads, ends, promises;
    long goaway;
    int closed;
};

/* streams_read: reads a connection's frames until so many heads and ends of contents have come, or a GOAWAY and the close behind it.
 *   fd     the connection; heads, ends  how many of each to wait for, the ones that were heard before among them;
 *   heard  what came so far, added to. Returns 0, or -1 when nothing came for 5 s, a frame was larger than this reader's room, or one came that has no place here. */
static int streams_read(int fd, int heads, int ends, struct streams_heard *heard)
{
    static unsigned char in[1 << 16];
    static size_t have;                         /* what is left of a frame that came in part: none at a connection's start, for each is read to its frames' ends */
    if (heard->heads == 0)
        have = 0;
    while (!heard->closed && (heard->goaway >= 0 || heard->heads < heads || heard->ends < ends)) {
        struct pollfd p = { .fd = fd, .events = POLLIN };
        if (have == sizeof in || poll(&p, 1, 5000) != 1)
            return -1;
        ssize_t got = recv(fd, in + have, sizeof in - have, 0);
        if (got <= 0) {
            heard->closed = 1;
            break;
        }
        have += (size_t)got;
        size_t at = 0;
        while (have - at >= 9) {
            size_t length = (size_t)in[at] << 16 | (size_t)in[at + 1] << 8 | in[at + 2];
            if (have - at < 9 + length)
                break;
            int type = in[at + 3], flags = in[at + 4];
            if (type == 1)                      /* HEADERS */
                heard->heads++;
            if (type == 5)                      /* PUSH_PROMISE */
                heard->promises++;
            if ((type == 0 || type == 1) && (flags & 1) != 0)
                heard->ends++;                  /* END_STREAM */
            if (type == 7)                      /* GOAWAY: the last stream's id, and the code */
                heard->goaway = (long)in[at + 9 + 4] << 24 | in[at + 9 + 5] << 16 | in[at + 9 + 6] << 8 | in[at + 9 + 7];
            if (type == 3 || type > 8)
                return -1;                      /* a reset stream: every request here is answered, or the connection ends */
            at += 9 + length;
        }
        have -= at;
        memmove(in, in + at, have);
    }
    return 0;
}

/* STREAMS_IDLE_MS: how long an idle connection may take to give its table back, whose worker looks once a second for states that nobody uses (HA_BUFFER_REST_MS). */
#define STREAMS_IDLE_MS 10000

/* streams_asked: one connection whose client opens so many requests that none of them ends: its SETTINGS give a stream a window of 0, and each answer has two octets of content, which wait.
 *   port      the server's; requests  how many, 1,100 at the most;
 *   refused   the table that gets no memory, by its places (refused_places), or 0: then every request must be answered, and its content come once the client's SETTINGS open the windows;
 *             and while the connection idles behind that, its table must go back, and one request more be served without it.
 * Returns 0 when it went as it has to, else -1 (printed). */
static int streams_asked(uint16_t port, int requests, size_t refused)
{
    static unsigned char out[24 + 15 + 9 + 7 + 1100 * 13];
    static const char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    static const unsigned char shut[] = { 0, 4, 0, 0, 0, 0 }, open_[] = { 0, 4, 0, 0, 0xff, 0xff };       /* SETTINGS_INITIAL_WINDOW_SIZE: 0, 65,535 */
    static const unsigned char first[] = { 0x82, 0x86, 0x84, 0x41, 1, 'a' }, next[] = { 0x82, 0x86, 0x84, 0xbe };   /* GET / of "a", which goes into HPACK's table */
    size_t length = sizeof preface - 1;
    memcpy(out, preface, length);
    put_frame_into(out, &length, 4, 0, 0, shut, sizeof shut);
    for (int i = 0; i < requests; i++)
        put_frame_into(out, &length, 1, 0x05, 2 * i + 1, i == 0 ? first : next, i == 0 ? sizeof first : sizeof next);     /* HEADERS, whole, and END_STREAM */
    atomic_store(&refused_places, refused);
    atomic_store(&places_refused, 0);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    struct streams_heard heard = { 0, 0, 0, -1, 0 };
    int result = -1;
    if (fd < 0 || connect(fd, (struct sockaddr *)&to, sizeof to) != 0 || send(fd, out, length, MSG_NOSIGNAL) != (ssize_t)length) {
        fprintf(stderr, "faults: many streams: no connection (%s)\n", strerror(errno));
    } else if (refused != 0) {
        /* The request for which there is no place ends the connection, and what the others were answered comes before that. Twice as many as the last table had is what the next one has. */
        int places = refused == STREAMS_LARGE ? STREAMS_OWN : (int)(refused / 2);
        int read = streams_read(fd, requests, 0, &heard);
        if (read != 0 || heard.heads != places || heard.goaway != 2 || !heard.closed || atomic_load(&places_refused) != 1)
            fprintf(stderr, "faults: many streams: %d of %d requests answered without memory for %zu places (%d have one), GOAWAY's code %ld, %s, %ld tables refused\n", heard.heads, requests,
                    refused, places, heard.goaway, heard.closed ? "closed" : "open", atomic_load(&places_refused));
        else
            result = 0;
    } else {
        int read = streams_read(fd, requests, 0, &heard);
        int early = heard.ends;
        length = 0;
        put_frame_into(out, &length, 4, 0, 0, open_, sizeof open_);
        if (read == 0 && send(fd, out, length, MSG_NOSIGNAL) == (ssize_t)length)
            read = streams_read(fd, requests, requests, &heard);
        int waited = 0;
        for (; read == 0 && atomic_load(&places_held) != 0 && waited < STREAMS_IDLE_MS; waited += 10)
            usleep(10000);
        length = 0;
        put_frame_into(out, &length, 1, 0x05, 2 * requests + 1, next, sizeof next);
        if (read == 0 && send(fd, out, length, MSG_NOSIGNAL) == (ssize_t)length)
            read = streams_read(fd, requests + 1, requests + 1, &heard);
        if (read != 0 || heard.heads != requests + 1 || early != 0 || heard.ends != requests + 1 || heard.goaway >= 0 || heard.closed)
            fprintf(stderr, "faults: many streams: %d of %d requests answered, %d contents before a window and %d in all, GOAWAY's code %ld, %s\n", heard.heads, requests + 1, early, heard.ends,
                    heard.goaway, heard.closed ? "closed" : "open");
        else if (waited >= STREAMS_IDLE_MS)
            fprintf(stderr, "faults: many streams: an idle connection still had the room of its %d streams after %d s\n", requests, STREAMS_IDLE_MS / 1000);
        else
            result = 0;
    }
    if (fd >= 0)
        close(fd);
    return result;
}

/* streams_promised: one connection with as many requests open as it has places for by itself, whose last one's handler wants to promise four more (/push). Each promise takes a place, and the table
 * that has one gets no memory: none is made, the handler hears so each time, and nothing else changes: every request is answered, and its content comes once the client opens the windows.
 *   port  the server's. Returns 0 when it went as it has to, else -1 (printed). */
static int streams_promised(uint16_t port)
{
    enum { PUSHES = 4 };                        /* (/push's, in handler) */
    static unsigned char out[24 + 15 + STREAMS_OWN * 20];
    static const char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    static const unsigned char shut[] = { 0, 4, 0, 0, 0, 0 }, open_[] = { 0, 4, 0, 0, 0xff, 0xff };       /* (as in streams_asked) */
    static const unsigned char first[] = { 0x82, 0x86, 0x84, 0x41, 1, 'a' }, next[] = { 0x82, 0x86, 0x84, 0xbe };
    static const unsigned char push[] = { 0x82, 0x86, 0x04, 5, '/', 'p', 'u', 's', 'h', 0xbe };
    size_t length = sizeof preface - 1;
    memcpy(out, preface, length);
    put_frame_into(out, &length, 4, 0, 0, shut, sizeof shut);
    put_frame_into(out, &length, 1, 0x05, 1, first, sizeof first);
    for (int i = 1; i < STREAMS_OWN - 1; i++)
        put_frame_into(out, &length, 1, 0x05, 2 * i + 1, next, sizeof next);
    put_frame_into(out, &length, 1, 0x05, 2 * STREAMS_OWN - 1, push, sizeof push);
    atomic_store(&refused_places, STREAMS_LARGE);
    atomic_store(&places_refused, 0);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    struct streams_heard heard = { 0, 0, 0, -1, 0 };
    int read = -1;
    if (fd >= 0 && connect(fd, (struct sockaddr *)&to, sizeof to) == 0 && send(fd, out, length, MSG_NOSIGNAL) == (ssize_t)length)
        read = streams_read(fd, STREAMS_OWN, 0, &heard);
    length = 0;
    put_frame_into(out, &length, 4, 0, 0, open_, sizeof open_);
    if (read == 0 && send(fd, out, length, MSG_NOSIGNAL) == (ssize_t)length)
        read = streams_read(fd, STREAMS_OWN, STREAMS_OWN, &heard);
    if (fd >= 0)
        close(fd);
    if (read == 0 && heard.heads == STREAMS_OWN && heard.ends == STREAMS_OWN && heard.promises == 0 && heard.goaway < 0 && !heard.closed && atomic_load(&places_refused) == PUSHES)
        return 0;
    fprintf(stderr, "faults: many streams: %d promises without a place for one (%ld refused); %d of %d requests answered, %d contents, GOAWAY's code %ld, %s\n", heard.promises,
            atomic_load(&places_refused), heard.heads, STREAMS_OWN, heard.ends, heard.goaway, heard.closed ? "closed" : "open");
    return -1;
}

/* streams_child: streams_check's child: a server whose clients may have 1,000 requests open on one connection, and five such connections: one that gets no first table, one that gets no second,
 * behind each one that gets what it asks for, and one whose server would promise more. And then no such server at all where the kernel gives no random number: an index whose places a client can foretell is a list, as long as the
 * client likes, and httpasm_server_create has to say so (-ENOSYS) and not to go without. Does not return: exits 0 when all went as it has to and every block came back, else 1 (printed).
 *   flags  the server's: its backend. */
static void streams_child(uint16_t flags)
{
    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.handler = handler;
    o.workers = 1;
    o.flags = flags;
    o.address4 = htonl(INADDR_LOOPBACK);
    o.h2.max_streams = 1000;
    blocks_reset();
    int error = 0, failed = 1;
    httpasm_server *s = httpasm_server_create(&o, &error);
    if (s != NULL && httpasm_server_start(s) == 0) {
        uint16_t port = httpasm_server_port(s);
        failed = streams_asked(port, STREAMS_OWN + 1, STREAMS_LARGE) != 0 || streams_asked(port, STREAMS_OWN + 1, 0) != 0
              || streams_asked(port, STREAMS_LARGE + 1, 2 * STREAMS_LARGE) != 0 || streams_asked(port, STREAMS_LARGE + 1, 0) != 0 || streams_promised(port) != 0;
        httpasm_server_stop(s);
    } else {
        fprintf(stderr, "faults: many streams: no server (%d)\n", error);
    }
    if (s != NULL)
        httpasm_server_destroy(s);
    if (fail_syscall(SYS_getrandom, ENOSYS) == 0) {
        s = httpasm_server_create(&o, &error);
        if (s != NULL || error != -ENOSYS) {
            fprintf(stderr, "faults: many streams: a server without a random number for their index: %s, error %d\n", s != NULL ? "made" : "refused", error);
            failed = 1;
        }
        if (s != NULL)
            httpasm_server_destroy(s);
        o.h2.max_streams = 0;                   /* (as many as by default need no index) */
        s = httpasm_server_create(&o, &error);
        if (s == NULL) {
            fprintf(stderr, "faults: many streams: no server of the default's without a random number that it does not need (%d)\n", error);
            failed = 1;
        } else {
            httpasm_server_destroy(s);
        }
    } else {
        fprintf(stderr, "faults: many streams: no filter for getrandom (%s)\n", strerror(errno));
        failed = 1;
    }
    exit(failed || blocks_left() != 0);
}

/* streams_check: part 5's check of an HTTP/2 connection with more requests open than it has places for by itself (streams_child), on one backend: a table for more that gets no memory ends that
 * connection where a request needed it, and nothing at all where a promise did.
 *   flags, backend  the server's flag for it, and its name for the report. Returns 0 when it held, else -1 (printed). */
static int streams_check(uint16_t flags, const char *backend)
{
    fflush(NULL);                               /* the child ends with exit(): see spawn */
    pid_t pid = fork();
    if (pid == 0) {
        signal(SIGALRM, hung_dump);
        alarm(60);
        streams_child(flags);
    }
    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "faults: many streams on a connection (%s): FAILED (status 0x%x)\n", backend, status);
        return -1;
    }
    printf("faults: many streams on a connection (%s): without memory for more places it ended with INTERNAL_ERROR behind its answers, and the next one was served; a promise was not made then, and "
           "nothing else changed; no such server without a random number\n", backend);
    return 0;
}

/* (2027-01-01) ---- HTTP/2 clients whose time is over while there is no memory to tell them so. */

/* LATE_REST_MS: how long late_child's server has nothing to do before it gets no more memory. Its worker looks for spare buffers once a second (HA_BUFFER_REST_MS) and gives back at the second
 * look what nobody had needed since the first, so whatever it has to say from then on needs a new one. LATE_MS: how long its clients are waited for, from when they connect, and LATE_PING_MS behind
 * how much silence one is asked for a sign of life: later, for all of them are silent, and the PING for which there is no memory would end the other two before their own time is looked at. */
enum { LATE_REST_MS = 2500, LATE_MS = 4500, LATE_PING_MS = 6500 };

/* late_owed: what the three clients of late_child's owe: a sign of life, the rest of a content, and the connection's window, for which an answer waits whose stream has its own. */
static const char *const late_owed[] = { "a sign of life", "a content", "a window" };

/* late_client: connects one of them, which does everything up to what it owes.
 *   port  the server's; owed  which of late_owed. Returns the connection, or -1 (printed). */
static int late_client(uint16_t port, int owed)
{
    static const char preface[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    static const unsigned char wide[] = { 0, 4, 0, 0x10, 0, 0 };                                    /* SETTINGS_INITIAL_WINDOW_SIZE: 1 MiB, past /big's 256 KiB */
    static const unsigned char post[] = { 0x83, 0x86, 0x84, 0x41, 1, 'a' };                         /* POST / of "a" */
    static const unsigned char big[] = { 0x82, 0x86, 0x04, 4, '/', 'b', 'i', 'g', 0x41, 1, 'a' };   /* GET /big */
    unsigned char out[128];
    size_t length = sizeof preface - 1;
    memcpy(out, preface, length);
    put_frame_into(out, &length, 4, 0, 0, wide, sizeof wide);
    if (owed == 1) {
        put_frame_into(out, &length, 1, 0x04, 1, post, sizeof post);                                /* HEADERS, whole, and no END_STREAM */
        put_frame_into(out, &length, 0, 0, 1, "some", 4);
    } else if (owed == 2) {
        put_frame_into(out, &length, 1, 0x05, 1, big, sizeof big);
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    if (fd < 0 || connect(fd, (struct sockaddr *)&to, sizeof to) != 0 || send(fd, out, length, MSG_NOSIGNAL) != (ssize_t)length) {
        fprintf(stderr, "faults: late clients: the one that owes %s has no connection (%s)\n", late_owed[owed], strerror(errno));
        if (fd >= 0)
            close(fd);
        return -1;
    }
    return fd;
}

/* late_child: late_check's child: a server with a time for each of the three, which gets no memory from before that time is over until they are gone; then it serves the next client. Does not return:
 * exits 0 when each connection ended without a word and every block came back, else 1 (printed).
 *   flags  the server's: its backend. */
static void late_child(uint16_t flags)
{
    enum { CLIENTS = sizeof late_owed / sizeof late_owed[0] };
    static char in[1 << 17];
    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.handler = handler;
    o.workers = 1;
    o.flags = flags;
    o.address4 = htonl(INADDR_LOOPBACK);
    o.h2.ping_delay_ms = LATE_PING_MS;
    o.times.keep_alive_ms = HTTPASM_NO_LIMIT;
    o.times.body_rate = o.times.answer_rate = 1000000000;       /* (a pace that nobody keeps: the grace is the time) */
    o.times.body_grace_ms = o.times.answer_grace_ms = LATE_MS;
    blocks_reset();
    int error = 0, failed = 1;
    httpasm_server *s = httpasm_server_create(&o, &error);
    if (s != NULL && httpasm_server_start(s) == 0) {
        uint16_t port = httpasm_server_port(s);
        int fds[CLIENTS];
        failed = 0;
        for (int i = 0; i < CLIENTS; i++) {
            fds[i] = late_client(port, i);
            failed |= fds[i] < 0;
        }
        usleep(LATE_REST_MS * 1000);
        for (int i = 0; i < CLIENTS && !failed; i++) {
            ssize_t got;
            while ((got = recv(fds[i], in, sizeof in, MSG_DONTWAIT)) > 0)
                ;                               /* its SETTINGS, and what the windows let through of the answer */
            if (got == 0 || errno != EAGAIN) {
                fprintf(stderr, "faults: late clients: the one that owes %s was closed before its time\n", late_owed[i]);
                failed = 1;
            }
        }
        atomic_store(&late_nomem, 1);
        for (int i = 0; i < CLIENTS && !failed; i++) {
            struct pollfd p = { .fd = fds[i], .events = POLLIN };
            ssize_t got = poll(&p, 1, 4 * LATE_MS) == 1 ? recv(fds[i], in, sizeof in, 0) : -1;
            if (got != 0) {
                fprintf(stderr, "faults: late clients: the one that owes %s %s without memory (%ld refused)\n", late_owed[i], got > 0 ? "was told so" : "stays", atomic_load(&late_refused));
                failed = 1;
            }
        }
        atomic_store(&late_nomem, 0);
        if (!failed && atomic_load(&late_refused) < CLIENTS) {
            fprintf(stderr, "faults: late clients: %ld blocks refused, not one at least for each of %d\n", atomic_load(&late_refused), CLIENTS);
            failed = 1;
        }
        for (int i = 0; i < CLIENTS; i++)
            if (fds[i] >= 0)
                close(fds[i]);
        static const char next[] = "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n";
        if (exchange_raw(port, next, sizeof next - 1) <= 0) {
            fprintf(stderr, "faults: late clients: nobody is served behind them\n");
            failed = 1;
        }
        httpasm_server_stop(s);
    } else {
        fprintf(stderr, "faults: late clients: no server (%d)\n", error);
    }
    if (s != NULL)
        httpasm_server_destroy(s);
    exit(failed || blocks_left() != 0);
}

/* LATE_H3_MS: how long the clients of late_h3_child are waited for, whatever they owe. (Nothing here is kept for later as over TCP: each answer has a block of its own.) LATE_H3_CLIENTS: how many they are. */
enum { LATE_H3_MS = 2000, LATE_H3_CLIENTS = 3 };

/* late_h3_owed: what they owe. */
static const char *const late_h3_owed[LATE_H3_CLIENTS] = { "the rest of a head", "the rest of a head, and a content", "its next request" };

/* late_h3_client: one of them connects and does everything up to what it owes.
 *   v  where it goes; port  the server's; owed  which of late_h3_owed. Returns 0, or -1 (printed). */
static int late_h3_client(struct qp_visitor *v, uint16_t port, int owed)
{
    static const uint8_t begun[] = { 0x01, 0x20 };      /* HEADERS, of 32 octets */
    static uint8_t head[256];                           /* POST / with a content of four octets */
    size_t length = qp_h3_head(head, "/", 4);
    if (qp_visit(v, &qp_client_h3, port, 10000) != 0) {
        fprintf(stderr, "faults: late clients over HTTP/3: the one that owes %s has no connection\n", late_h3_owed[owed]);
        return -1;
    }
    int64_t control = httpasm_quic_stream_open(v->quic, 1), encoder = httpasm_quic_stream_open(v->quic, 1);
    int refused = httpasm_quic_stream_write(v->quic, (uint64_t)control, qp_h3_control, sizeof qp_h3_control, 0)
                | httpasm_quic_stream_write(v->quic, (uint64_t)encoder, qp_h3_encoder_first, sizeof qp_h3_encoder_first, 0)
                | httpasm_quic_stream_write(v->quic, (uint64_t)encoder, qp_h3_encoder_rest, sizeof qp_h3_encoder_rest, 0);
    if (owed <= 1)
        refused |= httpasm_quic_stream_write(v->quic, (uint64_t)httpasm_quic_stream_open(v->quic, 0), begun, sizeof begun, 0);
    if (owed == 1)
        refused |= httpasm_quic_stream_write(v->quic, (uint64_t)httpasm_quic_stream_open(v->quic, 0), head, length, 0);
    if (refused)
        fprintf(stderr, "faults: late clients over HTTP/3: the one that owes %s could not say what it does not owe\n", late_h3_owed[owed]);
    return refused ? -1 : 0;
}

/* late_h3_child: late_check's child over HTTP/3: a server with one time for everything, which gets no memory from before that time is over until its clients know; then it serves the next one. Does not return: exits 0
 * when each lost what it has to lose, and no more, and every block came back, else 1 (printed).
 *   - The rest of a head: its request is reset (H3_INTERNAL_ERROR), for there is no 408. What the client's encoder has to know goes into the block that the server keeps for that since the encoder's first instruction. So
 *     the connection goes on, and has no request: its client idles, and once its time is over again the connection closes as any idle one does.
 *   - The same, and a content on a second request: that one finds the block gone, and the connection ends (H3_INTERNAL_ERROR), or the encoder would wait for that word for good.
 *   - The next request: the connection closes as it always does. A GOAWAY has room of its own.
 *   flags  the server's: its backend. */
static void late_h3_child(uint16_t flags)
{
    enum { NO_ERROR = 0x100, INTERNAL_ERROR = 0x102 };
    static struct qp_visitor clients[LATE_H3_CLIENTS];
    static uint8_t body[256];
    struct qp_visitor *head = &clients[0], *both = &clients[1], *idle = &clients[2];
    httpasm_server_options o;
    memset(&o, 0, sizeof o);
    o.handler = handler;
    o.workers = 1;
    o.flags = flags;
    o.address4 = htonl(INADDR_LOOPBACK);
    o.quic = qp_server_config();
    o.times.keep_alive_ms = o.times.head_ms = o.times.body_grace_ms = LATE_H3_MS;
    o.times.body_rate = 1000000000;             /* (a pace that nobody keeps: the grace is the time) */
    blocks_reset();
    int error = 0, failed = 1;
    httpasm_server *s = httpasm_server_create(&o, &error);
    if (s != NULL && httpasm_server_start(s) == 0) {
        uint16_t port = httpasm_server_port(s);
        int there = 0;
        failed = 0;
        for (; there < LATE_H3_CLIENTS && !failed; there++)
            failed = late_h3_client(&clients[there], port, there) != 0;
        for (uint64_t end = qp_now() + 200000; qp_now() < end && !failed;)      /* (what they said has come, and what they were told is acknowledged) */
            for (int i = 0; i < there; i++)
                qp_turn(&clients[i], 5);
        for (int i = 0; i < there && !failed; i++)
            if (clients[i].resets != 0 || clients[i].over) {
                fprintf(stderr, "faults: late clients over HTTP/3: the one that owes %s lost something before its time\n", late_h3_owed[i]);
                failed = 1;
            }
        atomic_store(&late_nomem, 1);
        for (uint64_t end = qp_now() + 4000 * LATE_H3_MS; qp_now() < end && !failed && !(head->resets && both->over && idle->over);)
            for (int i = 0; i < there; i++)
                qp_turn(&clients[i], 5);
        atomic_store(&late_nomem, 0);
        if (!failed && (head->resets != 1 || head->reset != INTERNAL_ERROR || head->over || !both->over || both->closed != INTERNAL_ERROR || !idle->over || idle->closed != NO_ERROR)) {
            for (int i = 0; i < there; i++)
                fprintf(stderr, "faults: late clients over HTTP/3: without memory the one that owes %s had %d streams reset (%#lx), and its connection %s (%#lx)\n", late_h3_owed[i], clients[i].resets,
                        (unsigned long)clients[i].reset, clients[i].over ? "ended" : "went on", (unsigned long)clients[i].closed);
            failed = 1;
        }
        if (!failed && atomic_load(&late_refused) < 4) {       /* three times a 408, and once the decoder's word */
            fprintf(stderr, "faults: late clients over HTTP/3: %ld blocks refused, not four at least\n", atomic_load(&late_refused));
            failed = 1;
        }
        if (!failed && (!qp_until(head, &head->over, 4 * LATE_H3_MS) || head->closed != NO_ERROR)) {
            fprintf(stderr, "faults: late clients over HTTP/3: whose request was reset without a 408 does not idle: its connection %s (%#lx)\n", head->over ? "ended" : "stays", (unsigned long)head->closed);
            failed = 1;
        }
        for (int i = 0; i < there; i++)
            qp_leave(&clients[i]);
        if (qp_h3(0, port, "/", NULL, 0, body, sizeof body, 10000, NULL, 0) < 0) {
            fprintf(stderr, "faults: late clients over HTTP/3: nobody is served behind them\n");
            failed = 1;
        }
        httpasm_server_stop(s);
    } else {
        fprintf(stderr, "faults: late clients over HTTP/3: no server (%d)\n", error);
    }
    if (s != NULL)
        httpasm_server_destroy(s);
    exit(failed || blocks_left() != 0);
}

/* late_check: part 5's check of clients whose time is over while there is no memory to tell them so, on one backend.
 *   child           late_child or late_h3_child: all of it, in a process of its own
 *   over, held      for the report: what they speak, and what held then
 *   flags, backend  the server's flag for it, and its name for the report. Returns 0 when it held, else -1 (printed). */
static int late_check(void (*child)(uint16_t), const char *over, const char *held, uint16_t flags, const char *backend)
{
    fflush(NULL);                               /* the child ends with exit(): see spawn */
    pid_t pid = fork();
    if (pid == 0) {
        signal(SIGALRM, hung_dump);
        alarm(60);
        child(flags);
    }
    int status = 0;
    if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "faults: late clients over %s (%s): FAILED (status 0x%x)\n", over, backend, status);
        return -1;
    }
    printf("faults: late clients over %s (%s): %s, and the next one was served\n", over, backend, held);
    return 0;
}

/* late_checks: late_check over HTTP/2 and over HTTP/3, on both backends. Returns how many did not hold. */
static int late_checks(void)
{
    static const char two[] = "without memory for a PING, a 408 or a reset each connection ended without a word";
    static const char three[] = "without memory for a 408 a request was reset and its client idled, and without any for its encoder's news its connection ended";
    return (late_check(late_child, "HTTP/2", two, 0, "epoll") != 0) + (late_check(late_child, "HTTP/2", two, HTTPASM_SERVER_URING, "io_uring") != 0)
         + (late_check(late_h3_child, "HTTP/3", three, 0, "epoll") != 0) + (late_check(late_h3_child, "HTTP/3", three, HTTPASM_SERVER_URING, "io_uring") != 0);
}

int main(int argc, char **argv)
{
    int failures = 0;
    char how[128];
    main_thread = 1;
    if (library_find() != 0) {
        fprintf(stderr, "faults: libhttpasm.so is not loaded under that name: its blocks could not be followed\n");
        return 1;
    }
    build_messages();
    if (build_tls() != 0) {
        fprintf(stderr, "faults: the library refused the HTTPS configurations\n");
        return 1;
    }
    /* (M4 step 9d) Tickets from the QUIC server's TLS configuration - quic_peer.h's, given its keys before qp_setup
     * initializes it (qp_setup sets every other field it reads): the HTTP/3 client's step then saves a session as each
     * ticket comes (qc_save_session's copy among the allocations swept). The other QUIC steps' clients take the tickets
     * and keep nothing. */
    static httpasm_tls13_ticket_keys quic_ticket_keys;
    uint8_t ticket_name[16], ticket_secret[32];
    if (httpasm_tls_random(NULL, ticket_name, sizeof ticket_name) != 0
        || httpasm_tls_random(NULL, ticket_secret, sizeof ticket_secret) != 0
        || httpasm_tls13_ticket_keys_add(&quic_ticket_keys, ticket_name, ticket_secret) != 0) {
        fprintf(stderr, "faults: the QUIC server's ticket key was refused\n");
        return 1;
    }
    qp_tls_server.ticket_keys = &quic_ticket_keys;
    /* (M4 step 6b) QUIC's configurations, once, before any count (children inherit them as made) */
    if (qp_setup() != 0 || build_quic_judged() != 0 || build_h3_upstream() != 0) {      /* ((C4b) and the upstream client's own, over quic_peer.h's; so are alone_steps') */
        fprintf(stderr, "faults: the library refused the QUIC configurations\n");
        return 1;
    }
    if (build_trust() != 0)
        return 1;
    atexit(remove_trust);
    if (argc == 5 && (strcmp(argv[1], "alloc-main") == 0 || strcmp(argv[1], "alloc-other") == 0)) {
        fail_role = strcmp(argv[1], "alloc-main") == 0 ? ROLE_SCENARIO : ROLE_OTHERS;
        fail_step = atoi(argv[2]);
        fail_site = site_address(argv[3]);
        fail_call = atol(argv[4]);
        if (fail_site == 0) {
            fprintf(stderr, "faults: no loaded object is named as in %s (OBJECT+OFFSET, as a report prints it)\n", argv[3]);
            return 1;
        }
        debug_alloc = 1;
        int r = scenario();
        printf("faults: the scenario with call %s from %s in step %s on %s failing returned %d\n", argv[4], argv[3], argv[2],
               fail_role == ROLE_SCENARIO ? "its own thread" : "the other threads", r);
        return 0;
    }
    if ((argc == 4 && (strcmp(argv[1], "call") == 0 || strcmp(argv[1], "call-from") == 0))
        || (argc == 5 && strcmp(argv[1], "call-from") == 0)) {
        /* faults call NAME K, faults call-from NAME SITE [K]: one run of the sweep (section 4) by its entry's name, the
         * K-th call - or the first, or K-th, from SITE - failing, in a supervised child as the sweep runs it (its 20 s alarm
         * too), the verdict printed: what a sweep report names, repeated alone (a CI log's "again:" line). */
        const struct sweep_entry *entry = NULL;
        for (size_t i = 0; i < sizeof sweep_entries / sizeof sweep_entries[0]; i++)
            if (strcmp(sweep_entries[i].name, argv[2]) == 0)
                entry = &sweep_entries[i];
        if (entry == NULL) {
            fprintf(stderr, "faults: no sweep entry is named '%s'\n", argv[2]);
            return 1;
        }
        notify_seen = mmap(NULL, sizeof *notify_seen, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (notify_seen == MAP_FAILED) {
            perror("faults: mmap");
            return 1;
        }
        scenario_workers = entry->workers;
        scenario_flags = entry->flags;
        scenario_https_first = entry->https;
        scenario_trust_first = entry->trust;
        scenario_h3_client_first = entry->h3client;
        quic_must_serve = entry->quic;     /* judged as the sweep judges it */
        notify_entry(entry);
        if (strcmp(argv[1], "call-from") == 0) {
            notify_fail_at = -1;
            notify_site = site_address(argv[3]);
            notify_site_passes = argc == 5 ? atol(argv[4]) - 1 : 0;
            if (notify_site == 0) {
                fprintf(stderr, "faults: no loaded object is named as in %s (OBJECT+OFFSET, as a report prints it)\n", argv[3]);
                return 1;
            }
        } else {
            notify_fail_at = atol(argv[3]);
        }
        int r = in_child(start_supervised, 0, how, sizeof how);
        printf("faults: %s, call %s failing: %s\n", entry->name, argv[3], r == 0 ? "the child ended by itself" : how);
        return r == 0 ? 0 : 1;
    }
    if (argc == 3 && strcmp(argv[1], "places") == 0) {
        /* faults places NAME: (C4b) one supervised run of an entry's scenario with nothing failing: whether a place's calls lie
         * among the sweep's numbers, for a path only a later call from it reaches. Exit 0 when the scenario ended by itself. */
        const struct sweep_entry *entry = NULL;
        for (size_t i = 0; i < sizeof sweep_entries / sizeof sweep_entries[0]; i++)
            if (strcmp(sweep_entries[i].name, argv[2]) == 0)
                entry = &sweep_entries[i];
        if (entry == NULL) {
            fprintf(stderr, "faults: no sweep entry is named '%s'\n", argv[2]);
            return 1;
        }
        notify_seen = shared_longs(1);
        call_sites = shared_longs(CALL_SITES_LONGS);
        if (notify_seen == NULL || call_sites == NULL)
            return 1;
        scenario_workers = entry->workers;
        scenario_flags = entry->flags;
        scenario_https_first = entry->https;
        scenario_trust_first = entry->trust;
        scenario_h3_client_first = entry->h3client;
        notify_entry(entry);
        notify_fail_at = 0;
        int r = in_child(start_supervised, 0, how, sizeof how);
        long places = atomic_load(&call_sites[CALL_SITES]);
        for (long i = 0; i < places && i < CALL_SITES; i++) {
            char where[160];
            site_name((uintptr_t)atomic_load(&call_sites[i]), where, sizeof where);
            printf("  %s: %ld calls, the first number %ld\n", where, atomic_load(&call_sites[CALL_SITES + 1 + i]),
                   atomic_load(&call_sites[2 * CALL_SITES + 1 + i]));
        }
        printf("faults: %s: %ld calls from %ld places; %s\n", entry->name, atomic_load(notify_seen), places,
               r == 0 ? "the scenario ended by itself" : how);
        return r == 0 ? 0 : 1;
    }
    if (argc == 3 && strcmp(argv[1], "sweep") == 0) {
        /* faults sweep NAME: (M4 step 6b) one entry of the sweep (section 4) whole - its count, then
         * each of its first SWEEP_LIMIT calls failing in a run of its own - and nothing else: a
         * mutation run's judge of one datapath's failures, seconds instead of the whole program's
         * minutes. Exit 0 when every child ended by itself (and served QUIC, for a quic entry). */
        const struct sweep_entry *entry = NULL;
        for (size_t i = 0; i < sizeof sweep_entries / sizeof sweep_entries[0]; i++)
            if (strcmp(sweep_entries[i].name, argv[2]) == 0)
                entry = &sweep_entries[i];
        if (entry == NULL) {
            fprintf(stderr, "faults: no sweep entry is named '%s'\n", argv[2]);
            return 1;
        }
        notify_seen = mmap(NULL, sizeof *notify_seen, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (notify_seen == MAP_FAILED) {
            perror("faults: mmap");
            return 1;
        }
        long runs = 0;
        int failed = sweep(entry, &runs);
        printf("faults: %s swept (%ld runs): %d children did not end by themselves; QUIC requests unserved: %ld; (M4 step 9d) "
               "the HTTP/3 client's step unanswered: %ld\n", entry->name, runs, failed, outcomes[14], outcomes[15]);
        return failed == 0 ? 0 : 1;
    }
    if (argc == 2 && strcmp(argv[1], "update-poll") == 0) {
        int r = update_poll_check();
        printf("faults: the key update's first poll failing: %s\n", r == 0 ? "answered -ENOMEM, the child ended by itself" : "FAILED");
        return r == 0 ? 0 : 1;
    }
    if (argc == 2 && strcmp(argv[1], "connects") == 0) {
        int r = (connect_check(CONNECT_MOVE) != 0) + (connect_check(CONNECT_RACE) != 0);
        printf("faults: two connects refused by their place: %s\n", r == 0 ? "each told to its request, the children ended by themselves" : "FAILED");
        return r == 0 ? 0 : 1;
    }
    if (argc == 3 && strcmp(argv[1], "lasting") == 0) {
        /* faults lasting NAME: (M4 step 6b) one call of part 2 by its name, failing on every call
         * for a whole child's scenario, judged as part 2 judges it. Exit 0 when the child ended by
         * itself (and served QUIC, for a quic call); the child's outcome is printed. */
        const struct lasting_call *call = NULL;
        for (size_t i = 0; i < sizeof lasting_calls / sizeof lasting_calls[0]; i++)
            if (strcmp(lasting_calls[i].name, argv[2]) == 0)
                call = &lasting_calls[i];
        if (call == NULL) {
            fprintf(stderr, "faults: no lasting call is named '%s'\n", argv[2]);
            return 1;
        }
        quic_must_serve = call->quic;
        scenario_flags = call->flags;
        scenario_h3_client_first = call->h3client;
        scenario_clock_wait = call->clock;
        int r = in_child(set_syscall, (long)call->nr << 16 | call->err, how, sizeof how);
        scenario_h3_client_first = 0;
        scenario_clock_wait = 0;
        int outcome = -1;
        for (int k = 0; k <= 100; k++)
            if (outcomes[k] != 0)
                outcome = k;
        printf("faults: %s failing on every call: %s (the scenario's outcome: %d)\n", call->name,
               r == 0 ? "the child ended by itself" : how, outcome);
        return r == 0 ? 0 : 1;
    }
    if (argc == 2 && (strcmp(argv[1], "gso") == 0 || strcmp(argv[1], "eagain") == 0 || strcmp(argv[1], "no-option") == 0
                      || strcmp(argv[1], "one-train") == 0)) {
        /* faults gso, faults eagain: (M4 step 6b) part 5's send-path checks alone; no-option, one-train: (C5) too */
        notify_seen = shared_longs(1);
        if (notify_seen == NULL)
            return 1;
        int rule = strcmp(argv[1], "no-option") == 0 ? KERNEL_CANNOT : strcmp(argv[1], "one-train") == 0 ? ONE_TRAIN : ROUTE_CANNOT;
        return datapath_check(rule, strcmp(argv[1], "eagain") == 0) == 0 ? 0 : 1;
    }
    if (argc == 2 && strcmp(argv[1], "defer-nomem") == 0)
        return defer_check() == 0 ? 0 : 1;     /* (M4 step 6b) part 5's deferred-answer check alone */
    if (argc == 2 && strcmp(argv[1], "seal") == 0)
        return seal_check() == 0 ? 0 : 1;      /* (M5's client, C5) part 5's check of the clients' buffers alone */
    if (argc == 2 && strcmp(argv[1], "streams") == 0)
        return streams_check(0, "epoll") + streams_check(HTTPASM_SERVER_URING, "io_uring") == 0 ? 0 : 1;    /* (2027-01-01) part 5's check of many streams alone */
    if (argc == 2 && strcmp(argv[1], "late") == 0)
        return late_checks() == 0 ? 0 : 1;          /* (2027-01-01) part 5's check of late clients alone */
    if (argc == 2 && strcmp(argv[1], "exhaustion") == 0)
        return exhaustion_all() == 0 ? 0 : 1;      /* faults exhaustion: part 3 alone (seconds, not minutes) */
    if ((argc == 2 || argc == 3) && strcmp(argv[1], "sites") == 0) {
        long main_count = 0;
        step_rest_ms = argc == 3 ? atoi(argv[2]) : 0;
        int r = count_runs(COUNT_RUNS, &main_count);
        print_sites(COUNT_RUNS);
        printf("faults: %d runs (%d), %ld allocations each on the scenario's thread\n", COUNT_RUNS, r, main_count);
        return r == 0 ? 0 : 1;
    }
    /* The count: COUNT_RUNS whole runs in this process (the parent's own allocations before and
     * after stay out of them). */
    long before = allocations, other_before = atomic_load(&other_allocations);
    long main_count = 0;
    int r = count_runs(COUNT_RUNS, &main_count);
    long other_count = (atomic_load(&other_allocations) - other_before) / COUNT_RUNS;
    printf("faults: the scenario runs whole (%d) %d times with %ld allocations each, %ld on its own thread and about %ld on the "
           "others, from %ld call sites of %d steps\n", r, COUNT_RUNS, (allocations - before) / COUNT_RUNS, main_count, other_count,
           seen_count, atomic_load(&step) + 1);
    if (r != 0 || plan_calls() != 0) {
        if (r == -1 || r == 0)
            fprintf(stderr, "faults: the site tables overflowed (SITES %d, SEEN %d, PLANNED %d): sites would go unfailed\n", SITES,
                    SEEN, PLANNED);
        return 1;
    }
    if (atomic_load(&lent_taken) < LENT_LEAST) {        /* (the last of those runs') */
        fprintf(stderr, "faults: a run in which nothing fails lent %ld answers, not %d at least: some step of theirs does not lend\n", atomic_load(&lent_taken), LENT_LEAST);
        return 1;
    }
    failures += run_parallel(planned, configure_nothing, set_fail_call, report_allocation);
    printf("faults: each of %ld calls from the %ld step sites failed in turn: %d children did not end by themselves\n", planned,
           seen_count, failures);

    int syscall_failures = 0;
    for (size_t i = 0; i < sizeof lasting_calls / sizeof lasting_calls[0]; i++) {
        quic_must_serve = lasting_calls[i].quic;
        scenario_flags = lasting_calls[i].flags;
        scenario_h3_client_first = lasting_calls[i].h3client;
        scenario_clock_wait = lasting_calls[i].clock;
        if (in_child(set_syscall, (long)lasting_calls[i].nr << 16 | lasting_calls[i].err, how, sizeof how) != 0) {
            fprintf(stderr, "faults: %s: %s\n", lasting_calls[i].name, how);
            syscall_failures++;
        }
    }
    quic_must_serve = 0;
    scenario_flags = 0;
    scenario_clock_wait = 0;
    scenario_h3_client_first = 0;
    printf("faults: %zu system calls failed in turn: %d children did not end by themselves\n",
           sizeof lasting_calls / sizeof lasting_calls[0], syscall_failures);
    /* 4. The k-th call of each system call (sweep_entries). */
    /* Not swept, measured 2026-11-26: io_uring_enter, whose completions run as the caller's
     * task work, which the notification's wait holds back - even a counting run, failing
     * nothing, hung (tests/native/cuts.c refuses it, in its seventh part); and the eventfd's write, which no kernel fails with EAGAIN below its
     * counter's 2^64 - 2 (a failing wake hung the stop, which waits for the woken worker). */
    /* The supervisor's count lives in memory the children share with this process. */
    notify_seen = mmap(NULL, sizeof *notify_seen, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (notify_seen == MAP_FAILED) {
        perror("faults: mmap");
        return 1;
    }
    long sweep_runs = 0;
    long before_sweep = outcomes[100];
    int sweep_failures = 0;
    for (size_t i = 0; i < sizeof sweep_entries / sizeof sweep_entries[0]; i++)
        sweep_failures += sweep(&sweep_entries[i], &sweep_runs);
    printf("faults: %zu system calls failed one call at a time (%ld runs): %d children did not end by themselves\n",
           sizeof sweep_entries / sizeof sweep_entries[0], sweep_runs, sweep_failures);
    int update_failure = update_poll_check() != 0;
    printf("faults: the key update's first poll failed by its place: %s\n", update_failure ? "FAILED" : "answered with its error");
    sweep_failures += update_failure;
    int connect_failures = (connect_check(CONNECT_MOVE) != 0) + (connect_check(CONNECT_RACE) != 0);
    printf("faults: a refused dial's next connect, and TCP's in a race, refused by their place: %s\n", connect_failures ? "FAILED" : "each told to its request");
    sweep_failures += connect_failures;
    if (outcomes[100] != before_sweep) {
        fprintf(stderr, "faults: %ld supervised children could not install the filter\n", outcomes[100] - before_sweep);
        sweep_failures++;
    }
    /* 5. (M4 step 6b) The datapath's own rules under the conditions they answer: a route that cannot segment,
     * a full send buffer, a deferred answer refused for memory; (M5's client, C5) clients without memory for whole records; (2027-01-01) an HTTP/2 connection without memory
     * for more streams, and a server without memory to tell its clients that their time is over. */
    int datapath_failures = (datapath_check(ROUTE_CANNOT, 0) != 0) + (datapath_check(ROUTE_CANNOT, 1) != 0)
                          + (datapath_check(KERNEL_CANNOT, 0) != 0) + (datapath_check(ONE_TRAIN, 0) != 0)
                          + (defer_check() != 0) + (seal_check() != 0) + (streams_check(0, "epoll") != 0) + (streams_check(HTTPASM_SERVER_URING, "io_uring") != 0)
                          + late_checks();

    printf("faults: the children's scenarios: %ld whole, %ld refused at create, %ld at start, %ld at the client's connect, "
           "%ld at its send; HTTPS: %ld at create, %ld at start, %ld at the client's TLS connect, %ld at its send; trust "
           "stores: %ld at load, %ld at load_system; CRL stores: %ld at load; fetches: %ld; online verifications: %ld; QUIC "
           "requests: %ld; (M4 step 9d) the HTTP/3 client: %ld; (M5's merge of phase G) the upstream client: %ld; the cookie "
           "store: %ld; the server with a ring: %ld; the server of one version: %ld; the server whose program judges: %ld; %ld without a filter; the most CPU a child used: %.2f s (the limit is %.1f s)\n",
           outcomes[0], outcomes[1], outcomes[2], outcomes[3], outcomes[4], outcomes[5], outcomes[6], outcomes[7], outcomes[8],
           outcomes[9], outcomes[10], outcomes[11], outcomes[12], outcomes[13], outcomes[14], outcomes[15], outcomes[16],
           outcomes[18], outcomes[19], outcomes[20], outcomes[21], outcomes[100], child_cpu_most, CHILD_CPU_LIMIT);

    int exhausted = exhaustion_all();
    return failures + syscall_failures + sweep_failures + datapath_failures + exhausted == 0 ? 0 : 1;
}
