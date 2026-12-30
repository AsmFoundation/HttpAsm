/*
 * quic_conn.c - fuzzes the QUIC connection (M4 step 4a-2: quic/quic_conn.asm, quic_recv.asm, quic_send.asm,
 * quic_ack.asm, quic_crypto.asm; step 4b: quic_stream.asm, quic_flow.asm - streams, flow control, DATAGRAM frames;
 * step 4c: quic_cid.asm, quic_path.asm - connection IDs, paths, migration, DPLPMTUD; step 4d: quic_rekey.asm - the key
 * update both ways, the idle timeout, PING; step 5a: quic_loss.asm - loss detection, the probe timeout, what lost and
 * probed packets carried sent again; step 5b: quic_cc.asm - the congestion window, the pacer, ECN; step 5c: CUBIC and
 * HyStart++; step 5d: quic_resume.asm - Careful Resume), both roles, fed datagrams as a network hands them over
 * (httpasm_quic_accept, httpasm_quic_receive) -
 * a hostile peer's datagrams, raw or sealed under the peer's real keys, after any prefix of a real connection between
 * our client and our server - each followed by the connection's own send and timers, its events taken by an
 * application (below).
 *
 * The input: its first octet names the mode (below, its value mod 6) and (5c) the connection's congestion controller and
 * slow start (its value / 6, mod 4: 0 NewReno and the standard slow start - the recording's own, so the seeds keep their
 * meaning -, 1 CUBIC and HyStart++, 2 CUBIC and the standard slow start, 3 NewReno and HyStart++: the prefix replays the
 * same, no congestion event and no CSS coming before the handshake ends) - and (5d) with (its value / 24) odd, Careful
 * Resume: a server configured with HTTPASM_QUIC_CF_RESUME (and a claims register), armed at accept white-box as a NEW_TOKEN
 * token with an observation would arm it (saved_cwnd 400 datagrams, saved_rtt 1.5 ms, the observation's time the
 * accept's: the token's own judging - ha_quic_cr_arm - is the C# tests'; the fuzzer's subject is the phases under a
 * hostile peer), its application writing a 192 KiB response on a stream of its own once CONNECTED, so its window fills
 * and the jump comes; a client's variant is the same as without - and (5e) with (its value / 48) odd, a flight of 16
 * (config.flight: the Application space's ring of 16 sent records, its frame ring of 32, full again and again, every
 * release path wrapping them) - and (C4g) from 96 on, a reassembly pool of one block (config.reassembly) that grows into
 * config.room's memory, the harness's own (below: "The room"), which from 192 on refuses every other request; then
 * segments until the input ends, each one
 * datagram given to the connection under test, after which it sends what it owes and runs its timers. A segment's
 * first octet h says what the datagram is:
 *   h < 0x80          raw: a 2-octet big-endian length and that many octets (cut to what remains); (4c) a length of 0
 *                     is the application acting instead, its turn after (h & 7): a client's 1 probe of its other path,
 *                     2 move there, 3 move back to its first path (a server makes none); (4d) either role's 4 key
 *                     update (httpasm_quic_update_keys), 5 PING (httpasm_quic_ping), 6 silence for 31 seconds (past
 *                     the 30-second idle timeout: the turn's expire ends the connection unless the PTO floor holds
 *                     it), 7 silence until the connection's own deadline (httpasm_quic_deadline, when within 10
 *                     minutes: an ACK's delay, the previous key generation's end, the idle timeout's - its timers on
 *                     time); and 0 sets the generation (h >> 3) & 3 the forged peer's 1-RTT packets go under from now
 *                     on (RFC 9001 6.1: the next secrets of the one setup's recording captured, the Key Phase bit
 *                     the generation's low bit, header protection the first generation's: 6), its turn not taken;
 *   0x80 <= h < 0xC0  sealed: the level (h & 3: 0 Initial, 2 Handshake, 1 and 3 1-RTT), a 2-octet packet number, a
 *                     2-octet length and that many octets of frames, which the harness seals into one packet of that
 *                     level from the peer - the peer's IDs, its write key for the level as setup's recording made it -
 *                     an Initial padded to 1,200 octets (a server takes no Initial in a smaller datagram), and with
 *                     h & 4 a second sealed packet's segment coalesced after it in the same datagram (the next
 *                     segment, if sealed too); (4c) with h & 0x20 a 1-RTT packet goes to the newest ID the connection
 *                     told (NEW_ID) instead of its handshake ID;
 *   h >= 0xC0         the recorded peer's next datagram (no octets of its own), so a mutation's one octet goes on
 *                     through the real handshake's states; (5a) with h & 0x20 that datagram is lost on the way - taken
 *                     off the recording and never delivered - so the connection sees the peer's later datagrams across
 *                     the gap (their acknowledgments past its packets the lost one acknowledged, their CRYPTO past a
 *                     hole) and its recovery runs: losses declared, probe timeouts, frames sent again.
 * (5b) Each datagram arrives with an ECN mark (httpasm_quic_receive's and _accept's ecn): a recorded datagram with the
 * mark its burst asked for (setup's recording ran over an ECN-capable network) - or, when a recorded or a raw segment's
 * h & 3 is not 0, that mark (1 ECT(1), 2 ECT(0), 3 CE: a path that remarks, a congested router, a peer that lies); a
 * sealed segment's Not-ECT.
 * (4c) Each datagram comes on the path h's bits 3-4 name, of the role's four: its first path; the peer's other port (a
 * NAT rebinding); a server's: an IPv6 address of the client's, a client's: its own other port (where it probes and
 * moves); the first path with no local address (family 0, matching any).
 * Each datagram arrives 1 ms after the one before; the connection's send gets a guarded 16 KiB, its expire the time.
 * The calls' events arrays: HTTPASM_QUIC_EVENTS_MIN during the prefix (as setup's recording gave), then 8, 12 or 16 by
 * the segment's place (each call's data events take all but HTTPASM_QUIC_EVENTS_RESERVE: a small array makes stream
 * data wait in the pool and news wait for a later call).
 * The application (4b), the same in setup's recording and in every replay, so a prefix reproduces the recorded states:
 * a client, once CONNECTED, opens a bidirectional stream with a 300-octet request and its FIN, a unidirectional one with
 * 100 octets and its FIN, and sends an 8-octet DATAGRAM; every STREAM event's octets are consumed at once; a server
 * echoes each STREAM event's octets on the client's bidirectional streams back on the same stream (its FIN with them)
 * and each DATAGRAM back - from an arena of the role's that outlives the connection (the library references what it
 * is given until it is acknowledged).
 * The modes (the prefix replayed before the segments: setup records a whole connection between our client and our
 * server, each drawing from a counter reset for every connection, and each delivery followed by the receiver's send -
 * so replaying one side's deliveries in order reproduces its states exactly):
 *   0  our server before any datagram: the first segment goes to accept (a refused one ends the input);
 *   1  our server after the client's first flight (accepted, its own flight sent);
 *   2  our server after every datagram of the client's (connected, confirmed);
 *   3  our client with its first flight sent;
 *   4  our client after the server's first flight;
 *   5  our client after every datagram of the server's (connected, confirmed, its token and tickets taken).
 * The configurations: the server's TLS an Ed25519 key (the TLS fuzzers' fuzz key), ALPN h3, ticket keys, a fixed
 * clock; its QUIC a reset key, an address token key, versions 1 and 2, grease_quic_bit; the client's versions 1 and 2,
 * its first flight in version 1; both with the tests' usual transport parameters.
 * For every input, at every CPU tier, it requires:
 *   - each receive's answer: -1 exactly when the connection was closed, else the events written (the array's size at
 *     most), each of a kind the role gives (NEW_TOKEN and SESSION a client's alone), and over the connection's life
 *     CONNECTED once at most and CLOSED once at most;
 *   - (4b) each stream's events by its kind's rules: STREAM never on our own unidirectional stream, each at the offset
 *     where the stream's octets told so far end (no gap, no octet twice), nothing after its FIN, octets behind a
 *     non-NULL pointer; STREAM_RESET never on our unidirectional stream, STOP_SENDING and ACKED never on the peer's;
 *     ACKED's count never going back; a DATAGRAM's payload under max_datagram_frame_size (1,200); the application's
 *     consumption of octets just told accepted while the connection is open;
 *   - (4c) each NEW_ID's number told once, its ID 8 octets; RETIRED_ID only of the handshake's ID (0) or one told,
 *     each once; PATH_VALIDATED and MIGRATED carrying a path, PATH_VALIDATED's flags EF_FAILED at most, a server's
 *     MIGRATED the peer's move (EF_PEER) or its revert (EF_REVERTED), a client's its own, a revert or the preferred
 *     address's; httpasm_quic_probe and _migrate answering 0 or -1;
 *   - (5a) after every call, recovery's counts exactly what its records say (white-box, as the C# tests' QuicLossHarness:
 *     conn.inc's offsets, the build failing when HTTPASM_QUIC_CONNECTION_SIZE moves): the bytes in flight the in-flight
 *     records not released, each space's ack-eliciting count its ack-eliciting records not released but DPLPMTUD probes
 *     and another path's probing packets - whatever order acknowledgments, losses, probe timeouts and discards come in;
 *     (5b) the congestion window never under two 1,200-octet datagrams (RFC 9002 7.2-4's floor, at the smallest PLPMTU)
 *     - (5c) one under CUBIC (RFC 9438 4.6-7#1: an ECN-CE count's cut goes down to one) - and (5c) never past 2^48
 *     octets, the pacer's bucket never past the initial window at the largest PLPMTU (14,720), ECN's state one of its
 *     four, and each space's validated counts within what was marked (ECT(0) no more than our marked packets, ECT(1)
 *     none); (5c) HyStart++'s state slow start or CSS, its CSS rounds under five while it runs (the threshold
 *     infinite); CUBIC's flags its two, |K| below 2^32 us, W_est never past 2^48 octets, the ECN hold's doublings 30 at
 *     most; (5d) Careful Resume's phase one of its five and its flags its three; without HTTPASM_QUIC_CF_RESUME no phase
 *     and no observation; the set unchanged while a phase runs; the Unvalidated Phase's window the jump, min(saved_cwnd /
 *     2, 2^48); PipeSize within the window's ceiling; Safe Retreat's window never raised from one call to the next; the
 *     value a token last carried none, or four initial windows of the smallest PLPMTU or more (48,000 octets);
 *     each burst's mark Not-ECT or ECT(0);
 *   - (4d) httpasm_quic_update_keys answering 0 or -1; httpasm_quic_ping 0 exactly when the connection is connected,
 *     else -1; a CLOSED with EF_IDLE carrying that flag alone, no error and no frame type, the connection closed by
 *     then (an idle timeout ends it at once: no closing or draining); a connection closed only once CLOSED was told
 *     (an application frees its state on that event: one never told would leak it);
 *   - the state within HANDSHAKE..CLOSED and never going back;
 *   - each send's answer: -1 exactly when closed, else at most the room, and its burst saying how: count datagrams of
 *     size octets (1,472 at most: the link MTU's 1,500 less IPv4's and UDP's headers, 4c's DPLPMTUD probes), the last
 *     one possibly shorter, length in all; (4c) its path an IPv4 or IPv6 one, its flow label 0 on IPv4 and 20 bits not 0
 *     on IPv6; httpasm_quic_max_datagram 1,200 to 1,472 while open;
 *   - the same answers, events, states and output octets at every tier;
 *   - no read past a datagram (each placed against an inaccessible page, copied afresh: packets are opened in place)
 *     and no write past the connection's memory or the output (each ends against an inaccessible page);
 *   - (2026-12-30) of a server that has every address proven first (HTTPASM_QUIC_CF_RETRY), given each server input's first datagram before the one under
 *     test is: never a connection, for no input holds a token sealed under its key - accept answers -1 or -3, the same at every tier, and leaves the
 *     datagram as it came;
 *   - (C4g) of the room's memory: no write past what was asked for (it ends against an inaccessible page), no touch of it once it
 *     was given back (inaccessible from then on), two blocks out at most (the pool's and the one it left, told from until
 *     the next call), and none once the connection was wiped.
 * With HTTPASM_FUZZ_SEEDS set to a directory, setup also writes the seeds there: for each mode its recorded continuation
 * spelled out as raw segments, and its 0xC0 form - (5c) under CUBIC with HyStart++ too, and (5d) the server modes' with
 * Careful Resume - and (C4g) a stream's pieces that make the pool of one block grow, for each connected mode.
 */
#include "fuzz.h"

#include <errno.h>
#include <sys/stat.h>

/* The fuzz key: PKCS#8 Ed25519 and its self-signed certificate (tls_quic.c's: a fuzz key, nothing else signs with it). */
static const uint8_t key_der[48] = {
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
    0x05, 0x55, 0x06, 0x5a, 0xde, 0x7a, 0x65, 0xe3, 0x96, 0x71, 0x53, 0x36, 0x26, 0x7d, 0x7b, 0x22,
    0xc8, 0x82, 0xde, 0x0a, 0xa2, 0xd4, 0x8a, 0xc0, 0x61, 0x68, 0xee, 0x4e, 0x6e, 0x82, 0xa8, 0x41,
};
static const uint8_t cert_der[312] = {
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

static const uint8_t h3[] = { 2, 'h', '3' };
static const uint8_t reset_key[32] = { 0x52, 0x45, 0x53, 0x45, 0x54, 0x20, 0x6b, 0x65, 0x79, 0x20, 0x66, 0x6f, 0x72, 0x20, 0x66, 0x75,
                                       0x7a, 0x7a, 0x69, 0x6e, 0x67, 0x20, 0x6f, 0x6e, 0x6c, 0x79, 0x2e, 0x2e, 0x2e, 0x2e, 0x2e, 0x21 };
static const uint8_t token_octets[16] = { 't', 'o', 'k', 'e', 'n', 's', ' ', 'f', 'o', 'r', ' ', 'f', 'u', 'z', 'z', '!' };

/* The time setup's connection starts at (microseconds: the QUIC clock), and the step between datagrams; (4b) the
 * largest events array a call gets, an application's arena, the streams a run's checks follow, a DATAGRAM frame's
 * largest size both sides take. */
enum { START = 1000000000, STEP = 1000, OUT_ROOM = 16384, RECORDED_MAX = 64, DATAGRAM_MAX = 1500, MIN_DATAGRAM = 1200,
       SENDS_MAX = 64, EVENTS_MAX = 16, ARENA = 64 * 1024, SEEN_MAX = 64, DATAGRAM_FRAME_MAX = 1200,
       UDP_MAX = 1472 };                            /* (4c) the default link MTU of 1,500 less IPv4's and UDP's headers */

static httpasm_private_key key;
static httpasm_tls13_server_config tls_server;
static httpasm_tls13_client_config tls_client;
static httpasm_tls13_ticket_keys ticket_keys;
static uint8_t certificate[1024];
static httpasm_aes_gcm_key token_key __attribute__((aligned(16)));
static httpasm_quic_config server_config, client_config;
/* (5c) The configurations the connection under test runs, by the input's first octet / 6 mod 4: [0] the recording's
 * (NewReno, the standard slow start), [1] CUBIC and HyStart++, [2] CUBIC and the standard slow start, [3] NewReno and
 * HyStart++ - config_init's copies of server_config and client_config (the same memory: congestion control's state is a
 * connection's whatever the controller) - and (5d) [4] to [7] the same with Careful Resume on the server (first octet / 24
 * odd), and (5e) [8] to [15] the first eight with a flight of 16 (first octet / 48 odd: less memory - memory_room holds
 * it), and (C4g) [16] to [31] the first sixteen with a pool of one block and config.room (first octet 96 or more: less
 * memory again). test_config: the current input's, for the role under test. */
static httpasm_quic_config server_variants[32], client_variants[32];
static const httpasm_quic_config *test_config;
/* (2026-12-30) The recording's server, but that it has every address proven first (HTTPASM_QUIC_CF_RETRY): what a first datagram gets of it, deliver asks. */
static httpasm_quic_config proof_config;
static const uint32_t variant_cc[4] = { HTTPASM_QUIC_CC_NEWRENO, HTTPASM_QUIC_CC_CUBIC, HTTPASM_QUIC_CC_CUBIC,
                                        HTTPASM_QUIC_CC_NEWRENO };
static const uint32_t variant_slow_start[4] = { HTTPASM_QUIC_SLOW_START_STANDARD, HTTPASM_QUIC_SLOW_START_HYSTART,
                                                HTTPASM_QUIC_SLOW_START_STANDARD, HTTPASM_QUIC_SLOW_START_HYSTART };
static uint64_t server_counter, client_counter;     /* each role's draws: reset for every connection */
/* (5d) Careful Resume's claims register (config.resume_claims: a 0-RTT replay filter's shape) - required by config_init with
 * HTTPASM_QUIC_CF_RESUME, unused by the white-box arming - and the large response its variants' server writes. */
static uint8_t resume_claims[64 + 8 * 64] __attribute__((aligned(64)));
static uint8_t response[192 * 1024];
static int resuming;                                /* the current input's server resumes (its variant's) */
static httpasm_quic_connection under_test __attribute__((aligned(16)));
static uint8_t *memory_room;                        /* the larger role's memory, its end against a guard page */
static size_t room_size;
static uint8_t *out;                                /* the sends' room, against a guard page */

/* The recording (setup's): every datagram in the order it was delivered, its sender, and when. */
struct datagram {
    int from_client;
    uint32_t ecn;                                   /* (5b) the mark its burst asked for (burst.ecn) */
    uint64_t time;
    size_t length;
    uint8_t octets[DATAGRAM_MAX];
};
static struct datagram recorded[RECORDED_MAX];
static size_t recorded_count;

/* The peer's side as each mode's sealed segments need it: its IDs, and its write secrets by level (captured while
 * the recording ran: a level's secrets are forgotten once its keys are discarded). */
struct peer {
    uint8_t scid[20];                               /* the peer's own ID (the packets' Source ID) */
    size_t scid_length;
    uint8_t secret[4][48];                          /* by level; Initial's from the client's first Destination ID */
    uint32_t suite[4];
    int have[4];
};
static struct peer of_client, of_server;            /* the client as a server's peer, the server as a client's */
static uint8_t original_dcid[20];
static size_t original_dcid_length;

/* draw: a role's random source, a counter's octets (the same at every tier, and in setup's recording).
 *   context  the role's counter; out, length  where the octets go. Returns 0. */
static int draw(void *context, uint8_t *octets, size_t length)
{
    uint64_t *counter = context;
    for (size_t i = 0; i < length; i++)
        octets[i] = (uint8_t)((++*counter * 0x9E3779B97F4A7C15ull) >> 56);
    return 0;
}

/* fuzz_clock: TLS's clock, a fixed instant (2027-01-01T00:00:00Z, ms).
 *   context  unused. */
static uint64_t fuzz_clock(void *context)
{
    (void)context;
    return 1798761600000ull;
}

/* guarded: size octets ending against an inaccessible page, another page before them (tls_quic.c's).
 *   size  the octets. Returns their start; aborts when the pages cannot be mapped. */
static uint8_t *guarded(size_t size)
{
    size_t pages = (size + FUZZ_PAGE - 1) / FUZZ_PAGE;
    uint8_t *map = mmap(NULL, (pages + 2) * FUZZ_PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (map == MAP_FAILED || mprotect(map, FUZZ_PAGE, PROT_NONE) != 0
        || mprotect(map + (pages + 1) * FUZZ_PAGE, FUZZ_PAGE, PROT_NONE) != 0)
        abort();
    return map + (pages + 1) * FUZZ_PAGE - size;
}

/* (C4g) The room: config.room of the variants whose pool is one block. What it gives ends against an inaccessible page and is
 * itself inaccessible from the moment it comes back, so a write past it or a use of what was given back ends the process
 * there. The blocks are kept for the next request of their size: the pool asks for few sizes. */
enum { ROOM_BLOCKS = 16 };
static struct { uint8_t *at; size_t size; int out; } room_blocks[ROOM_BLOCKS];
static int room_asked, room_refuses;                /* this input's requests; whether it refuses every other one */

/* room_pages: a block's pages, inaccessible or not.
 *   i  the block; access  mprotect's. Aborts when the kernel refuses. */
static void room_pages(size_t i, int access)
{
    size_t length = (room_blocks[i].size + FUZZ_PAGE - 1) / FUZZ_PAGE * FUZZ_PAGE;
    if (mprotect(room_blocks[i].at + room_blocks[i].size - length, length, access) != 0)
        abort();
}

/* room: gives memory, or takes it back (httpasm_quic_room_fn).
 *   context  unused; given  what comes back, or NULL; octets  what is asked for, or 0.
 *   Returns the memory asked for, NULL when it has none for this request, or when it took some back. */
static void *room(void *context, void *given, size_t octets)
{
    (void)context;
    size_t i = 0;
    int out = 0;
    if (given != NULL) {
        while (i < ROOM_BLOCKS && room_blocks[i].at != given)
            i++;
        FUZZ_CHECK(octets == 0 && i < ROOM_BLOCKS && room_blocks[i].out, "given back what was not out (%zu octets)", octets);
        room_pages(i, PROT_NONE);
        room_blocks[i].out = 0;
        return NULL;
    }
    FUZZ_CHECK(octets != 0 && octets < (64u << 20), "asked for %zu octets", octets);
    for (size_t j = 0; j < ROOM_BLOCKS; j++)
        out += room_blocks[j].out;
    FUZZ_CHECK(out < 2, "more asked for with %d blocks out", out);
    if (room_asked++ % 2 == 0 && room_refuses)
        return NULL;
    while (i < ROOM_BLOCKS && room_blocks[i].at != NULL && (room_blocks[i].out || room_blocks[i].size != octets))
        i++;
    FUZZ_CHECK(i < ROOM_BLOCKS, "a seventeenth block or size: %zu octets", octets);
    if (room_blocks[i].at == NULL) {
        room_blocks[i].at = guarded(octets);
        room_blocks[i].size = octets;
    }
    room_pages(i, PROT_READ | PROT_WRITE);
    room_blocks[i].out = 1;
    return room_blocks[i].at;
}

/* room_empty: every block came back (the connection wiped, or never made). */
static void room_empty(void)
{
    for (size_t i = 0; i < ROOM_BLOCKS; i++)
        FUZZ_CHECK(!room_blocks[i].out, "%zu octets of the room's never came back", room_blocks[i].size);
}

/* The path every datagram comes on (its remote address the address tokens bind). */
static const httpasm_quic_path server_path = { .local = { .family = 2, .port = 443, .address = { 192, 0, 2, 1 } },
                                               .remote = { .family = 2, .port = 50000, .address = { 198, 51, 100, 7 } } };
static const httpasm_quic_path client_path = { .local = { .family = 2, .port = 50000, .address = { 198, 51, 100, 7 } },
                                               .remote = { .family = 2, .port = 443, .address = { 192, 0, 2, 1 } } };

/* (4c) The paths a segment's datagram may come on, by h's bits 3-4 (the file's header): each role's first path, the
 * peer's other port, a server's IPv6 client address (a local IPv4 one with it: the library judges no such pairing) or a
 * client's own other port, and the first path with no local address. */
static const httpasm_quic_path server_paths[4] = {
    { .local = { .family = 2, .port = 443, .address = { 192, 0, 2, 1 } },
      .remote = { .family = 2, .port = 50000, .address = { 198, 51, 100, 7 } } },
    { .local = { .family = 2, .port = 443, .address = { 192, 0, 2, 1 } },
      .remote = { .family = 2, .port = 50001, .address = { 198, 51, 100, 7 } } },
    { .local = { .family = 2, .port = 443, .address = { 192, 0, 2, 1 } },
      .remote = { .family = 10, .port = 50000, .address = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9 } } },
    { .local = { .family = 0 }, .remote = { .family = 2, .port = 50000, .address = { 198, 51, 100, 7 } } },
};
static const httpasm_quic_path client_paths[4] = {
    { .local = { .family = 2, .port = 50000, .address = { 198, 51, 100, 7 } },
      .remote = { .family = 2, .port = 443, .address = { 192, 0, 2, 1 } } },
    { .local = { .family = 2, .port = 50000, .address = { 198, 51, 100, 7 } },
      .remote = { .family = 2, .port = 444, .address = { 192, 0, 2, 1 } } },
    { .local = { .family = 2, .port = 50001, .address = { 198, 51, 100, 7 } },
      .remote = { .family = 2, .port = 443, .address = { 192, 0, 2, 1 } } },
    { .local = { .family = 0 }, .remote = { .family = 2, .port = 443, .address = { 192, 0, 2, 1 } } },
};

/* params: the tests' usual transport parameters (QuicSide.DefaultParams: an idle timeout, flow control, three
 * unidirectional streams; the four with defaults left absent) and (4b) DATAGRAM frames of up to 1,200 octets, so both
 * sides take them (and each keeps its default queue of 4,096 octets). */
static httpasm_quic_params params(void)
{
    httpasm_quic_params p;
    memset(&p, 0, sizeof p);
    p.max_idle_timeout = 30000;
    p.initial_max_data = 1 << 20;
    p.initial_max_stream_data_bidi_local = 1 << 18;
    p.initial_max_stream_data_bidi_remote = 1 << 18;
    p.initial_max_stream_data_uni = 1 << 18;
    p.initial_max_streams_bidi = 100;
    p.initial_max_streams_uni = 3;
    p.max_datagram_frame_size = DATAGRAM_FRAME_MAX;
    p.present = (1ull << 0x01) | (1ull << 0x04) | (1ull << 0x05) | (1ull << 0x06) | (1ull << 0x07) | (1ull << 0x08) | (1ull << 0x09)
                | (1ull << 0x20);
    return p;
}

/* (M4 step 12c) HTTPASM_FUZZ_TRACE set (read once, by LLVMFuzzerTestOneInput): every observation mix() hashes is
 * written to stderr as one line - its octet count, then its octets in hex - after a "tier N" line for each tier's run,
 * so a "tier N observed otherwise than tier 0" finding is read by diffing the two runs' lines: the first line that
 * differs is the observation that did, and the lines before it say where in the input it came. Off, it costs a test
 * of this flag per observation. */
static int trace = -1;

/* One run's observations, hashed (FNV-1a) for the tiers' comparison (traced as above). */
static uint64_t mix(uint64_t h, const void *p, size_t n)
{
    const uint8_t *b = p;
    if (trace > 0) {
        fprintf(stderr, "%zu:", n);
        for (size_t i = 0; i < n; i++)
            fprintf(stderr, "%02x", b[i]);
        fputc('\n', stderr);
    }
    for (size_t i = 0; i < n; i++)
        h = (h ^ b[i]) * 0x100000001b3ull;
    return h;
}

/* (4b) A role's application (the file's header): its arena, and whether its request went. */
struct app {
    uint8_t arena[ARENA];
    size_t used;
    int requested;
};
static struct app client_app, server_app;           /* setup's recording's */
static struct app test_app;                         /* the connection under test's, afresh for every run */
static uint8_t request[300];                        /* the client's request (setup fills it) */

/* act: one call's events as the role's application takes them (the file's header), what it did hashed in.
 *   c  the connection; a  its application; server  its role; events, count  the call's; h  the hash so far; strict
 *   check the consumption's answers (the run's; the recording's take whatever comes). Returns the hash. */
static uint64_t act(httpasm_quic_connection *c, struct app *a, int server, const httpasm_quic_event *events, int64_t count,
                    uint64_t h, int strict)
{
    for (int64_t i = 0; i < count; i++) {
        const httpasm_quic_event *e = &events[i];
        if (e->kind == HTTPASM_QUIC_EVENT_CONNECTED && server && resuming && !a->requested) {
            /* (5d) the resuming server's response: its window fills, so a confirmed Reconnaissance jumps */
            a->requested = 1;
            int64_t uni = httpasm_quic_stream_open(c, 1);
            int wrote = uni < 0 ? -2 : httpasm_quic_stream_write(c, (uint64_t)uni, response, sizeof response, 1);
            h = mix(h, &uni, 8);
            h = mix(h, &wrote, 4);
        } else if (e->kind == HTTPASM_QUIC_EVENT_CONNECTED && !server && !a->requested) {
            a->requested = 1;
            int64_t bidi = httpasm_quic_stream_open(c, 0);
            int64_t uni = httpasm_quic_stream_open(c, 1);
            int wrote = bidi < 0 ? -2 : httpasm_quic_stream_write(c, (uint64_t)bidi, request, sizeof request, 1);
            int wrote_uni = uni < 0 ? -2 : httpasm_quic_stream_write(c, (uint64_t)uni, request, 100, 1);
            int64_t datagram = httpasm_quic_datagram_send(c, request, 8);
            h = mix(h, &bidi, 8);
            h = mix(h, &uni, 8);
            h = mix(h, &wrote, 4);
            h = mix(h, &wrote_uni, 4);
            h = mix(h, &datagram, 8);
        } else if (e->kind == HTTPASM_QUIC_EVENT_STREAM) {
            /* Consumed at once: octets just told are the caller's to consume while the connection is open - accepted,
             * if its receiving part was reset meanwhile, as changing nothing. Not required of an event of none (a FIN
             * alone may have ended its stream already), nor of a stream a STREAM_RESET later in the same array ended
             * (the reset is the receive's, before the application's turn: such a stream may be gone already). */
            int open = httpasm_quic_state(c) <= HTTPASM_QUIC_STATE_CONNECTED;
            int reset_later = 0;
            for (int64_t j = i + 1; j < count; j++)
                reset_later |= events[j].kind == HTTPASM_QUIC_EVENT_STREAM_RESET && events[j].a == e->a;
            int consumed = httpasm_quic_stream_consumed(c, e->a, e->length);
            FUZZ_CHECK(!strict || !open || e->length == 0 || reset_later || consumed == 0,
                       "consuming %llu octets just told on stream %llu: %d", (unsigned long long)e->length,
                       (unsigned long long)e->a, consumed);
            h = mix(h, &consumed, 4);
            /* A server echoes the client's bidirectional streams (ID's low bits 0: client-initiated, bidirectional). */
            if (server && (e->a & 3) == 0 && a->used + e->length <= ARENA) {
                uint8_t *copy = a->arena + a->used;
                if (e->length > 0)
                    memcpy(copy, e->data, e->length);
                a->used += e->length;
                int fin = (e->flags & HTTPASM_QUIC_EF_FIN) != 0;
                int wrote = e->length == 0 && !fin ? -2 : httpasm_quic_stream_write(c, e->a, copy, e->length, fin);
                h = mix(h, &wrote, 4);
            }
        } else if (e->kind == HTTPASM_QUIC_EVENT_DATAGRAM && server) {
            int64_t datagram = httpasm_quic_datagram_send(c, e->length == 0 ? request : e->data, e->length);
            h = mix(h, &datagram, 8);
        }
    }
    return h;
}

/* split: a send's burst cut into its datagrams, each appended to the recording from that sender at that time.
 *   octets, burst  the send's; from_client  the sender; time  when. Aborts past the recording's room. */
static void split(const uint8_t *octets, const httpasm_quic_burst *burst, int from_client, uint64_t time)
{
    size_t at = 0;
    while (at < burst->length) {
        size_t n = burst->length - at < burst->size ? burst->length - at : burst->size;
        if (recorded_count == RECORDED_MAX || n > DATAGRAM_MAX)
            abort();
        struct datagram *d = &recorded[recorded_count++];
        d->from_client = from_client;
        d->ecn = burst->ecn;
        d->time = time;
        d->length = n;
        memcpy(d->octets, octets + at, n);
        at += n;
    }
}

/* capture: the write secrets a connection's TLS holds now (the connection's first member is its TLS connection),
 * each level's kept the first time it appears.
 *   c  the connection; p  where they go. */
static void capture(const httpasm_quic_connection *c, struct peer *p)
{
    for (int level = 1; level <= 3; level++) {
        if (p->have[level])
            continue;
        int n = httpasm_tls13_quic_secret((const httpasm_tls13_connection *)c, level, 1, p->secret[level], &p->suite[level]);
        if (n > 0)
            p->have[level] = 1;
    }
}

/* drive: one connection of a role taking a datagram (accept when it is a server's first) with (5b) its ECN mark, its
 * application acting on the events (4b), then sending what it owes (its datagrams recorded when asked, else dropped)
 * and running its timers (their events acted on too). Returns the receive's answer (accept's for the first). */
static int64_t drive(httpasm_quic_connection *c, uint8_t *memory, int server, int first, const uint8_t *octets, size_t n,
                     uint32_t ecn, uint64_t time, int record)
{
    static uint8_t copy[DATAGRAM_MAX];
    static uint8_t burst_out[OUT_ROOM];
    httpasm_quic_event events[HTTPASM_QUIC_EVENTS_MIN];
    struct app *a = server ? &server_app : &client_app;
    int64_t answer;
    memcpy(copy, octets, n);
    if (server && first) {
        answer = httpasm_quic_accept(c, &server_config, memory, server_config.memory, copy, n, &server_path, ecn, time);
    } else {
        answer = httpasm_quic_receive(c, copy, n, server ? &server_path : &client_path, ecn, time, events,
                                      HTTPASM_QUIC_EVENTS_MIN);
        act(c, a, server, events, answer, 0, 0);
    }
    for (int round = 0; round < SENDS_MAX; round++) {
        httpasm_quic_burst burst;
        int64_t sent = httpasm_quic_send(c, burst_out, sizeof burst_out, time, &burst);
        if (sent <= 0)
            break;
        if (record)
            split(burst_out, &burst, !server, time);
    }
    int64_t told = httpasm_quic_expire(c, time, events, HTTPASM_QUIC_EVENTS_MIN);   /* (as run's turn does: the same states) */
    act(c, a, server, events, told, 0, 0);
    return answer;
}

/* record_connection: a whole connection between our client and our server, every datagram recorded in the order it
 * was delivered (a queue: each delivery followed by the receiver's send, appended), and each side's IDs and write
 * secrets kept for the sealed segments. Aborts unless both end connected. */
static void record_connection(void)
{
    static httpasm_quic_connection client, server;
    uint8_t *client_memory = malloc(client_config.memory), *server_memory = malloc(server_config.memory);
    if (client_memory == NULL || server_memory == NULL)
        abort();
    client_counter = server_counter = 0;
    client_app.used = server_app.used = 0;          /* (4b) the applications afresh: the client's request goes */
    client_app.requested = server_app.requested = 0;
    httpasm_tls13_client_options options = { .server_name = "fuzz", .server_name_length = 4 };
    if (httpasm_quic_connect(&client, &client_config, client_memory, client_config.memory, &client_path, &options, START) != 0)
        abort();
    static uint8_t burst_out[OUT_ROOM];
    for (int round = 0; round < SENDS_MAX; round++) {
        httpasm_quic_burst burst;
        if (httpasm_quic_send(&client, burst_out, sizeof burst_out, START, &burst) <= 0)
            break;
        split(burst_out, &burst, 1, START);
    }
    if (recorded_count == 0)
        abort();
    httpasm_quic_header_view first;
    if (httpasm_quic_header(recorded[0].octets, recorded[0].length, 8, &first) != 0)
        abort();
    original_dcid_length = first.dcid_length;
    memcpy(original_dcid, first.dcid, first.dcid_length);
    int server_started = 0;
    uint64_t time = START;
    for (size_t next = 0; next < recorded_count; next++) {
        time += STEP;
        struct datagram *d = &recorded[next];
        d->time = time;
        if (d->from_client) {
            server_counter = server_started ? server_counter : 0;
            int64_t a = drive(&server, server_memory, 1, !server_started, d->octets, d->length, d->ecn, time, 1);
            if (!server_started && a != 0)
                abort();
            server_started = 1;
            capture(&server, &of_server);
        } else {
            drive(&client, client_memory, 0, 0, d->octets, d->length, d->ecn, time, 1);
            capture(&client, &of_client);
        }
    }
    if (httpasm_quic_state(&client) != HTTPASM_QUIC_STATE_CONNECTED || httpasm_quic_state(&server) != HTTPASM_QUIC_STATE_CONNECTED)
        abort();
    const uint8_t *id;
    of_client.scid_length = httpasm_quic_scid(&client, &id);
    memcpy(of_client.scid, id, of_client.scid_length);
    of_server.scid_length = httpasm_quic_scid(&server, &id);
    memcpy(of_server.scid, id, of_server.scid_length);
    uint8_t client_initial[32], server_initial[32];
    if (httpasm_quic_initial_secrets(HTTPASM_QUIC_V1, original_dcid, original_dcid_length, client_initial, server_initial) != 0)
        abort();
    memcpy(of_client.secret[0], client_initial, 32);
    memcpy(of_server.secret[0], server_initial, 32);
    of_client.suite[0] = of_server.suite[0] = HTTPASM_TLS_AES_128_GCM_SHA256;
    of_client.have[0] = of_server.have[0] = 1;
    httpasm_quic_wipe(&client);
    httpasm_quic_wipe(&server);
    free(client_memory);
    free(server_memory);
}

/* The modes: the role under test, and how many of the peer's recorded datagrams the prefix delivers (SIZE_MAX:
 * every one). */
struct mode {
    int server;
    size_t prefix;
};
static struct mode modes[6];

/* peer_datagrams: the recorded datagrams the role under test takes, in order: their indexes into recorded.
 *   server  the role; list  where the indexes go. Returns how many. */
static size_t peer_datagrams(int server, size_t *list)
{
    size_t n = 0;
    for (size_t i = 0; i < recorded_count; i++)
        if (recorded[i].from_client == server)
            list[n++] = i;
    return n;
}

/* write_seeds: each mode's recorded continuation as raw segments (and as 0xC0's) into a directory - (5c) under the
 * recording's NewReno and standard slow start, and again under CUBIC with HyStart++ (the first octet the mode + 6:
 * mode<m>-cubic-*.bin) - and (5d) a server mode's again with Careful Resume (the mode + 24: mode<m>-resume-*.bin), and
 * (5e) again with a flight of 16 (the mode + 48: mode<m>-flight-*.bin). */
static void write_seeds(const char *dir)
{
    if (mkdir(dir, 0755) != 0 && errno != EEXIST)
        abort();
    static uint8_t seed[RECORDED_MAX * (DATAGRAM_MAX + 3) + 1];
    for (int m = 0; m < 6; m++) {
        size_t list[RECORDED_MAX];
        size_t count = peer_datagrams(modes[m].server, list);
        for (int form = 0; form < 8; form++) {      /* (5c) forms 2 and 3: 0 and 1 under CUBIC with HyStart++; (5d) 4
                                                       and 5 with Careful Resume, a server mode's alone; (5e) 6 and 7 with
                                                       a flight of 16 */
            if ((form == 4 || form == 5) && !modes[m].server)
                continue;
            size_t n = 0;
            seed[n++] = (uint8_t)(m + (form >= 6 ? 48 : form >= 4 ? 24 : form >= 2 ? 6 : 0));
            for (size_t i = modes[m].prefix; i < count; i++) {
                const struct datagram *d = &recorded[list[i]];
                if (form % 2 == 1) {
                    seed[n++] = 0xC0;
                    continue;
                }
                seed[n++] = 0x00;
                seed[n++] = (uint8_t)(d->length >> 8);
                seed[n++] = (uint8_t)d->length;
                memcpy(seed + n, d->octets, d->length);
                n += d->length;
            }
            char path[512];
            static const char *const names[8] = { "raw", "recorded", "cubic-raw", "cubic-recorded", "resume-raw",
                                                  "resume-recorded", "flight-raw", "flight-recorded" };
            snprintf(path, sizeof path, "%s/mode%d-%s.bin", dir, m, names[form]);
            FILE *f = fopen(path, "wb");
            if (f == NULL || fwrite(seed, 1, n, f) != n || fclose(f) != 0)
                abort();
        }
    }
    /* (4d) the connected modes' key updates and silences: ours (an update, its timers on time, the idle timeout), and
     * the forged peer's (generation 1's PING, which the connection follows, then generation 2's) */
    static const uint8_t ours[] = { 0x04, 0, 0, 0x07, 0, 0, 0x05, 0, 0, 0x07, 0, 0, 0x06, 0, 0 };
    static const uint8_t peers[] = { 0x08, 0, 0, 0x81, 0x01, 0x00, 0x00, 0x01, 0x01, 0x07, 0, 0,
                                     0x10, 0, 0, 0x81, 0x02, 0x00, 0x00, 0x01, 0x01, 0x07, 0, 0 };
    for (int m = 2; m <= 5; m += 3) {
        for (int which = 0; which < 2; which++) {
            const uint8_t *tail = which == 0 ? ours : peers;
            size_t n = which == 0 ? sizeof ours : sizeof peers;
            seed[0] = (uint8_t)m;
            memcpy(seed + 1, tail, n);
            char path[512];
            snprintf(path, sizeof path, "%s/mode%d-%s.bin", dir, m, which == 0 ? "update-ours" : "update-peers");
            FILE *f = fopen(path, "wb");
            if (f == NULL || fwrite(seed, 1, n + 1, f) != n + 1 || fclose(f) != 0)
                abort();
        }
    }
    /* (C4g) the connected modes' pool of one block, by a room that gives and by one that refuses every other request: a stream's
     * three pieces with holes between them ask for the room at the second; the same in another packet (the refused one's again); one
     * frame over the holes; an expire, before which the pool is home again; then another stream's pieces, left waiting for the wipe */
    for (int m = 2; m <= 5; m += 3) {
        uint8_t s = m == 2 ? 4 : 1, t = (uint8_t)(s + 4);   /* the peer's streams */
        const uint8_t pieces[] = {
            0x81, 0x01, 0x00, 0, 24, 0x0e, s, 10, 4, 'k', 'l', 'm', 'n', 0x0e, s, 20, 4, 'u', 'v', 'w', 'x', 0x0e, s, 30, 4, 'E', 'F', 'G', 'H',
            0x81, 0x01, 0x01, 0, 24, 0x0e, s, 10, 4, 'k', 'l', 'm', 'n', 0x0e, s, 20, 4, 'u', 'v', 'w', 'x', 0x0e, s, 30, 4, 'E', 'F', 'G', 'H',
            0x81, 0x01, 0x02, 0, 44, 0x0f, s, 0, 40, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's',
            't', 'u', 'v', 'w', 'x', 'y', 'z', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N',
            0x07, 0, 0,
            0x81, 0x01, 0x03, 0, 16, 0x0e, t, 10, 4, 'k', 'l', 'm', 'n', 0x0e, t, 20, 4, 'u', 'v', 'w', 'x',
            0x81, 0x01, 0x04, 0, 16, 0x0e, t, 10, 4, 'k', 'l', 'm', 'n', 0x0e, t, 20, 4, 'u', 'v', 'w', 'x' };
        for (int refuses = 0; refuses < 2; refuses++) {
            seed[0] = (uint8_t)(m + (refuses ? 192 : 96));
            memcpy(seed + 1, pieces, sizeof pieces);
            char path[512];
            snprintf(path, sizeof path, "%s/mode%d-room-%s.bin", dir, m, refuses ? "refuses" : "gives");
            FILE *f = fopen(path, "wb");
            if (f == NULL || fwrite(seed, 1, sizeof pieces + 1, f) != sizeof pieces + 1 || fclose(f) != 0)
                abort();
        }
    }
}

/* setup: the keys, the configurations, the recording and the modes, once. Aborts on any refusal. */
static void setup(void)
{
    if (httpasm_private_key_load(&key, key_der, sizeof key_der) != HTTPASM_KEY_ED25519)
        abort();
    static const uint8_t name[16] = { 'q', 'u', 'i', 'c', ' ', 'c', 'o', 'n', 'n', 0, 0, 0, 0, 0, 0, 1 };
    static const uint8_t secret[32] = { 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00,
                                        0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10 };
    if (httpasm_tls13_ticket_keys_add(&ticket_keys, name, secret) != 0)
        abort();
    const uint8_t *chain[1] = { cert_der };
    size_t lengths[1] = { sizeof cert_der };
    tls_server.key = &key;
    tls_server.random = draw;
    tls_server.random_context = &server_counter;
    tls_server.time = fuzz_clock;
    tls_server.flags = HTTPASM_TLS_QUIC;
    tls_server.alpn = h3;
    tls_server.alpn_length = sizeof h3;
    tls_server.ticket_keys = &ticket_keys;
    if (httpasm_tls13_server_config_init(&tls_server, chain, lengths, 1, certificate, sizeof certificate) != 0)
        abort();
    tls_client.random = draw;
    tls_client.random_context = &client_counter;
    tls_client.time = fuzz_clock;
    tls_client.flags = HTTPASM_TLS_QUIC | HTTPASM_TLS_CLIENT_EXACT_CLOCK;
    tls_client.alpn = h3;
    tls_client.alpn_length = sizeof h3;
    if (httpasm_tls13_client_config_init(&tls_client, NULL, NULL, 0, NULL, 0) != 0)
        abort();
    if (httpasm_aes_gcm_init(&token_key, token_octets, sizeof token_octets) != 0)
        abort();
    server_config.flags = HTTPASM_QUIC_CF_SERVER | HTTPASM_QUIC_CF_GREASE_BIT;
    server_config.tls_server = &tls_server;
    server_config.params = params();
    server_config.versions[0] = HTTPASM_QUIC_V1;
    server_config.versions[1] = HTTPASM_QUIC_V2;
    server_config.random = draw;
    server_config.random_context = &server_counter;
    server_config.reset_key = reset_key;
    server_config.token_key = &token_key;
    /* (5e) the recording's pair named: NewReno and the standard slow start, as it was made (the default became CUBIC with
     * HyStart++; the corpus's inputs name the recording's datagrams, so it must not change) */
    server_config.cc = client_config.cc = HTTPASM_QUIC_CC_NEWRENO;
    server_config.slow_start = client_config.slow_start = HTTPASM_QUIC_SLOW_START_STANDARD;
    if (httpasm_quic_config_init(&server_config) != 0)
        abort();
    proof_config = server_config;
    proof_config.flags |= HTTPASM_QUIC_CF_RETRY;
    if (httpasm_quic_config_init(&proof_config) != 0 || proof_config.memory != server_config.memory)
        abort();
    client_config.tls_client = &tls_client;
    client_config.params = params();
    client_config.versions[0] = HTTPASM_QUIC_V1;
    client_config.versions[1] = HTTPASM_QUIC_V2;
    client_config.version = HTTPASM_QUIC_V1;
    client_config.random = draw;
    client_config.random_context = &client_counter;
    if (httpasm_quic_config_init(&client_config) != 0)
        abort();
    /* (5c) each pair's configurations, from the recording's: the same memory, so the room fits every one; (5d) the last
     * four with Careful Resume on the server, its claims register started far before the clock (its first generation,
     * which refuses everything, long past) */
    if (httpasm_tls13_replay_init((httpasm_tls13_replay *)resume_claims, sizeof resume_claims, 10000, 0) != 0)
        abort();
    for (int v = 0; v < 32; v++) {
        server_variants[v] = server_config;
        client_variants[v] = client_config;
        server_variants[v].cc = client_variants[v].cc = variant_cc[v % 4];
        server_variants[v].slow_start = client_variants[v].slow_start = variant_slow_start[v % 4];
        if (v & 4) {
            server_variants[v].flags |= HTTPASM_QUIC_CF_RESUME;
            server_variants[v].resume_claims = (httpasm_tls13_replay *)resume_claims;
        }
        if (v & 8)                                  /* (5e) the small flight: the rings full again and again */
            server_variants[v].flight = client_variants[v].flight = 16;
        if (v & 16) {                               /* (C4g) one block, and the room behind it */
            server_variants[v].reassembly = client_variants[v].reassembly = HTTPASM_QUIC_POOL_BLOCK;
            server_variants[v].room = client_variants[v].room = room;
        }
        /* the variants of the default flight and pool take the recording's memory exactly; the others less (memory_room holds
         * it) */
        if (httpasm_quic_config_init(&server_variants[v]) != 0 || httpasm_quic_config_init(&client_variants[v]) != 0
            || ((v & 24) == 0 && (server_variants[v].memory != server_config.memory
                                 || client_variants[v].memory != client_config.memory))
            || server_variants[v].memory > server_config.memory || client_variants[v].memory > client_config.memory)
            abort();
    }
    for (size_t i = 0; i < sizeof response; i++)
        response[i] = (uint8_t)(i * 13 + 5);
    room_size = server_config.memory > client_config.memory ? server_config.memory : client_config.memory;
    memory_room = guarded(room_size);
    out = guarded(OUT_ROOM);
    for (size_t i = 0; i < sizeof request; i++)
        request[i] = (uint8_t)(i * 7 + 1);
    record_connection();
    /* the prefixes: by the peer's datagrams delivered - none, the first flight (up to the receiver's first answer),
     * all */
    size_t list[RECORDED_MAX];
    size_t from_client = peer_datagrams(1, list), from_server = peer_datagrams(0, list);
    size_t client_first = 0, server_first = 0;
    for (size_t i = 0; i < recorded_count && recorded[i].from_client; i++)
        client_first++;                             /* the client's datagrams before the server's first */
    for (size_t i = 0, seen_server = 0; i < recorded_count; i++) {
        if (!recorded[i].from_client)
            seen_server = 1;
        else if (seen_server)
            break;
        if (!recorded[i].from_client)
            server_first++;                         /* the server's datagrams before the client's second flight */
    }
    if (client_first == 0 || server_first == 0)
        abort();
    modes[0] = (struct mode){ 1, 0 };
    modes[1] = (struct mode){ 1, client_first };
    modes[2] = (struct mode){ 1, from_client };
    modes[3] = (struct mode){ 0, 0 };
    modes[4] = (struct mode){ 0, server_first };
    modes[5] = (struct mode){ 0, from_server };
    const char *seeds = getenv("HTTPASM_FUZZ_SEEDS");
    if (seeds != NULL)
        write_seeds(seeds);
}

/* (4b) A stream as the checks follow it: its octets told so far, its FIN, the last ACKED count. */
struct seen_stream {
    uint64_t id;
    uint64_t told, acked;
    int used, fin;
};

/* The connection under test's life as the checks follow it. */
struct life {
    int state;                                      /* the last state seen */
    int connected, closed;                          /* the events seen */
    int started;                                    /* a server's accept took its first datagram */
    uint64_t hash;
    struct seen_stream streams[SEEN_MAX];           /* (4b) the first SEEN_MAX streams events named */
    uint64_t told_ids, retired_ids;                 /* (4c) ID numbers 0-63 told by NEW_ID, and retired */
    uint8_t live_id[20];                            /* (4c) the newest ID told and not retired (h & 0x20's packets) */
    size_t live_id_length;                          /*      its octets (0: none) */
    int64_t live_id_number;
    int generation;                                 /* (4d) the forged peer's 1-RTT key generation (0-3) */
    int retreat;                                    /* (5d) the last check found Safe Retreat ... */
    uint64_t retreat_cwnd;                          /*      ... at this window */
};

/* seen: the stream's entry, claimed on its first event; NULL once SEEN_MAX streams are followed (later ones go
 * unchecked: a run rarely names that many).
 *   l  the life; id  the stream. */
static struct seen_stream *seen(struct life *l, uint64_t id)
{
    for (int i = 0; i < SEEN_MAX; i++) {
        struct seen_stream *s = &l->streams[i];
        if (s->used && s->id == id)
            return s;
        if (!s->used) {
            *s = (struct seen_stream){ .id = id, .used = 1 };
            return s;
        }
    }
    return NULL;
}

/* stream_rules: (4b) one stream event checked by its kind's rules (the file's header).
 *   l  the life; server  the role; e  the event. */
static void stream_rules(struct life *l, int server, const httpasm_quic_event *e)
{
    uint64_t id = e->a;                             /* (a stream's ID for STREAM .. ACKED alone: STREAMS and DATAGRAM
                                                       carry other values there, and claim no entry) */
    int ours = (int)(id & 1) == server;             /* the initiator bit: 0 a client's, 1 a server's */
    int uni = (id & 2) != 0;
    struct seen_stream *s = e->kind <= HTTPASM_QUIC_EVENT_ACKED ? seen(l, id) : NULL;
    switch (e->kind) {
    case HTTPASM_QUIC_EVENT_STREAM:
        FUZZ_CHECK(!(ours && uni), "STREAM on our own unidirectional stream %llu", (unsigned long long)id);
        FUZZ_CHECK(e->length == 0 || e->data != NULL, "STREAM of %llu octets at NULL", (unsigned long long)e->length);
        if (s != NULL) {
            FUZZ_CHECK(!s->fin, "STREAM on stream %llu after its FIN", (unsigned long long)id);
            FUZZ_CHECK(e->b == s->told, "STREAM on stream %llu at %llu after %llu octets told", (unsigned long long)id,
                       (unsigned long long)e->b, (unsigned long long)s->told);
            s->told += e->length;
            s->fin = (e->flags & HTTPASM_QUIC_EF_FIN) != 0;
        }
        break;
    case HTTPASM_QUIC_EVENT_STREAM_RESET:
        FUZZ_CHECK(!(ours && uni), "STREAM_RESET on our own unidirectional stream %llu", (unsigned long long)id);
        break;
    case HTTPASM_QUIC_EVENT_STOP_SENDING:
        FUZZ_CHECK(!(!ours && uni), "STOP_SENDING on the peer's unidirectional stream %llu", (unsigned long long)id);
        break;
    case HTTPASM_QUIC_EVENT_ACKED:
        FUZZ_CHECK(!(!ours && uni), "ACKED on the peer's unidirectional stream %llu", (unsigned long long)id);
        if (s != NULL) {
            FUZZ_CHECK(e->b >= s->acked, "ACKED on stream %llu went back from %llu to %llu", (unsigned long long)id,
                       (unsigned long long)s->acked, (unsigned long long)e->b);
            s->acked = e->b;
        }
        break;
    case HTTPASM_QUIC_EVENT_DATAGRAM:
        FUZZ_CHECK(e->length < DATAGRAM_FRAME_MAX, "a DATAGRAM of %llu octets", (unsigned long long)e->length);
        break;
    }
}

/* id_path_rules: (4c) one ID or path event checked by its kind's rules (the file's header); NEW_ID's ID kept as the
 * newest for h & 0x20's sealed packets, until it is retired.
 *   l  the life; server  the role; e  the event. */
static void id_path_rules(struct life *l, int server, const httpasm_quic_event *e)
{
    switch (e->kind) {
    case HTTPASM_QUIC_EVENT_NEW_ID:
        FUZZ_CHECK(e->a >= 64 || !(l->told_ids >> e->a & 1), "NEW_ID %llu twice", (unsigned long long)e->a);
        FUZZ_CHECK(e->data != NULL && e->length == 8, "NEW_ID %llu of %llu octets", (unsigned long long)e->a,
                   (unsigned long long)e->length);
        if (e->a < 64)
            l->told_ids |= 1ull << e->a;
        if (e->data != NULL && e->length <= sizeof l->live_id) {
            memcpy(l->live_id, e->data, e->length);
            l->live_id_length = e->length;
            l->live_id_number = (int64_t)e->a;
        }
        break;
    case HTTPASM_QUIC_EVENT_RETIRED_ID:
        FUZZ_CHECK(e->a == 0 || (e->a < 64 && (l->told_ids >> e->a & 1)), "RETIRED_ID %llu never told",
                   (unsigned long long)e->a);
        FUZZ_CHECK(e->a >= 64 || !(l->retired_ids >> e->a & 1), "RETIRED_ID %llu twice", (unsigned long long)e->a);
        if (e->a < 64)
            l->retired_ids |= 1ull << e->a;
        if ((int64_t)e->a == l->live_id_number)
            l->live_id_length = 0;
        break;
    case HTTPASM_QUIC_EVENT_PATH_VALIDATED:
        FUZZ_CHECK(e->data != NULL && e->length == sizeof(httpasm_quic_path), "PATH_VALIDATED of %llu octets",
                   (unsigned long long)e->length);
        FUZZ_CHECK((e->flags & ~(uint32_t)HTTPASM_QUIC_EF_FAILED) == 0, "PATH_VALIDATED's flags %x", e->flags);
        break;
    case HTTPASM_QUIC_EVENT_MIGRATED:
        FUZZ_CHECK(e->data != NULL && e->length == sizeof(httpasm_quic_path), "MIGRATED of %llu octets",
                   (unsigned long long)e->length);
        FUZZ_CHECK(server ? e->flags == HTTPASM_QUIC_EF_PEER || e->flags == HTTPASM_QUIC_EF_REVERTED
                          : (e->flags & ~(uint32_t)(HTTPASM_QUIC_EF_REVERTED | HTTPASM_QUIC_EF_PREFERRED)) == 0,
                   "a %s's MIGRATED with flags %x", server ? "server" : "client", e->flags);
        break;
    }
}

/* (5a) The connection's recovery state, white-box: conn.inc's offsets as the C# tests' QuicLossHarness reads them - the
 * packet number spaces (104 octets each) with their sent records' rings (64-octet records: the packet's octets at 26,
 * its QR_* flags at 28), the bytes in flight and each space's ack-eliciting count in conn.inc's 5a tail - and the QR_*
 * flags the counts follow. A field added before them moves the connection's size, which the assertion below pins: the
 * build then stops here rather than read the wrong octets. */
enum { CONN_SPACES = 4160, SPACE_SIZE = 104, SPACE_SENT = 72, SPACE_HEAD = 80, SPACE_COUNT = 84, SPACE_CAPACITY = 88,
       RECORD_OCTETS = 64, RECORD_SIZE = 26, RECORD_FLAGS = 28, CONN_BYTES_IN_FLIGHT = 8448, CONN_ELICITING = 8464,
       /* (5b) the record's path generation (4c's .gen) and the connection's: the bytes in flight count the current one's */
       RECORD_GEN = 30, CONN_PATH_GEN = 8052,
       QR_ACK_ELICITING = 0x0001, QR_IN_FLIGHT = 0x0002, QR_PROBE = 0x0080, QR_ALTERNATE = 0x0400, QR_ACKED = 0x8000,
       /* (5b) conn.inc's 5b tail: the window, the pacer's bucket, ECN's validated counts and our marked packets, its state */
       CONN_CWND = 8488, CONN_PACE_TOKENS = 8528, CONN_ECN_PEER = 8624, CONN_ECT0_SENT = 8696, CONN_ECN_STATE = 8728,
       /* (5c) the threshold (5b's), the controller, and conn.inc's 5c tail: K, W_est, HyStart++'s CSS rounds and state,
        * CUBIC's flags, the ECN hold's doublings; CB_* */
       CONN_SSTHRESH = 8496, CONN_CC_ALGORITHM = 8730, CONN_SLOW_START = 8733, CONN_CUBIC_K = 8752, CONN_CUBIC_WEST = 8768,
       CONN_HS_CSS_ROUNDS = 8844, CONN_HS_STATE = 8845, CONN_CUBIC_FLAGS = 8846, CONN_ECN_BACKOFF = 8847,
       CB_EPOCH = 0x01, CB_RESTART = 0x02,
       /* (5d) conn.inc's 5d tail: the set, PipeSize, the observation's told value, the phase and its flags; CR_* */
       CONN_CR_SAVED_CWND = 8848, CONN_CR_SAVED_RTT = 8856, CONN_CR_SAVED_AT = 8864, CONN_CR_PIPE = 8872,
       CONN_OBS_ACKED = 8928, CONN_OBS_CWND = 8936, CONN_OBS_TOLD = 8944, CONN_CR_PHASE = 8952, CONN_CR_FLAGS = 8953,
       CR_NONE = 0, CR_RECON = 1, CR_UNVALIDATED = 2, CR_RETREAT = 4, CR_FLAGS_ALL = 0x07,
       SAVED_CWND = 400 * MIN_DATAGRAM, SAVED_RTT = 1500 };
/* (M4 step 10 grew the connection at its end - the send call's header protection list after .sframe_mask - so every
 * offset above stands) */
_Static_assert(HTTPASM_QUIC_CONNECTION_SIZE == 9024, "conn.inc's layout moved: update recovery_rules' offsets");

/* recovery_rules: (5a) recovery's counts against the records they count, after a call returned: the bytes in flight
 * exactly the octets of the in-flight records not released - (5b) of those sent under the current path generation: a move
 * that starts the congestion controller again zeroes the count, the old path's records leaving without touching it -,
 * and each space's ack-eliciting count exactly its
 * ack-eliciting records not released, DPLPMTUD probes (QR_PROBE) and another path's probing packets (QR_ALTERNATE) left
 * out as quic_loss.asm leaves them - every way a record leaves flight (acknowledged, lost, pushed out of a full ring,
 * forgotten with its space) going through ha_quic_record_release once. Read through memcpy: the connection's memory is
 * the library's, its fields at offsets no C struct here declares. Hashes nothing: the counts follow from what the
 * outputs already hash. */
static void recovery_rules(struct life *l)
{
    const uint8_t *c = (const uint8_t *)&under_test;
    uint64_t in_flight = 0, kept_bytes;
    uint32_t generation;
    memcpy(&generation, c + CONN_PATH_GEN, 4);
    for (int s = 0; s < 3; s++) {
        const uint8_t *space = c + CONN_SPACES + s * SPACE_SIZE;
        const uint8_t *ring;
        uint32_t head, count, capacity, eliciting = 0, kept;
        memcpy(&ring, space + SPACE_SENT, sizeof ring);
        memcpy(&head, space + SPACE_HEAD, 4);
        memcpy(&count, space + SPACE_COUNT, 4);
        memcpy(&capacity, space + SPACE_CAPACITY, 4);
        FUZZ_CHECK(count == 0 || (ring != NULL && count <= capacity), "space %d: %u records in a ring of %u", s, count, capacity);
        for (uint32_t i = 0; i < count && ring != NULL && capacity != 0; i++) {
            const uint8_t *r = ring + (size_t)((head + i) % capacity) * RECORD_OCTETS;
            uint16_t size, flags, gen;
            memcpy(&size, r + RECORD_SIZE, 2);
            memcpy(&flags, r + RECORD_FLAGS, 2);
            memcpy(&gen, r + RECORD_GEN, 2);
            if ((flags & (QR_IN_FLIGHT | QR_ACKED)) == QR_IN_FLIGHT && gen == (uint16_t)generation)
                in_flight += size;
            if ((flags & (QR_ACK_ELICITING | QR_ACKED | QR_PROBE | QR_ALTERNATE)) == QR_ACK_ELICITING)
                eliciting++;
        }
        memcpy(&kept, c + CONN_ELICITING + 4 * s, 4);
        FUZZ_CHECK(kept == eliciting, "space %d counts %u ack-eliciting packets in flight, its records %u", s, kept, eliciting);
    }
    memcpy(&kept_bytes, c + CONN_BYTES_IN_FLIGHT, 8);
    FUZZ_CHECK(kept_bytes == in_flight, "%llu bytes in flight counted, its records %llu", (unsigned long long)kept_bytes,
               (unsigned long long)in_flight);
    /* (5b) The window's floor (RFC 9002 7.2-4: two datagrams, at the smallest PLPMTU), the bucket's ceiling (the initial
     * window at the largest PLPMTU this harness's MTU allows: 14,720), ECN's state, its validated counts (13.4.2.1). */
    uint64_t cwnd, tokens, peer[9], marked[3];
    memcpy(&cwnd, c + CONN_CWND, 8);
    memcpy(&tokens, c + CONN_PACE_TOKENS, 8);
    memcpy(peer, c + CONN_ECN_PEER, sizeof peer);
    memcpy(marked, c + CONN_ECT0_SENT, sizeof marked);
    /* (5c) CUBIC's cut for an ECN-CE count goes down to one datagram (RFC 9438 4.6-7#1); NewReno's floor is two; no
     * controller grows the window past 2^48 octets */
    int cubic = c[CONN_CC_ALGORITHM] == HTTPASM_QUIC_CC_CUBIC;
    FUZZ_CHECK(cwnd >= (cubic ? 1u : 2u) * MIN_DATAGRAM && cwnd <= 1ull << 48, "a congestion window of %llu octets (%s)",
               (unsigned long long)cwnd, cubic ? "CUBIC" : "NewReno");
    FUZZ_CHECK(tokens <= 14720, "a pacer holding %llu octets", (unsigned long long)tokens);
    FUZZ_CHECK(c[CONN_ECN_STATE] <= 3, "ECN state %u", c[CONN_ECN_STATE]);
    for (int s = 0; s < 3; s++)
        FUZZ_CHECK(peer[s * 3] <= marked[s] && peer[s * 3 + 1] == 0, "space %d: ECN counts %llu/%llu validated, %llu marked",
                   s, (unsigned long long)peer[s * 3], (unsigned long long)peer[s * 3 + 1], (unsigned long long)marked[s]);
    /* (5c) HyStart++'s state (slow start or CSS, under five CSS rounds while it runs - the fifth ends it, the threshold
     * then finite), CUBIC's (its two flags, |K| below 2^32 us, W_est within the window's ceiling), the ECN hold's
     * doublings (30 at most); the slow start config_init named */
    uint64_t ssthresh, west;
    int64_t k;
    memcpy(&ssthresh, c + CONN_SSTHRESH, 8);
    memcpy(&k, c + CONN_CUBIC_K, 8);
    memcpy(&west, c + CONN_CUBIC_WEST, 8);
    FUZZ_CHECK(c[CONN_SLOW_START] == test_config->slow_start, "slow start %u, configured %u", c[CONN_SLOW_START],
               test_config->slow_start);
    FUZZ_CHECK(c[CONN_HS_STATE] <= 1 && (ssthresh != UINT64_MAX || c[CONN_SLOW_START] != HTTPASM_QUIC_SLOW_START_HYSTART
                                          || c[CONN_HS_CSS_ROUNDS] < 5),
               "HyStart++ state %u, %u CSS rounds, threshold %llu", c[CONN_HS_STATE], c[CONN_HS_CSS_ROUNDS],
               (unsigned long long)ssthresh);
    FUZZ_CHECK((c[CONN_CUBIC_FLAGS] & ~(CB_EPOCH | CB_RESTART)) == 0 && k > -(1ll << 32) && k < (1ll << 32)
               && west <= 1ull << 48 && c[CONN_ECN_BACKOFF] <= 30,
               "CUBIC flags %#x, K %lld, W_est %llu, ECN hold doublings %u", c[CONN_CUBIC_FLAGS], (long long)k,
               (unsigned long long)west, c[CONN_ECN_BACKOFF]);
    /* (5d) Careful Resume (the file's header): its phase and flags; nothing of it without the flag; the set kept; the
     * jump's window; PipeSize's ceiling; Safe Retreat never raising the window; what a token carried */
    uint64_t saved_cwnd, saved_rtt, pipe, obs_acked, obs_cwnd, told;
    memcpy(&saved_cwnd, c + CONN_CR_SAVED_CWND, 8);
    memcpy(&saved_rtt, c + CONN_CR_SAVED_RTT, 8);
    memcpy(&pipe, c + CONN_CR_PIPE, 8);
    memcpy(&obs_acked, c + CONN_OBS_ACKED, 8);
    memcpy(&obs_cwnd, c + CONN_OBS_CWND, 8);
    memcpy(&told, c + CONN_OBS_TOLD, 8);
    int phase = c[CONN_CR_PHASE];
    FUZZ_CHECK(phase <= CR_RETREAT && (c[CONN_CR_FLAGS] & ~CR_FLAGS_ALL) == 0, "Careful Resume phase %d, flags %#x", phase,
               c[CONN_CR_FLAGS]);
    if (!(test_config->flags & HTTPASM_QUIC_CF_RESUME))
        FUZZ_CHECK(phase == CR_NONE && obs_acked == 0 && obs_cwnd == 0 && told == 0,
                   "Careful Resume without the flag: phase %d, observation %llu (%llu in the round), told %llu", phase,
                   (unsigned long long)obs_cwnd, (unsigned long long)obs_acked, (unsigned long long)told);
    FUZZ_CHECK(phase == CR_NONE || (saved_cwnd == SAVED_CWND && saved_rtt == SAVED_RTT),
               "phase %d with a set of %llu octets, %llu us", phase, (unsigned long long)saved_cwnd,
               (unsigned long long)saved_rtt);
    FUZZ_CHECK(phase != CR_UNVALIDATED || cwnd == SAVED_CWND / 2, "an unvalidated window of %llu octets",
               (unsigned long long)cwnd);
    FUZZ_CHECK(pipe <= 1ull << 48, "PipeSize %llu", (unsigned long long)pipe);
    FUZZ_CHECK(!l->retreat || phase != CR_RETREAT || cwnd <= l->retreat_cwnd, "Safe Retreat raised the window from %llu to %llu",
               (unsigned long long)l->retreat_cwnd, (unsigned long long)cwnd);
    FUZZ_CHECK(told == 0 || told >= 4 * 10 * MIN_DATAGRAM, "a token carried %llu octets", (unsigned long long)told);
    l->retreat = phase == CR_RETREAT;
    l->retreat_cwnd = cwnd;
}

/* observe: one call's events and the state after it, checked and hashed; (5a) recovery's counts checked too.
 *   l  the life; server  the role; answer  the call's; events  its events; capacity  the array's size. */
static void observe(struct life *l, int server, int64_t answer, const httpasm_quic_event *events, int capacity)
{
    recovery_rules(l);
    int state = httpasm_quic_state(&under_test);
    FUZZ_CHECK(state >= HTTPASM_QUIC_STATE_HANDSHAKE && state <= HTTPASM_QUIC_STATE_CLOSED, "state %d", state);
    FUZZ_CHECK(state >= l->state, "the state went back from %d to %d", l->state, state);
    FUZZ_CHECK(answer >= -1 && answer <= capacity, "an answer of %lld for %d events", (long long)answer, capacity);
    for (int64_t i = 0; i < answer; i++) {
        uint32_t kind = events[i].kind;
        FUZZ_CHECK(kind >= HTTPASM_QUIC_EVENT_CONNECTED && kind <= HTTPASM_QUIC_EVENT_MIGRATED, "event kind %u", kind);
        FUZZ_CHECK(!server || (kind != HTTPASM_QUIC_EVENT_NEW_TOKEN && kind != HTTPASM_QUIC_EVENT_SESSION),
                   "a server's event of kind %u", kind);
        if (kind >= HTTPASM_QUIC_EVENT_STREAM && kind <= HTTPASM_QUIC_EVENT_DATAGRAM)
            stream_rules(l, server, &events[i]);
        else if (kind >= HTTPASM_QUIC_EVENT_NEW_ID)
            id_path_rules(l, server, &events[i]);
        if (kind == HTTPASM_QUIC_EVENT_CONNECTED) {
            FUZZ_CHECK(!l->connected, "CONNECTED twice");
            l->connected = 1;
        }
        if (kind == HTTPASM_QUIC_EVENT_CLOSED) {
            FUZZ_CHECK(!l->closed, "CLOSED twice");
            l->closed = 1;
            /* (4d) the idle timeout's silent close: the flag alone, no error, no frame type, closed at once */
            FUZZ_CHECK(!(events[i].flags & HTTPASM_QUIC_EF_IDLE)
                       || (events[i].flags == HTTPASM_QUIC_EF_IDLE && events[i].a == 0 && events[i].b == 0
                           && state == HTTPASM_QUIC_STATE_CLOSED),
                       "an idle CLOSED with flags %#x, error %llu, frame type %llu, the state %d", events[i].flags,
                       (unsigned long long)events[i].a, (unsigned long long)events[i].b, state);
        }
        l->hash = mix(l->hash, &events[i].kind, 4);
        l->hash = mix(l->hash, &events[i].flags, 4);
        l->hash = mix(l->hash, &events[i].a, 8);
        l->hash = mix(l->hash, &events[i].b, 8);
        if (events[i].data != NULL)
            l->hash = mix(l->hash, events[i].data, events[i].length);
    }
    /* (4d) closed only once CLOSED was told: the application frees the connection's state on that event */
    FUZZ_CHECK(state != HTTPASM_QUIC_STATE_CLOSED || l->closed, "closed with no CLOSED told");
    l->hash = mix(l->hash, &answer, 8);
    l->hash = mix(l->hash, &state, 4);
    l->state = state;
}

/* turn: the connection under test sends what it owes and runs its timers, both checked and hashed, the timers' events
 * acted on by its application (4b).
 *   l  the life; server  the role; time  now; capacity  the expire's events array. */
static void turn(struct life *l, int server, uint64_t time, int capacity)
{
    for (int round = 0; round < SENDS_MAX; round++) {
        httpasm_quic_burst burst;
        int closed = httpasm_quic_state(&under_test) == HTTPASM_QUIC_STATE_CLOSED;
        int64_t sent = httpasm_quic_send(&under_test, out, OUT_ROOM, time, &burst);
        FUZZ_CHECK(closed ? sent == -1 : sent >= 0, "send answered %lld (closed: %d)", (long long)sent, closed);
        recovery_rules(l);                          /* (5a) each packet recorded and counted, or neither */
        l->hash = mix(l->hash, &sent, 8);
        if (sent <= 0)
            break;
        FUZZ_CHECK(sent <= OUT_ROOM && burst.length == (uint64_t)sent && burst.size > 0 && burst.size <= UDP_MAX
                   && burst.count > 0 && (burst.count - 1) * burst.size < burst.length && burst.length <= burst.count * burst.size,
                   "a burst of %llu datagrams of %llu octets, %llu in all, for %lld", (unsigned long long)burst.count,
                   (unsigned long long)burst.size, (unsigned long long)burst.length, (long long)sent);
        l->hash = mix(l->hash, out, (size_t)sent);
        /* (4c) its path: an IPv4 or an IPv6 one, its flow label 0 on IPv4, 20 bits and not 0 on IPv6 */
        const httpasm_quic_path *on = burst.path;
        FUZZ_CHECK(on != NULL && (on->remote.family == 2 || on->remote.family == 10), "a burst's path of family %d",
                   on == NULL ? -1 : (int)on->remote.family);
        if (on != NULL) {
            FUZZ_CHECK(on->remote.family == 10 ? burst.flow_label >= 1 && burst.flow_label <= 0xFFFFF : burst.flow_label == 0,
                       "a flow label of %u on family %d", burst.flow_label, (int)on->remote.family);
            l->hash = mix(l->hash, &on->remote, sizeof on->remote);
        }
        l->hash = mix(l->hash, &burst.flow_label, 4);
        /* (5b) its ECN mark: ECT(0) while the path is tested or capable, else Not-ECT - never ECT(1) or CE */
        FUZZ_CHECK(burst.ecn == HTTPASM_QUIC_ECN_NOT_ECT || burst.ecn == HTTPASM_QUIC_ECN_ECT0, "a burst marked %u", burst.ecn);
        l->hash = mix(l->hash, &burst.ecn, 4);
    }
    if (httpasm_quic_state(&under_test) != HTTPASM_QUIC_STATE_CLOSED) {
        size_t largest = httpasm_quic_max_datagram(&under_test);
        FUZZ_CHECK(largest >= MIN_DATAGRAM && largest <= UDP_MAX, "httpasm_quic_max_datagram %zu", largest);
        l->hash = mix(l->hash, &largest, sizeof largest);
    }
    httpasm_quic_event events[EVENTS_MAX];
    int closed = httpasm_quic_state(&under_test) == HTTPASM_QUIC_STATE_CLOSED;
    int64_t answer = httpasm_quic_expire(&under_test, time, events, (size_t)capacity);
    FUZZ_CHECK(closed == (answer == -1), "expire answered %lld (closed: %d)", (long long)answer, closed);
    observe(l, server, answer, events, capacity);
    l->hash = act(&under_test, &test_app, server, events, answer, l->hash, 1);
}

/* deliver: one datagram to the connection under test (accept for a server's first), checked, its events acted on by
 * its application (4b), then its turn.
 *   l  the life; server  the role; octets, n  the datagram; path  (4c) the path it comes on; ecn  (5b) its ECN mark;
 *   time  now; capacity  the calls' events arrays (HTTPASM_QUIC_EVENTS_MIN .. EVENTS_MAX). Returns 0, or -1 when a
 *   server's accept refused it (no connection: the input ends). */
static int deliver(struct life *l, int server, const uint8_t *octets, size_t n, const httpasm_quic_path *path, uint32_t ecn,
                   uint64_t time, int capacity)
{
    uint8_t *placed = fuzz_place(octets, n);
    httpasm_quic_event events[EVENTS_MAX];
    if (server && !l->started) {
        /* (2026-12-30) A server that has every address proven first: no input's token was sealed under its key, so none proves anything and there is no
         * connection, whatever the datagram is: no first one (-1), or one for a Retry (-3). It judges before it opens: not an octet has changed. */
        server_counter = 0;
        int asked = httpasm_quic_accept(&under_test, &proof_config, memory_room + room_size - proof_config.memory, proof_config.memory, placed, n,
                                        path, ecn, time);
        FUZZ_CHECK(asked == -1 || asked == -3, "accept answered %d where the address has to be proven", asked);
        FUZZ_CHECK(memcmp(placed, octets, n) == 0, "accept changed a datagram that it answered %d", asked);
        l->hash = mix(l->hash, &asked, 4);
        server_counter = 0;
        int answer = httpasm_quic_accept(&under_test, test_config, memory_room + room_size - test_config->memory,
                                         test_config->memory, placed, n, path, ecn, time);
        FUZZ_CHECK(answer >= -2 && answer <= 0, "accept answered %d", answer);
        l->hash = mix(l->hash, &answer, 4);
        if (answer == -1)
            return -1;
        l->started = 1;
        if (resuming) {
            /* (5d) armed as a NEW_TOKEN token with an observation arms it (quic_resume.asm's ha_quic_cr_arm): the set, its
             * time the accept's, the Reconnaissance Phase - written into conn.inc's 5d tail */
            uint8_t *c = (uint8_t *)&under_test;
            uint64_t saved_cwnd = SAVED_CWND, saved_rtt = SAVED_RTT;
            memcpy(c + CONN_CR_SAVED_CWND, &saved_cwnd, 8);
            memcpy(c + CONN_CR_SAVED_RTT, &saved_rtt, 8);
            memcpy(c + CONN_CR_SAVED_AT, &time, 8);
            c[CONN_CR_PHASE] = CR_RECON;
        }
        observe(l, server, 0, events, capacity);
    } else {
        int closed = httpasm_quic_state(&under_test) == HTTPASM_QUIC_STATE_CLOSED;
        int64_t answer = httpasm_quic_receive(&under_test, placed, n, path, ecn, time, events, (size_t)capacity);
        FUZZ_CHECK(closed == (answer == -1), "receive answered %lld (closed: %d)", (long long)answer, closed);
        observe(l, server, answer, events, capacity);
        l->hash = act(&under_test, &test_app, server, events, answer, l->hash, 1);
    }
    turn(l, server, time, capacity);
    return 0;
}

/* act_app: the application acting instead of a datagram (a raw segment of 0 octets: the file's header), the answer
 * checked and hashed, then its turn: (4c) a client's probe of its other path, its move there, its move back (h & 7: 1,
 * 2, 3; a server makes none, and takes no turn for them); (4d) either role's key update (4), PING (5), 31 seconds of
 * silence (6), silence until the connection's own deadline when it comes within 10 minutes (7); and 0, the forged
 * peer's 1-RTT key generation from now on ((h >> 3) & 3: seal's), with no turn.
 *   l  the life; server  the role; h  the segment's first octet; time  now; capacity  the turn's events array. Returns
 *   the time after the act (6 and 7 move it on; the segments after it go on from there). */
static uint64_t act_app(struct life *l, int server, uint8_t h, uint64_t time, int capacity)
{
    int action = h & 7, answer = 0;
    if (action == 0) {
        l->generation = (h >> 3) & 3;
        l->hash = mix(l->hash, &l->generation, 4);
        return time;
    }
    if (action <= 3) {
        if (server)
            return time;
        if (action == 1)
            answer = httpasm_quic_probe(&under_test, &client_paths[2], time);
        else if (action == 2)
            answer = httpasm_quic_migrate(&under_test, &client_paths[2], time);
        else
            answer = httpasm_quic_migrate(&under_test, &client_paths[0], time);
        FUZZ_CHECK(answer == 0 || answer == -1, "a probe or a move answered %d", answer);
    } else if (action == 4) {
        answer = httpasm_quic_update_keys(&under_test, time);
        FUZZ_CHECK(answer == 0 || answer == -1, "a key update answered %d", answer);
    } else if (action == 5) {
        int connected = httpasm_quic_state(&under_test) == HTTPASM_QUIC_STATE_CONNECTED;
        answer = httpasm_quic_ping(&under_test);
        FUZZ_CHECK(answer == (connected ? 0 : -1), "a PING answered %d (connected: %d)", answer, connected);
    } else if (action == 6) {
        time += 31000000;                           /* past the 30-second idle timeout both sides announce */
    } else {
        uint64_t deadline = httpasm_quic_deadline(&under_test);
        if (deadline != UINT64_MAX && deadline > time && deadline - time <= 600000000ull)
            time = deadline;
        l->hash = mix(l->hash, &deadline, 8);
    }
    l->hash = mix(l->hash, &answer, 4);
    turn(l, server, time, capacity);
    return time;
}

/* seal: a packet of a level from the peer, its frames sealed under the peer's write key for the level, at
 * datagram[at]: a long header (Initial, Handshake) from the peer's ID, or a short one (1-RTT), to dcid; the number in two
 * octets; an Initial that a server takes first in its datagram padded with PADDING to fill 1,200 octets. (4d) A 1-RTT
 * packet goes under the peer's key generation `generation` - the captured secret's next secret taken that many times
 * by the library's own key update (RFC 9001 6.1), header protection the first generation's (6: it never changes) - its
 * Key Phase bit the generation's low bit. Returns its octets, or 0 when the peer has no key for the level or it does not
 * fit (the segment then gives nothing).
 *   p  the peer; to_server  the role under test is the server; level, generation, pn, frames, n  the packet's; dcid,
 *   dcid_length its Destination ID; datagram, at, room  where it goes. */
static size_t seal(const struct peer *p, int to_server, int level, int generation, uint16_t pn, const uint8_t *frames,
                   size_t n, const uint8_t *dcid, size_t dcid_length, uint8_t *datagram, size_t at, size_t room)
{
    if (!p->have[level])
        return 0;
    static httpasm_quic_key k __attribute__((aligned(16))), next __attribute__((aligned(16)));
    static uint8_t secret[48], next_secret[48];
    if (httpasm_quic_key_init(&k, HTTPASM_QUIC_V1, (int)p->suite[level], p->secret[level]) != 0)
        return 0;
    if (level != 3)
        generation = 0;
    memcpy(secret, p->secret[level], sizeof secret);
    for (int g = 0; g < generation; g++) {          /* (4d) the next generations, one update each */
        if (httpasm_quic_key_update(&k, secret, next_secret, &next) != 0)
            return 0;
        k = next;
        memcpy(secret, next_secret, sizeof secret);
    }
    size_t header = level == 3 ? 1 + dcid_length + 2
                               : 1 + 4 + 1 + dcid_length + 1 + p->scid_length + (level == 0 ? 1 : 0) + 2 + 2;
    size_t payload = n < 2 ? 2 : n;                 /* the sample's octets: 4 with the number's 2 */
    if (level == 0 && to_server && at == 0 && header + payload + 16 < MIN_DATAGRAM)
        payload = MIN_DATAGRAM - header - 16;       /* PADDING after the frames */
    if (at + header + payload + 16 > room || payload + 2 + 16 > 0x3FFF)
        return 0;
    uint8_t *h = datagram + at;
    size_t i = 0;
    if (level == 3) {
        h[i++] = (uint8_t)(0x41 | (generation & 1) << 2);   /* a short header, a 2-octet number, (4d) its Key Phase */
        memcpy(h + i, dcid, dcid_length);
        i += dcid_length;
    } else {
        h[i++] = (uint8_t)(level == 0 ? 0xC1 : 0xE1);   /* Initial or Handshake (version 1's types), 2-octet number */
        h[i++] = 0;
        h[i++] = 0;
        h[i++] = 0;
        h[i++] = 1;
        h[i++] = (uint8_t)dcid_length;
        memcpy(h + i, dcid, dcid_length);
        i += dcid_length;
        h[i++] = (uint8_t)p->scid_length;
        memcpy(h + i, p->scid, p->scid_length);
        i += p->scid_length;
        if (level == 0)
            h[i++] = 0;                             /* no token */
        size_t length = 2 + payload + 16;
        h[i++] = (uint8_t)(0x40 | (length >> 8));
        h[i++] = (uint8_t)length;
    }
    h[i++] = (uint8_t)(pn >> 8);
    h[i++] = (uint8_t)pn;
    memcpy(h + i, frames, n);
    memset(h + i + n, 0, payload - n);
    int64_t sealed = httpasm_quic_seal(&k, h, header, payload, pn);
    return sealed > 0 ? (size_t)sealed : 0;
}

/* run: one input at the current tier. Returns its observations' hash. */
static uint64_t run(const uint8_t *data, size_t size)
{
    const struct mode *m = &modes[data[0] % 6];
    /* (5c) the controller and slow start; (5d) resuming; (5e) the small flight; (C4g) the pool of one block */
    int variant = (data[0] / 6) % 4 + ((data[0] / 24) % 2) * 4 + ((data[0] / 48) % 2) * 8 + (data[0] >= 96) * 16;
    room_asked = 0;
    room_refuses = data[0] >= 192;
    test_config = m->server ? &server_variants[variant] : &client_variants[variant];
    resuming = m->server && (variant & 4) != 0;
    const struct peer *p = m->server ? &of_client : &of_server;
    static struct life l;                           /* (static: its stream table is large for a stack frame) */
    l = (struct life){ .state = HTTPASM_QUIC_STATE_HANDSHAKE, .hash = 0xcbf29ce484222325ull, .live_id_number = -1 };
    const httpasm_quic_path *paths = m->server ? server_paths : client_paths;   /* (4c) */
    size_t list[RECORDED_MAX];
    size_t count = peer_datagrams(m->server, list);
    uint64_t time = START;
    /* the prefix: the role's own start, then the peer's recorded datagrams as setup delivered them, the application
     * afresh as setup's recording began it (the same events, the same actions: the recorded states) */
    test_app.used = 0;
    test_app.requested = 0;
    memset(&under_test, 0, sizeof under_test);
    if (!m->server) {
        client_counter = 0;
        httpasm_tls13_client_options options = { .server_name = "fuzz", .server_name_length = 4 };
        if (httpasm_quic_connect(&under_test, test_config, memory_room + room_size - test_config->memory, test_config->memory,
                                 &client_path, &options, START) != 0)
            abort();
        l.started = 1;
        for (int round = 0; round < SENDS_MAX; round++) {   /* the first flight, as setup's recording sent it */
            httpasm_quic_burst burst;
            if (httpasm_quic_send(&under_test, out, OUT_ROOM, START, &burst) <= 0)
                break;
        }
    }
    size_t next = 0;
    for (; next < m->prefix && next < count; next++) {
        const struct datagram *d = &recorded[list[next]];
        time = d->time;
        if (deliver(&l, m->server, d->octets, d->length, &paths[0], d->ecn, time, HTTPASM_QUIC_EVENTS_MIN) != 0)
            abort();                                /* the recording's own first datagram refused */
    }
    /* the segments, each call's events array 8, 12 or 16 by the segment's place (4b: small arrays hold data back) */
    static uint8_t datagram[FUZZ_MAX + 2048];
    size_t at = 1;
    for (int segment = 0; at < size; segment++) {
        uint8_t h = data[at++];
        size_t n = 0;
        uint32_t ecn = HTTPASM_QUIC_ECN_NOT_ECT;            /* (5b) a sealed segment's */
        int capacity = HTTPASM_QUIC_EVENTS_MIN + (segment % 3) * 4;
        const httpasm_quic_path *on = &paths[(h >> 3) & 3];        /* (4c) the first segment's, for a coalesced one */
        time += STEP;
        if (h >= 0xC0) {
            if (next >= count)
                continue;
            const struct datagram *d = &recorded[list[next++]];
            if (h & 0x20)
                continue;                           /* (5a) lost on the way: the recording moves on without it */
            memcpy(datagram, d->octets, d->length);
            n = d->length;
            ecn = (h & 3) != 0 ? (uint32_t)(h & 3) : d->ecn;   /* (5b) remarked, or as its burst asked */
        } else if (h >= 0x80) {
            /* one sealed packet, and with h & 4 the next sealed segment's packet coalesced after it */
            int more = 1;
            while (more && at + 4 <= size) {
                int level = (h & 3) == 1 ? 3 : h & 3;
                uint16_t pn = (uint16_t)(data[at] << 8 | data[at + 1]);
                size_t length = (size_t)(data[at + 2] << 8 | data[at + 3]);
                at += 4;
                if (length > size - at)
                    length = size - at;
                const uint8_t *dcid = original_dcid;   /* a server not started yet: the client's first ID */
                size_t dcid_length = original_dcid_length;
                if (l.started)
                    dcid_length = httpasm_quic_scid(&under_test, &dcid);
                if ((h & 0x20) && l.live_id_length > 0) {   /* (4c) the newest ID told */
                    dcid = l.live_id;
                    dcid_length = l.live_id_length;
                }
                n += seal(p, m->server, level, l.generation, pn, data + at, length, dcid, dcid_length, datagram, n,
                          sizeof datagram);
                at += length;
                more = (h & 4) && at < size && data[at] >= 0x80 && data[at] < 0xC0;
                if (more)
                    h = data[at++];
            }
        } else {
            if (at + 2 > size)
                break;
            n = (size_t)(data[at] << 8 | data[at + 1]);
            at += 2;
            if (n > size - at)
                n = size - at;
            memcpy(datagram, data + at, n);
            at += n;
            ecn = h & 3;                            /* (5b) the raw datagram's mark */
            if (n == 0 && l.started)
                time = act_app(&l, m->server, h, time, capacity);   /* (4c, 4d) the application acting */
        }
        if (n == 0)
            continue;
        if (deliver(&l, m->server, datagram, n, on, ecn, time, capacity) != 0)
            break;
    }
    if (l.started)
        httpasm_quic_wipe(&under_test);
    room_empty();
    return l.hash;
}

/* (M4 step 12c) poison_stack: the 64 KiB of stack below the caller's frame written with a pattern of the tier's own
 * before each tier's run, so an octet the library reads before writing it - a stack slot an earlier call left there -
 * differs from tier to tier, and the comparison fails on that input at once, wherever it runs. Without it such a read
 * fails the comparison only when the process's history happens to leave different octets there for two tiers: the
 * finding of 2026-12-11 (tier 3 against tier 0, an input of 191 octets) that no replay reproduced, alone or after the
 * whole working corpus, nor valgrind's memcheck (a stale slot is not an uninitialised one to it). */
static __attribute__((noinline)) void poison_stack(uint8_t pattern)
{
    volatile uint8_t region[65536];
    for (size_t i = 0; i < sizeof region; i++)
        region[i] = pattern;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static int ready;
    if (!ready) {
        setup();
        ready = 1;
    }
    if (size == 0 || size > FUZZ_MAX)
        return 0;
    if (trace < 0)
        trace = getenv("HTTPASM_FUZZ_TRACE") != NULL;
    uint64_t first = 0;
    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        if (trace > 0)
            fprintf(stderr, "tier %zu\n", t);
        /* (12c) each tier its own pattern - 0x69, 0x3C, 0xC3, 0x96 - over the stack below, the connection's memory and
         * the sends' room: what the library reads there before writing it differs from tier to tier at once */
        uint8_t pattern = (uint8_t)(0x5A ^ (0x33 * (t + 1)));
        poison_stack(pattern);
        memset(memory_room, pattern, room_size);
        memset(out, pattern, OUT_ROOM);
        uint64_t h = run(data, size);
        if (t == 0)
            first = h;
        FUZZ_CHECK(h == first, "tier %zu observed otherwise than tier 0", t);
    }
    return 0;
}
