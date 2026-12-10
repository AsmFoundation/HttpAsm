/*
 * xdp_frame.c - fuzzes AF_XDP's frame codec (M4 step 11a; src/HttpAsm.Core/net/xdp_frame.asm): httpasm_xdp_frame_parse
 * held to a reference written here from RFC 791, 768, 8200 and 1071 (the same verdict on every input, the same view on
 * every frame taken), and httpasm_xdp_frame_build held to it in turn: every frame taken is built again from what was
 * read and read back. Every frame the AF_XDP datapath receives reaches this parser first.
 *
 * The input: a choices octet, then the frame.
 *   bit 0  fix the frame's checksums first, as the reference computes them (IPv4's header checksum over its first 20
 *          octets, then UDP's over the length UDP states when that fits the frame): random octets almost never carry
 *          a valid checksum, so without this the fuzzer would stop at the checksums; with it, every rule past them is
 *          reached - and every other bit flipped afterwards still meets them
 *   bit 1  then zero UDP's checksum (IPv4's "none computed", IPv6's refusal)
 *
 * For every input it requires:
 *   - httpasm_xdp_frame_parse's answer 0 or -1, and the reference's the same: its rules are the file's header's
 *     (untagged Ethernet II; IPv4 without options and not a fragment, its header checksum holding; IPv6 with UDP next;
 *     unicast addresses both ways; UDP's length 8 or more within the IP payload; UDP's checksum holding over it,
 *     IPv4's 0 meaning none computed, IPv6's 0 refused; every length within the frame);
 *   - after -1, the view all zero (it was filled with 0xA5 before the call); after 0, the reference's view octet for
 *     octet: the path (local the destination, remote the source, ports in host order, scope 0), the MACs, the ECN
 *     field, the payload at 42 or 62 octets and as long as UDP's length less 8;
 *   - a frame taken, built again - from the sender's ends (the view's path swapped), its MACs swapped, its ECN field,
 *     its payload copied to the new frame's headers' end -: the answer 42 or 62; read back, the same view octet for
 *     octet (the payload's place and length too: IPv4 has no options here); and the reference's verdict on it the
 *     same, so its checksums are the reference's;
 *   - no read past the input: it sits against an inaccessible page; no write past the built frame: likewise.
 * These routines have one version (no CPU tiers to compare).
 */
#include "fuzz.h"

/* be16: the big-endian 16-bit value at p. */
static uint32_t be16(const uint8_t *p)
{
    return (uint32_t)p[0] << 8 | p[1];
}

/* ref_sum: sum plus p[0..n) as big-endian 16-bit words (an odd last octet padded with 0), not folded: RFC 1071's sum.
 * 32 bits hold it: 32,768 words of 0xFFFF are under 2^31, and the callers add less than 2^17 to that. */
static uint32_t ref_sum(const uint8_t *p, size_t n, uint32_t sum)
{
    size_t i = 0;
    for (; i + 1 < n; i += 2)
        sum += be16(p + i);
    if (i < n)
        sum += (uint32_t)p[i] << 8;
    return sum;
}

/* ref_fold: a sum's carries added back until it fits 16 bits (0xFFFF for data that checks). */
static uint32_t ref_fold(uint32_t sum)
{
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return sum;
}

/* v4_unicast: whether an IPv4 address may be a datagram's end (RFC 1122 3.2.1.3; the kernel's martians): not 0/8,
 * 127/8, 224/4 or 255.255.255.255. */
static int v4_unicast(const uint8_t *a)
{
    if (a[0] == 0 || a[0] == 127 || (a[0] & 0xf0) == 0xe0)
        return 0;
    return !(a[0] == 255 && a[1] == 255 && a[2] == 255 && a[3] == 255);
}

/* v6_unicast: whether an IPv6 address may be a datagram's end (RFC 4291 2.5.2, 2.5.3, 2.5.5.2, 2.7): not multicast,
 * ::, ::1 or ::ffff:0:0/96. */
static int v6_unicast(const uint8_t *a)
{
    static const uint8_t zero[16];
    if (a[0] == 0xff)
        return 0;
    if (memcmp(a, zero, 15) == 0 && (a[15] == 0 || a[15] == 1))
        return 0;
    return !(memcmp(a, zero, 10) == 0 && a[10] == 0xff && a[11] == 0xff);
}

/* ref_parse: the reference reading of frame[0..n), written from the RFCs' text and the file header's rules, apart from
 * the assembly. Returns 0 with v filled (every field the parser fills; the rest 0), or -1 with v all zero. */
static int ref_parse(const uint8_t *f, size_t n, httpasm_xdp_frame_view *v)
{
    memset(v, 0, sizeof *v);
    if (n < 14)
        return -1;
    uint32_t type = be16(f + 12);
    size_t u, ulen;
    uint16_t family;
    uint8_t ecn;
    if (type == 0x0800) {
        const uint8_t *ip = f + 14;
        if (n < 14 + 20 + 8 || ip[0] != 0x45 || ip[9] != 17 || (be16(ip + 6) & 0x3fff) != 0)
            return -1;
        size_t total = be16(ip + 2);
        if (total < 20 || total > n - 14 || !v4_unicast(ip + 12) || !v4_unicast(ip + 16))
            return -1;
        if (ref_fold(ref_sum(ip, 20, 0)) != 0xffff)
            return -1;
        u = 34;
        ulen = be16(f + u + 4);
        if (ulen < 8 || ulen > total - 20)
            return -1;
        if (be16(f + u + 6) != 0 && ref_fold(ref_sum(f + u, ulen, ref_sum(ip + 12, 8, 17 + (uint32_t)ulen))) != 0xffff)
            return -1;
        family = 2;
        ecn = ip[1] & 3;
        memcpy(v->path.local.address, ip + 16, 4);
        memcpy(v->path.remote.address, ip + 12, 4);
    } else if (type == 0x86dd) {
        const uint8_t *ip = f + 14;
        if (n < 14 + 40 + 8 || ip[0] >> 4 != 6 || ip[6] != 17)
            return -1;
        size_t plen = be16(ip + 4);
        if (plen > n - 54 || !v6_unicast(ip + 8) || !v6_unicast(ip + 24))
            return -1;
        u = 54;
        ulen = be16(f + u + 4);
        if (ulen < 8 || ulen > plen || be16(f + u + 6) == 0)
            return -1;
        if (ref_fold(ref_sum(f + u, ulen, ref_sum(ip + 8, 32, 17 + (uint32_t)ulen))) != 0xffff)
            return -1;
        family = 10;
        ecn = (ip[1] >> 4) & 3;
        memcpy(v->path.local.address, ip + 24, 16);
        memcpy(v->path.remote.address, ip + 8, 16);
    } else {
        return -1;
    }
    v->path.local.family = v->path.remote.family = family;
    v->path.local.port = (uint16_t)be16(f + u + 2);
    v->path.remote.port = (uint16_t)be16(f + u);
    memcpy(v->local_mac, f, 6);
    memcpy(v->remote_mac, f + 6, 6);
    v->ecn = ecn;
    v->payload = (uint32_t)(u + 8);
    v->payload_length = (uint32_t)(ulen - 8);
    return 0;
}

/* put16: writes value big-endian at p. */
static void put16(uint8_t *p, uint32_t value)
{
    p[0] = (uint8_t)(value >> 8);
    p[1] = (uint8_t)value;
}

/* fix: the input's bit 0 - the frame's checksums made the reference's, from its own fields: IPv4's header checksum
 * over its first 20 octets, then UDP's over the length UDP states when the datagram fits the frame (a computed 0 as
 * all ones). An IPv4 datagram's UDP checksum is fixed even when it was 0. */
static void fix(uint8_t *f, size_t n)
{
    if (n < 14)
        return;
    uint32_t type = be16(f + 12);
    size_t u, pseudo, pseudo_length;
    if (type == 0x0800 && n >= 34) {
        put16(f + 24, 0);
        put16(f + 24, ~ref_fold(ref_sum(f + 14, 20, 0)) & 0xffff);
        u = 34, pseudo = 26, pseudo_length = 8;
    } else if (type == 0x86dd && n >= 54) {
        u = 54, pseudo = 22, pseudo_length = 32;
    } else {
        return;
    }
    if (n < u + 8)
        return;
    size_t ulen = be16(f + u + 4);
    if (ulen < 8 || u + ulen > n)
        return;
    put16(f + u + 6, 0);
    uint32_t c = ~ref_fold(ref_sum(f + u, ulen, ref_sum(f + pseudo, pseudo_length, 17 + (uint32_t)ulen))) & 0xffff;
    put16(f + u + 6, c == 0 ? 0xffff : c);
}

/* zero_udp: the input's bit 1 - UDP's checksum field set to 0, where the frame is long enough to hold it. */
static void zero_udp(uint8_t *f, size_t n)
{
    if (n < 14)
        return;
    uint32_t type = be16(f + 12);
    size_t u = type == 0x0800 ? 34 : 54;
    if ((type == 0x0800 || type == 0x86dd) && n >= u + 8)
        put16(f + u + 6, 0);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static uint8_t frame[FUZZ_MAX];
    if (size < 1 || size > FUZZ_MAX)
        return 0;
    size_t n = size - 1;
    memcpy(frame, data + 1, n);
    if (data[0] & 1)
        fix(frame, n);
    if (data[0] & 2)
        zero_udp(frame, n);
    uint8_t *in = fuzz_place(frame, n);

    httpasm_xdp_frame_view view, ref;
    memset(&view, 0xa5, sizeof view);
    int got = httpasm_xdp_frame_parse(in, n, &view);
    int expected = ref_parse(in, n, &ref);
    FUZZ_CHECK(got == 0 || got == -1, "parse answered %d", got);
    FUZZ_CHECK(got == expected, "parse answered %d, the reference %d (%zu octets, type %02x%02x)", got, expected, n,
               n > 13 ? in[12] : 0, n > 13 ? in[13] : 0);
    FUZZ_CHECK(memcmp(&view, &ref, sizeof view) == 0, "the view differs from the reference's (answer %d)", got);
    if (got != 0)
        return 0;
    FUZZ_CHECK(view.payload + (size_t)view.payload_length <= n, "the payload %u + %u past %zu octets", view.payload,
               view.payload_length, n);

    /* Built again from what was read: the sender's ends, its MACs, its ECN field, its payload. */
    size_t h = view.path.local.family == 2 ? HTTPASM_XDP_IPV4_HEADERS : HTTPASM_XDP_IPV6_HEADERS;
    size_t total = h + view.payload_length;
    uint8_t *out = fuzz_out(total);
    memcpy(out + h, in + view.payload, view.payload_length);
    httpasm_quic_path sender = { view.path.remote, view.path.local };
    /* IPv6's flow label as the input carried it (the view has none: a receiver needs none), so the rebuilt header
     * carries it too; IPv4 ignores the argument */
    uint32_t label = h == HTTPASM_XDP_IPV6_HEADERS ? (uint32_t)(in[15] & 0x0f) << 16 | (uint32_t)in[16] << 8 | in[17] : 0;
    int64_t built = httpasm_xdp_frame_build(out, &sender, view.remote_mac, view.local_mac, view.payload_length, view.ecn,
                                            label);
    FUZZ_CHECK(built == (int64_t)h, "build answered %lld for %zu header octets", (long long)built, h);
    httpasm_xdp_frame_view again, ref_again;
    memset(&again, 0xa5, sizeof again);
    FUZZ_CHECK(httpasm_xdp_frame_parse(out, total, &again) == 0, "the built frame was refused");
    FUZZ_CHECK(memcmp(&again, &view, sizeof view) == 0, "the built frame reads to another view");
    FUZZ_CHECK(ref_parse(out, total, &ref_again) == 0 && memcmp(&ref_again, &view, sizeof view) == 0,
               "the reference refuses the built frame, or reads it otherwise");
    return 0;
}
