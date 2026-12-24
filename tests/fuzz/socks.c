/*
 * socks.c - fuzzes net/socks.asm (M5's client, C5): a client's side of SOCKS' handshake, httpasm_socks_write and
 * httpasm_socks_read, driven whole against a server whose every octet the input chooses, beside a reference written here from
 * RFC 1928, RFC 1929, SOCKS4.protocol and SOCKS4A.protocol. The hostile side of a SOCKS client is that server: what it says
 * decides whether a tunnel is believed open, and where its first octet lies.
 *
 * The input: an octet for the version (its low three bits: 5, 4, 4a, or the next octet as it is) and for the host's kind (the next
 * two bits: raw octets, an IPv4 address' text, an IPv6 one's, the same in brackets), the port, the three lengths, the host's, user's
 * and password's octets, and then all the server says, over the whole handshake.
 *
 * For every input it requires:
 *   - the same messages as the reference's, octet for octet; the same refusals before anything is sent;
 *   - a message written in exactly its own room, and refused, the state unmoved, in one octet less;
 *   - the server's octets read alike however they are cut (fuzz.h): the same answers' ends, the same codes, at the same octet;
 *   - after a refusal nothing due, and the tunnel open exactly when the reference's is;
 *   - no read or write past any buffer: each ends at an inaccessible page.
 */
#include "fuzz.h"

#include <arpa/inet.h>

/* The buffers that end at a page of their own: the caller's three texts, the server's octets, the message. */
enum { HOST, USER, PASSWORD, SERVER, MESSAGE, SLOTS };

/* at_end: n octets of data (or none: data NULL) so that the last is the last one readable; each slot has its own pages. */
static uint8_t *at_end(int slot, const uint8_t *data, size_t n)
{
    static uint8_t *ends[SLOTS];
    if (ends[slot] == NULL) {
        size_t size = FUZZ_MAX + FUZZ_PAGE;
        uint8_t *map = mmap(NULL, size + FUZZ_PAGE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (map == MAP_FAILED || mprotect(map + size, FUZZ_PAGE, PROT_NONE) != 0)
            abort();
        ends[slot] = map + size;
    }
    if (data != NULL && n != 0)
        memcpy(ends[slot] - n, data, n);
    return ends[slot] - n;
}

/* What the reference knows of a handshake: what was asked, and which step it is at. */
typedef struct model {
    int version;                    /* 4, 5, 0x4A, or none */
    int family;                     /* 4, 16: the address in address; 0: a name; -1: neither */
    uint8_t address[16];
    const uint8_t *host, *user, *password;
    size_t host_length, user_length, password_length;
    unsigned port;
    enum { GREET, METHOD, LOGIN, STATUS, ASK, REPLY, OPEN, OVER } step;
} model;

/* judge: whether the handshake can be made; settles .family and .address. */
static int judge(model *m)
{
    char text[64];
    m->family = 0;
    size_t n = m->host_length;
    const uint8_t *h = m->host;
    if (n == 0)
        return 0;
    int brackets = h[0] == '[';
    if (brackets) {
        if (n < 2 || h[n - 1] != ']')
            return 0;
        h++;
        n -= 2;
    }
    if (n < sizeof text && memchr(h, 0, n) == NULL) {
        memcpy(text, h, n);
        text[n] = 0;
        if (!brackets && inet_pton(AF_INET, text, m->address) == 1)
            m->family = 4;
        else if (inet_pton(AF_INET6, text, m->address) == 1)
            m->family = 16;
    }
    if (brackets && m->family != 16)
        return 0;
    if (m->family == 0) {
        if (n > 255)
            return 0;
        for (size_t i = 0; i < n; i++)
            if (h[i] <= ' ' || h[i] >= 0x7F || h[i] == ':')
                return 0;
    }
    if (m->port == 0 || m->user_length > 255 || m->password_length > 255 || (m->password_length != 0 && m->user_length == 0))
        return 0;
    if (m->version == 5)
        return 1;
    if (m->version != 4 && m->version != 0x4A)
        return 0;
    if (m->password_length != 0 || (m->user_length != 0 && memchr(m->user, 0, m->user_length) != NULL))
        return 0;
    if (m->family == 16) {
        static const uint8_t mapped[12] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF };
        if (memcmp(m->address, mapped, 12) != 0)
            return 0;
        memmove(m->address, m->address + 12, 4);
        m->family = 4;
    }
    return m->family == 4 || m->version == 0x4A;
}

/* put: n octets behind those of out, whose count is *at. */
static void put(uint8_t *out, size_t *at, const void *octets, size_t n)
{
    if (n != 0)
        memcpy(out + *at, octets, n);
    *at += n;
}

/* say: the message that is due, into out; its octets, 0 for none. */
static size_t say(model *m, uint8_t *out)
{
    size_t at = 0;
    uint8_t to[2] = { (uint8_t)(m->port >> 8), (uint8_t)m->port }, one;
    switch (m->step) {
    case GREET:
        m->step = METHOD;
        put(out, &at, m->user_length != 0 ? "\5\2\0\2" : "\5\1\0", m->user_length != 0 ? 4 : 3);
        return at;
    case LOGIN:
        m->step = STATUS;
        put(out, &at, "\1", 1);
        one = (uint8_t)m->user_length;
        put(out, &at, &one, 1);
        put(out, &at, m->user, m->user_length);
        one = (uint8_t)m->password_length;
        put(out, &at, &one, 1);
        put(out, &at, m->password, m->password_length);
        return at;
    case ASK:
        m->step = REPLY;
        if (m->version == 5) {
            put(out, &at, "\5\1\0", 3);
            put(out, &at, m->family == 4 ? "\1" : m->family == 16 ? "\4" : "\3", 1);
            one = (uint8_t)m->host_length;
            if (m->family == 0)
                put(out, &at, &one, 1);
            put(out, &at, m->family == 0 ? m->host : m->address, m->family == 0 ? m->host_length : (size_t)m->family);
            put(out, &at, to, 2);
            return at;
        }
        put(out, &at, "\4\1", 2);
        put(out, &at, to, 2);
        put(out, &at, m->family == 4 ? (const char *)m->address : "\0\0\0\1", 4);
        put(out, &at, m->user, m->user_length);
        put(out, &at, "\0", 1);
        if (m->family == 0) {
            put(out, &at, m->host, m->host_length);
            put(out, &at, "\0", 1);
        }
        return at;
    default:
        return 0;
    }
}

/* over: the handshake's end, for this code. */
static int over(model *m, int code)
{
    m->step = OVER;
    return -code;
}

/* hear: what came of the answer that is due, in[0..n); its octets, 0 for more, or a code below 0. */
static int hear(model *m, const uint8_t *in, size_t n)
{
    size_t bound;
    switch (m->step) {
    case METHOD:
        if (n > 0 && in[0] != 5)
            return over(m, HTTPASM_ERROR_PROXY_SOCKS_ANSWER);
        if (n < 2)
            return 0;
        if (in[1] != 0 && !(in[1] == 2 && m->user_length != 0))
            return over(m, HTTPASM_ERROR_PROXY_SOCKS_METHOD + in[1]);
        m->step = in[1] == 0 ? ASK : LOGIN;
        return 2;
    case STATUS:
        if (n < 2)
            return 0;
        if (in[1] != 0)
            return over(m, HTTPASM_ERROR_PROXY_SOCKS_USER + in[1]);
        m->step = ASK;
        return 2;
    case REPLY:
        if (n == 0)
            return 0;
        if (m->version == 5 ? in[0] != 5 : in[0] != 0 && in[0] != 4)
            return over(m, HTTPASM_ERROR_PROXY_SOCKS_ANSWER);
        if (n < 2)
            return 0;
        if (m->version != 5) {
            if (in[1] != 90)
                return over(m, HTTPASM_ERROR_PROXY_SOCKS4 + in[1]);
            bound = 2;
        } else {
            if (in[1] != 0)
                return over(m, HTTPASM_ERROR_PROXY_SOCKS5 + in[1]);
            if (n < 5)
                return 0;
            if (in[3] != 1 && in[3] != 3 && in[3] != 4)
                return over(m, HTTPASM_ERROR_PROXY_SOCKS_ANSWER);
            bound = in[3] == 1 ? 4 : in[3] == 4 ? 16 : 1 + (size_t)in[4];
        }
        if (n < 4 + bound + 2)
            return 0;
        m->step = OPEN;
        return (int)(4 + bound + 2);
    default:
        return 0;
    }
}

/* LLVMFuzzerTestOneInput: libFuzzer's entry, once per input. Always returns 0. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static const int versions[8] = { 5, 5, 4, 0x4A, 5, 0x4A, 4, -1 };
    if (size < 8 || size > FUZZ_MAX)
        return 0;
    model m;
    memset(&m, 0, sizeof m);
    m.version = versions[data[0] & 7] >= 0 ? versions[data[0] & 7] : data[1];
    int kind = (data[0] >> 3) & 3;
    m.port = (unsigned)data[2] << 8 | data[3];
    /* (one bit of the first octet doubles each length: past 255, what one octet cannot count) */
    size_t twice = data[0] >> 7 ? 2 : 1, lengths[3] = { data[4] * twice, data[5] * twice, data[6] * twice };
    const uint8_t *p = data + 7, *end = data + size;
    const uint8_t *texts[3];
    for (int i = 0; i < 3; i++) {
        if (lengths[i] > (size_t)(end - p))
            lengths[i] = (size_t)(end - p);
        texts[i] = p;
        p += lengths[i];
    }
    char address[INET6_ADDRSTRLEN + 2];
    if (kind != 0 && lengths[0] >= (kind == 1 ? 4u : 16u)) {
        /* (an address' text made of raw octets: a fuzzer would write few by itself) */
        char *text = address + (kind == 3);
        if (inet_ntop(kind == 1 ? AF_INET : AF_INET6, texts[0], text, INET6_ADDRSTRLEN) == NULL)
            abort();
        if (kind == 3) {
            address[0] = '[';
            strcat(address, "]");
        }
        texts[0] = (const uint8_t *)address;
        lengths[0] = strlen(address);
    }
    m.host = lengths[0] != 0 ? at_end(HOST, texts[0], lengths[0]) : NULL;
    m.user = lengths[1] != 0 ? at_end(USER, texts[1], lengths[1]) : NULL;
    m.password = lengths[2] != 0 ? at_end(PASSWORD, texts[2], lengths[2]) : NULL;
    m.host_length = lengths[0];
    m.user_length = lengths[1];
    m.password_length = lengths[2];
    m.step = m.version == 5 ? GREET : ASK;
    uint64_t hash = fuzz_hash(data, size);

    for (size_t t = 0; t < FUZZ_TIERS; t++) {
        httpasm_cpu_limit(fuzz_caps[t]);
        model now = m;
        httpasm_socks s = { .host = m.host, .user = m.user, .password = m.password, .host_length = (uint32_t)m.host_length,
                            .user_length = (uint32_t)m.user_length, .password_length = (uint32_t)m.password_length,
                            .port = (uint16_t)m.port, .version = (uint8_t)m.version };
        int possible = judge(&now);
        const uint8_t *server = p;
        size_t left = (size_t)(end - p);
        for (int turn = 0;; turn++) {
            FUZZ_CHECK(turn < 8, "a handshake without an end");
            uint8_t expected[HTTPASM_SOCKS_MESSAGE_MAX], state = s.state;
            size_t length = possible ? say(&now, expected) : 0;
            int wrote = httpasm_socks_write(&s, at_end(MESSAGE, NULL, HTTPASM_SOCKS_MESSAGE_MAX), HTTPASM_SOCKS_MESSAGE_MAX);
            if (!possible) {
                FUZZ_CHECK(wrote == -1 && s.state == state, "%d for what cannot be asked, state %u", wrote, s.state);
                break;
            }
            FUZZ_CHECK(wrote == (int)length, "%d octets, not %zu, at step %d", wrote, length, now.step);
            if (length == 0) {
                FUZZ_CHECK(s.state == state && (s.state == HTTPASM_SOCKS_OPEN) == (now.step == OPEN), "state %u at step %d", s.state, now.step);
                break;
            }
            uint8_t after = s.state;
            s.state = state;
            FUZZ_CHECK(httpasm_socks_write(&s, at_end(MESSAGE, NULL, length - 1), length - 1) == -1 && s.state == state, "%zu octets in one less", length);
            uint8_t *out = at_end(MESSAGE, NULL, length);
            FUZZ_CHECK(httpasm_socks_write(&s, out, length) == wrote && s.state == after, "another message in its own room");
            FUZZ_CHECK(memcmp(out, expected, length) == 0, "another message at step %d", now.step);

            /* The answer, in the pieces the input's hash says. */
            size_t cuts[4], count = fuzz_cuts(hash + (uint64_t)turn, left, cuts, 4), k = 0;
            int ours, theirs;
            do {
                size_t n = k < count ? cuts[k] : left;
                theirs = hear(&now, server, n);
                ours = httpasm_socks_read(&s, at_end(SERVER, server, n), n);
                FUZZ_CHECK(ours == theirs, "%d for %d after %zu octets, step %d", ours, theirs, n, now.step);
            } while (ours == 0 && k++ < count);
            if (ours == 0)
                break;                          /* the server said no more: the handshake waits */
            FUZZ_CHECK(ours < 0 || (size_t)ours <= left, "%d octets of %zu", ours, left);
            if (ours > 0) {
                server += ours;
                left -= (size_t)ours;
            } else {
                FUZZ_CHECK(httpasm_socks_read(&s, at_end(SERVER, server, left), left) == 0, "an answer due after a refusal");
            }
        }
    }
    return 0;
}
