# SOCKS

SOCKS, a client's side (M5's client, C5): the handshake that opens a tunnel to an origin through a SOCKS server, sans-I/O: httpasm\_socks\_write gives the message that is due, and httpasm\_socks\_read takes the answer to it. SOCKS 5 is RFC 1928, with RFC 1929's user name and password; SOCKS 4 and 4a have no RFC, and are read as their author published them (SOCKS4.protocol and SOCKS4A.protocol, Ying-Da Lee). The caller connects to the server and then, until state is HTTPASM\_SOCKS\_OPEN: 1. calls httpasm\_socks\_write and sends what it wrote, all of it; 2. receives, and calls httpasm\_socks\_read with all it has of the answer, until that is not 0: octets of the answer (drop them; more may be behind them only once the tunnel is open, and are then the origin's), or an error, after which the connection is of no use. One message at a time: a server may lose what comes before it answered (microsocks does). Who resolves the origin's name: the server, with SOCKS 5 and 4a. SOCKS 4 connects to IPv4 addresses alone, and IPv6 ones are SOCKS 5's. Footgun: SOCKS encrypts nothing. SOCKS 5's user name and password go to the server in the clear (RFC 1929 3), and what the tunnel carries is as open as it was. What the caller holds of them after the message is sent - out, too - is the caller's to wipe.

**In this section:** [`httpasm_socks`](#httpasm_socks) · [`httpasm_socks_write`](#httpasm_socks_write) · [`httpasm_socks_read`](#httpasm_socks_read)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

<a id="httpasm_socks"></a>

### `httpasm_socks`

```c
/* One handshake (40 octets, struct id 119): where to and as whom, the caller's, and how far it is, the library's.
 * What it points to must stay as it is until the tunnel is open. */
typedef struct httpasm_socks {
    const uint8_t *host;                /* the origin: a name of visible ASCII but ":" (an internationalized one's
                                           A-labels); an IPv4 address; an IPv6 one, bare or in brackets, without
                                           a zone */
    const uint8_t *user;                /* SOCKS 5's user name, offered beside no authentication at all: the
                                           server chooses; SOCKS 4's and 4a's user id. NULL: none */
    const uint8_t *password;            /* SOCKS 5's; NULL: none */
    uint32_t host_length;               /* 1 to 255 for a name */
    uint32_t user_length;               /* 255 at most; 0: none */
    uint32_t password_length;           /* 255 at most; 0 for SOCKS 4 and 4a, and without a user name */
    uint16_t port;                      /* the origin's, in host byte order; not 0 */
    uint8_t version;                    /* HTTPASM_SOCKS_5, HTTPASM_SOCKS_4 or HTTPASM_SOCKS_4A */
    uint8_t state;                      /* 0 to begin with; HTTPASM_SOCKS_OPEN: the tunnel is open; every other
                                           value is the library's own */
} httpasm_socks;
```

```c
#define HTTPASM_SOCKS_4            4
#define HTTPASM_SOCKS_5            5
#define HTTPASM_SOCKS_4A           0x4A
#define HTTPASM_SOCKS_OPEN         6    /* httpasm_socks.state */
#define HTTPASM_SOCKS_MESSAGE_MAX  520  /* the longest message there is: room for it fits every one */
```

<a id="httpasm_socks_write"></a>

### `httpasm_socks_write`

```c
/* The message that is due, into out[0..capacity): its octets, its answer due next; 0: none is due - an answer is, or
 * the tunnel is open, or the server refused; -1: refused, nothing to send, the handshake where it was: a version not
 * known, a port of 0, a host that is no name and no address or none this version can ask for (a name or an IPv6
 * address over SOCKS 4, an IPv6 one over 4a), a length past 255, a password for SOCKS 4 or 4a or without a user name,
 * a user id with a NUL in it for SOCKS 4 or 4a - or too little room. The first call judges all but the room, before
 * anything is sent: a handshake that began can only fail at the server's end. */
int httpasm_socks_write(httpasm_socks *socks, uint8_t *out, size_t capacity);
```

<a id="httpasm_socks_read"></a>

### `httpasm_socks_read`

```c
/* The answer that is due, in[0..length) of it so far. Returns its octets once it is whole: a message is due, or the
 * tunnel is open (state); 0: it is not whole yet - call again with all of it and more behind -, or none is due; or below 0,
 * the server refused or is none: -(HTTPASM_ERROR_PROXY_SOCKS5 + reply), -(HTTPASM_ERROR_PROXY_SOCKS4 + result),
 * -(HTTPASM_ERROR_PROXY_SOCKS_METHOD + method), -(HTTPASM_ERROR_PROXY_SOCKS_USER + status) or
 * -HTTPASM_ERROR_PROXY_SOCKS_ANSWER, each told as soon as its octet is there. Close the connection then. */
int httpasm_socks_read(httpasm_socks *socks, const uint8_t *in, size_t length);
```
