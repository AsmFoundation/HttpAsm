# Addresses

Addresses (2026-12-18): one type for every peer the library connects to or reports

**In this section:** [`httpasm_address`](#httpasm_address)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

<a id="httpasm_address"></a>

### `httpasm_address`

```c
/* The library's one socket address (24 octets), in every API that takes or reports where a peer
 * is: the TCP clients (httpasm_client_connect, httpasm_client_connect_tls), the QUIC client and
 * connections (httpasm_client_connect_quic, httpasm_quic_path), an upstream's members
 * (httpasm_upstream_member), and a server's clients (httpasm_exchange_peer, the options'
 * tls_select). family is 2 (AF_INET) or 10 (AF_INET6); port in host byte order; scope_id the
 * interface of a link-local IPv6 address (0 for any other, and for IPv4); address in network byte
 * order, an IPv4 address in its first four octets - the library writes the other twelve as zero
 * and never reads them. (Until 2026-12-18 the QUIC API's httpasm_quic_address, while the TCP
 * clients, the members, the peer and tls_select took IPv4 alone as a uint32_t: a hard break, no
 * alias.) Not addresses of this kind, and unchanged: a server's listening addresses (the options'
 * address4, address6 and scope_id, two at once), a URL's IP literal (httpasm_url), the fetch's
 * IPv4 policy and answers (httpasm_fetch_address_allowed, httpasm_fetch_result), and a proxy
 * access rule's network (httpasm_access_rule). */
typedef struct httpasm_address {
    uint16_t family;
    uint16_t port;
    uint32_t scope_id;
    uint8_t address[16];
} httpasm_address;
```
