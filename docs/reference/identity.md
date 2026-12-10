# Service identity

Service identity (M3 step 6e, RFC 9525): whether an end entity's certificate names the service a client meant to reach. The reference identity is the client's own, built from what it was asked to reach and never from the certificate (9525 6.1.1): a DNS-ID - a domain name, compared label by label ignoring ASCII case (6.3) - or an IP-ID - an address, compared octet for octet, no network matching (6.4). The presented identifiers are subjectAltName's dNSName and iPAddress entries alone: the subject's common name never (9525 2, RFC 9110 4.3.4: a CN-ID MUST NOT be used), so a certificate without subjectAltName names no service. httpasm\_chain\_verify says whether a path to an anchor is valid; these say whether its end entity is the server meant. Names are in RFC 1034 3.5's preferred name syntax as RFC 1123 2.1 relaxes it: labels of letters, digits and hyphens, neither starting nor ending with a hyphen, 1 to 63 octets, 253 in all, the last not all digits (a top-level label is alphabetic: "8.8.8.8" is an address's text, never a host name); an absolute name's one trailing "." is left out, on either side. A reference that is no such name is the caller's mistake: an internationalized name's U-labels are the caller's to turn into A-labels first (9525 6.3; SNI's HostName carries A-labels, RFC 6066 3), and A-labels compare as ASCII. A presented dNSName that is no such name matches nothing. Wildcards (9525 6.3): "\*" as the whole of a presented name's left-most label, once, stands for exactly one label of the reference ("\*.example.com" names "www.example.com", not "example.com" nor "a.b.example.com"); a "\*" anywhere else ("ba\*.example.com", "a.\*.example.com", "xn--\*-x.example.com") makes the dNSName invalid, ignored (6.3-6). A wildcard over a single label ("\*.com") is refused too: its rest is a top-level domain, for which no CA may issue (the CA/Browser Forum's BRs); the Public Suffix List's other entries ("\*.co.uk") are not known here. Names are public: nothing is constant time.

**In this section:** [`httpasm_identity_dns`](#httpasm_identity_dns) · [`httpasm_identity_ip`](#httpasm_identity_ip) · [`httpasm_identity_host`](#httpasm_identity_host) · [`httpasm_ip_parse`](#httpasm_ip_parse)

> [!NOTE]
> The declarations and their comments below are `httpasm.h`'s own. A label such as `(M4 step 6a)` names the
> development step that added what follows it.

<a id="httpasm_identity_dns"></a>

### `httpasm_identity_dns`

```c
/* The end entity's subjectAltName dNSNames against the DNS-ID reference name[0..length). Returns
 * 1 when one matches (the search stops there: 9525 6.2), 0 when none does (none at all, too), -1
 * when extensions is NULL or the reference is no name as above. */
int httpasm_identity_dns(const httpasm_x509_extensions *extensions, const uint8_t *name,
                         size_t length);
```

<a id="httpasm_identity_ip"></a>

### `httpasm_identity_ip`

```c
/* The end entity's subjectAltName iPAddresses against the IP-ID reference address[0..length) -
 * 4 octets (IPv4) or 16 (IPv6) - octet for octet: an IPv4 address and its IPv4-mapped IPv6 form
 * are two addresses. Returns 1 when one matches, 0 when none does, -1 when extensions or address
 * is NULL or the length is neither 4 nor 16. */
int httpasm_identity_ip(const httpasm_x509_extensions *extensions, const uint8_t *address,
                        size_t length);
```

<a id="httpasm_identity_host"></a>

### `httpasm_identity_host`

```c
/* RFC 9110 4.3.4's reference identity from a URI's host, checked: an IP literal - an IPv4 address
 * (RFC 3986's IPv4address), an IPv6 address bare or in "[...]" (IPv6address) - is an IP-ID
 * (httpasm_identity_ip), any other host a DNS-ID (httpasm_identity_dns). Returns as they do; -1
 * also for a bracketed host that is no IPv6 address, or no host. */
int httpasm_identity_host(const httpasm_x509_extensions *extensions, const uint8_t *host,
                          size_t length);
```

<a id="httpasm_ip_parse"></a>

### `httpasm_ip_parse`

```c
/* An IP address's text into its octets: RFC 3986's IPv4address (four decimal octets of 0 to 255,
 * no leading zeros) -> 4, address[0..4); IPv6address (RFC 4291 2.2: eight groups of 1 to 4 hex
 * digits, "::" once for one group of zeros or more, the last 32 bits possibly an IPv4address) ->
 * 16; anything else -> -1 (address[0..16) then undefined, nothing past it ever written): brackets,
 * a zone ("%eth0"), signs, spaces and inet_aton's shorthands ("1.2.3", "0x7f.1") are no addresses
 * here. address must hold 16 octets whatever the text; text may be NULL when length is 0. */
int httpasm_ip_parse(uint8_t address[16], const uint8_t *text, size_t length);
```
