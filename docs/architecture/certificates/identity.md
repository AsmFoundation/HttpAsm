# Server identity

A valid path says a CA vouched for a certificate. Whether the certificate names the server the client meant to
reach is a second question, answered by RFC 9525.

## The reference identity

The reference identity is the client's own, built from what it was asked to reach and never from the certificate
(RFC 9525 6.1.1):

- **a DNS-ID** (`httpasm_identity_dns`): a domain name, compared label by label ignoring ASCII case (6.3);
- **an IP-ID** (`httpasm_identity_ip`): an address, compared octet for octet, with no network matching (6.4).

`httpasm_identity_host` builds the right one from a URI's host.

## The presented identifiers

The certificate's subjectAltName dNSName and iPAddress entries alone. **The subject's common name never** (RFC
9525 2; RFC 9110 4.3.4: a CN-ID must not be used), so a certificate without subjectAltName names no service.

## Names

Names follow RFC 1034's preferred syntax as RFC 1123 relaxes it: labels of letters, digits and hyphens, neither
starting nor ending with a hyphen, 1 to 63 octets, 253 in all, the last not all digits - `8.8.8.8` is an
address's text, never a host name. An absolute name's one trailing dot is left out on either side.

- **Internationalized names:** the caller turns U-labels into A-labels first (RFC 9525 6.3); SNI's host name
  carries A-labels too (RFC 6066 3), and A-labels compare as ASCII.
- **A presented dNSName that is no such name** matches nothing.

## Wildcards

`*` as the whole of a presented name's left-most label, once, stands for exactly one label of the reference:
`*.example.com` names `www.example.com`, not `example.com` nor `a.b.example.com`. A `*` anywhere else -
`ba*.example.com`, `a.*.example.com`, `xn--*-x.example.com` - makes the dNSName invalid, ignored (RFC 9525
6.3). A wildcard over a single label (`*.com`) is refused too: its rest is a top-level domain, for which no CA
may issue. The Public Suffix List's other entries (`*.co.uk`) are not known to HttpAsm.

## Proven by

The registry's rows of RFC 9525, the identity fuzzer, and x509-limbo's name cases.
