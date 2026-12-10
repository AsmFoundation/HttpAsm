# Fetching and online verification

A chain can lack what its verdict needs: an intermediate the peer did not send, a status no CRL or staple
determined. Certificates name where to find them - authority information access (caIssuers, the OCSP responder)
and CRL distribution points - and HttpAsm can fetch them.

## Fetching

`httpasm_fetch` and `httpasm_ocsp_fetch` fetch a CRL, a certificate or an OCSP response over http (the URIs RFC
5280 names), with the library's own client: one connection, one request, closed after. They block: the calling
thread waits for the network, so an event loop's thread should not fetch.

**Footgun: the URI is the certificate's, and anyone can write a certificate** - a peer's chain chooses what gets
fetched. So:

- **a fetch connects only to globally reachable addresses** by the IANA IPv4 Special-Purpose Address Registry
  (RFC 6890), unless the options open loopback, link-local or the private ranges; 0.0.0.0/8, multicast and 240/4
  never. The address judged is the one connected to, after resolution, whatever the name's form: `localhost`,
  `2130706433` and `0x7f.1` all resolve to loopback;
- **every fetch is bounded:** at most `capacity` octets of body, ended by `total_ms`, no redirect followed, no
  proxy used;
- **only `http`:** RFC 5280's choice, since an `https` fetch would need a validation of its own.

The resolver is the caller's to give, or the library's own (`httpasm_resolve`).

## Online verification

`httpasm_chain_verify_online` is path building that fetches what its verdict lacks. While the verdict is one a
fetch could change, it fetches that and searches again:

- **a status nothing determined:** the issuer's OCSP responder first (RFC 9919 4.1), then the CRL distribution
  points' CRLs, the freshest CRL's too;
- **an issuer nowhere:** the caIssuers' URIs - one DER certificate, or a certs-only CMS message - whose certificates
  join the search;

until the verdict stands, nothing is left to try, or the verification's fetches run out.

## The cache

What a verification fetches is kept in its online object's cache (RFC 9919 7.1: a client MUST cache the
authoritative responses) until it expires - a CRL at its nextUpdate, an OCSP response at its single responses'
earliest nextUpdate (a response without one is refused, never kept), a CA's certificates a day after the fetch;
each earlier when the response's Cache-Control max-age says so. Every verification on the object shares it, on any
threads at once: a reader-writer lock, validations reading the cache, additions writing it, no lock held while
fetching.

**Forged answers:** the fetches are plain http, so anyone on the path can answer them. A forged answer never makes
a verdict wrong - signatures are verified where an answer is used - but kept as fresh it would shut the genuine one
out for as long as it claimed. So **an answer stays in the cache only when the search after it decided that
certificate;** one that decided nothing - forged, unauthorized, out of scope, "unknown" - is dropped at once.

**Bounds:** the object's settings cap where a fetch may connect, how many fetches one verification makes, what
each may bring (16 MiB of body by default), and the octets the cache's bodies hold (64 MiB by default).
`HTTPASM_ONLINE_CACHED` keeps an object - an event loop's - to its cache alone.

**Footgun:** a CRL in the cache is consulted until its own nextUpdate passes; a max-age only bounds when its URI is
fetched again. A CA that publishes CRLs more often than their nextUpdate says is heard at that nextUpdate.

## In the TLS engines

A configuration's verification callback (`verify`) can run online verification in the engine's place, its work
room counted in the connection's memory.

## Proven by

The registry's rows of RFC 5280 4.2.1.13 and 4.2.2.1, RFC 6960 A.1, RFC 9919 6 and 7; the fetch and online
fuzzers; `tests/native/resolve` for the resolver's answers no real resolver gives on demand; the fault-injection
sweep over fetching and online verification.
