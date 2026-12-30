# Semantics

RFC 9110 defines what every HTTP version shares: methods, targets, fields, status codes. HttpAsm writes
those rules once (`include/semantics/`, `semantics/`) and assembles them into each version's code
(see [Sharing](../sharing.md)).

## Tokens and field values

- **A token** (a method, a field name) is one or more `tchar` (RFC 9110 5.6.2).
- **A field value** may hold no control character but HTAB: 0x00-0x08, 0x0A-0x1F and 0x7F are refused. CR,
  LF and NUL must never reach a peer; RFC 9110 lets a recipient keep the other control characters, and
  HttpAsm refuses them too. Whitespace at a value's ends is HTTP/1.1's to trim and HTTP/2's and HTTP/3's to
  refuse.

The octet classes are a table **computed by NASM from the grammar**: each octet is evaluated against RFC
5234's and RFC 9110's definitions as the file assembles, and the vector scans' nibble tables come from the
same one definition, so the scalar and the SIMD scans cannot disagree and the table cannot drift from the
rules written beside it.

The same scans are exported for programs - `httpasm_token_length`, `httpasm_field_value_scan` - so a binding
can check a value its user set before sending it, as Kestrel does.

## Known fields

77 field names have ids (`httpasm_fields.h`, generated from HPACK's and QPACK's static tables, RFC 9113
8.2.2's connection-specific fields and RFC 9110 6.6.2's). Every field record carries its id, 0 for an
unknown name, so code that looks for Content-Length or Host compares a 16-bit number, not a string.

The id is found by a perfect hash: the key packs the name's first two and last two octets and its length;
a generated multiplier sends every known name to its own slot of 256; one multiplication and one table
load find the only candidate, and a compare that ignores the case of ASCII letters alone confirms it.

> [!NOTE]
> The compare folds letters only. An earlier version folded every octet with `| 0x20`, which made CR match
> `-` and 0x1A match `:`; HPACK's fuzzer found that `\x1apath` took `:path`'s id. Token names never hold
> those octets, which is why HTTP/1.1 never showed it.

## Methods and targets

- **Methods** are case-sensitive tokens. RFC 9110 9.3's eight and PATCH (RFC 5789) have ids; any other
  token is a method with id 0.
- **Request targets** come in RFC 9112 3.2's four forms: origin (`/path?query`), absolute
  (`http://host/path`), authority (`host:port`, CONNECT only) and asterisk (`*`, OPTIONS only).
- **What a target may hold is one text too:** a URI's characters, or, where the server was told to, every visible
  ASCII character but `#` ([HTTP/1.1](http1.md)). HTTP/1.1's parser, HTTP/2's and HTTP/3's request view and the
  writer of a request that goes on to another server expand it, so what one of them takes the next does not refuse.
  An authority holds a URI's characters alone, whatever the server was told.
- **The authority grammar is one text:** `uri-host [ ":" port ]` by RFC 3986, with no userinfo. The Host
  field, CONNECT's target, HTTP/2's and HTTP/3's `:authority` and the URL reader all expand it, so no two
  parts of HttpAsm read one authority two ways.
- **IPv6 literals** are read whole by RFC 3986 3.2.2's grammar, in one shared routine: the pieces counted,
  one `::` at most, an IPv4 tail's dotted octets. An earlier reading took any hex digits, colons and dots,
  so `[1:::::::::2]` and `[::1.2.3.999]` passed as Host.

## The request view

Every version presents a request the same way, `httpasm_request` (96 octets): the method, target,
authority and scheme as pointers into the received octets with their lengths, the method's id, the target's
form, the version (10, 11, 20, 30, or 9 for hq-interop's HTTP/0.9), the fields array with each field's id,
and flags - keep-alive, Content-Length, chunked, `Expect: 100-continue`, a Host present, TE `trailers`,
Upgrade, `Connection: close`, early data (0-RTT), pushed. A parse that fails says which rule it broke
(`request->error`).

## Answers

The library writes what it owns in an answer - Date, Content-Length or chunked framing, Connection - and
checks the caller's status and fields by the same rules it reads with: an answer with an invalid field is
refused, nothing sent. A 2xx answer to CONNECT is refused, because it would start a tunnel the server does
not carry; over HTTP/1.1 the error that answers it closes the connection (RFC 9931 8).

An answer to HEAD says how long GET's would be, or, where nobody knows (`HTTPASM_LENGTH_UNKNOWN`), nothing of it: a length that is
not GET's must not be sent (RFC 9110 8.6). A reverse proxy passes on its upstream's in this way.

## URLs

`httpasm_url_read` reads an `http` URI - what a certificate's CRL distribution point or authority
information access names - so the library's own client can fetch it: the scheme case-insensitively, the
authority by the one grammar, a port of 1 to 65,535 (80 when none), the path and query by the target's
octets, the fragment checked and dropped. Another scheme (`https`, `ldap`) is reported as not fetchable
rather than as malformed: an `https` fetch would need a validation of its own, the chicken-and-egg problem
RFC 5280's `http` avoids.
