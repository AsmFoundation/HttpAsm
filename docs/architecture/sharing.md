# Sharing between the HTTP versions

HTTP/1.1, HTTP/2 and HTTP/3 are not three copies of one server, and they do not share machine code where
speed lives. They share *source*: the rules all three must apply alike are written once and assembled into
each version's own code.

| Part | How it is shared |
|---|---|
| Framing: parsers and serializers | Separate per version: HTTP/1.1's text, scanned with SIMD; HTTP/2's 9-octet frame headers; HTTP/3's variable-length integers and frames |
| Connection state | Separate. An HTTP/1.1 connection stays small; an HTTP/2 one carries its streams and HPACK's tables; an HTTP/3 one carries QUIC's state and QPACK's |
| Field compression | HPACK (HTTP/2) and QPACK (HTTP/3) are separate codecs. QPACK takes HPACK's Huffman code and its string-literal reader from HPACK's code; each has its own static table, generated from its RFC |
| RFC 9110's rules | **One source**: NASM macros in `include/semantics/`, assembled inline into each version's code - no call, no version check, no indirection |
| The request rules of HTTP/2 and HTTP/3 | **One source** (`include/semantics/request.inc`), each version assembling its own copy; what differs is chosen at assembly |
| What a handler receives | One shape for every version, `httpasm_request`: known-field ids beside pointers into the received octets. A field named by an HPACK or QPACK table entry takes the id the entry keeps; every other name - all of HTTP/1.1's - is looked up by one shared perfect hash (`semantics/lookup.asm`): one multiplication, one table load, one compare |
| Cryptography, integers, timers, the workers' loops | One copy: nothing version-specific in them |

## One text for the request rules

HTTP/2's and HTTP/3's request rules - a field name a token without upper case, no connection-specific
field, the pseudo-fields first and once each, `:path`'s octets as HTTP/1.1's request-target allows,
`:authority` by HTTP/1.1's Host grammar, CONNECT's shape - are one text. `h2/h2_request.asm` expands it for
HTTP/2, `h3/h3_request.asm` for HTTP/3.

When the rules moved into the shared text, HTTP/2's object code was compared before and after and found
identical. The two rules only HTTP/3 states (RFC 9114 4.3.1: a request whose scheme is `http` or `https`
names its authority, and a Host field present is not empty) are assembled into HTTP/3's copy alone, by a
condition evaluated when the file assembles.

## Why share source, not code

- **Speed:** a call per rule, or a branch on the version, would sit on every request. A macro costs nothing
  at run time: each version runs code assembled for it alone.
- **Security:** request smuggling feeds on two parsers that disagree about one message - an HTTP/2 or
  HTTP/3 front, an HTTP/1.1 hop behind it. One text means one reading: `:path` is held to the octets
  HTTP/1.1's request-target allows, and `:authority` to HTTP/1.1's Host grammar, so nothing one version
  passes can mean something else to the other. The smuggling corpora HttpAsm is held to are in
  [Floods and smuggling](../proof/floods.md).

## The proof that sharing costs nothing

The design had to show that HTTP/1.1, sharing its source and its connection loop with HTTP/2, pays nothing
for it. The same sources were built without HTTP/2 (the `H1Only` configuration: HTTP/2's detection and
dispatch assembled out of the connection loop) and measured against the full build, with an A/A control -
the full build twice - as the noise floor.

| Build | CPU per HTTP/1.1 request |
|---|---|
| `H1Only` | 4.11 µs |
| Full | 4.13 µs |
| A/A control: the full build, twice | 4.13 and 4.17 µs |

Measured on 2026-11-23, one core. The difference is smaller than the control's own spread, and pipelined
requests cost 0.55 µs in all three builds. So the design stayed. `H1Only` is still built for this check, and
nothing ships it.
