# Floods and smuggling

Two families of published attacks have corpora of their own: HTTP/2's floods, which make a server do much
work for little input, and request smuggling, where two parsers disagree about where one HTTP/1.1 request
ends. HttpAsm is held to both.

## HTTP/2's floods

`tests/native/floods.c` runs each published flood against an HttpAsm server in the same process and checks
three things:

- **The outcome:** the flood is served (its closing PING is answered and no GOAWAY comes), or cut with
  GOAWAY and ENHANCE_YOUR_CALM, as RFC 9113 10.5 allows, whichever the flood must get.
- **The CPU per octet:** the server's CPU time for 4 MiB of the flood, against a baseline flood's. No frame
  may cost more than 4 times its baseline's octet, however it is repeated. (The defects these floods once
  exposed elsewhere cost 5 to 100 times; frames doing their ordinary work cost 0.1 to 2 times a PING's.)
  The fastest of three runs counts: the host's noise can only add.
- **The memory**, for the floods whose client never reads: `malloc` and `free` are interposed, and the heap
  may not grow past 4 MiB above its start. A server that queues answers for a peer that does not read
  must stop reading instead.

| Flood | Published as | Must be |
|---|---|---|
| `ping` | CVE-2019-9512: PING frames, each answered (the frames' baseline) | Served |
| `settings` | CVE-2019-9515: empty SETTINGS, each acknowledged | Served |
| `settings-windows` | RFC 9113 10.5: SETTINGS of 2,730 window sizes each, 100 streams open | Served |
| `settings-walks` | RFC 9113 10.5: SETTINGS of one window size each, another each time, 100 streams open | Cut |
| `window-update` | WINDOW_UPDATE on the connection, 100 streams open, nothing waiting | Served |
| `window-update-each` | WINDOW_UPDATE on each of 100 open streams in turn | Served |
| `data-dribble` | CVE-2019-9511: a 256 KiB answer pulled out one octet per WINDOW_UPDATE | Served |
| `dribble-behind` | the same by the connection's window, with 99 streams open that have nothing to send | Served |
| `dribble-each` | 100 such answers, an octet of each in turn | Served |
| `priority` | CVE-2019-9513: PRIORITY frames | Cut |
| `empty-frames` | CVE-2019-9518: empty DATA frames without END_STREAM | Cut |
| `unknown-frames` | RFC 9113 5.5: frames of an unknown type | Cut |
| `rapid-reset` | CVE-2023-44487: streams opened and reset at once | Cut |
| `made-you-reset` | CVE-2025-8671: streams the server is made to reset | Cut |
| `continuation` | CVE-2024-27316: a field block that never ends | Cut |
| `empty-headers` | CVE-2019-9516: field blocks of empty names and values | Served: each block refused, no memory kept |
| `hpack-plain` | HPACK's baseline: blocks of 16,000 one-octet static references | Served |
| `hpack-bomb` | RFC 7541 7.3: blocks of 16,000 references to a 400-octet dynamic entry | Served, within 4 times `hpack-plain`'s cost |
| `ping-unread` | CVE-2019-9512, its client never reading | Served, the heap bounded |
| `settings-unread` | CVE-2019-9515, likewise | Served, the heap bounded |
| `refused-heads` | RFC 9113 10.5: requests refused before any handler (417) | Cut |
| `closed-stream-data` | RFC 9113 5.1: DATA on streams the client reset | Cut |
| `oversized-uploads` | RFC 9113 10.5: uploads past max_body, each refused 413 | Cut |
| `many-updates` | WINDOW_UPDATE on each of 10,000 open streams in turn, where the server allows so many | Served |
| `many-walks` | `settings-walks` with 10,000 streams open | Cut |

Beside the floods, the HTTP/2 suite holds the slower attacks to the server's [times](../architecture/engine/timers.md): a connection that
only pings is closed, and a stream stuck behind real requests is answered 408.

## Request smuggling

`SmugglingTests` reproduces the two published mutation sets octet for octet from their pinned sources:

- **defparam's smuggler:** its default and exhaustive configurations, 750 mutations, sent as smuggler.py
  sends them;
- **PortSwigger's HTTP Request Smuggler:** 94 HTTP/1 permutations of Transfer-Encoding and
  Content-Length.

Both tools send Content-Length with every mutation, and a server that refuses the two together never reads
the mangled coding at all. So each Transfer-Encoding mutation runs again without Content-Length (827 more),
where the coding alone decides: 1,671 requests in all.

**Each case is judged twice:** by HttpAsm's parser (`httpasm_h1_parse_request`), and by a strict RFC 9112
head check written for the test alone. The two agree on every case. Against an earlier version of the
parser, 132 of them disagreed - `chunked X: X` taken as chunked, for one - and the published sets alone would
not have caught it: only the runs without Content-Length did.

PortSwigger's 12 HTTP/2 permutations (CR LF in values, names with spaces, stuffed pseudo-fields, `h2CL`)
are each refused before any handler sees them.

## A flood of first packets

Over QUIC a client's first packet needs no secret and asks for a connection. `QuicServerTests` sends a worker three times as many as it has places, each well formed and each from an address that never answers
again, and then a real client. It gets in and is served, by way of a Retry: the server asks for one once such handshakes hold half of what established connections leave. It does so too when each packet of the flood
carries a token, for none of them holds. The same flood on a server that is told never to ask, or has no key to ask by, shuts the real client out.

## Also held

The HTTP/1.1 parser's differential fuzzer compares every input with llhttp and picohttpparser (see
[Fuzzing](fuzzing.md)), and the server's slow-client rules for HTTP/1.1 and HTTP/2 (a time for each thing that a client owes, and a minimum
data rate) are described in [Limits, floods and timeouts](../architecture/http/limits.md).
