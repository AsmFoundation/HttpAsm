# HTTP/2

The server speaks HTTP/2 (RFC 9113) two ways: over TLS when ALPN chooses `h2`, and in the clear with prior
knowledge - a connection whose first octets are the client preface. RFC 9113 deprecated the HTTP/1.1
Upgrade to h2c, and HttpAsm does not offer it. A server may be told to speak
[one version alone](../../guide/server.md#one-version-alone).

## The engine

`h2.asm` parses frames in place from the connection's input and frames answers into its output. Streams are
independent: each has its own request, body, exchange and flow-control windows, and a deferred stream
holds up nothing else. A request reaches the handler once it ended (END_STREAM), with its whole body and
trailers; a body past `max_body` is answered 413.

The rules by section of RFC 9113 - h2spec's 146 cases exercise them all:

| Section | What the engine does |
|---|---|
| 3.4 | the client preface, then SETTINGS first |
| 4.1, 4.2 | frame headers and sizes (FRAME_SIZE_ERROR past SETTINGS_MAX_FRAME_SIZE), unknown types ignored, the reserved bit masked |
| 4.3 | field blocks: HEADERS, then CONTINUATIONs of the same stream and nothing between; every block decoded, a refused stream's too, so HPACK stays in step |
| 5.1 | stream states; a closed stream remembered with how it closed (the last 64; across a pause of the connection's, those that were reset), so a late frame gets the error its closing calls for; ids odd and increasing; SETTINGS_MAX_CONCURRENT_STREAMS |
| 5.4, 6.8 | connection errors write GOAWAY and close, stream errors RST_STREAM; every close is preceded by a GOAWAY; a graceful stop first sends GOAWAY with 2^31 - 1 while streams finish, then the last stream's |
| 6.9 | flow control both ways, windows signed (a SETTINGS change can make them negative), 2^31 - 1 the most; an answer's body waits for window and resumes on WINDOW_UPDATE |
| 8.1 | a request ends with END_STREAM or trailers; Content-Length must equal the DATA; an answer before the request's end is followed by RST_STREAM(NO_ERROR) |
| 8.2, 8.3 | the field and pseudo-field rules (one text with HTTP/3's), cookies joined, connection-specific fields refused in answers and behind a body too; a malformed head gets 400, then RST_STREAM(PROTOCOL_ERROR) |
| 8.4 | push: see [Server push](push.md); a client's PUSH_PROMISE is a PROTOCOL_ERROR |

## What the server advertises

| Setting | By default | Who sets it (not in 0.1.0-prerelease1) |
|---|---|---|
| SETTINGS_MAX_CONCURRENT_STREAMS | 100 (REFUSED_STREAM past it) | `h2.max_streams` |
| SETTINGS_INITIAL_WINDOW_SIZE | 262,144 octets a stream | `h2.stream_window` |
| The connection's receive window | 16 MiB (a WINDOW_UPDATE at the start) | `h2.connection_window` |
| SETTINGS_MAX_HEADER_LIST_SIZE | the server's `max_head`, 65,536 by default (431 past it) | `limits.max_section` (see [Limits](limits.md#requests)) |
| SETTINGS_HEADER_TABLE_SIZE | 4,096 (the protocol's own, so not sent) | `h2.table` (see [HPACK](hpack.md)) |
| SETTINGS_MAX_FRAME_SIZE | 16,384 (the protocol's own, so not sent) | `h2.max_frame` |

An ASP.NET Core application sets them by Kestrel's names and has Kestrel's defaults ([HTTP/2's numbers](../../guide/aspnetcore.md#http2s-numbers)).

## Hardening

The published HTTP/2 floods (RFC 9113 10.5), each with its defense:

- **Rapid reset** (CVE-2023-44487) and **MadeYouReset** (CVE-2025-8671): past 128 resets, more than one
  reset for every two streams opened ends the connection with ENHANCE_YOUR_CALM - whether the peer sends the
  resets or provokes this side's.
- **Glitches** (CVE-2019-9513, 9514, 9518): PRIORITY frames, empty DATA without END_STREAM, unknown frame
  types, refusals, a window that SETTINGS change for open streams, and every stream error the peer causes spend a token bucket - 10,000 at once, 330 a
  second, nghttp2's defaults, which no ordinary client comes near. Spent: ENHANCE_YOUR_CALM.
- **CONTINUATION floods** (CVE-2024-27316): a field block is bounded in octets and in CONTINUATION frames
  (128).
- **HPACK bombs:** past the limits the decoder only measures, at a constant cost per octet
  (see [HPACK](hpack.md)).
- **No frame costs more than what it does.** A WINDOW_UPDATE looks at the answers that it lets go on, which the
  connection keeps in lists, and at none of its other streams. SETTINGS that change the window do change every stream's, in one
  walk for the whole frame: a glitch, and one more for every 128 streams. A stream is found by comparing four ids at a time, and where more
  than 132 are open by an index, whose places come from a random number so that no client can have its ids fall together.
  (Not so in 0.1.0-prerelease1: with its 100 streams open, a client's updates of one octet cost 11 times what PINGs do for as many octets, and such SETTINGS 16 times.)
- **Output past 1 MiB stops the input,** so a peer that does not read cannot make PING, SETTINGS or reset
  answers pile up (CVE-2019-9512, 9514, 9515).

`tests/native/floods.c` runs each published flood against a live server and holds each frame to at most 4
times a baseline's CPU per octet (see [Floods and smuggling](../../proof/floods.md)).

## Memory

A connection's state, with both HPACK tables, is one block of 21 KiB, or more where the server lets its clients have a larger table (two and a quarter times its octets). Where more than 132 streams are open at once their places have a
block of their own: 12 KiB, and twice as much each time it is full. Each stream that a client opens is one of 2 KiB, or of 5 while other threads give answers that
need the room ([Answering later](../engine/workers.md#answering-later)): what the engine
knows of it, its request's fields, and in what they leave the answer, where another thread gives a short one. Fields that do not fit, trailers,
the body and pending output have memory of their own, but for an answer that is [lent](../engine/workers.md#lent-answers), which stays the program's. Field blocks decode into the worker's scratch first and are
copied to the stream before any handler runs, because the decoder's output must outlive the input buffer.

Both blocks are the worker's. A stream gives its own back once it has closed and nobody owes it an answer, and the next stream gets it. A connection
has its state's while that is in use. Once it had no stream and was quiet for a second, its windows,
its counts and the entries of both tables are packed into a copy of some hundred octets, and the next connection gets the block; the next
frame unpacks it. A graceful stop's GOAWAY and PING need no block: they read and write the copy
(see [Memory and threads](../memory-and-threads.md#a-servers-buffers)).

## The request view for others

`httpasm_h2_request` checks a decoded header list by HTTP/2's rules and fills the request view, for programs
that run HPACK themselves; `httpasm_h2_trailers` and `httpasm_h2_response` check trailers and a response's
head. Its fourth argument (not in 0.1.0-prerelease1) says whether `:path` may hold what no URI may
([Targets that are no URIs](../../guide/server.md#targets-that-are-no-uris)); `httpasm_h3_request` has the same one.
