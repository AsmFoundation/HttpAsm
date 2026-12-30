# Fuzzing

Every parser in HttpAsm takes bytes from the network, a file or a peer it does not trust. Each one has a
fuzzer, and so do the whole server and client: 81 fuzzers in `tests/fuzz/`.

## How a fuzzer runs

- **libFuzzer, steered by the assembly's own branches.** The Fuzz build marks every branch edge of the
  core in libFuzzer's extra-counters section, so coverage guidance sees the assembly, not only the C
  harness around it.
- **Every input at every CPU tier.** A fuzzer runs each input at v1, v2, v3 and v4 (each tier the CPU
  lacks folds into the best one below), and requires the same answers and output at each.
- **Against a guard page.** The input is copied so that its last octet is the last readable one before
  an inaccessible page: a read one octet past the input faults. Outputs that can grow get the same guard
  past their capacity.
- **Sanitizers on the C side.** The harnesses and the reference implementations they compare against are
  built with AddressSanitizer and UndefinedBehaviorSanitizer; LeakSanitizer runs at the end.
- **Dictionaries** (`tests/fuzz/<name>.dict`) carry the words the assembly compares against, which
  libFuzzer cannot see in NASM code.

`tests/fuzz/run.sh [seconds] [names]` builds the Fuzz configuration and runs each fuzzer;
`tests/fuzz/one.sh` runs one. A finding (a crash, a leak, a hang past 10 seconds, memory exhausted)
leaves its input and prints it in base64, so a CI log alone reproduces it. Once the bug is fixed, the
input becomes a seed.

## Differential fuzzers

Some fuzzers hold HttpAsm to an implementation written apart from it, input by input:

| Fuzzer | Reference |
|---|---|
| `h1_request_diff` | llhttp 9.4.4 (Node.js's HTTP/1.1 parser) and picohttpparser (h2o's); every difference falls into a triaged class |
| `hpack_nghttp2` | nghttp2 1.71.0's HPACK decoder |
| `h2_client` | nghttp2 1.71.0's HPACK decoder and a frame reader written in the harness: every answer the upstream client accepts over HTTP/2 read again from the octets the server sent |
| `qpack_nghttp3` | nghttp3 1.19.0's QPACK |
| `zlib`, `brotli`, `zstd` | zlib 1.3.1, Brotli's and Zstandard's reference libraries: every stream decoded by both |
| `coding_deflate`, `coding_brotli`, `coding_zstd` | The same three libraries as streaming decoders, libzstd one block at a time between headers that the fuzzer reads itself: every body ends as in its reference - whole, cut short or broken, by the same kind of fault - after the same octets; and in pieces of any size, carried to another block of memory and to another CPU tier between two of them, as it did whole |
| `redirect` | uriparser 1.0.3, wherever both texts are URI references by RFC 3986's grammar; and, for every input, RFC 3986 5.2 and the rules of a redirect written out in the harness |
| `cookie`, `cookies` | RFC 6265's algorithms written out in C beside the harnesses: the grammar, and a store that is a list, given every call that the real one is given |
| `challenge`, `credentials` | A reader of the fields and Digest's formulas, written a second time in the harness: every challenge, parameter, text and verdict the same |
| `endpoint` | A reading of the signature's algorithm written in the harness: the hash that RFC 5929 names for the certificate, or none |
| `socks` | A client's side of SOCKS 4, 4a and 5 written in the harness from RFC 1928, RFC 1929 and the texts of SOCKS 4: every message and every verdict |
| `xdp_frame` | A frame reader written in the harness from RFC 791, 768, 8200 and 1071: the same verdict on every input, the same view of every frame taken, and each frame built again from that view read back the same |

## The fuzzers

| Area | Fuzzers |
|---|---|
| HTTP/1.1 | `h1_request`, `h1_request_diff`, `h1_response`, `h1_write`, `h1_reads`, `chunked`, `url`, `alt_svc` |
| Redirects and cookies | `redirect`, `cookie`, `cookies` |
| Authentication | `challenge` (the challenges and parameters read), `credentials` (Basic's and Digest's answers), `endpoint` (the certificate's hash that a token is bound to), `pinned` (the connection that one caller keeps for it) |
| HTTP/2 and HPACK | `h2_request`, `h2_client`, `h2_reads`, `hpack`, `hpack_nghttp2` |
| HTTP/3 and QPACK | `h3_frame`, `h3_request`, `h3_client`, `qpack`, `qpack_nghttp3` |
| QUIC | `quic_codec`, `quic_protect`, `quic_conn`, `quic_heap`, `quic_table`, `quic_server`, `quic_client` |
| AF_XDP | `xdp_frame` (the Ethernet, IP and UDP headers the datapath reads and writes) |
| TLS | `tls_record`, `tls_messages`, `tls_server`, `tls_client`, `tls_session`, `tls_post`, `tls_quic`, `tls12_record`, `tls12_post`, `ech`, `delegated`, `hpke`, `certcomp`, `server_tls`, `client_tls` |
| Proxies | `socks`, `tunnel` |
| The client's servers | `pools` (upstreams made, asked, retired and given back, in any order) |
| Certificates | `asn1`, `pem`, `key`, `x509`, `x509ext`, `x500`, `certsig`, `path`, `chain`, `identity`, `crl`, `crl_load`, `revocation`, `ocsp`, `ocsp_path`, `online`, `fetch`, `uri`, `store`, `transparency`, `pkcs7`, `pkcs12` |
| Codecs | `zlib`, `brotli`, `zstd`; `coding_deflate`, `coding_brotli`, `coding_zstd` (the content codings' decoder: gzip and deflate, br, zstd) |
| Whole programs | `server` (the server over HTTP/1.1 and HTTP/2), `client` |

The QUIC server and client fuzzers drive the whole program against a hostile peer built on HttpAsm's own
QUIC core: `quic_server` feeds the server's datapath, `quic_client` plays a server to the HTTP/3 client.
`h2_client` plays a hostile HTTP/2 server to the upstream client over a socket: the client must call its
callback once, close every connection the server closed, and answer only what the octets say.
`h2_reads` plays an HTTP/2 server that keeps to the client's windows, as real ones do, to as many as four requests at
once, each answer taken whole, pushed or pulled. What it looks for is not a malformed frame but an order: every octet must
come at its place, a request may fail only where the input did it something, a server short of credit must get some, and
what was sent must reach its reader without anything more being sent. How far the server is, which the client
asks the kernel, a seccomp filter answers as the input says.
`h1_reads` asks the same of HTTP/1.1, in the clear and over TLS 1.3, for an answer whose content a program pulls: by a length, in chunks or up to the close, cut on
its way in the middle of a chunk's line or of a TLS record, with a KeyUpdate in between, and broken off in one of four ways. Every octet must come once, at its
place, and to a reader who waits as soon as it lies there. What came before a break is the reader's, and the break is told behind it. A drain ends as what is left
and the server's next step have it. And a connection takes the next request only behind an answer that ended where it said, with nothing behind it.
`h3_client` plays `quic_client`'s hostile server to the upstream client, which dials again as it likes: an input has
several connections, the later ones resuming the earlier ones' sessions with requests in early data, and the
server's script goes on from one to the next. Every request must end once, an answer must be one the server wrote,
and a request that may not go twice is seen again only where the server said it had not processed it.

`tunnel` plays a hostile proxy to the upstream client: an input is a dialogue, over as many connections as the client makes of it. Every message to
the proxy must be the one that is due, octet for octet, and a request may come only over a connection whose last answer granted it, as the harness reads that
answer itself. An error that says that the request may go another way must be true, whoever is asked for credentials must hear once how each dial ended, and nothing
may wait for the end of a window, for the proxy ends every connection.

`pinned` plays a hostile origin to callers who keep a connection from one message to the next, as NTLM needs. A message that names a connection
must come over that one, right behind the message whose answer named it, once or not at all, and nobody else's request between the two, whatever the origin
said, and whatever the caller did with the connection: named it, gave it back, closed it, forgot it, or named it twice. The client has one worker or
three, where a post goes to whichever has an idle connection, and must never go for one that waits for its caller.

`pools` makes upstreams by the dozen, asks them, retires them and gives them back in whatever order the input says, from the caller's thread and from
inside the library's own callbacks. Its origin answers, hangs up, resets, holds an answer back or says too much. Every request must end once, with its own
upstream's answer; one that is cancelled within two seconds of that, though its origin holds the answer back or it still waits for a connection; a connection
may carry one upstream's requests alone; an upstream must say that it is in use as long as a request is under way; and of one
that was retired or given back no connection may stay open, though the origin closes none.

## In CI, and as tests

- **On every push:** each fuzzer for 30 seconds at every CPU tier. A finding fails the run.
- **On every test run:** `tests/fuzz/replay.sh` builds each harness without libFuzzer and replays every
  input the fuzzers ever kept (the seeds and the minimized corpora) with all of the harness's checks,
  against the Release build. The fuzzers' invariants become deterministic tests.

## Campaigns

Longer runs close a step's work, each input at every tier. Some of them, as recorded:

| When | What ran | Inputs | Found |
|---|---|---|---|
| 2026-11-27 | HTTP's fuzzers, 600 s each on a core of its own | `h2_request` 104.2 million, `h1_request` 85.2 million, `h1_response` 62.2 million, `hpack` 46.3 million, `h1_request_diff` 43.8 million, `chunked` 33.9 million, and the rest | Nothing; every difference from llhttp and picohttpparser in its triaged classes |
| Milestone 2 | TLS's fuzzers and the codecs' decoders, 10 minutes each | 104.7 million | Nothing; then a review found three surfaces no fuzzer reached, each given a fuzzer of its own |
| Milestone 3 | X.509's extensions, a 30-minute campaign | 159 million | Nothing; 355 inputs kept |
| 2026-12-05 | Milestone 3's parsers: DER, X.509, PKCS #12, OCSP, CRLs | 1.36 billion | Nothing in the library; two harnesses' models brought up to date |
| 2026-12-09 | `server` (HTTP/2 push) and `quic_server` (HTTP/3 push), two hours each | `server` 38.6 million | LeakSanitizer: HTTP/2 answering a stream it had answered early a second time - after a 413, 417 or 431 waiting on the client's window, more data past the head's limit drew another final HEADERS and leaked the first body's copy. Fixed; the input is a seed |
| 2026-12-11 | Milestone 4's 13 fuzzers - QUIC's codec, protection, connection, both roles, tables and heap, TLS's QUIC mode, HTTP/3's frames and requests, QPACK and its differential against nghttp3, AF_XDP's frames - two hours each, all at once | 3.40 billion: `xdp_frame` 1.11 billion and `quic_codec` 1.07 billion, down to the whole-connection fuzzers, `quic_client` 105,000 and `quic_server` 27,000 | Nothing in the library. `h3_frame`'s reference model had not followed a rule added for h3spec (a frame whose length passes 8 refused at its header): the model was updated, the input made a seed, and `h3_frame` ran its two hours again. The corpora were merged: 13 fuzzers' 3,318 inputs before, 3,812 after |
| 2026-12-23 | `h3_client`, new: 25 minutes in four processes, after its first find was fixed; and `quic_client`, moved onto the same hostile server, 10 minutes in four | `h3_client` 178,146, `quic_client` 35,852 | Within `h3_client`'s first 400 inputs: every HTTP/3 connection of a worker shared one QPACK decoder and encoder, which take nothing more after a refusal, so one server's malformed field section ended HTTP/3 to every other server. Each connection has its own now, and a test with two servers holds it. Nothing after that |
| 2026-12-23 | `quic_conn`, its connections given a pool of one block that grows into memory of the harness's own: 15 minutes in four processes, and 25 in four after the fix | 1,332,213, then 3,165,549 | A client's CONNECTION_CLOSE in its very first datagram: the connection ended without ever telling CLOSED, on which a program frees what it keeps for it. The next call tells it now; the input is in the corpus. Nothing in the pool, and nothing after the fix |
| 2026-12-24 | `h2_reads`, new: 25 minutes in twelve processes, after its find was fixed; beside it `quic_conn` and `h2_client` for 15 and `h3_client` for 20 minutes in four each | `h2_reads` 5,413,720, `quic_conn` 2,846,118, `h2_client` 185,036, `h3_client` 174,118 | Within `h2_reads`' first 20 inputs: a streamed answer whose last octets came before its reader took them could not be cancelled. The cancel found nothing to end, the final call never came, and the octets stayed in memory: of `HttpAsmHandler` too, where its draining is off. A cancel ends such an answer now. Nothing after that |
| 2026-12-24 | `challenge` and `credentials`, new: 21 minutes in two processes each | `challenge` 3,638,769, `credentials` 4,664,181 | Nothing |
| 2026-12-24 | `redirect`, `cookie` and `cookies`, new: 25 minutes each, and 25 again after what they found was mended; and `redirect` on the 25th, its code worked over for speed, 15 minutes in four processes, and 5 more once two checks that decided nothing were out of it | 34.4 million, then 17.0 million (`redirect` 8,739,624, `cookie` 6,042,049, `cookies` 2,255,140), then 14,667,880 and 8,423,989 | Two faults within `redirect`'s first minutes. A host that differed only in the case of a percent-encoding's digits passed for another origin, so what a request keeps for its own origin (Referer, Origin) would have stayed behind on the way to the same server. And `Content\rType` passed for a field that describes content, for the step that folds a letter's case makes a "-" of a CR. Both are fixed, each with a test. Nothing after that |
| 2026-12-25 | `tunnel`, new: 25 minutes in four processes; `socks`, new, and `h1_response` and `h1_write`, which had learned what proxies need, 25 minutes each | `tunnel` 105,286 dialogues, `socks` 31,986,646, `h1_response` 15,340,508, `h1_write` 1,178,220 | Nothing wrong in the code, but in what it promised: the errors that say that a proxy failed said too that nothing had been sent to the origin, and one came after an HTTP/2 origin had read the request and sent GOAWAY. The rest were slips of the harness on a machine that others used: two CONNECTs heard at once, pauses that took longer than a window, another program's client at its port |
| 2026-12-25 | `pinned`, new: 21 minutes in three processes; `endpoint`, new: 21 minutes | `pinned` 342,533 conversations, `endpoint` 24,745,339 certificates | Nothing |
| 2026-12-25 and 26 | `pools`, new: two minutes, and once its find was fixed five in four processes and 25 in eight | 119,861 and 1,405,019 orders of steps behind the fix | Within the first two minutes: behind a limit on connections that was reached, a request that waited took the place of a connection that had failed only at the next tick, up to a quarter of a second later. A server that hung up on every request got four a second for each connection it was allowed. The next one goes at once now, as it did behind an answer. Nothing after that |
| 2026-12-26 | `pools`, which asks now how soon a cancelled request ends: two minutes in eight processes and 34 in four | 629,868 | Nothing. What it was made to see had been found by reading that day: a cancel passed over a request that waited for a connection, where requests waited at more than one upstream. The fuzzer had met that for a day and taken it for an end like any other. Over the library as it had been it stops within seconds now, by a seed as well |
| 2026-12-26 | `h1_reads`, new: 51 minutes in up to eight processes | 2.1 million | Nothing in the library. What it stopped at in its first hour were its own rules: a chunk without a size takes along what came in the same receive, and more than 32 KeyUpdates in a row are refused as a flood. Of ten mutants of what it is about it catches all, each within 15 seconds |
| 2026-12-26 | The five that meet a request that goes again or a reader, once a refused request waited before its second and its third repeat: a quarter of an hour each, side by side, and `h2_reads` a quarter of an hour more by itself | `h3_client` 172,072, `h2_client` 75,576, `pools` 421,947, `h1_reads` 422,127, `h2_reads` 164,082 and 1,570,925 | Nothing in the library. `h2_reads` had a gap of its own: where the server closes the connection as an input ends, the next input's first request went over it before the client had heard, once in many thousands. An input ends now when the client holds no connection |
| 2026-12-24 and 25 | `coding_deflate`, `coding_brotli` and `coding_zstd`, new: from the decoder's first day to its last change, the last time 20 minutes each, side by side | `coding_deflate` 1,706,810, `coding_brotli` 1,250,285, `coding_zstd` 973,281; the last run 528,510, 314,708 and 406,467 of them | Two faults, both fixed, each with a test. A Zstandard decoder carried to another block of memory after its window had gone round left octets behind, and went on without an error, to other content: after 122,460 inputs, whose pieces now and then carry the decoder. And a gzip body cut short inside a table's entry of two symbols gave one octet less than there was. All else was the references' own: zstd's streaming decoder passes over a block that its other decoder refuses, and follows a match past the window as far as its buffer happens to reach; Brotli's keeps back what it had decoded before a fault. Nothing in the last run |
| 2026-12-25 | Whatever reads trailer fields or writes a request, once a streamed answer's could be asked for, one that speaks of the connection broke its message, and `TE: trailers` went out: ten minutes each, six at once, then `h1_write` and `h1_request` | `h2_request` 7,467,906, `h3_request` 6,807,635, `pinned` 43,308, `h2_client` 39,399, `h2_reads` 31,893, `h3_client` 14,259, `h1_write` 473,002, `h1_request` 7,986,409 | Nothing |
| 2026-12-25 | The parsers that the `HttpClient` handler stands on, again: twenty minutes each, every one on a machine of its own | `h1_response` 65,983,514, `chunked` 35,373,713, `client` 15,542,378, `fetch` 13,666,704, `coding_deflate` 1,579,540, `coding_zstd` 1,174,461, `coding_brotli` 187,688 | Nothing in the library. `coding_zstd`'s judge had one thing to learn: a raw block that would pass the size its frame gives is refused at its header, and libzstd hands its octets over first and looks at the size at the end. That body is a seed now, and so are three that show a fault which a reader of the decoder found that day and this fuzzer had not: a block done again, for want of room, began with the offsets that it had ended with |
| 2026-12-25 | The upstream client against a whole server or proxy that is hostile, and the trust stores' loader: ten minutes each | `h2_reads` 184,060, 266,564 once a SETTINGS frame walked the streams once and 167,042 once a frame found its stream in a table, `h2_client` 37,571, 39,046 and 30,817 likewise, `h3_client` 16,888 with the table, `pinned` 171,561, `quic_client` 8,524, `tunnel` 6,840, `crl_load` 1,484,597 | Nothing |
| 2026-12-25 | `h3_client`: ten minutes, then seven in 42 processes, of which five found the same, and after the fix seven in 24 processes and twenty in one | 302,414 and 29,574 after the fix | A request that went again after its connection broke, and that no later server would take, ended as one that no server had processed. A caller may send such a request again whatever its method, and nobody knew what the first server had done with it. It ends as a broken connection now, over HTTP/1.1 and HTTP/2 as well; the five inputs that showed it are seeds. Nothing after that |
| 2026-12-26 | `coding_zstd`, once the decoder made its state tables in another way: three campaigns, ten and fifteen minutes long, each of which ended at a gap in the judge, on six machines; then fifteen minutes on each of eight | 381,069; 247,544, 226,149, 276,906 and 586,972 on four of them; 88,655; then 9,495,108 | Nothing in the decoder. The judge is libzstd, and three times it was not strict where nobody had asked: as a stream it never looks at the size that a frame claims when its last block is an empty raw one; it holds no frame to the largest window that it decodes in one go; and of a call that ends in an error it does not say what it had decoded. Where the two answers differed so, libzstd decoded the frame once more, with neither size nor check in its header, and what the frame held decided, to the octet. Ten inputs are seeds |
| 2026-12-26 | `coding_zstd` later that day: CI's own half a minute, then ten minutes in each of eight processes; and with a harness written anew ten minutes in each of eight, twice | 4,834,737; 6,011,182 and 4,626,104 | Nothing in the decoder, but two gaps more in the judge, one met in CI and one by one of the first eight: libzstd takes a raw or an RLE block past Block_Maximum_Size, and goes on behind a frame whose window is too large, wherever it decodes a frame in one go. No list of such places would have been the last. So the harness gives libzstd no whole frame any more: it reads the headers of frames and blocks itself, by the RFC, and hands over one block after the other. That also tells it to the octet how much stands before a fault, which libzstd does not say. Of nine faults put into the decoder the new harness stops at every one, on the kept inputs alone, the old one at eight. Four inputs are seeds |
| 2026-12-28 | `zstd`: CI's own half a minute for `main` ended at a gap in its judge; mended, five minutes in each of twelve processes | 651,618 together | The judge took libzstd's "no room" for a verdict on the octets. Where a block's bitstream is over before its sequences are, HttpAsm refuses at once, and libzstd goes on with zeros until the last of them, or until its room is over: one answered that the frame was broken, the other that it had no room, and both were right. libzstd has room for any block now. And one thing in the library: a block that gives more than any block may was answered with "no room" as well where the room ended first, though more of it would not have helped. That is a broken frame now. The input is a seed |
| 2026-12-29 | `tunnel`: CI's own half a minute ended at a gap in its judge; mended, five minutes in each of four processes | 27,358 dialogues together | Nothing in the client. A proxy opened a tunnel and reset the connection at once, so the client's first write met the reset, and nothing of its request had left. Such a request goes again over another connection, by the client's own rule, and the judge allowed one dial for each request, wherever no origin had said that it had not processed it. Now it counts the tunnels that were reset before anything of a request was heard there, and allows one dial more for each. A client that was made to send again what had left still fails, on four of the 546 inputs that are kept. The input is a seed |
| 2026-12-30 | What reads or writes a target, once it may hold what browsers send: the five that do so, ten minutes each, side by side, every input by both rules | `h1_request` 12,875,223, `h1_request_diff` 14,061,562, `h2_request` 24,101,057, `h3_request` 21,192,563, `h1_write` 1,190,608 | Nothing. While its judge was written the rule was found to have a gap: an absolute URI of a scheme that is neither http nor https has an authority which nothing looks at, and an application takes that for the host. It holds none of these characters now. llhttp and picohttpparser read every head that HttpAsm takes by the new rule as it does. Twelve libraries, each with one rule broken, fail on the inputs that are kept |

## What fuzzing does not cover

A fuzzer proves no property it does not check: the harnesses check that the parser agrees with itself
across tiers, with the reference where there is one, and with the invariants each harness writes down.
The registry, the conformance suites and the interop cases prove that the answers are the right ones.
