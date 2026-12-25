# Mutation testing

Coverage says an instruction ran. It does not say a test would notice if the instruction were wrong. A
mutation test changes one instruction - a jump's condition inverted, an offset moved, a check removed, a
count off by one - rebuilds, and runs the tests that should catch it. A mutant the tests miss is a place
where the code could be wrong and the suite would stay green.

## How a round runs

- **The mutants are written for the step's code:** each branch, bound, count and check of the new code,
  with the boundary cases its rules name. A script applies each one to a copy of the tree, rebuilds, and
  runs the tests that judge it: the step's own test classes first, then the wider suites, the fuzzers'
  replays, the fault program or the interop peers where they reach further.
- **Rounds run in worktrees of their own**, beside the work, often two side by side.
- **Every survivor ends one of three ways:**
  - **caught by a test written for it**, which is run again against its mutant to see it fail;
  - **equivalent:** the mutant changes nothing observable (a guard the dispatch already makes
    unreachable, a refusal another check makes with the same alert), said beside the code it mutates;
  - **rare:** reachable only under a condition no test provokes yet, named beside the code.
- **A survivor that shows a fault gets the fault fixed**, and a test that fails without the fix.

## The rounds

| Step | The code | Mutants | Outcome |
|---|---|---:|---|
| TLS 1.2 (milestone 3) | The engine's nine files | 293 | 260 caught in the batch; of 33 survivors, 16 caught by tests written for them, 2 by a class outside the batch's filter, 15 equivalent |
| TLS 1.2's conformance fixes | The engine's changes for BoGo and tlsfuzzer | 31 | All caught |
| QUIC's codecs | Integers, packets, Retry and Version Negotiation | 119 | 116 caught (4 after tests for the gaps they showed: the varint value 64, exactly 256 offered versions, a 20-octet Retry ID, a random source failing only its first draw), 2 equivalent, 1 retired with the redundant check it mutated |
| The QUIC connection | The handshake, both roles | 103 | 84 caught (21 by tests written for them), 19 explained; one survivor showed a fault - a reordered ACK left without its RTT sample - fixed |
| QUIC: streams and flow control | Streams both ways, flow control, datagrams | 149 | 135 caught (31 by tests written for them, 4 by hanging), 11 equivalent, 3 explained |
| QUIC: IDs, paths, migration, DPLPMTUD | `quic_cid`, `quic_path` | 286 | 269 caught (48 once the tests the first run asked for were written) |
| QUIC: idle timeout, closing, key update | `quic_rekey` and the connection's end | 104 | 98 caught (13 after tests) |
| QUIC: loss recovery | `quic_loss`, `quic_ack` | 152 | 127 caught at once; of 25 left, 18 caught by tests written for them |
| QUIC: NewReno, pacing, ECN | `quic_cc` | 196 | 159 caught at once, 15 by tests written for them, 12 equivalent, 10 rare |
| QUIC: CUBIC and HyStart++ | `quic_cc` | 160 | 148 caught at once, 6 by tests, 1 equivalent, 5 rare |
| QUIC: the sent packets' records | The ring of frame records each sent packet keeps | 33 | 28 caught at once, 4 by tests written for them (records walked across the ring's end) |
| The listeners (IPv6) | `server.asm`'s listeners, the steering | 54 | 45 caught at once, 5 by tests written for them |
| The QUIC server | The datapath, hq-interop | 137 | 119 caught; of the first run's 45 survivors, 27 caught by new tests and cases, 18 explained (9 equivalent) |
| HTTP/3's frames and rules | `h3_frame.asm`, HTTP/3's request rules | 109 | 106 caught; 2 by a test of the Length's edge, 1 dead code removed |
| The HTTP/3 engine | `h3.asm` | 263 | 205 caught at once; 33 asked for tests, written and each seen to fail on its mutant |
| Server push | HTTP/2's and HTTP/3's push, `httpasm_exchange_push` | 185 | 162 caught, 16 equivalent, 7 rare |
| The HTTP/3 client | `client_quic.asm`, the client's hand-overs | 138 | 114 caught at once, 17 by tests written for them, 3 equivalent, 4 rare |
| The flagship's first levers | Per-packet hints, the burst gate, batched header protection | 27 | 26 caught (2 by tests written for them), 1 equivalent |
| The length-oblivious open | `httpasm_quic_unprotect_ct`, `httpasm_quic_open_ct`: the move, the tag checks, the counter modes | 45 | All caught, 2 by checks written for them (the move's tail buffer checked against a stack filled with 0xA5; the AVX2 verifier entered with dirty vector registers) |
| AF_XDP's frame codec | `xdp_frame.asm`: the frame reader and builder | 80 | 78 caught, 2 equivalent |
| The frame builder's sums | Its checksums summed from the registers that write the headers | 32 | All caught |
| IPv6's flow label | The builder's label argument | 7 | All caught |
| AF_XDP's datapath | `xdp.asm`, `xdp_program.asm`, and the hooks in the driver, the UDP send path and the server, judged as root over veth | 147 | 126 caught at once, 8 by cases written for them, 6 equivalent, 7 rare; 1 retired with the code it mutated |
| The registry gate's fixes | The departures milestone 4's rows showed, fixed: the blocked sender's keep-alive, the refusal of a connection, a client's later Initials from another Source ID, tokens used once, the preferred address followed from where the client moved, the last packet number, acknowledged ACK ranges, the ACK Delay, 0-RTT after a Retry, the spin bit, loopback addresses, and the first parts' fixes | 99 | 89 caught, several by tests the survivors asked for; 9 equivalent or out of a test's reach; 1 retired with a check another routine already makes |
| Every packet number in four octets | `quic_send.asm`'s header writer | 7 | 6 caught, 1 equivalent |
| h3spec's two fixes | A malformed request head reset with H3_MESSAGE_ERROR, an early answer's stop code, and a one-value frame's Length past 8 refused at its header; judged by the HTTP/3 classes, then h3spec itself | 6 | All caught by the classes |
| The interop runner's client | `client_quic.asm`'s HTTP/0.9 over QUIC, ECN and key update; the server's 0-RTT mark over HTTP/0.9 | 48 | 42 caught at once, 5 by cases written for them, 1 equivalent |
| A flight before the packets that need it | `quic_send.asm`'s datagram loop and packet writer: which packet takes a datagram's rest, and when | 32 | 19 caught at once, 1 by a test written for it, 4 equivalent, 5 rare; 3 retired with the dead stores they mutated |
| The client's clock floor | `client_quic.asm`'s clock, never below the end of the last wait that ran out, judged by the fault sweep's lasting `clock_gettime` failure | 4 | All caught, one once that entry gained a wait only time ends |
| ACK-only packets' records | `quic_ack.asm`'s rule that a packet that elicits nothing takes at most half of the Application space's records | 7 | 6 caught by the test written for the defect, 1 equivalent |
| The ClientHello in both probes | `quic_loss.asm`'s repeat, written at every probe timeout, and `quic_send.asm`'s, which arms the window again for a probe that would carry nothing | 13 | 11 caught, one by a case written for it; 2 equivalent |
| The handshake a full window holds | `quic_loss.asm`'s timeout for CRYPTO octets the congestion window holds and for a client with 0-RTT alone in flight, and `quic_send.asm`'s, which asks for it as it holds them | 14 | All caught, 2 by cases written for them (a discarded space's octets; the timer staying where it was set) |
| Data a lost path-MTU probe holds | `quic_cc.asm`'s gate, which takes a small room once no acknowledgment is coming, and `quic_loss.asm`'s timeout for what is held without one | 17 | All caught, 4 by cases written for them (a datagram cut to the room; the timeout's length; the clock's end; the handshake's acknowledgment still on its way) |
| Content over HTTP/3 (the upstream client) | `uh3.asm`'s request heads, an upload's pieces lent and copied, their way back, answers that end first, STOP_SENDING; `quic_stream.asm`'s writes that join the last one's segment | 66 | 49 caught at once, 12 by tests written or widened for them, 2 equivalent; 3 retired with the state they mutated, which nothing read. One survivor showed a fault, fixed: a stopped upload that waited for ever |
| HTTP/3 raced against TCP (the upstream client) | `race.asm`, and the places in `uh2.asm`, `uh3.asm` and `upstream.asm` a raced connection passes | 117 | 107 caught. 61 of the first 111 at once: the other 50 answered every request all the same, over another connection, with a dial more or a quarter of a second later, so 26 tests were written that look from the origin's side. 10 explained, 4 of which need this process's own memory or sockets to fail. One survivor showed a fault, fixed: a member that rested for its TCP side's failure while HTTP/3 served it |
| Alt-Svc in the upstream client | `altsvc.asm`, the reader `alt_svc.asm`, and each place in the race, the engine and the response parser that meets them | 187 | 179 caught. 149 of the first 185 at once; 28 more by 12 tests written and 10 sharpened for them (a later alternative on another host, a port that is one only modulo 2^32, an IPv6 address whose first ten octets are zeros, what the end of a dial to an old place says). 8 change nothing a request shows - an extra look, a longer wait, a read that stays inside its buffer by luck -, each said beside its code |
| Workers and further connections (the upstream client) | `race.asm`'s spreading and gathering of an upstream's workers, the one dial after a rest, and `uh2.asm`'s connections past a server's stream limit: dialled, failed, shared, closed | 57 | 50 caught. Of the first 42 tests caught 27; the rest showed three checks that decided nothing, a further HTTP/3 connection dialled where the origin's had moved, and requests that waited behind one connection's streams while another had room. 7 change no answer, each said beside its code |
| Sessions, tokens and early data (the upstream client) | `sessions.asm`, the early requests of `uh3.asm` and their way back in `uh2.asm`, and Version Negotiation's second attempt | 133 | 119 caught: 81 at once, 13 by the tracker of the library's blocks, 24 by tests written for them, 1 by a fault sweep that now fails each place's later calls too. 5 retired with checks that decided nothing, 9 change no answer, each said beside its code |
| Memory for what comes out of order | `quic_stream.asm`'s reassembly pool as it grows and comes home, each waiting octet's place, the wipe, and the memory each of the library's connections is given | 60 | 57 caught: 54 at once, 3 by tests written for them (a third move of the pool in one call, a frame that begins where the last held octets do, the caller's time across a return of memory). 1 retired with a line that decided nothing, 2 change no answer, each said beside its code |
| An HTTP/3 connection's own QPACK codecs (the upstream client) | `uh3.asm`'s block for them, after fuzzing found the connections of a worker sharing one pair | 9 | 6 caught, one by a test written for it (strings Huffman-coded where that is shorter); 3 change no answer: without a table neither codec writes past its header |
| CLOSED where its call had no room for it | `quic_conn.asm`: a server's first datagram, which has no events array, and an array that is full | 10 | 9 caught, 1 equivalent |
| The pacer's gate by the least RTT | `quic_cc.asm`'s `qc_bucket`: both bounds, and which RTT each reads | 6 | All caught |
| How a client's workers are scheduled | `upstream.asm`'s rule for `SCHED_BATCH` - the count, the timed waits, the rest - and what `worker_main` asks when a worker starts | 27 | 23 caught: 17 at once, 6 by tests written or put right for them. 4 change nothing a test could see - a millisecond once in ten, a rest's bound two minutes away -, each said beside its code |
| QUIC's receive buffers | `udp.asm`'s `ha_udp_room` and the three places that call it, under a kernel limit that grants what it asks and under a default larger than that | 9 | All caught |
| How far an answer may come ahead of its reader | `quic_stream.asm`'s rule for a window that grows, `quic_flow.asm`'s frame that tells it, the two HTTP/3 clients' setting; `uh2.asm`'s credit next to a server and from afar, which server is far, and the reads answered as a turn ends | 79 | 75 caught, two of them by tests written for them: a width that no stream grew to, noted all the same, would have widened the server's own narrower streams, and an answer held whole would have lost its raised window after its first megabyte. 2 retired with checks that decided nothing. 2 show only where memory runs out at one place, or by what the stack held before, each said beside its code |
| An answer given up after its end came | `upstream.asm`'s and `uh2.asm`'s last look, among the streams whose end came before their reader | 5 | 4 caught; 1 equivalent, a second look for a request just ended |
| HTTP authentication | `md5.asm`, `challenge.asm`, `basic.asm`, `digest.asm`: the readers, both schemes, and what clears a password's traces | 291 | 284 caught: 217 of the first 237 at once and 17 by tests written for them; 23 of 26 later ones at once; and 27 of 28 mistakes in the clearing, which no test sees, by the check that runs a call with two secrets - some of them only once its secrets differed where it mattered. 6 change nothing a caller could see, as a block that may go either of two ways; 1 retired with a loop that did nothing |
| Credentials that authenticate a connection, through the reverse proxy | `proxy.asm`'s look at an Authorization field, and the end of the upstream connection | 14 | All caught, 2 by cases written for them (a scheme whose name begins as another's; one that only looks like it, before one that is) |
| How a request ends (the `HttpClient` handler and both clients under it) | A cancel at any moment of the blocking client's work, its waits and their bounds; a connection found gone, a dial that failed, a request that no server processed, interim answers without end, told apart in `client.asm`, `client_quic.asm`, `upstream.asm`, `uh2.asm`, `uh3.asm` and `proxy.asm`; what the handler makes of each: the kind of failure, what is sent again and what never; and the length that a content of no octets says | 109 | 108 caught: 92 at once, 16 by tests written or sharpened for them. 1 retired with a case that decided nothing: a content's own I/O error, which .NET's `HttpContent` has wrapped before the handler sees it |
| A connection that one caller keeps | `pinned.asm`, `endpoint.asm`, and each place in `upstream.asm`, `uh2.asm`, `uh3.asm` and `tunnel.asm` that meets a request or a connection with a number | 122 | 118 caught: 112 at once, 5 by tests written or sharpened for them - a last word that ends its connection, which only a streamed head tells before that; a certificate of which nothing but the algorithm reads -, 1 by HTTP/2's own tests, which had not been asked at first. 3 retired with code that decided nothing. 1 changes no answer, said beside its code |
| What stays of a request's own credentials | Every wipe, and every mark that leads to one, in `upstream.asm`, `connection.asm`, `uh2.asm`, `uh3.asm`, `client.asm` and `client_quic.asm`; judged by `tests/native/leftovers`, which searches the process's memory | 27 | 21 caught at once, 5 once the check met the case they are for; 1 wiped nothing, for a head is judged whole before any of it is written: that code went, and a mutant of what stands there now is caught |
| Content codings, undone piece by piece | `coding.asm` and the three formats beside it, `crc32.asm`, and XXH64 as it goes on from piece to piece: headers, prefix codes, the loops, the window and the ways to the caller's room, the memory as it is parted, asked for and carried. The loops with BMI2 and AVX2 under Intel's emulator, by `tests/native/tiers` and by the fuzzers' kept inputs; and counts that begin anew at 2^32 | 297 | 282 caught: 228 at once, 49 by tests written or sharpened for them, 5 by the fuzzers' kept inputs. 4 retired with instructions that did nothing. 11 change nothing a caller could see - a loop that takes a turn too many, a bound that another one stands behind, a processor's wider step left out -, each said beside its code |
| Content codings in the `HttpClient` handler | Its C# over the decoder: what a request asks for and what an answer's fields lead to, by either rule; who may touch a decoder's memory, a buffer or the body, and when each goes back; which decoders are kept; what both engines write into a head | 62 | 61 caught: 54 at once, 7 by tests written or sharpened for them. 1 equivalent |
| Where an answer leads | `resolve.asm`, `resolve.inc` and `redirect.asm`: a URI's parts and how they are found, dot segments, what is encoded, what each status makes of the next request, every refusal | 209 | 204 caught: 203 at once, among them 75 of the 78 written for the code once it had been worked over for speed, and 1 by a test of two calls in a row, since what the first left on the stack had hidden it. 3 retired with checks that decided nothing. 2 change no answer, one of them the time alone |
| The grammar of cookies | `cookie.asm`: a Set-Cookie value's parts and attributes, a date in any order of its parts, the matches of domains and paths | 91 | 90 caught: 88 at once, 2 by tests written for them. 1 retired with a check that decided nothing |
| The cookie store | `cookies.asm`: its memory and its hash, what goes at a limit and at an expiry, what http may not do, how a reader finds out that somebody wrote, the lock | 221 | 219 caught: of the first 205, 183 at once, 20 by tests written for them and 2 by the program that brings about each moment between a reader and a writer; of 16 more, for those moments, that program catches 14. The other 2 change nothing that a caller sees, each said beside its code |
| What a proxy is told and what it says | `socks.asm`, a target written out whole and a proxy's line in `h1/write.asm`, and what `h1/response.asm` makes of a 2xx to CONNECT: every octet of SOCKS 4, 4a and 5, their answers whole and in pieces, the room for each | 57 | 55 caught: 53 at once, 2 by tests written for them. 2 change nothing: a check that another one stands behind, said beside its code |
| The way through a proxy | `tunnel.asm`, and what `upstream.asm` and `uh2.asm` do for it: what an upstream may ask for, each message and the wait for its answer, `on_tunnel`'s questions and what they lead to, the move to another connection, the second TLS layer, how a failure is told, how far an origin is | 118 | 111 caught: 90 at once, 21 by tests written for them or by another class than their own. 3 change nothing, said beside their code. 4 were slips in checks that decided nothing, which are gone |
| What stays of a proxy's credentials | Every wipe in `tunnel.asm` and `upstream.asm`, and every place where a request's octets go back; judged by `tests/native/leftovers` | 22 | 21 caught: 6 of the first 12 at once and 5 more of these once the check kept every freed block aside; of the 10 others 9 at once, 1 by a way through the client that was written for it. 1 changes nothing, for the code says it twice |
| What HTTP/1.1 servers really send | A field over several lines in `h1/request.asm`, sizes padded with blanks in `h1/chunked.asm`, how long a server waits in `h1/request.asm` and `h1/response.asm`, and what both clients make of that | 64 | All caught, 3 by rows written for them |
| How a stream leaves its send list | `quic_flow.asm`'s `ha_quic_unlist` - both links, the list's two ends, one that is in no list - and the four places that call it | 15 | All caught, eight of them by a fault in memory and five by hanging |
| Which of the machine's roots count | `trust.asm`: a file and the directories, each variable in the place of its own half, what a file of a directory may be, links, the bounds | 23 | 22 caught, 2 of them by rows written for them (a bundle past the bound; a link that leads out of its directory by a whole path). 1 changes the cost alone |
| Where a posted request goes | `idle.asm`, and each place in `upstream.asm` that tells of a connection or takes one: a count for each worker, without a lock; judged by the tests, by `tests/native/claims`, which has a post or a worker stand before each of its instructions, and by the fault program | 69 | 59 caught: 11 by `claims` alone, 1 by the fault program. 7 change the cost alone, or nothing, said beside their code. 3 live: one needs two processors inside one instruction, one shows only where the same upstream is a gateway's and a poster's, one writes behind the counts, which no check here sees |
| Trailers, `TE` and a content beside its answer | The question for them in `upstream.asm`, `uh2.asm` and `uh3.asm`, the rule for what speaks of the connection, `TE` in the request writer; and in the `HttpClient` handler who copies them, who puts them into the message and when | 82 | 80 caught, 2 change nothing |
| An answer that came whole with its trailers | `uh2.asm`'s and `uh3.asm`'s look at the frames behind a head, and what an answer that is held back becomes | 30 | 28 caught, one by a row written for it, and it was the worst: a content that its stream's end cuts was lent as a whole answer, with octets that never came. 2 change nothing |
| What ended a request over HTTP/2 or HTTP/3 | The code that a request hears, and whose it was, in `uh2.asm`, `uh3.asm`, `client.asm` and `client_quic.asm`; the hundred streams before a server says its limit; acknowledgments that nobody reads | 55 | 52 caught: 47 at once, 5 by tests written for them, one of those in the fault program. 1 changes nothing. 2 are on ways that nothing reaches, which the coverage gate lists with their reasons |
| A refused content, sent once more | The `HttpClient` handler's wait for a server that did nothing with the request, and what the library says of an upload whose pieces went back | 30 | All caught, 5 by tests written for them |
| The window in which a request is tried | `up_dispatch`, `uh2_start` and what gives an attempt back: that a wait is no attempt, whatever ended it | 12 | All caught, 3 by tests written for them |
| Connections that stay for a content | `uh2.asm` and `uh3.asm`: whether some of it is on its way, the close in stages, each window and what begins it anew | 30 | 29 caught: 27 at once, 2 by tests written for them. 1 changes no outcome, said beside its code |
| What a server allows | How large a request's fields may be for each server, over HTTP/2 and HTTP/3, and what is said of one that is larger; how many streams, who waits for one, and which connection's word holds | 26 | 23 caught: 17 at once, 6 by tests written for them. 2 retired with instructions that decided nothing. 1 changes nothing |
| What a SETTINGS frame does to the open windows | The one walk in `uh2.asm` for all the window sizes of a frame: the last of them counts, the highest says whether a window passed its end on the way | 8 | 7 caught. 1 changes the cost alone, said beside its code |
| Which stream a frame names | `uh2.asm`'s table of a connection's open streams, the list beside it with its two ends, and when the content of open streams is looked for | 22 | 17 caught. 2 change the cost alone, 2 leave a closed connection's table and list as they were, which nobody reads any more, and 1 a link that whoever takes the stream next writes anew. 2 more had shown instructions that nobody needed |
| Redirects and cookies in the `HttpClient` handler | Its C# over the library's: when an answer leads on and what goes along, the pools and the names that a redirect asks for, the Cookie field, `HttpAsmCookies` and what a program may do with it | 190 | 182 caught: 175 at once, 7 by tests written for them. 8 change nothing that a program could see, each said beside its code |
| What a write hears whose request is over | The `HttpClient` handler's exceptions for it, by a write that waits, one that comes later and one of the handler's own timer; and over which connection Basic or Digest answers a server that offers NTLM beside them | 8 | All caught, 3 by tests written for them |
| Proxies in the `HttpClient` handler | Its C# over the library's tunnels: which proxy a request goes through and what is dialled for it, what a tunnel's proxy is told and answers, who it says asks, what kind of failure each end of the way is | 82 | All caught: 78 at once, 4 by tests written or sharpened for them |
| What a handler keeps, and how it ends | `Shared.cs` and `OriginPools.cs`, the holds that a request, its answer, an upload and a tunnel's question have on a server's place and on the engine, what is closed and freed with the last of them, by both engines | 65 | 64 caught: 55 at once, 9 by tests written or sharpened for them. 1 matters in the one moment in which an engine ends, and no test meets that: a tunnel's answer that comes behind it goes to the library, which refuses it |
| A worker's pools (the upstream client) | `pools.asm`: the table and the lists, which pools are looked at and when one goes; `httpasm_upstream_in_use` and `httpasm_upstream_retire`; and `race.asm`'s share for each worker | 64 | 60 caught: 49 at once, 10 by tests written or sharpened for them, 1 by the leak tracker, under which CI runs their class. 3 show in time alone: a table that never grows, one that grows and is asked as the small one was, and requests that wait tried again at every turn. 1 shows only where two workers learn in the same moment what a server chose |
| A server's name in the `HttpClient` handler | `HostResolver.cs` - the minute, the lookup beside the requests, what a name server's silence, its failure and its word are worth - and who asks it: where a request goes, what its failure says of a name, what the engines have open at an address | 81 | 79 caught: 69 at once, 10 by tests written or sharpened for them. 1 changes nothing that anybody could hear, a task that ends cancelled where nobody looks at it; 1 shows only where two threads meet within some nanoseconds |
| A program's limit on its connections (the `HttpClient` handler) | `ConnectionLimit.cs`; each place of `WorkersEngine.cs` that takes a slot, hands it on or leaves it; which origins one worker carries | 70 | All caught: 63 at once, 7 by tests written or sharpened for them |
| Credentials in the `HttpClient` handler | Its C#: which challenge is answered and how often, NTLM's and Negotiate's conversations, Digest's sessions, what is kept for the next request, a proxy's CONNECTs, the connection that waits, a head with a password in it, and both engines' part of each | 151 | 150 caught: 119 at once, 31 by tests written or sharpened for them. 1 retired with a line that decided nothing |

## What the mutants found

Beyond the tests they asked for, rounds found defects the suite had not:

- **The QUIC connection:** a reordered ACK lost its RTT sample (RFC 9002 5.1: the frame's own Largest
  Acknowledged, newly acknowledged, is enough).
- **Server push:** an HTTP/3 answer that the core refused for want of a segment was lost, behind an
  unacknowledged 100 Continue, PUSH_PROMISE or CANCEL_PUSH; the write now waits for the stream's next
  acknowledgment.
- **The upstream client's stopped uploads:** an upload out of pieces waits on its caller with no timer. A mutant that
  dropped what the client does at a server's STOP_SENDING passed every test, so one was written for a server that stops
  such an upload and never answers - and it hung on the code as it was. The stream now waits on the server, within its
  response window, from the stop.
- **The upstream client's race:** a request the server would serve over a lower version alone goes again over TCP. A mutant
  asked what follows when TCP's server hangs up on it, and the test written for it found the whole member resting for 30
  seconds, though its HTTP/3 connection was open and served. TCP rests by itself now, and only requests sent lower wait
  for it.
- **The upstream client's further connections:** past a server's stream limit an upstream may open more connections. Mutants of
  that code asked two questions no test had: where a further HTTP/3 connection goes once the origin has named another place
  for it, and what becomes of a request that waits behind one connection's streams when another's end first. It went to the
  new place, though that place had failed and the first connection served; and it waited on, behind answers that may stream
  for hours. A further connection goes where the full one is now, and a stream that ends takes what waits on any of them.
- **The HTTP/3 client:** chasing version 2's survivor showed the client's switch to QUIC version 2
  stalling whenever the server acknowledged the first datagram of a two-datagram first flight before the
  second came. The client had taken any server packet as settling the version; RFC 9369 4 settles it
  only by a long header in another version, or by a CRYPTO frame in the original one. Fixed, with a test
  that fails without the fix.
- **The registry gate's fixes:** one fix was itself wrong. When a client moves before reaching the server's
  preferred address, the server validates that address again from where the client went. If drawing that
  path failed, the fix gave the preferred address's connection ID back for another path to take, though the
  first challenges had already carried it from the address the client left, and RFC 9000 9.5 lets no later
  path carry it. The ID is retired now.
- **The handler's kept credentials:** of two that cover a request the one let in last went with it. Nothing was ever answered wrongly by it, so no test had said a word: but on a site whose one folder has users
  of its own, a program that reads here and there was refused at every change of place, for as long as it read. A mutant that turned the order round asked for a test, and the test asked which order is right: the
  closest space's go now, as with .NET's handler.
- **Beside a way that a mutant had shown:** one left an answer to the garbage collector where the program's own credentials throw, and lived. The test that it asked for goes through each question that the program is asked, and one of
  them had the fault without any mutant: where a server breaks NTLM off and offers another scheme, and the program throws at that, nobody let go of the answer, and its connection was held until the collector came by.

Some rounds found what the tests could not see, though the code was right:

- **A request's credentials in freed memory:** a check that searches memory finds only what is still there, and only where the case it plays has happened. Large blocks
  had mappings of their own, which `free` gives back to the system; an output that was to move had grown in place, for the kernel had widened a socket's buffer; and every server had read a
  request, and acknowledged it, before it answered. So five wipes could be left out and nothing was found. The check takes all of its memory from one heap now, says itself whether an output
  moved, and has an origin that answers at a request's first octet.
- **And in memory that somebody else got:** a freed block goes to whoever asks next, who writes over what was in it. Of the first twelve mistakes in the wiping of a proxy's credentials the same check let six pass, and two of those
  left every request to a proxy as it was. It keeps each freed block aside now until it has looked at it, and a block that grows always moves.
- **The room for a proxy's credentials:** one octet too little for their line showed nowhere, for every head the tests had was shorter than its room by some, and the octet behind
  the block was the allocator's own. One test makes a head for each length that fills the last octet now, on the C library's checked heap.
- **What a socket has and its peer has not:** a mutant closed a connection in the middle of a content, and lived where the content's rest lay in a TLS record that found no room. The test for it had the connection closed by the code as
  it was, too: Linux drops what a closed socket still has to send as soon as its peer says a word more. An HTTP/2 connection with a content on its way closes in stages since.
- **A last record without room:** no choice of lengths brings that about for certain, for the kernel decides how much a socket holds. The library's sockets are the test's process's own, so the test narrows them.
- **A client's workers under `SCHED_BATCH`:** the test of a burst that is no rate posted its hundred requests from behind a held worker, which
  took them by the clock of before the pause, so no threshold could have failed it; the test of a policy the program chose used `SCHED_IDLE`,
  which the kernel itself lets nobody leave; and nothing asked whether an idle worker sleeps, where one that timed every wait would wake a
  thousand times a second for as long as the client lives. Each has a test that says it now.
- **A cookie store read while another thread changes it:** of twelve mutants of the moments between the two a crowd of threads caught nine, then ten, not the same
  ones, and never the one that lets a reader mix the lengths of two cookies. What lies between two instructions has to be brought about: `tests/native/cookies` lets
  each thread stand before every one of its own in turn, and catches each mutant that a caller could notice, on every run (see [The native checks](native.md)).
- **A broken body that breaks two rules:** nearly every rule of a compressed format has another behind it. A body written to break one of them went on to break the next, so with the first check left out it was refused all the
  same, by the same error, and the mutant lived. Of the 52 mutants of the content codings that lived at first, some twenty were of this kind. A body written for one rule has a twin now that differs from it by the fault alone:
  .NET's decoders and zstd's own take the twin and refuse the body, and so must ours.
- **A decoded answer that somebody else disposes:** its coded octets may lie in an array that the next answer gets, so a disposal under a running read must leave them alone. Tests that dispose at any moment met the one that matters too
  seldom to see a mutant that gave the array away; the test makes that moment now, with one read of forty megabytes and the array rented again under it. Two other tests had been judging somebody else: the target of a copy, which looked at
  the token itself, and the body's own stream, which refuses a second reader as long as it waits.
- **An answer left to the garbage collector:** a refusal that nobody disposes holds its connection until the collector finds it. Six mutants of the handler's credentials did that and lived, with one connection to the server and all: in a busy
  process the collector comes by long before the next request gives up its wait. What judges it now is a scripted sender in the place of an engine, which asks at each sending whether every answer before it was let go. A Digest session that was
  replaced and not let go was the seventh, and is asked for there as well.
- **A case that had not come up:** a handler that keeps no connections closes the one that a conversation held open. A mutant that gave it back lived beside a test of such conversations, for each of them ended with an answer that closes its connection
  anyway, as NTLM's client asks with its last message. It takes a server that breaks off in the middle; and two hundred requests that come right behind each other, for the library lets an idle connection go after a millisecond there.
- **A table that is left behind** shows in no answer, and in the process's heap only among whatever else moves there: a mutant that kept a worker's largest table of pools beyond its last upstream lived beside a test, gone since, that made eleven
  hundred upstreams a round and watched the heap. The leak tracker names the table, and CI runs the pools' tests under it as well.
- **A fuzzer has blind spots too,** and mutants show them. `h2_reads` was judged alone by the 54 mutants of `uh2.asm` that the windows' tests had met: it catches 29, 28 of them
  by the inputs every test run replays. Two of its checks came from mutants it had let pass: credit is counted from what the reader took, not only against
  the widest window; and a reset must be heard behind every octet sent before it. Two of its seeds did too: what a minute of fuzzing had found, every test run finds now. What it cannot see is speed.
- **AF_XDP's datapath:** in copy mode, the only mode the tests' veth pairs have, the kernel sends what waits
  on an AF_XDP socket whenever an arriving datagram polls it, so a send path that never woke the kernel
  passed every case; and QUIC sends a lost datagram again, so frames shared between the receive and send
  halves of the socket's memory passed too. The send path's own exception for copy mode, which kept the
  tests from ever reading the send ring's flag, went (the kernel keeps that flag set in copy mode), and
  cases were written for each blind spot: an answer made 300 ms after its request, which only the wake
  carries; the receive ring filled while the server is stopped, with answers written while its frames wait;
  and an address of a family the server does not listen on, filled in its options all the same.
