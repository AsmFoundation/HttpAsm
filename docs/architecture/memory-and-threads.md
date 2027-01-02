# Memory and threads

## Who allocates

- **The core allocates nothing.** Every codec and engine works in memory its caller provides: a TLS
  connection in the configuration's memory, a QUIC connection in `config.memory`, an HPACK or QPACK table
  in the caller's buffer, a parsed request in the caller's `httpasm_request` and field array, with pointers
  into the caller's own octets. Those pointers are valid while that buffer is.
- **The library allocates for what it owns.** A server allocates its workers when created and each
  connection when it is accepted; an answer given from another thread is written into what its request's
  memory has left, or into one allocation where that is too small, and posted to the worker; of one that is [lent](engine/workers.md#lent-answers) nothing is
  allocated but a note of 128 octets. A client allocates its connection's buffers. A trust or CRL store is built in
  the caller's room (`httpasm_trust_store_init`, sized by `httpasm_trust_store_room`), or loaded from files
  into memory the library allocates (`httpasm_trust_store_load`, freed by `httpasm_trust_store_free`). The
  online verifier (`httpasm_online_create`) allocates its caches. A cookie store (`httpasm_cookies_create`)
  allocates blocks for its cookies and keeps every one, to use again, until it is destroyed.
- **The sizes are the options'.** A QUIC connection that you drive holds `config.memory` and about 9 KiB. The library's server
  gives its own less: a part of `quic->memory` that is theirs, and the rest while the handshake lasts (below). It holds
  `quic_connections` QUIC connections per worker at most (1,024 by default), and refuses the next client
  (CONNECTION_REFUSED). What a TCP connection holds goes by what it is doing (below).

An allocation that fails is an error the call returns (`-ENOMEM`, or the record's error), never a crash:
the fault-injection suite fails every allocation of a server's whole life in turn and checks each one (see
[Faults](../proof/faults.md)).

**A server's answer goes whole or not at all.** All the memory it needs is asked for before its first octet is written, so a
handler that hears `-ENOMEM` may answer again, with less: nothing of the first try is left in the connection, which the client would
read as a part of the second. Where there is no memory even for the server's own word, the client hears of it by the
connection's close (HTTP/1.1) or its stream's reset (HTTP/2, HTTP/3).

## A server's buffers

A connection is idle nearly all of its life, and a worker is busy with one at a time. So a server's TCP connection owns
no buffer. Its worker does, and lends it one for as long as something is in it:

| What is lent | It is taken for | It goes back when |
|---|---|---|
| The input | the read that brings octets | the last of them is taken: the message answered, HTTP/2's frames handled. A request that its handler deferred keeps it, and so does half a head |
| The output | the first octet written | the last one was sent |
| Over TLS, a buffer for the records from the socket and one for those to it | a record that comes, or one that goes | none is in it |
| Over TLS, the memory of the handshake (`httpasm_tls13_server_config.memory`) | the accept | the client's Finished was read and the tickets have left. A connection whose client gave a certificate keeps it, for a handler may ask for the chain, unless the program has it forgotten (`HTTPASM_TLS_FORGET`): with the usual limits that is 68 KiB. TLS 1.2 keeps it as well |
| Over HTTP/2, 21 KiB for the streams and HPACK's two tables, or more for a server with a larger table | the client's preface, and its next frames after a pause | the connection was quiet for a second |
| Over HTTP/2, 12 KiB for the places of its streams, and twice as much each time they are full | the 133rd that is open at once, where the server allows so many | the connection was quiet for a second |
| Over HTTP/2, 2 KiB for each stream that a client opens, or 5 while other threads' answers need the room: what the engine knows of it, its request's head, and a small answer | the request's HEADERS | the stream has closed and nobody owes it an answer. A head that does not fit has a block of the allocator's, and so has a longer answer |
| Over HTTP/1.1, 20 KiB for the requests that are handed over [together](http/http1.md#the-connection): their records, and up to 1 KiB for the answer to each | the second of them | the last one is answered |
| Over HTTP/3, the memory of the handshake: its keys, TLS's, and what the Initial and Handshake packets need | a client's first datagram | the client's last handshake packet was read, and no 0-RTT packet of its can come any more. A connection whose client gave a certificate keeps it |

**What an idle connection costs** is its record and, over HTTP/2, some hundred octets more. Resident memory of the server, one worker, 5,000 connections that
had one answer each (2026-12-28; the kernel's socket buffers are not the process's and not in it):

| A connection over | before | now | at the most, while they came |
|---|---:|---:|---:|
| HTTP/1.1 | 12.7 KiB | **0.5 KiB** | 0.5 KiB |
| HTTP/2 | 25.8 KiB | **1.6 KiB** | 3.3 KiB |
| HTTP/1.1 and TLS 1.3 | 35.2 KiB | **4.8 KiB** | 4.8 KiB |
| HTTP/2 and TLS 1.3 | 48.5 KiB | **5.8 KiB** | 6.9 KiB |
| HTTP/3 (of 1,000) | 197.0 KiB | **48.9 KiB** | 48.9 KiB |

**A QUIC connection has memory of its own besides,** in one block: what the kernel does for TCP it does for itself, so it has records of the packets in flight, its streams, and room for
octets that come out of order. How much that is at the most follows from the configuration, 180 KiB with the usual limits. But it is written only as it is used, and a page that was never written is no memory yet: a
stream slot that no stream ever had costs nothing, and neither does room that no octet ever waited in. The handshake needs another 100 KiB for a round trip or two, and leaves nothing of itself in them: the secrets are
wiped before the next connection has that memory.

**Nobody pays for who is not there.** A worker finds whose a QUIC datagram is in a table of connection IDs, which grows with its
connections and shrinks behind them. So `quic_connections` is a limit and sets no memory aside. What a server over HTTP/3 with 16 workers takes before anybody has come:

| `quic_connections` | with a table for all of them from the start (0.1.0-prerelease1) | as it is |
|---|---:|---:|
| 1,024 for each worker, the default | 10.9 MiB | **1.0 MiB** |
| 65,536, as many as the ASP.NET Core server allows | 641 MiB | **0.9 MiB** |

As a table gets its next size its worker serves nobody for a moment: on a Xeon E5-2690 v2, in a virtual machine, 0.25 ms at some 500 connections, 4 ms at 8,000 and 14 ms at 33,000, with two IDs for each, as most clients have; for clients that take four it is 29 ms at 33,000.

**A worker keeps what it needs again soon.** Its buffers lie in stacks by size, 16 KiB to 4 MiB, the one used last on top: the next connection reads into
lines that the caches still have. A small answer costs the CPU cycles that it cost when each connection had buffers of its own ([Benchmarks](../benchmarks/http.md#what-a-connection-holds)).
What nobody needed for a second goes back to the allocator, and its pages to the kernel, four megabytes a turn at the most: a server is as large as
what it does now, not as its busiest moment was. A worker with nothing to do wakes a few times for that, and then no more.

**HTTP/2's state is folded.** A connection without a stream needs little of its 21 KiB: its windows and counts, and the entries that HPACK's tables have. Once it was quiet for a
second they are packed into one small block, and its next frame unpacks them: both together take half a microsecond. A worker keeps the states of the
1,024 connections used last ready and no more, so 100,000 clients that come back at once after a restart need 21 MiB of each worker for it at the most, and not 1.3 GB.
Clients cannot tell, but for one thing: a HEADERS frame on a stream that had ended before the pause is answered with PROTOCOL_ERROR, as on a stream that was never opened, and not with STREAM_CLOSED. It
ends the connection either way.

**Footgun:** an answer that its client does not read waits in a buffer as large as what is left of it. The kernel takes some megabytes; the rest is the worker's. A [lent](../guide/server.md#large-answers)
one waits where it lies, once for all the clients that it goes to.

## Threads

| What | Which threads |
|---|---|
| A server's workers | One per CPU the process may run on (`options.workers` to choose), each with its own sockets, connections, timers and memory. Not pinned: the kernel schedules them. glibc's default thread stack |
| A handler | Runs on the worker that read the request. It must not block for long: every connection of that worker waits meanwhile |
| A deferred exchange | Answered from any thread, once. The answer is serialized on that thread and posted to the worker, which is woken if it sleeps |
| An answer in parts | Its parts are given from any thread, one call at a time. What the program asked to be told comes through its ring, or on the worker by `options.event`, which must not block |
| A ring | One thread per worker takes from it (`httpasm_ring_take`): the ring has one consumer |
| A TLS server configuration's callbacks | Random, time, server name, tickets, key log: called on every worker at once, so they must be thread-safe (`httpasm_tls_random` and `httpasm_tls_time` are) |
| A client | One thread at a time per client, which drives its connection |
| Trust and CRL stores | Searches and validations from any threads at once (each writes only its own query); additions exclusive of everything |
| Ticket keys | One writer at a time (the caller's lock); readers on other threads are never stopped, so keys rotate under load |
| The 0-RTT replay filter | Shared by a server's threads: thread-safe |
| The online verifier | A reader-writer lock: validations read its cache, additions write it |
| A cookie store | Every call from any threads at once, but its destruction. A request's cookies are read without a lock (see [Cookies](http/cookies.md)) |
| An upstream | Posts from any threads at once, but its release, after which nobody may post to it. A post takes an idle connection off its worker's count with one locked instruction (see [Where a post goes](engine/upstream.md#where-a-post-goes)) |
| `httpasm_cpu_limit` | Any thread, at any time: every tier computes the same results |

A worker never waits for another thread: answers posted from other threads reach it through a lock-free
stack (a compare-and-swap) and a wake-up of its event descriptor, two at the most for all that are posted before it
runs again, and a ring's taker sleeps on a futex that the worker wakes when it publishes.

## Stacks

HttpAsm's routines run on the caller's stack. Most need little; a few need a lot, because they keep their
working state there rather than allocate it:

| Routine | Stack, at most |
|---|---|
| RSA signing | about 56 KiB (a private key's setup 56,592 octets; a signature 49,792) |
| RSA verification | about 13 KiB (a key's setup 12,944 octets; a verification 7,304) |
| ML-KEM | about 27 KiB (27,232 octets: ML-KEM-1024 with AVX2, which holds its whole matrix; 11 KiB without AVX2) |
| Loading a private key | about 90 KiB |
| A PKCS #12 file | about 125 KiB |
| A TLS client's handshake | as deep as its engine goes: about 50 KiB for an FFDHE group or RSA signing, about 60 KiB for Brotli-compressed certificates |
| A TLS configuration with certificate compression | about 88 KiB at init (the encoders run once) |

Every large frame is touched a page at a time on the way down, so a thread with too little stack faults on
its guard page instead of writing past it into other memory - no stack clash. `tests/native/stack` measures
every large frame's depth on a painted stack, then runs each routine on stacks 64 octets to 1 KiB too small
and checks that it faults inside the guard page with the memory below intact. The figures above are its
measurements, and each function's own comment in `httpasm.h` carries them.

## Secrets

- **Frames that held secrets are wiped before they return:** RSA signing's, ML-KEM's (all but its public
  matrix), for example.
- **State that held secrets is wiped by a call:** `httpasm_tls13_wipe`, `httpasm_quic_wipe` and
  `httpasm_hpke_wipe` leave their objects closed and zeroed. A server and a client wipe each connection's
  TLS or QUIC state before they free its memory, a server the memory of a handshake before the next connection
  borrows it, and a QUIC client wipes the session it resumed from. What a connection read or wrote in the clear - a
  request, its credentials, an answer - stays in its worker's buffer until something is written over it, as in memory that was freed.
- `tests/native/stack` also checks that no octet of a key is left on the stack after its use (see
  [Memory safety](../proof/memory.md)).
