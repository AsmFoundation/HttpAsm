# Principles

Six rules decide HttpAsm's design questions. Each is followed by what it means in the code.

## Measured, not argued

A design with a rival is decided by a paired measurement, and every performance claim records its evidence
and its scope. Rivals are built behind the same interface, their results verified to agree, and measured in
paired rounds against an A/A control (the same build twice), whose spread is the noise floor.

- epoll is the server's default backend because it measured as cheap as io_uring or cheaper; io_uring is
  there on request ([epoll and io_uring](engine/backends.md)).
- QUIC's default congestion controller, CUBIC with HyStart++, won a simulator's 216 network cells
  ([Congestion control](quic/congestion-control.md)).
- An HTTP/3 server advertises itself once per connection, not on every answer, because every answer cost
  HTTP/2's answers 4-8% more server CPU ([Alt-Svc](http/alt-svc.md)).
- A faster version of a routine is kept only when a single-thread measurement shows it beats the tier below
  it ([CPU tiers](cpu-tiers.md)).

[Decisions](decisions.md) lists every decision with its numbers.

## Touch each octet once, on the core that owns its connection

- **One worker owns a connection** from its accept to its close: its parsing, its TLS, its answers and its
  timers. No other thread reads its state.
- **Parsers return pointers into the received octets** instead of copying fields out: a request's method,
  target and fields point into the connection's input buffer until the exchange is answered.
- **An answer given in the handler is written straight into the connection's output buffer.** One given
  later, from another thread, is serialized on that thread and posted to the worker on a lock-free stack.
- **Cryptography is fused with the copy where it pays:** AES-GCM encrypts and authenticates in one pass
  over the data; a QUIC send call masks its packets' headers a burst at a time.
- **No lock on a request's path:** a worker never waits for another thread. Answers posted from other
  threads arrive through a compare-and-swap on the worker's stack and a wake-up of its event descriptor.

## Every requirement traced

Every MUST, SHOULD and MAY of the documents HttpAsm implements is a row of a registry, extracted from the
documents' own text, and a test names each row it proves. A milestone ends only when every row of its
documents is proven, or deferred with a written reason (see [The registry](../proof/registry.md)).

## Safety by proof

Nothing checks assembly for us: no type system, no bounds checks, no borrow checker. So safety is shown by
checks that do not trust the code: requirement tests, buffers that end at an inaccessible page, fuzzing,
differential fuzzing against reference implementations, constant time under valgrind, a coverage gate over
every branch, mutation testing and fault injection (see [Proof](../proof/index.md)).

## Tested from every angle

Each requirement is tested for:

- the rule kept, and each way to break it;
- every limit and boundary, at the value and one past it;
- every split of its input;
- the published attacks on it (smuggling, floods, oracles, downgrades);
- running out of memory and of time;
- both I/O backends, and every CPU tier.

## The fastest tier, every tier proven

- Hot routines have a baseline x86-64 version and faster ones (SSE4.2, AVX2, AVX-512, AES-NI, carry-less
  multiplication, the SHA extensions, ADX), each where it pays.
- The CPU's features are read once, at load, and each routine's entry jumps to its best version.
- The tests run every tier, so the baseline is as proven as the fastest path: a tier can be forced in one
  process (`httpasm_cpu_limit`), and the AVX-512 versions run under an emulator on any machine.

## Documents, not implementations

The RFC Editor's files, with their verified errata, are the source of truth; the ITU-T's free editions of
X.680 and X.690 for ASN.1 and DER, X.509 for certificates; NIST's FIPS and SP 800 series for the
cryptography. Only current documents count: an obsoleted RFC is history, and what a current one deprecates
is handled as it says. So TLS 1.3 is written from RFC 9846, which obsoleted RFC 8446 in July 2026, and
TLS 1.2 within RFC 9325's bounds. An optional mechanism HttpAsm does not take is a registry row deferred
with a reason that says what it does instead, and a requirement met by construction, which no test could
observe, is deferred with the construction named.
