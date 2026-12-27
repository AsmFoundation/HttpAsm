# Memory safety

Assembly has no bounds checks, no lifetimes and no stack protector. What would catch a read past a
buffer, a use after free or a stack overflow in another language is replaced here by checks that make each
such fault loud.

## Reads and writes past a buffer

- **Guard pages under the tests' buffers.** The .NET tests hand the C ABI buffers that end against a
  `PROT_NONE` page, so an octet read or written past the end faults at once instead of reading
  something harmless by chance.
- **The fuzzers' inputs end against a guard page too,** and so do the outputs that can grow: a decoder
  that writes past its capacity faults (see [Fuzzing](fuzzing.md)).
- **The tier program's buffers end against a guard page** while every faster version of a routine is
  held to v1's answers on random inputs (see [The native checks](native.md)).
- **The fuzzers' C side runs under AddressSanitizer and UndefinedBehaviorSanitizer,** so the harnesses and
  the reference implementations they compare against are checked as well.

## Use after free and double free

- **glibc's checked allocator.** The tests tagged `Heap=checked` - answers and connections left to a stop,
  a restart or a destroy, pushes cancelled mid-flight, requests of the `HttpClient` handler to servers that it
  forgets meanwhile - run a second time on both I/O backends under
  `libc_malloc_debug.so` with `MALLOC_CHECK_=3` and `MALLOC_PERTURB_`. A double free aborts instead of
  corrupting the heap quietly, and freed memory reads back as `0xA5`, so a use after free shows as wrong
  data or a fault. It was adopted after the plain allocator let a double free pass with the suite green
  (an HTTP/2 connection freed at the first of its two queued answers, 2026-12-07).
- **Memory used again under a reader.** Who reads a [cookie store](../architecture/http/cookies.md) takes no lock, and may
  follow a pointer to a block that has become another cookie's. `tests/native/cookies` puts a change between each two
  instructions of such a reader, with an inaccessible page behind every piece of the store's memory: nobody may touch
  it. Taking out the look at the store's version that keeps the lengths of two cookies from being mixed makes it fault.
- **Leaks.** Three judges. LeakSanitizer ends every fuzzing run; it found a leak in HTTP/2's answer to a stream answered
  early (see [Fuzzing](fuzzing.md)). The `Heap=checked` tests run with a tracker in front of that allocator
  (`tests/native/leaks.c`), which follows every block the library asks for: once the tests have destroyed their
  servers, clients and upstreams, none may be left, and what is left is named by the function that asked for it.
  And the fault program asks the same of every run in which something failed (see [Faults](faults.md)): it found the
  copy of an HTTP/2 answer's rest forgotten when the output could not grow. What must go with each request, connection or
  place, while a server or a handler lives on, is counted to the octet: at the calls of `malloc` and `free` that the library and
  the .NET code over it make, from one round of many requests to the next.
- **Bounded memory under attack.** The flood program interposes `malloc` and `free` and holds the peak
  heap of a server whose peer never reads under a fixed limit (see [Floods and smuggling](floods.md)).

## The stack

- **Every routine's depth is measured** (`tests/native/stack`): the stack painted, the routine run, the
  deepest touched octet found, at v1 and at the best tier. Then the routine runs again in a forked child on
  stacks too small by 64 octets up to 1 KiB, each above a `PROT_NONE` guard page and a shared sentinel
  below it: every run must fault inside its guard with the sentinel intact.
- **No stack clash.** A function that takes more than a page of stack in one subtraction and then writes
  below it can step over a thread's guard page into whatever is mapped beneath, when the thread's stack is
  nearly spent (CVE-2017-1000364's class). No function of the library subtracts more than 4,032 octets
  from the stack pointer at once: larger frames are taken a page at a time, each page touched on the way
  down (`HA_STACK_DOWN`). The check's negative control was real: built from the sources before the fix,
  RSA's public-key setup at v1 on a 3,872-octet stack did not fault, and wrote into the sentinel below the
  guard. The deepest frames today: RSA's private-key setup 54,992 octets, its signing 48,192, ML-KEM-1024
  at v3 27,232.

## Secrets left behind

A secret copied to the stack stays in memory after its function returns, where a later bug elsewhere
could leak it. Functions that hold keys, keystream or intermediate secrets wipe their frames and clear the
vector registers they used before they return. `tests/native/stack` checks it where it matters most: no
octet of TLS 1.2's key block is left on the stack after its derivation, at v1 and at the best tier.

A search finds only what it looks for, and a secret can stay behind in another form: a hash's message schedule, or its state
between two blocks, is worth as much as the password it came from. So `tests/native/residue` runs each function of
[HTTP's Basic and Digest](../architecture/http/authentication.md) twice, with two passwords of one length at one address, on
one painted stretch of stack and from the same registers. Whatever differs afterwards, in any octet of the stack or in any
register, was made of the password. Nothing may differ but the response itself, which goes over the network. The writers of a request's
head, for HTTP/1.1, HTTP/2 and HTTP/3, run the same way with two `Authorization` fields: nothing may differ on their stack, nor in what an encoder remembers for
the requests to come, for these fields never enter a table (RFC 7541 7.1.3, RFC 9204 7.1.3), not even as a hash.

A signal leaves more than the function does. The kernel writes every register on the stack of the thread the signal comes to, below what that has in
use, and there they stay when the handler is done. So each function of Basic and Digest runs once more with a signal behind every one of its
instructions, some ten thousand of them, and whatever those find of the password must be wiped by the time it returns.

Four controls must be seen first: a function that forgets its frame, one that forgets a vector register, an encoder that remembers a field that is no
credential's, and a function that leaves nothing itself, but would to a signal.

What the clients keep on the heap is checked whole. `tests/native/leftovers` gives the upstream client a proxy's credentials in every way there is - for
CONNECT, for SOCKS, in requests to a proxy that reads them, from a callback - and then searches everything the process can read and write, freed blocks and
the stacks of threads that ended among it. While the upstream lives there is one copy, its own. Once it is gone there is none: not after an answer or a
refusal, a cancel, a stop, nor an allocation that failed on the way. Each run first proves that it would find one.

A request's own `Authorization` is looked for in the same way, over HTTP/1.1, HTTP/2 and HTTP/3, in the clear and over TLS, through the blocking client too.
There nothing may be left as soon as the request ended, though its connection lives on. The origin is another process, for it is meant to read the field. And the
field is looked for in both forms it takes, as it is and in Huffman's code, in which HTTP/3 sends it.

**What .NET moves.** `HttpAsmHandler` is given its passwords by the program, and works them into what the server is told. .NET's garbage collector moves whatever lives
and leaves the old octets where they were, where no wipe reaches them. So `HttpClientCredentialsMemoryTests` searches all that the process can write for every form of a
password that the handler makes - as the server reads it, in Unicode's form C, with the name in front, in Base64, and Digest's hash of it, which is as good - while the
collector is made to move all it can during each of 192 requests. Once they are answered nothing is found but a Digest session that is kept for the next one, and that goes with its handler.
Its first run found dozens of copies of Basic's value, so the handler writes each request's head itself now, in memory that is never moved, and wipes it when it is sent.
Later it found one more, in ICU: asked how long a password will be once its accents are put together, it writes the whole of it into memory of its own and frees that as it is.
What the program holds itself, its `NetworkCredential`, and what .NET's own NTLM and Kerberos keep, is theirs.

**What the first search found was its own.** The dynamic linker binds a function at its first call, and saves every vector register on the stack while it
does. The test's proxy had just opened a record, and a register still held it. The library is linked with every function bound when it is
loaded, so no call of its own goes that way.
