# Authentication

A server that wants to know who asks answers 401 with a challenge, a proxy 407, and the client answers with
credentials (RFC 9110 11). HttpAsm reads the challenges, and writes the answers for two schemes: **Basic** (RFC 7617),
which sends the user name and the password as they are, and **Digest** (RFC 7616), which shows that the client knows
the password and does not send it.

All of it works in the caller's memory. Nothing is asked, sent or remembered here: who the user is, and whether a
request may go again, the caller decides.

## Reading a challenge

`WWW-Authenticate` is a list of challenges, each with a list of parameters, and commas separate both:

```http
WWW-Authenticate: Basic realm="simple", Newauth realm="apps", type=1, title="Login to \"apps\""
```

What follows a comma says which of the two goes on: a word with an `=` behind it is one more parameter, any other word
the next challenge's scheme.

| Function | What it gives |
|---|---|
| `httpasm_challenge_next` | One challenge after another: its scheme, and its parameters' text or the one piece of data that NTLM and Negotiate send |
| `httpasm_auth_param_next` | One parameter after another, of a challenge or of an `Authentication-Info` field |
| `httpasm_auth_param_value` | A parameter's value, its quoting undone |
| `httpasm_auth_choose` | Of all the fields of an answer, the strongest challenge that the caller has credentials for |

**The strongest** is Negotiate before NTLM before Digest before Basic, the order .NET's handler asks in. Among several
Digest challenges one with SHA-256 or SHA-512-256 goes before one with MD5, and among equals the server's first. A
Digest challenge that cannot be answered - an algorithm nobody here knows, no nonce, a parameter given twice - is
passed over.

**More is taken than the grammar allows,** for a challenge refused is a request that fails: a value without the quotes
it needs (`realm=NETGEAR DG834G`), one that is not there (`opaque=`), a space where a comma was due, a character that
means nothing. What .NET's reader of these fields takes, this one takes, with the same schemes and the same texts. The
walk ends where nothing can be told any more: at a quoted string that never closes, at an octet no field may hold, at a
parameter without a scheme. What came before it stands.

## Basic

`httpasm_basic_write` writes `Basic ` and the Base64 of the user name, a colon and the password. A colon in the user name
is refused, for the server would take what follows it for a part of the password; so is a control character in either.

**Footgun:** Base64 hides nothing. Who sees the field has the password. Send it over TLS alone, never log it, and wipe
it after use.

`httpasm_basic_covers` says which later requests may carry the same credentials without being asked: those whose path
begins with the path of the request that was let in, up to its last `/` (RFC 7617 2.2).

## Digest

The client answers with a hash of the user name, the realm, the password, a nonce of the server's, a nonce of its own, a
count, the method and the target. Whoever listens sees no password, and can use the answer for no other request.

| | |
|---|---|
| Algorithms | SHA-256, SHA-512-256 and MD5, each also as `-sess`. MD5 is there because servers ask for it, and is used only where nothing stronger is offered |
| Quality of protection | `auth`; `auth-int`, which covers the content too; none, as RFC 2069 had it |
| User names | as they are in US-ASCII, as `username*` in UTF-8 otherwise, hashed where the server allows it (`userhash=true`) |

The target is the request's own, as its first line has it: a path, the whole URI through a proxy that reads the requests, and for a
tunnel (CONNECT) the origin's host and port, `www.example.org:443`. The caller names it, and a proxy that compares the two refuses
any other. (To a proxy that reads the requests HttpAsm's `HttpClient` handler names the path alone, as .NET's handler does. Squid
takes it.)

### A session

`httpasm_digest_init` makes an authentication session of a challenge, a user name and a password, in one block of the
caller's memory. Everything that stays the same from one request to the next is computed there once: the text of the
field but for three places, and the hash up to the first octet that changes. After that nobody needs the password, and
a request costs two short hashes (`httpasm_digest_write`).

**Any number of threads may write credentials in one session at once.** The requests that use one nonce are counted, and
each carries its number, by which the server tells a request from a copy of it. The count is one atomic addition, so no
number is ever given twice.

This is where HttpAsm goes further than .NET's handler, which uses each nonce for one request: there every request goes out
without credentials, is refused, and goes again. With a session the next request carries its credentials at once.
`httpasm_digest_covers` says which requests may: those under the paths that the challenge names (`domain`), or all of the
server's when it names none. RFC 7616 also lets a server name paths on other servers. HttpAsm takes no server's word for that.

### What the server says next

- **The nonce has grown old:** a new challenge with `stale=true` (`httpasm_digest_stale`). The same user and password do,
  with the new nonce. Without it the server refused them, and asking again would only be refused again.
- **Another nonce for later:** `nextnonce` in `Authentication-Info`. `httpasm_digest_next` makes the session after this one beside it,
  so requests that are being written in the old one lose nothing.
- **A proof of its own:** `rspauth` there shows that the server knows the password too. `httpasm_digest_verify` checks
  it, looking at every digit whether or not one before it was wrong. **Footgun:** a server need not send one, and whoever stands in between can take
  it out. That it is missing says nothing.

**Digest is no substitute for TLS.** It keeps the password from being read. It does not hide what is asked and answered,
and whoever can change the server's answer can ask for Basic instead.

## Negotiate and NTLM

Their challenges are read here, and their answers are not made: they are the operating system's to compute, in .NET
through `NegotiateAuthentication`. They authenticate a connection rather than a request, so they need more of the upstream client than a
header field: [a connection that the next message can name](../engine/upstream.md#a-connection-for-one-caller), and that nobody else
gets before the server has proved who it is, as a Kerberos server does with its last word.

**Over TLS a token can be bound to the connection,** so that nobody who lures a client to a server of his own can pass its token on. What it is bound to is a hash
of the server's certificate (`tls-server-end-point`, RFC 5929 4), by the hash of the certificate's own signature, or SHA-256 where that is MD5 or SHA-1.
`httpasm_tls_server_end_point` computes it. A signature whose algorithm names no hash, Ed25519's for one, has none by that RFC, and none is made up.

**HttpAsm's reverse proxy keeps them apart.** Whatever comes over a connection that a client authenticated is served as that
client's, so the proxy closes an upstream connection with the answer to such credentials and never gives it to anyone else. Negotiate
with Kerberos works through it, each request with credentials of its own. NTLM does not: its three messages need one connection.

## Secrets

- **No branch, no memory address and no system call depends** on a password, on the hash that Digest makes of it, or on a user
  name that goes out hashed or encoded. valgrind holds the code to that (see [Constant time](../../proof/constant-time.md)).
- **Nothing is left behind.** Before a function returns it clears the stack and the registers that the password, or anything
  made of it, passed through. A test runs each function twice, with two passwords of one length on the same painted stack:
  whatever differs afterwards, on the stack or in any register, was made of the password. Nothing does, but the
  answer itself, which goes over the network.
- **A session is as good as the password** to that server: with the hash it holds anybody can answer in the user's name.
  `httpasm_digest_wipe` ends it.
- **The field itself is the caller's to wipe,** and every copy the clients make of it theirs: see
  [What stays of a request's credentials](../engine/upstream.md#what-stays-of-a-requests-credentials).

## What it costs

Measured on 2026-12-24 beside the code that .NET 10's own handler runs for the same work, both called from C#, on one core of a
Xeon Platinum 8269CY; medians of 41 paired rounds:

| Work | HttpAsm | .NET |
|---|---:|---:|
| Basic's field from a user name and a password | 65 ns | 99 ns |
| One request's Digest credentials, MD5 | 0.39 µs | 5.2 µs |
| The same with SHA-256 | 1.32 µs | 6.0 µs |
| From a challenge to the first request's credentials, MD5 | 1.7 µs | 6.8 µs |
| The same with SHA-256 | 3.2 µs | 7.5 µs |
| The challenge to answer found among four in three fields | 0.59 µs | 1.4 µs |

.NET computes everything anew for each request. That CPU has no SHA extensions, with which SHA-256 takes a quarter of the time (see
[Cryptography](../../benchmarks/crypto.md)).

## Proven by

- **The documents' own examples:** RFC 1321's test suite for MD5, RFC 7617's texts, RFC 7616's three examples octet for
  octet - the one with SHA-512-256 as its [erratum 4897](https://www.rfc-editor.org/errata/eid4897) has it, for the RFC's was made with
  another hash.
- **Other implementations:** .NET's own readers on tens of thousands of damaged fields; .NET's handler and curl, given the same
  challenge, send the same response; Apache, lighttpd and nginx let its answers in, twenty under one nonce, and Apache's own proofs are
  taken; squid opens twenty tunnels under one nonce.
- **A model written from the RFC's formulas,** over thousands of random sessions, and two fuzzers that hold every function to a
  reference written a second time in C, at every CPU tier.
- **Deliberate mistakes:** almost three hundred, each made in the code on purpose to see a check fail (see
  [Mutation testing](../../proof/mutation.md)).
