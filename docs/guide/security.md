# Security

What HttpAsm protects, how, and what it leaves to the program.

## Untrusted input

Everything that comes from the network is untrusted: every parser bounds what it reads by its input, refuses what
its document refuses, and is [fuzzed](../proof/fuzzing.md) at every CPU tier, with inputs that end at an inaccessible page so
a read past the input faults. HTTP's parsers are strict where leniency is what request smuggling feeds on: a bare LF,
two lengths that differ, a coding other than chunked last, and a request with both Transfer-Encoding and Content-Length are refused. HTTP/2's and HTTP/3's
request rules are one text, so the versions cannot read one request two ways. See [Proof](../proof/index.md).

## Resources a peer can spend

Every resource has a bound, with a protocol answer past it: heads, targets, fields, bodies, idle time, slow
transfers, output not read, HTTP/2's streams, resets and glitches, HPACK bombs, CONTINUATION floods, QUIC connections
per worker, handshakes before Retry, stateless replies. HTTP/2's published floods each cost at most 4 times a baseline's
CPU per octet. See [Limits, floods and timeouts](../architecture/http/limits.md). Idle time and slow transfers have
theirs over HTTP/1.1 and HTTP/2 alone: over HTTP/3 [no client is cut for being slow yet](http3.md#footguns).

## Secrets

- **Constant time:** every routine that handles a secret - keys, nonces, plaintext before authentication, padding -
  runs with no branch or address that depends on it, checked under valgrind with the secrets marked undefined.
- **Wiping:** secrets in the library's buffers are wiped when they are done, and connections' TLS and QUIC state
  before their memory is freed. Structures the program holds - a private key, an AES-GCM key - are the program's to
  wipe.
- **Passwords in the HttpClient handler:** what goes out is made of the password at each sending, in memory that the garbage
  collector does not move, and wiped once it is sent. A Digest session that `PreAuthenticate` keeps is as good as the password,
  and is wiped with the handler. The `NetworkCredential`, a string of .NET's, is the program's.
- **No unauthenticated plaintext:** a record or packet whose tag fails is zeroed, and QUIC's receive path checks the
  tag before it decrypts anything, with nothing timed by the packet number's length.
- **Packet numbers:** every QUIC packet the library sends carries its number in four octets, so its construction
  reveals neither the number nor how long it would be in the shortest encoding.
- **Randomness** comes from the kernel's generator, and a failure is an error: nothing weaker is substituted.

## The key log

The key log writes every TLS secret for diagnostic tools: **whoever reads it reads and can forge every logged
connection.** It is a callback the program sets, never on by default, and a NoKeyLog build cannot log a key at all.

## What the program decides

- **Whether to trust a peer:** without a trust store, a TLS handshake proves only that the peer holds its
  certificate's key. Give the configuration a store, or judge the chain.
- **0-RTT:** early data is replayable. Requests that came in it are marked; answer them 425 unless acting twice is
  harmless.
- **What a fetch may reach:** online verification fetches URIs that certificates - which anyone can write - name; the
  fetch options' address policy decides where it may connect (only globally reachable addresses by default).
- **Client bounds:** a client without `httpasm_client_limit` lets the server set the cost.
- **Which proxies to go through:** an HTTP proxy reads every `http` request and its answer, and can change both. Of an `https` one it
  is told the server's name and port and the `User-Agent`; the rest is a TLS connection that ends at the server, whose certificate is
  judged as without a proxy, and what the proxy says for itself never passes for the server's answer. A SOCKS proxy is told its
  password in the clear. `HttpAsmHandler` goes through the proxies that the machine's `http_proxy` and its like name, unless its `Proxy`
  is set ([Proxies](httpclient-proxies.md)).
- **Who is told a password:** a `NetworkCredential` given to `HttpAsmHandler` by itself is for every server that asks, and Basic
  tells it the password, over `http` too. A `CredentialCache` names the place and the scheme
  ([Credentials](httpclient-credentials.md)).
- **Where a redirect leads:** a server chooses it. The `HttpClient` handler goes from https to http for nobody, and to a Location with
  a user in it for nobody, but it does go to an address inside your network. A program that fetches addresses other people give it sets
  `MaxRedirects = 0` and judges each Location, and what its name resolves to, before it asks there
  ([Redirects](httpclient.md#redirects)).
- **Whose cookies are sent:** whoever has a cookie store has its sessions. One handler sends one store's, whoever asks: give each user one,
  or none ([Cookies](httpclient.md#cookies)). What came over http neither sets a Secure cookie there nor takes the place of one.
- **How much of a compressed answer to read:** a few octets can stand for gigabytes, and `HttpAsmHandler` decodes what it is
  asked to read. It decodes nothing ahead of its reader and holds 22 MiB at the most for each coding of a content, what br's largest
  window takes, and undoes four codings at the most; `HttpClient.MaxResponseContentBufferSize` bounds what HttpClient's own methods
  read. See [Content codings](httpclient.md#content-codings). Under the `Blocking` engine that bound comes too late: it reads every
  answer whole first, up to 2 GB ([the engines](httpclient.md#the-engines)).
- **What was tried on the handler:** the published faults of other clients, one after the other, and servers and proxies that lie
  ([Hostile servers and proxies](../proof/hostile.md)).

## Algorithms refused

SHA-1 signatures (RFC 9155), TLS 1.0 and 1.1 (RFC 8996), TLS 1.2's RSA and finite-field key exchanges and CBC suites
(RFC 10015, RFC 9325), renegotiation, MD2, MD5, DSA, PKCS #12's RC4.

## Reporting a vulnerability

See the repository's security policy on GitHub.
