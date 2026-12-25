# Redirects

A 3xx answer with a Location asks a client to go on somewhere else. Two functions decide what that means,
and neither sends anything: `httpasm_redirect_next` says whether to follow and what the next request is,
and `httpasm_redirect_keeps` which of the request's fields go along. Both work in the caller's memory and
allocate nothing, so any client can use them.

## Where it leads

`httpasm_uri_resolve` resolves a reference against its base by RFC 3986 5.2, dot segments, empty paths,
queries and fragments alone included. `httpasm_redirect_next` calls it, then adds what HTTP asks:

- **The fragment is inherited:** a Location without one takes the request's (RFC 9110 10.2.2).
- **The URI comes out in http's normal form** (RFC 9110 4.2.3): the host in lower case, no default port, "/"
  for an empty path.
- **Its parts are told:** what Host says, the host in it, the port, the request-target, each as an offset into
  the URI, so nothing has to be parsed again.

Servers send what no grammar allows, and refusing it would break sites. So a Location is read whatever its
octets are, but for its host's (see [below](#what-is-not-followed)):

| In a Location | Becomes | Why |
|---|---|---|
| A space, a control character, one of `<>\^{}` or a pipe, a backtick, a double quote, any octet past 0x7E | Percent-encoded, each octet by itself | No URI holds them, and .NET's `Uri` encodes them too. Browsers leave a few: a pipe in a path; `\^{}`, a pipe and a backtick in a query. A Latin-1 `é` becomes `%E9`, as in a browser: the octet that was sent |
| A `%` that starts no escape | `%25` | RFC 3986 2.4, and .NET's `Uri`. Browsers send it as it is, which no request-target may hold |
| `[`, `]`, a second `#` | Stays | They are reserved: encoding one would name another resource (RFC 3986 2.2) |
| `\` before the query, in an http or https URI | `/` | As browsers read it: `\\host\path` is an authority and a path |
| `http:path` on an http page | `path` | RFC 3986 5.2.2's lenient parser |
| `%2e` as a dot segment | `.` | An unreserved character is the same one, encoded or not |
| Whitespace round it | Nothing | No part of a URI |

## What the next request is

| Status | Method | Content |
|---|---|---|
| 307, 308 | The same (RFC 9110 15.4.8 forbids another) | Again |
| 303 | GET, unless it was GET or HEAD | None |
| 300, 301, 302 | GET instead of POST, else the same | Again when the method stayed |

Every client changes a POST to a GET after 301 and 302, and the RFC allows it; every other method stays, QUERY
included.

The fields the next request leaves behind:

- **Authorization and Proxy-Authorization, always.** They belong to the resource, or the proxy, that asked for
  them; whoever holds the credentials adds them again where they are due.
- **Host, Cookie, Referer and Origin, at another origin.** The cookies for the next one come from the
  [cookie store](cookies.md).
- **What describes content, when there is none any more:** `Content-*`, Digest, Repr-Digest, Last-Modified,
  Transfer-Encoding, Trailer, Expect.

**Footgun:** every other field goes along, to any origin. A program that keeps a secret in a field of its own
(an `X-Api-Key`) must hold it back itself when `HTTPASM_NEXT_CROSSES` is set.

## What is not followed

The answer is the caller's then, and the function says why:

| Answer | Reason |
|---|---|
| `HTTPASM_REDIRECT_DOWNGRADE` | From https to http |
| `HTTPASM_REDIRECT_SCHEME` | Neither http nor https |
| `HTTPASM_REDIRECT_USERINFO` | A user before the host, as in `https://bank.example@evil.example/`: RFC 9110 4.2.4 calls it an error in what a server sends |
| `HTTPASM_REDIRECT_MALFORMED` | No host, or one that no host can be; no such port; or a host that hides a delimiter, a space or a control character behind percent-encodings (`a.example%2F.b.example`), and so names another one to whoever decodes it |
| `HTTPASM_REDIRECT_SPENT` | The content would have to go again, and cannot: it came from a stream that is read |
| `HTTPASM_REDIRECT_LIMIT` | 50 were followed for this request already, or as many as the caller allows |

## Beside browsers

Browsers share their cases for reading URLs, the Web Platform Tests. 470 of them can be a Location on an
`http` page, and the tests ask each:

| Cases | What becomes of them |
|---:|---|
| 158 | They lead to the same URI, apart from a `%` as above, a `\` in a fragment and a `'` in a query, which browsers write otherwise |
| 158 | They lead nowhere, for browsers and here |
| 109 | They differ in how the host is written: a name outside ASCII, or an address in another form (`0x7f.1`), which a client settles when it looks the host up |
| 45 | Browsers follow them, and HttpAsm does not: a user before the host, slashes missing or too many (`http:/a`, `http:///a`), port 0 |

## Beside .NET's handler

The tests run .NET 10's own handler beside these functions, status by status and Location by Location. They
agree on the six statuses, the methods, the content, the credentials and the downgrade. They part where
HttpAsm is stricter:

- **Another scheme:** .NET's handler sends HTTP to the host and port of an `ftp:` or a `mailto:` Location, and
  throws for others.
- **Another origin:** it sends Host, Cookie, Referer and Origin along.
- **A user in the Location:** it follows, without the user.
- **Content that cannot go again:** it throws; here the 3xx is handed back, if the caller said so of the content. (HttpAsm's
  `HttpClient` handler learns it only when the content fails, and throws as well.)

The next URI is written otherwise in two places. .NET reads a Location as text, so a Latin-1 `é` becomes `%C3%A9`
there, where browsers and HttpAsm keep the octet that was sent. And it decodes an escape that need not be one
(`%41` is `A`), which HttpAsm sends back as the server wrote it.

## What it costs

An answer judged, its Location resolved, and the next request's host, port and target known, beside .NET's `Uri` as its
handler uses it, both called from C# (ns, medians, 2026-12-25, one core of a Xeon E5-2690 v2):

| Location | HttpAsm | .NET |
|---|---:|---:|
| A path: `/login?next=%2Fshop` | 203 | 641 |
| A relative one: `../4712/reviews` | 259 | 920 |
| Another origin's, of 68 octets | 254 | 703 |
| A sign-in's, of 765 octets | 469 | 7,285 |
| A path, and the request's URI has a fragment | 210 | 1,601 |

.NET's way leaves 312 to 1,704 octets on its heap, HttpAsm's none. Each text is gone over once to find its parts and
once to write them, sixteen octets at a time where a look shows that none of them has to be encoded (SSE2, which every
x86-64 CPU has).
