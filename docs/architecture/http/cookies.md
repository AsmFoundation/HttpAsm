# Cookies

A server sets a cookie with a Set-Cookie field, and the client sends it back with every request it is for: to
its host or domain, below its path, until it expires. RFC 6265 says how a client reads, keeps and sends them,
and HttpAsm implements its algorithms as written, then adds what browsers have learned since.

## Two layers

- **The grammar** (`httpasm_cookie_read`, `httpasm_cookie_date` and three small matches) reads a Set-Cookie
  value into its parts. It allocates nothing and keeps nothing.
- **The store** (`httpasm_cookies_*`) keeps cookies for any number of threads: it takes each Set-Cookie value
  that comes (`_receive`), writes the Cookie value of a request into the caller's buffer (`_write`), and lets
  the program list, set, remove and clear.

The time is always the caller's, so a test owns the clock and a store never asks for one.

## Reading a value

Set-Cookie values come in every shape, so RFC 6265 reads them leniently (5.2), and so does HttpAsm: a cookie
is up to the first `;`, split at its first `=`; quotes are part of the value; unknown attributes are passed
over; of two attributes of one name the last counts; Max-Age weighs more than Expires. A date may have its
time, day, month and year in any order.

Two readings go beyond it:

- **A value with a control character is refused:** a cookie goes back out in a field, which may not hold one.
- **A value without `=` is ignored,** as RFC 6265 has it. The draft of its successor makes it a cookie without
  a name.

## Whose a cookie is

Without a Domain a cookie is its host's alone. With one it is also for every host below that domain, which
must cover the host it came from. Nothing is above an address, in whatever form (`127.0.0.1`, `0x7f.1`,
`[::1]`).

- **A Domain of one label is refused** (`com`), except by the host that is that label, which keeps the cookie
  to itself.
- **Other public suffixes are the caller's to name.** A site under `co.uk` must not set a cookie for all of
  `co.uk`. No list of such domains comes with the library, because one built in is old before the program is;
  a callback (`public_suffix`) asks the caller about every Domain of two labels or more. An absolute name's
  trailing dot is left out: a Domain of `co.uk.` from `a.co.uk.` is asked about as `co.uk`.

**Footgun:** without that callback, a server at `a.co.uk` can set a cookie that `b.co.uk` is sent.

Hosts are compared as they come: as A-labels, in any case. A name outside ASCII is the caller's to convert.

## What http may not do

Anyone on the way can write an answer that comes over http. So a Set-Cookie from http

- cannot set a Secure cookie;
- cannot stand in for one: a cookie that would be sent beside a Secure one of its name is refused;
- cannot push one out of a full store.

And a name that makes a promise is held to it, whatever its letters' case: `__Secure-` needs Secure, `__Host-`
also `Path=/` and no Domain.

SameSite is kept and told, never judged: whether a request is a site's own is known to who has a page open,
and a library has none.

## Limits

| Limit | Default | Past it |
|---|---|---|
| Cookies in all | 3,000 | The least recently used goes |
| Cookies of one domain | 180 | The least recently used of that domain |
| A name and its value together; a path | 4,096 octets each | The cookie is not kept |

RFC 6265 6.1 asks for 3,000, 50 and 4,096 at least. Expired cookies go before any other, the first time a call
names a time past their expiry.

**Footgun:** a domain and each name below it are counted apart. A server whose name has twenty labels may set 180 cookies for each
domain above it, and so push out what other servers set; .NET's `CookieContainer` has the same weakness. A program that keeps
sessions and asks strangers' servers too uses two stores.

**Footgun:** the second limit counts the cookies that name a domain. Browsers, whose number 180 is, count a whole
site's, by their list of public suffixes. So a server with many names under its own keeps 180 for each here, and
can push every other site's cookies out of a store. Give a server that you do not trust a store of its own.

## Readers take no lock

Every request asks for its cookies, from any thread, and they change rarely. So a reader waits for nobody:

- **An empty store** answers with one load, and `httpasm_cookies_count` tells a caller so before it even reads
  the clock.
- **Otherwise a reader looks at a version number, reads, and looks again.** A writer makes the number odd while
  it changes something, and even again after; a reader who saw it odd, or another number the second time,
  starts over. After 64 tries it waits for the writers' lock instead.
- **A stale pointer never faults.** What readers walk lies in blocks that stay the store's own until it is
  destroyed, and a cookie's block becomes only another cookie's block of the same size. (`tests/native/cookies` runs a
  reader and a writer in every order of their instructions: see [The native checks](../../proof/native.md).)
- **A cookie's last access is kept to the second,** so threads that send the same cookies do not write to them
  each time.

A domain's cookies are kept in the order they are sent in (longer paths first, then older ones), and domains
in a hash table keyed with random octets, because servers choose the names. A request merges the lists of its
host and of the domains above it, so it looks at nothing that is not for its host.

The alternatives were built and measured. The Cookie field of a request with 10 cookies takes a thread so many ns
(medians, 2026-12-25, a Xeon E5-2690 v2):

| Readers | Alone | One of four | One of three, while a fourth receives |
|---|---:|---:|---:|
| Version number (kept) | 182 | 191 | 430 |
| Under the writers' spinlock | 184 | 863 | 777 |
| Under a `pthread_rwlock_t` | 198 | 443 | 5,374 |
| .NET's `CookieContainer` | 2,141 | 4,612 | 4,578 |

A new value for a cookie that is there, which is what most Set-Cookie fields are, goes into the old one's block
when it fits, and no pointer changes.

## What it costs

Beside .NET's `CookieContainer`, both called from C# on the same machine, in ns for a thread:

| | HttpAsm, alone | .NET, alone | HttpAsm, one of four | .NET, one of four |
|---|---:|---:|---:|---:|
| A request, the store empty | 2.4 | 3.5 | 2.5 | 3.7 |
| A request, 100 cookies there and none for it | 74 | 239 | 77 | 1,198 |
| A request with 1 cookie | 90 | 588 | 94 | 2,281 |
| A request with 10 | 182 | 2,141 | 191 | 4,612 |
| A request with 100 | 1,140 | 12,815 | 1,188 | 26,435 |
| A host's first cookie, set and taken back | 590 | 3,138 | 2,586 | 4,919 |
| A new value for a host's only cookie | 317 | 1,320 | 1,289 | 2,571 |
| A new value for one of its 10 | 316 | 1,283 | 1,163 | 2,644 |
| A new value for one of its 100 | 328 | 1,366 | 1,255 | 2,784 |

The container leaves 384 to 21,872 octets on .NET's heap for a request with cookies, HttpAsm nothing.

## Beside CookieContainer

A program that changes from .NET's `CookieContainer` meets differences: of the 217 cases RFC 6265's author
wrote, the container answers 56 otherwise. The ones that matter:

| The container | RFC 6265, and HttpAsm |
|---|---|
| Keeps 20 cookies a domain and 300 in all | 50 and 3,000 at least |
| A comma ends a cookie: `a=1, b=2` is two | One cookie, `1, b=2` its value |
| A quoted value may hold a `;` | It ends the value |
| `Secure=x` is not Secure | It is |
| The first of two attributes counts | The last |
| The first of Expires and Max-Age counts | Max-Age |
| An Expires or Max-Age it cannot read refuses the cookie | It is ignored |
| `Version` and `Port` are RFC 2965's: they change what is sent back, and to which ports | Attributes like any that is unknown |
| Names are the same whatever their case | They differ |
| Cookies go out domain by domain | Longer paths first, then older ones, over all domains |
| Http sets, and replaces, Secure cookies | It does neither (beyond the RFC) |
| A control character stays in a value | The cookie is refused (beyond the RFC) |

The tests hold that number and every row of this table, and more, against the container that runs.
