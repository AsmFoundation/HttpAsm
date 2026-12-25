# Credentials

How `HttpAsmHandler` answers a server that asks who is there (401). A proxy that asks (407) has
[credentials of its own](httpclient-proxies.md#a-proxy-that-asks).

A server is answered once the handler has `Credentials`; without any, the 401 is the response. A `CredentialCache` says what is
for which server, and by which scheme:

```csharp
var options = new HttpAsmClientOptions
{
    Credentials = new CredentialCache
    {
        { new Uri("https://reports.example.com/"), "Digest", new NetworkCredential("ada", password) },
        { new Uri("https://intranet.example.com/"), "Negotiate", CredentialCache.DefaultNetworkCredentials },
    },
    PreAuthenticate = true,
};
using var client = new HttpClient(new HttpAsmHandler(options));
```

An API that takes a token needs none of this: set the `Authorization` field, and it goes with every request as it is.

## What a server is told

Of the schemes that a server offers, the strongest that you have something for is answered, in .NET's order:

| Scheme | What the server is told | What it is good for |
|---|---|---|
| `Negotiate` | a Kerberos ticket, or NTLM's messages | the requests over one connection, HTTP/1.1 alone |
| `NTLM` | that you know the password, in three messages | the same |
| `Digest` | a hash of the password, the request and a number that the server chose: MD5, SHA-256 or SHA-512/256 | one request |
| `Basic` | the name and the password, readable for whoever sees the request | one request |

- **A 401 that comes again after the answer is the response:** the server does not want these. An `ICredentials` of your own is
  asked for one scheme after the other, the strongest first, until it has something.
- **Your request stays yours.** `response.RequestMessage` shows the fields that you wrote, never the credentials that the handler
  sent. An `Authorization` field of your own goes as it is; after a 401 the handler's goes in its place.
- **After a redirect** only a `CredentialCache` is asked. A `NetworkCredential` by itself names no place, and is not sent to wherever
  a server points.

## Fewer refusals

With Basic and Digest each request is refused once and sent again, unless `PreAuthenticate` lets the handler send what a place took
before:

- **Basic's** then go with every request in and below the folder of the path that took them,
- **Digest's** with every request to the space that the server named, or to its whole origin where it named none.

Where a folder inside another has users of its own, each request carries what is for the inner one.

## NTLM and Negotiate

They prove who is at the other end of a connection. The handler keeps one for the messages, and over TLS binds them to the server's
certificate; from then on that connection is the user's, and the requests over it need no word about credentials. The messages are
.NET's (`NegotiateAuthentication`):

- **Kerberos** takes the machine's GSS-API library, and a password or the ticket that `kinit` left
  (`CredentialCache.DefaultNetworkCredentials`).
- **NTLM** takes the package `gss-ntlmssp`, or .NET's own, which the switch `System.Net.Security.UseManagedNtlm` turns on.

**Over HTTP/2 and HTTP/3** a connection carries many requests at once, and the two do not exist. A server that offers Digest or Basic
beside them is answered with that. One that offers nothing else is asked again over HTTP/1.1, if the request may go that low: under
`RequestVersionOrLower`, or with version 1.1.

## A request with content

The content goes again with each repeat, whole. One that can be read only once - a `StreamContent` over a network stream - fails there
with an `HttpRequestException`. Two things help:

- `PreAuthenticate`, once a request without content was let in;
- with Basic and Digest over the `Workers` engine, `request.Headers.ExpectContinue`: the server then refuses the head alone, and the
  content goes once.

## Footguns

- **A `NetworkCredential` given to `Credentials` by itself is for every server that asks,** and a server that asks for Basic is told
  the password. A `CredentialCache` names the place and the scheme.
- **Basic over `http` is a password in the clear,** and the handler sends it there as over `https`, as .NET's does.
- **Digest does not tell you who the server is.** It may show that it knows the password too (`rspauth` in `Authentication-Info`),
  and most show nothing. Where a session is kept, a wrong proof ends the session, and the answer reaches you all the same. `https`
  says who answers.
- **One handler, one user.** A connection that NTLM or Negotiate opened speaks for its user, and any later request of the handler's
  may go over it. In an application that asks in the name of many users, give each a handler.

Where this differs from .NET's handler: [Coming from SocketsHttpHandler](httpclient-moving.md#credentials). How the schemes work:
[Authentication](../architecture/http/authentication.md).
