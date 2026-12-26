# Hostile servers and proxies

A client's attackers are whoever answers it: a server that wants what the program tells others, a proxy that wants to pass
for the server behind it, somebody who listens where a server was. What they try is known, for it worked on other clients. So the
[`HttpClient` handler](../guide/httpclient.md) is asked in two ways: by a server that lies at random, and by the published faults of other
clients, one after the other.

What a hostile client tries on the server is on [Floods and smuggling](floods.md), and what single parsers make of any octets
on [Fuzzing](fuzzing.md).

## A server that lies

`Liar`, a class of the tests, makes an answer out of a number: statuses that nobody gives, lengths that are none, fields by the
dozen, contents in codings they are not in, frames where none belong. Most of what it says is nearly right, since what is
altogether wrong ends at a client's first look at it.

`HttpClientHostileTests` asks it 200 numbers in each of eight ways: as a server over HTTP/1.1, by both engines of the handler, over
HTTP/2 and over HTTP/3, and as a proxy that speaks HTTP, HTTP over TLS, SOCKS5 or SOCKS4a. A program that blocks its thread asks the
server 50 more in each of the first four. Two things have to hold for each number:

- **The request ends as a program expects:** with an answer, or with one of the exceptions that it catches of any request.
- **The next request gets its own answer.** It is an honest one, and goes through the same handler, which may have one connection. So a
  connection that was lost is missed, and so is an octet of the lie that was taken for the honest answer's.

Cookies, codings and credentials are on, and 25 numbers go through one handler, so each meets what the ones before it left behind.
`HTTPASM_LIES=FROM:COUNT` asks other numbers, some thousands after a change.

## What happened to other clients

194 published faults of curl, .NET's own handler, Go's net/http, Python's requests, urllib3, aiohttp and httplib2, Node's undici, axios, got,
node-fetch and follow-redirects, hyper, Guzzle, AsyncHttpClient and Apache's client were asked of this handler. The tables
name them by their CVE numbers. A test without a class is one of `HttpClientHostileTests`.

### What is another's

| The fault | Whose | What the handler does | Held by |
|---|---|---|---|
| A request's own fields at another origin, and back again | curl 2018-1000007, 2022-27774, 2022-27776; .NET 2018-8292, 2026-66822; Go 2023-45289, 2024-45336, 2025-4673; requests 2014-1829, 2014-1830, 2018-18074; urllib3 2018-20060, 2018-25091, 2023-43804, 2024-37891, 2026-44431; undici 2022-31151, 2023-45143, 2024-24758, 2024-30260; node-fetch 2022-0235; follow-redirects 2024-28849, 2026-111756; aiohttp 2026-34518 | `Authorization`, `Proxy-Authorization`, `Cookie`, `Referer`, `Origin` and `Host` stay behind, and do not come back where the next server leads home again | `TellsNobodyWhatIsAnothers`; `HttpClientRedirectTests.LeavesAnOriginsFieldsBehindAtAnother` |
| A field that only the program knows to be a secret | follow-redirects 2026-40895, 2026-111755 | It goes along, as with .NET's handler: nothing in it says what it is | `HttpClientRedirectTests.LeavesAnOriginsFieldsBehindAtAnother` |
| The handler's credentials at a redirect's target | curl 2024-11053, 2025-0167, 2026-11856, 2026-86413, 2026-94265; aiohttp 2026-54276; AsyncHttpClient 2026-85717 | Only credentials that name that place answer there | `HttpClientRedirectTests.GivesNoPasswordToAPlaceItIsNotFor`, `HttpClientRedirectTests.WithholdsCredentialsThatNameNoPlace` |
| Another scheme, a user in the address | curl 2009-0037, 2020-8169, 2026-94266; got 2022-33987 | The redirect is handed back for the program to judge; no failure's words hold a password | `HttpClientRedirectTests.DepartsWhereItIsSafer`, `HttpClientRedirectTests.KeepsWhatOnlyTheProgramKnows`; `TellsNoPasswordInAFailure` |
| Which host an address names | curl 2016-8624, 2022-27780; Guzzle 2026-48998; undici 2022-35949 | It is read as a browser reads it, and a host without a name is no place to go to | `TellsNobodyWhatIsAnothers`; `HttpClientRedirectTests.HandsBackAHostThatHasNoName` |
| `Referer` | curl 2021-22876, 2026-9546; Guzzle 2026-67354 | The handler makes none, and a program's own stays at its origin | `HttpClientRedirectTests.LeavesAnOriginsFieldsBehindAtAnother` |
| A cookie for another's host | curl 2013-1944, 2014-3613, 2014-3620, 2022-27779, 2023-46218, 2026-8924; Guzzle 2022-29248, 2026-55767, 2026-59883, 2026-69245; AsyncHttpClient 2026-55688 | It is not kept, whatever it calls that host | `SetsNoCookieForAnothersHost` |
| A host's own cookie, and public suffixes | Guzzle 2026-67355; aiohttp 2026-54279, 2026-111749; curl 2026-82209; AsyncHttpClient 2026-107280 | It goes to no other host. The program's list says which names are suffixes | `TellsNobodyWhatIsAnothers`; `CookieStoreTests.AsksTheCallerAboutSuffixes` |
| Secure cookies and http | curl 2025-9086, 2026-80255; AsyncHttpClient 2026-107226; aiohttp 2026-111063 | http sets none, replaces none, and pushes none out | `KnowsASecureCookieByAnyBlank`; `HttpClientCookieTests.SecureCookiesStayOnHttps`; `CookieStoreTests.LetsNothingFromHttpShadowASecureCookie`, `CookieStoreTests.LetsNothingFromHttpPushASecureCookieOut` |
| A redirect's cookies at the next host, and cookies by the `Host` field | requests 2015-2296; AsyncHttpClient 2024-53990, 2026-107228; curl 2026-6276 | The store decides at each hop anew, by the URI; what the program wrote itself is joined, not lost | `HttpClientCookieTests.AnotherOriginGetsItsOwnCookies`, `HttpClientCookieTests.JoinsTheProgramsOwnCookies`, `HttpClientCookieTests.GoesByTheUriNotByTheHostField` |
| A store that many requests share, cookies in files, `SameSite` | curl 2016-8615, 2016-8623, 2026-86412, 2026-92386; undici 2026-11525 | Each request has whole cookies. The handler reads no files; it tells what `SameSite` said, and does not judge by it | `HttpClientCookieTests.ManyRequestsShareAStoreAtOnce` |
| A connection that knows its user | curl 2014-0015, 2015-3143, 2015-3148, 2016-0755, 2026-1965, 2026-5545, 2026-8458, 2026-19931, 2026-87861; AsyncHttpClient 2026-107230 | An NTLM or Negotiate conversation has its connection to itself. Afterwards that one is the handler's: [one handler, one user](../guide/httpclient-credentials.md) | `HttpClientNegotiateTests.KeepsConversationsApart` |
| Digest talked down or guessed, a server's wrong proof, a token passed on | AsyncHttpClient 2026-85716, 2026-107231, 2026-107283; .NET 2026-133301; curl 2011-2192 | The strongest hash is taken, and the client's own nonce is the kernel's random octets. Nothing is learnt from an answer with a wrong proof, but the program has it. Tokens are bound to the certificate of the connection they go over, and nothing is delegated | `HttpClientAuthenticationTests.PrefersTheStrongerDigest`, `HttpClientAuthenticationTests.LearnsNothingFromAWrongProof`; `HttpClientNegotiateTests.BindsItsMessagesToTheTlsConnection`; `HttpClientProxyAuthenticationTests.BindsItsMessagesToTheProxysCertificate` |
| Early data | curl 2026-9545 | Nobody reads it but the server that gave the ticket | `TellsAnImpostorNothingInEarlyData` |

### Proxies

| The fault | Whose | What the handler does | Held by |
|---|---|---|---|
| A proxy's credentials at the origin | curl 2003-1605, 2026-125701; requests 2023-32681; axios 2026-44486, 2026-44487; Guzzle 2026-67339; AsyncHttpClient 2026-107285 | None goes there. (A `Proxy-Authorization` that the program writes itself does, as with .NET's handler) | `HttpClientProxyAuthenticationTests.TellsNoServerBehindARedirect`, `HttpClientProxyAuthenticationTests.TellsNobodyElse` |
| One proxy's credentials at another | curl 2026-3784, 2026-6253, 2026-7168, 2026-8927, 2026-9079 | Each proxy is told its own | `TellsAProxyNothingThatIsForAnother` |
| A proxy's word for the server's | curl 2015-3153, 2026-86414; AsyncHttpClient 2026-85720 | Nothing of its answer to a CONNECT passes for the server's: no cookie, no redirect, no challenge, no content | `TakesNoWordOfAProxysForTheServers`; `HttpClientProxyTests.TellsAServersChallengeFromAProxys` |
| SOCKS | curl 2023-38545; undici 2026-6734, 2026-9697 | What cannot be said to the proxy is not begun. Each way and each user has connections of its own | `HttpClientSocksTests.FailsWhereNoTunnelOpens`, `HttpClientSocksTests.KeepsUsersApart`; `HttpClientProxyTests.KeepsTheWaysApart` |
| https proxies | urllib3 2021-28363, 2026-97687; undici 2022-32210; Guzzle 2026-55568; Go 2026-97053; curl 2021-22890 | The proxy proves itself as any server does, and so does the server behind it | `HttpClientProxyTests.TrustsAnHttpsProxyAsAnyServer`, `HttpClientProxyTests.JudgesTheServerInsideTheTunnel`; `TunnelLifeTests.JudgesTheProxysTlsAndTheOriginsApart` |
| A refused CONNECT, and octets before TLS | Go 2026-56866; curl 2021-22947, 2022-42915, 2022-43552 | The way is given up, with the proxy's status in the exception | `HttpClientProxyTests.FailsARequestWhoseTunnelIsRefused`, `HttpClientProxyTests.HoldsOutAgainstAHostileProxy` |
| Lists of hosts without a proxy, `HTTP_PROXY` from outside | axios 2025-62718, 2026-42038, 2026-42043, 2026-44492, 2026-67315, 2026-101899; Guzzle 2016-5385; Go 2016-5386 | .NET's own `WebProxy` and `HttpClient.DefaultProxy` read them | `HttpClientProxyTests.FindsTheSystemsProxyInTheEnvironment` |

### Another request's answer

| The fault | Whose | What the handler does | Held by |
|---|---|---|---|
| Octets behind an answer | undici 2026-6733 | They are nobody's: the connection goes, at once or when they come later | `GivesNobodyWhatNobodyAskedFor` |
| Control octets, and fields that speak of the connection | aiohttp 2026-34520; Go 2026-78660 | An answer with a control octet in a value, a name that is none, or a second length is refused over every version, and over HTTP/2 and HTTP/3 one that says `Connection` or `Transfer-Encoding` | `RefusesAHeadThatOthersReadOtherwise` |
| Lengths | undici 2026-1525; hyper 2020-35863, 2021-32715; Go 2015-5739 | One that is no number, or two, or past 63 bits is refused, and one that the content does not come to fails. Beside chunks a length says nothing, and the connection closes behind them | `TakesNoLengthForAnother`, `GivesNobodyTheRestOfAnAnswerFramedTwice` |
| Splitting a request | urllib3 2019-11236, 2020-26137; undici 2022-31150, 2022-35948, 2023-23936; Go 2023-29406; aiohttp 2023-49082; Guzzle 2026-49214; curl 2014-8150 | A line's end, a NUL or a DEL in a path, a field, a cookie or a user's name is refused, and nothing is sent | `LetsNobodySplitARequest` |
| The content that a 303 took away | urllib3 2023-45803; curl 2022-32221, 2023-28322 | The GET says nothing of it | `HttpClientRedirectTests.AGetSaysNothingOfTheContentItLost` |
| A redirect's content | urllib3 2026-21441; curl 2026-111954 | Nobody decodes it | `HttpClientRedirectTests.DecodesNoRedirectsContent` |
| A refusal in the place of a 100 | Go 2024-24791 | The content is never sent, and never even written | `HttpClientExpectTests.NeverSendsOrSerializesARefusedBody` |
| A decoder that costs a connection, or the process | Apache's client 2026-64607; undici 2026-87029 | It costs neither | `EndsAsAProgramExpectsWhateverAServerAnswers`; `HttpClientDecompressionTests.FailsWhatCannotBeDecoded` |
| Fields behind an answer | curl 2018-1000005, 2026-92390 | Those that speak of the connection break an answer over HTTP/2 and HTTP/3, and the rest is for the program | `HttpClientTrailerTests.BreakAnAnswerWhereTheySpeakOfTheConnection` |

### The client's memory and time

| The fault | Whose | What the handler does | Held by |
|---|---|---|---|
| Heads, lines and trailers without an end | curl 2023-38039; Go 2022-41723, 2023-24534, 2023-45288; aiohttp 2026-22815; urllib3 2026-97689; .NET 2026-50651 | They are given up at 64 KiB, as sent and as they would lie in memory | `GivesUpWhatHasNoEnd`, `GivesUpAFieldSectionThatGrows`; `HttpClientErrorTests.GivesUpOnAServerThatNeverComesToItsAnswer` |
| Names and addresses without an end | Go 2026-97044; urllib3 2021-33503 | 60,000 octets of any one thing are read in no more time than their number takes, in every field that the handler reads | `ReadsALongFieldInNoTime` |
| Codings by the dozen | curl 2022-32206, 2023-23916; urllib3 2025-66418; undici 2026-22036, 2026-109869 | Four are undone, and the field names the rest | `HttpClientDecompressionTests.UndoesAListOfCodings` |
| Bombs | urllib3 2025-66471, 2026-44432; undici 2026-84890; httplib2 2026-59939 | Nothing is decoded before it is read. A limit, a token, a timeout and a disposal are heard in between, though the content puts nothing out | `HttpClientDecompressionTests.ABombStopsWhereItIsTold`; `HearsItsCallerWhereNothingComesOut` |
| Many streams in one content, and octets behind it | aiohttp 2026-128131; urllib3 2026-97688 | gzip's members and zstd's frames are one content, however many of them hold nothing, and the rest is dropped | `HttpClientDecompressionTests.ReadsWhatStandsBehindTheFirstStream`, `ContentCodingTests.TakesEmptyStreamsInItsStride` |
| A decoder's own faults | .NET 2020-8927; Brotli 2026-111497; curl 2010-0734, 2025-0725; undici 2024-38372 | See below | `EndsABrStreamThatHasNoEnd`; `HttpClientDecompressionTests.FailsWhatCannotBeDecoded` |
| Cookies by the thousand | curl 2022-32205; Guzzle 2026-67353; aiohttp 2026-128125; Go 2025-58186 | The store keeps 180 of a domain and 3,000 in all, each of 4,096 octets | `CookieStoreTests.KeepsAsManyAsTheRfcAsksFor`, `CookieStoreTests.RefusesWhatIsTooLong` |
| What a cookie is made of | curl 2022-35252; undici 2026-9679 | The server gets back what it wrote, or nothing of it, and no later request is harmed | `TakesNoHarmFromACookieOfAnyOctets`; `HttpClientCookieTests.GivesAServerItsOctetsBack` |
| NTLM's messages | curl 2005-0490, 2018-16890, 2019-3822 | .NET's own `NegotiateAuthentication` reads them. One that is broken ends the conversation, and so does a server that would go on for ever | `HttpClientNegotiateTests.GivesUpOnABrokenChallenge`; `GivesUpAConversationWithoutAnEnd` |
| HTTP/2's settings and pushes | Go 2026-33814; curl 2024-2398, 2026-18924 | A frame size out of its range and a push that nobody allowed end the connection | `UpstreamH2Tests.EndsTheConnectionOnItsErrors` |
| Floods | curl 2026-11352; Go 2026-32283, 2026-56862; and those of 2019 against servers, 2019-9512, 2019-9515, 2019-9518 | A server that never pauses has a turn of its worker at a time: other servers' answers are read in between, and whoever gives the request up is heard. A connection that waits for its next request is closed where its server talks on, however slowly | `KeepsNoWorkerForItself`, `TakesNoTicketsWithoutAnEnd`, `ClosesAWaitingConnectionWhoseServerTalksOn`; the blocking client: `HttpsClientTests.TakesAServerThatTalksOnForGone` |

Two kinds stand outside the tables:

- A line of a chunk's extensions (Go 2023-39326) ends at 64 KiB. A server that sends one octet behind each such line is heard until the
  program's timeout, as with .NET's handler.
- A connection in the clear for an https request (curl 2026-4873, 2026-111950): an origin's key holds its scheme.

## What it found here

- **A server that kept a worker for itself.** Frames without content came faster than they were read, and the worker went on until its
  socket was empty. Every other request of that worker waited, and their timeouts with them. A turn has an end now, over TLS too.
- **A br stream without an end.** 2,298 octets of br in br made the decoder count for two minutes, and then read a code that nobody had
  written. RFC 7932 bounds the count, and so does the decoder now.
- **An answer held whole without a bound.** The blocking engine read whatever came. It refuses what no array takes, as soon as the
  answer says so.
- **A host that no name can be made of** ended a redirect with an exception that no program expects.
- **Acknowledgments without an end.** A server that sent PINGs and read nothing had the client hold an answer to each, 1.5 GB after 88 million of them. Now
  the connection ends behind a thousand that could not leave.

## What is left to the program

- **How long a request's `Cookie` field gets.** A server may set 180 cookies of 4,096 octets for the domain it shares with others, and each
  of them hears all of these with every later request. A handler whose `HttpAsmClientOptions.Cookies` is null keeps none, and a store can be
  emptied.
- **How long it waits** for a content that comes for as long as its server likes: a token, or `HttpClient.Timeout` where `HttpClient` reads it.
- **Who shares a handler.** Connections that NTLM or Negotiate opened, and tunnels through a proxy that asked who is there, serve every
  request of the handler.
