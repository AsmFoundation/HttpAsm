# .NET's own tests

A program that moves from .NET's `HttpClient` handler to HttpAsm's expects that nothing changes but the cost. What .NET's handler does,
down to which exception a cut connection throws, is written down in one place: its own tests. They name no handler, for .NET's team runs
the same sources against several of its own. So `tests/dotnet-suite` runs them against [`HttpAsmHandler`](../guide/httpclient.md) too, with
.NET's handler beside it as the control. A test that .NET's passes and HttpAsm's does not is a defect, or a difference that has its reason in
writing.

## The state of it

2026-12-26: the tests of .NET 10.0.16, on the runtime they belong to, over four ways through the handler.

| | One worker | Sixteen workers | One worker on io_uring | The blocking engine |
|---|---:|---:|---:|---:|
| .NET's own handler passes | 4,313 | 4,313 | 4,313 | 2,370 |
| `HttpAsmHandler` passes, of these | 3,606 | 3,605 | 3,607 | 1,906 |
| Not there yet | 362 | 362 | 362 | 92 |
| Different on purpose | 221 | 222 | 220 | 126 |
| What .NET's handler does inside, or its class of settings | 124 | 124 | 124 | 15 |
| What the blocking engine does not do | - | - | - | 231 |
| Without a reason | 0 | 0 | 0 | 0 |

- **Not there yet:** 148 of the 362 want the connection that a `101` (Switching Protocols) hands to the program, as WebSockets do. Most of the
  others set `MaxResponseHeadersLength`, `PlaintextStreamFilter` or `ConnectCallback`, choose a version of TLS, bring a client's certificate or
  judge a server's by a callback. The guide has [the whole list](../guide/httpclient-moving.md#what-is-not-there-yet).
- **Different on purpose** is strictness, for the most part. An answer with a blank before a field's colon, a line that ends in LF alone or a
  control character in a field is refused. So is a request that cannot be sent, before anything is dialled, where the test's server waits
  for a connection. The guide says [what a program notices of each](../guide/httpclient-moving.md#where-the-two-differ).
- **The blocking engine** speaks HTTP/1.1, goes through no proxy, and hands an answer over once it has all of it. The classes that ask for
  anything else are left out of its column.

A reason stands for a failure, not for a test: `tests/dotnet-suite/verdicts.tsv` has for each one the tests and the words that their failure must
have. A test that begins to fail in another way is without a reason again. Three cases or so change from one run to the next, since .NET's
tests draw some things by lot: a server of theirs answers in HTTP/1.0 one time in ten.

## What a test proves that passes

Many of these tests ask for no more than that a request fails, or ends when it is cancelled. A handler that fails it for another reason passes
them, and the program that moves catches something else. So each test writes down which exceptions it was given, over both handlers: the type,
the `HttpRequestError`, whether a cancellation names its token, and what lies inside.

Of the 3,606 tests that pass over one worker, 588 were given exceptions. With 555 of them a program catches the same as over .NET's handler. The
other 33:

| Tests | Over .NET's handler | Over HttpAsm's |
|---:|---|---|
| 10 | `HttpRequestError.Unknown` | says what was wrong: `InvalidResponse`, `ResponseEnded`, `HttpProtocolError` |
| 10 | a connect that took too long names a token of the handler's own | names none; the `TimeoutException` inside is the same |
| 3 | an `OperationCanceledException`, over HTTP/3 alone | a `TaskCanceledException`, which is one, as over the other versions |
| 8 | what the test's `ConnectCallback` threw | the failure of the proxy that stands for the callback here |
| 2 | - | one more: of the test before it, whose request ended after that test did |

## How it runs

`tests/dotnet-suite/run.sh` clones dotnet/runtime at the tag of the runtime, held to its commit, compiles the tests over both handlers and
compares what each test said. No file of .NET's is in HttpAsm's repository.

- **The tests stay as they are.** `Shims.cs` has a `SocketsHttpHandler` and an `HttpClientHandler` in the tests' own namespace, where C# finds
  them before .NET's. A setting that HttpAsm does not have is named by the first request that needs it, so such a test is told apart
  from a defect. A test's `ConnectCallback` is asked by a SOCKS proxy inside the test's process, so whatever lies above the connection
  is tested all the same.
- **Each class has a process of its own.** A test that says nothing for 75 seconds is ended and counted as hung, and the class goes on
  without it.
- **The tests' servers are changed in five places,** for both handlers, where they rely on what .NET's client happens to do and no RFC asks of
  one: a reserved HTTP/3 setting is ignored, the compression of fields is read whole over HTTP/2 and over HTTP/3, field names go out in small
  letters, as those versions have them, and credit that a client gives is no surprise. `servers.py` makes the changes, and stops where a newer
  .NET has moved the text.
- **Certificates are real.** HttpAsm has no way to accept any certificate, so the servers show certificates of a root that the handler is
  told to trust.
- **The server that .NET's tests ask on the Internet runs beside them.** It is .NET's own and part of the same sources. The tests that ask it, or
  wait for seconds, are .NET's "outer loop": 672 of the 4,313.

Not run: the tests of .NET's own telemetry, which `HttpAsmHandler` has none of yet, and the few that ask other people's sites.

## In CI

Every push runs three ways side by side: one worker, four workers on io_uring, and the blocking engine. What .NET's handler passes is a file
there, `control.tsv`, made anew when the tag moves. A test that fails without a reason is run again, up to ten times, over both handlers: when it
fails again and never does over .NET's, the run fails, and otherwise it is told as a warning, for some of these tests fail now and then by
themselves. Left out there are 48 tests that look at how .NET's handler reads its own connection, each of which waits a minute for nothing.

## What it found

The first run left some 400 tests without a reason. What a program would have met of that:

| What a program does | What `HttpAsmHandler` did | Now |
|---|---|---|
| Flushes its content before it wrote anything, and waits for the server to speak, as gRPC's calls do | Sent nothing, so both sides waited | The flush sends the request's head |
| Asks which error code a server gave with a reset or a `GOAWAY` | Said that the connection had ended | .NET's `HttpProtocolException` has the code; gRPC makes a call's status of it |
| Sends 201 requests at once to a server that takes a hundred on a connection | Opened two connections, and one request waited for good | Opens the third |
| Asks again six seconds later, of a server that says `Keep-Alive: timeout=5` | Met the server's close, and a POST failed | Opens a new connection |
| Disposes its client, and reads the answer after that | Broke the answer off after five seconds | The answer is read to its end |
| Waits by a read into an empty buffer, as YARP does | Was answered at once, though nothing had come | Is answered once there is something |
| Sets `TransferEncodingChunked` on a content that knows its length | Sent the length | Goes in chunks |
| Writes a method in small letters: `post` | Sent it so, and servers refuse it | Sends `POST` |
| Cancels a request whose content knows no token, over the blocking engine | Waited until the content was done | The content's next write ends it |
| Has a password for a server that offers `Basic` beside `Negotiate`, as IIS does | Opened a second connection for the answer, now and then | The answer goes over the connection of the refusal |

One more shows once in a hundred runs, so it was CI that found it: a handler that its program let go of without disposing it held what the program
had given it, a proxy say, until its engine had ended, which may take five seconds. It lets go of it at once now, and the test has passed 1,200
times in a row, on ten machines.

## Cases drawn by a number

Whoever writes a feature writes its tests, so nobody asks what happens where two of them meet: a redirect whose next place wants credentials, a cookie that comes with a challenge, a compressed answer behind both.
Two classes of HttpAsm's own tests make such cases from a number, and .NET's handler says what is right:

- **`HttpClientScenarioTests`:** the settings of a handler, the requests of a program, and a server that answers each by what it asks for and by how often that was asked, its answers cut into reads anywhere. .NET's handler runs it, and
  `HttpAsmHandler` over both of its engines; and both again through a proxy that reads the requests and through a SOCKS 5 one, over the engine that goes through proxies. What the server read and what the program got have to be the same.
- **`HttpClientStreamScenarioTests`:** the same for requests that share a connection, .NET's handler over HTTP/2 and `HttpAsmHandler` over HTTP/2 and HTTP/3, with contents both ways, resets and trailers.
  The server turns some of `HttpAsmHandler`'s requests away, or leaves with a GOAWAY, which must change nothing. .NET's handler, which does not always send such a request again, is spared both.

139 of the first 400 cases differed, after every feature's own tests had passed; each led to a mend, or to a difference on purpose that the generator keeps off. 240 cases of each class run with every change, and 180 more through proxies.
A control in each class gives the handler another setting and has to be found out.

**2026-12-26,** on GitHub's machines, some on epoll and some on io_uring: the numbers up to 85,000 of the first class, and none differed; and up to 145,000 of the second, where eleven did, none by a fault of `HttpAsmHandler`'s. Nine were cases that the generator should
not make - their answer hung on a moment, or both sides waited for each other -, and it makes them no more. In two it was .NET's handler that did not end every run alike.

## .NET's stress program

A test asks what somebody thought of. `HttpStress`, which .NET's team leaves running against its handler, asks by lot: fifteen kinds of request - contents that come an octet at a time, answers cut off, trailers, both sides talking at once -
to Kestrel in the same process, each answer looked at, and any request given up at any moment. `tests/dotnet-suite/stress.sh` runs it over both handlers.

2026-12-26, ten minutes for each, 32 requests at a time, one in ten given up at a moment of its own. Each ran on another of GitHub's machines, all with four processors, so the counts say how much was asked and not how fast a handler is:

| | HTTP/1.1 | HTTP/2 | HTTP/3 |
|---|---:|---:|---:|
| Requests over .NET's own handler | 147,661 | 258,417 | 69,887 |
| Requests over `HttpAsmHandler` | 478,350 | 1,600,864 | 802,669 |
| Failed, of either | 0 | 0 | 0 |

With four workers `HttpAsmHandler` sent 2,107,888 over HTTP/2, and none failed either.

It had found two faults before that:

- **An answer whose content was gone.** A cancel that came in the moment in which the answer's head was handed over had the content given up, and the program got the answer all the same: 52 of 195,992 requests, one in some 260 of those that were cancelled.
- **A content that waited for its handler.** Two of the kinds flush every octet that they write, and with every fifth flush the writer waited until the handler's worker had its turn on a processor. No answer was wrong, but a request in a hundred took
  more than four seconds. Now a flush leaves the last of an upload's four places alone, and whoever writes goes on. In the runs above the slowest request in a hundred took 0.16 s over HTTP/1.1, 0.03 s over HTTP/2 and 0.15 s over HTTP/3; 0.38, 1.1 and 4.3 s over .NET's
  handler, on other machines.

## gRPC's own tests

gRPC asks more of a handler than any other program does: a content that goes on beside its answer, an outcome that comes in a trailer, a cancel
or a deadline at any moment of a call. grpc-dotnet, .NET's gRPC, has a client that stands on an `HttpClient` handler, and functional tests that
start services on Kestrel and call them. `tests/grpc-suite/run.sh` compiles those (v2.85.0) over both handlers, out of a clone, as .NET's own.

2026-12-25, with HTTP/2 or HTTP/3 as what a test uses that names no version:

| | Over HTTP/2 | Over HTTP/3 |
|---|---:|---:|
| Tests | 449 | 449 |
| .NET's own handler passes | 449 | 444 |
| `HttpAsmHandler` passes | 441 | 441 |

The eight are the same over both, and `tests/grpc-suite/verdicts.tsv` has the reason of each:

- **Six want .NET's own class.** grpc-dotnet knows it by its type, balances between the addresses of a name over nothing else, and one test compares
  the words of its exception.
- **Two look for trace headers,** which `HttpAsmHandler` does not send yet.

A ninth fails now and then. It goes on as soon as its server has heard of a request's timeout, and asks the call at once what became of it. Over
.NET's handler the program had heard of it 0.1 to 1 ms before the server, in 16 of 18 cases; over HttpAsm's by less, and in 4 of 18 it was the later of the two.

These tests found what none of .NET's asks: a program that wrote a message just as its call ended got an `ObjectDisposedException`, once in a while.
grpc-dotnet makes its `RpcException` of a cancel's exception and of no other, and that is what such a write throws since. Over HTTP/3 .NET's own
handler lets the exceptions of its QUIC stream out there, which is one of the five tests that it fails.
