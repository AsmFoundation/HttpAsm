using System.Globalization;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) The trailer fields behind a streamed body, which on_body's call with status 1 may ask for (httpasm_upstream_trailers): gRPC's grpc-status is one. Every case runs over HTTP/1.1, HTTP/2 and HTTP/3, for each
/// keeps them in a place of its own - the connection's input, or a block of the stream's - and for as long as their reader takes to come. That they are told nowhere else, no test here asks: every
/// <see cref="StreamCall"/> of every test does (<see cref="StreamCall.Trailers"/>).
/// </summary>
public sealed unsafe class UpstreamTrailerTests
{
    /// <summary>HTTPASM_ERROR_RULE: a broken rule's number is told behind it.</summary>
    private const int Rule = 0x3000;

    /// <summary>-ECANCELED.</summary>
    private const int Ecanceled = -125;

    /// <summary>
    /// An answer's trailers in one go with its body's last octets: none, one, several of a name in their order with an empty value among them, and - which over HTTP/2 and HTTP/3 is another thing than none - a section
    /// with nothing in it. The connection is as good as ever then: the four answers come over one.
    /// </summary>
    /// <param name="version">The answer's version: 11, 20 or 30.</param>
    /// <param name="pull">The body pulled, or pushed.</param>
    [Theory]
    [InlineData(11, false)]
    [InlineData(11, true)]
    [InlineData(20, false)]
    [InlineData(20, true)]
    [InlineData(30, false)]
    [InlineData(30, true)]
    public void TellsThemWithTheBodysEnd(int version, bool pull)
    {
        var asked = new Gate();
        int connections = TrailerWire.Over(version, wire =>
        {
            wire.Send(wire.Head());
            asked.Pass();                                                   // (or HTTP/1.1's answer would come whole with its head)
            wire.End(wire.Content("body"u8), wire.Target switch
            {
                "/one" => [("grpc-status", "0")],
                "/several" => [("x-a", "1"), ("x-empty", ""), ("x-a", "2, 3"), ("x-b", "caf\u00e9")],
                _ => [],
            }, emptySection: wire.Target == "/nothing-in-it");
        }, (streams, upstream) =>
        {
            foreach ((string target, string[] trailers) in new (string, string[])[]
            {
                ("/none", []), ("/one", ["grpc-status: 0"]), ("/several", ["x-a: 1", "x-empty: ", "x-a: 2, 3", "x-b: caf\u00e9"]), ("/nothing-in-it", []),
            })
            {
                StreamCall call = streams.Post(upstream, target, pull);
                call.WaitHead();
                Assert.NotEqual(0, call.Stream);
                Assert.Null(call.Trailers);
                asked.Open();
                Assert.Equal(1, pull ? call.ReadToEnd(100) : call.WaitEnd());
                Assert.Equal("body", Encoding.ASCII.GetString(call.Body));
                Assert.Equal(trailers, call.Trailers);
            }
        });
        Assert.Equal(1, connections);
    }

    /// <summary>
    /// A reader that comes when everything is long there, and takes three octets at a time: the trailers wait with what it did not take, and come with its last octet, not before. (Over HTTP/1.1 its first read
    /// brings the whole rest into the connection's input; over the other two the stream's end came, and the stream left its connection with what it held.)
    /// </summary>
    /// <param name="version">The answer's version.</param>
    [Theory]
    [InlineData(11)]
    [InlineData(20)]
    [InlineData(30)]
    public void WaitWithTheBodyForALateReader(int version)
    {
        var asked = new Gate();
        var sent = new ManualResetEventSlim();
        TrailerWire.Over(version, wire =>
        {
            wire.Send(wire.Head());
            asked.Pass();
            wire.End(wire.Content("0123456789"u8), [("grpc-status", "7"), ("grpc-message", "no")]);
            sent.Set();
        }, (streams, upstream) =>
        {
            StreamCall call = streams.Post(upstream, "/", pull: true);
            call.WaitHead();
            asked.Open();
            Assert.True(sent.Wait(10_000, TestContext.Current.CancellationToken), "the origin never sent the rest");
            Pause.AtLeast(200);
            foreach ((int length, int status) in new[] { (3, 0), (3, 0), (3, 0), (1, 1) })
            {
                Assert.Null(call.Trailers);
                Assert.Equal((length, status), call.Read(3));
            }

            Assert.Equal(1, call.WaitEnd());
            Assert.Equal("0123456789", Encoding.ASCII.GetString(call.Body));
            Assert.Equal(["grpc-status: 7", "grpc-message: no"], call.Trailers!);
        });
    }

    /// <summary>Trailers that come alone, when the body's octets were all taken and a reader waits for more: it is answered with no octets, status 1, and them.</summary>
    /// <param name="version">The answer's version.</param>
    /// <param name="pull">The body pulled, or pushed.</param>
    [Theory]
    [InlineData(11, false)]
    [InlineData(11, true)]
    [InlineData(20, false)]
    [InlineData(20, true)]
    [InlineData(30, false)]
    [InlineData(30, true)]
    public void AnswerAReaderThatWaitsForThem(int version, bool pull)
    {
        Gate asked = new(), taken = new();
        TrailerWire.Over(version, wire =>
        {
            wire.Send(wire.Head());
            asked.Pass();
            wire.Send(wire.Content("body"u8));
            taken.Pass();
            wire.End([], [("grpc-status", "0")]);
        }, (streams, upstream) =>
        {
            StreamCall call = streams.Post(upstream, "/", pull);
            call.WaitHead();
            asked.Open();
            if (pull)
            {
                Assert.Equal((4, 0), call.Read(100));
                Assert.Equal(0, call.StartRead(100));
            }
            else
            {
                call.WaitCalls(1);
            }

            Pause.AtLeast(300);
            Assert.Null(call.Trailers);
            taken.Open();
            Assert.Equal(1, call.WaitEnd());
            Assert.Equal([(4, 0), (0, 1)], call.Calls.Select(c => (c.Length, c.Status)));
            Assert.Equal(["grpc-status: 0"], call.Trailers!);
        });
    }

    /// <summary>
    /// As many as the limits let in: over HTTP/1.1 the records that the head's fields left of an answer's 256, over the other two 256 of a section's own; and one more, which is refused as the body's failure
    /// (TOO_MANY_FIELDS), what came before it taken.
    /// </summary>
    /// <param name="version">The answer's version.</param>
    [Theory]
    [InlineData(11)]
    [InlineData(20)]
    [InlineData(30)]
    public void AreAsManyAsTheLimitsAllow(int version)
    {
        int most = version == 11 ? 255 : 256;                               // (the head has one field: Transfer-Encoding)
        (string, string)[] fields = [.. Enumerable.Range(0, most + 1).Select(i => ($"x-{i}", $"{i}"))];
        var asked = new Gate();
        TrailerWire.Over(version, wire =>
        {
            wire.Send(wire.Head());
            asked.Pass();
            wire.End(wire.Content("body"u8), wire.Target == "/most" ? fields[..most] : fields);
        }, (streams, upstream) =>
        {
            StreamCall call = streams.Post(upstream, "/most", pull: true);
            call.WaitHead();
            asked.Open();
            Assert.Equal(1, call.ReadToEnd(100));
            Assert.Equal(1, call.WaitEnd());
            Assert.Equal(fields[..most].Select(f => $"{f.Item1}: {f.Item2}"), call.Trailers);

            StreamCall more = streams.Post(upstream, "/more", pull: true);
            more.WaitHead();
            asked.Open();
            Assert.Equal(-(Rule + (int)ParseError.TooManyFields), more.ReadToEnd(100));
            more.WaitEnd();
            Assert.Null(more.Trailers);
        });
    }

    /// <summary>One long field: 60,000 octets of a value, which over HTTP/2 come in CONTINUATION frames and over HTTP/3 in many datagrams; whole at the end like any other.</summary>
    /// <param name="version">The answer's version.</param>
    [Theory]
    [InlineData(11)]
    [InlineData(20)]
    [InlineData(30)]
    public void MayBeLong(int version)
    {
        string value = string.Concat(Enumerable.Range(0, 60_000).Select(i => (char)('a' + (i % 26))));
        var asked = new Gate();
        TrailerWire.Over(version, wire =>
        {
            wire.Send(wire.Head());
            asked.Pass();
            wire.End(wire.Content("body"u8), [("x-long", value)]);
        }, (streams, upstream) =>
        {
            StreamCall call = streams.Post(upstream, "/", pull: true);
            call.WaitHead();
            asked.Open();
            Assert.Equal(1, call.ReadToEnd(100));
            Assert.Equal(1, call.WaitEnd());
            Assert.Equal([$"x-long: {value}"], call.Trailers!);
        });
    }

    /// <summary>
    /// A section that breaks a rule of its version fails the body, whose octets came first, and tells no field, the sound ones before it neither. Over HTTP/2 and HTTP/3 the answer alone is lost: the next comes over the
    /// same connection.
    /// </summary>
    /// <param name="version">The answer's version.</param>
    /// <param name="name">The field that breaks it, behind a sound one.</param>
    /// <param name="value">Its value.</param>
    /// <param name="rule">The rule.</param>
    [Theory]
    [InlineData(11, "x-control", "a\u0001b", (int)ParseError.FieldValue)]
    [InlineData(11, "x@bad", "1", (int)ParseError.FieldName)]
    [InlineData(20, "x-control", "a\u0001b", (int)ParseError.FieldValue)]
    [InlineData(20, "x-Upper", "1", (int)ParseError.FieldName)]
    [InlineData(20, ":status", "200", (int)ParseError.H2Pseudo)]
    [InlineData(20, "connection", "close", (int)ParseError.H2ConnectionField)]
    [InlineData(20, "te", "gzip", (int)ParseError.H2ConnectionField)]
    [InlineData(20, "te", "trailerz", (int)ParseError.H2ConnectionField)]
    [InlineData(30, "x-control", "a\u0001b", (int)ParseError.FieldValue)]
    [InlineData(30, "x-Upper", "1", (int)ParseError.FieldName)]
    [InlineData(30, ":status", "200", (int)ParseError.H2Pseudo)]
    [InlineData(30, "transfer-encoding", "chunked", (int)ParseError.H2ConnectionField)]
    [Requirement("RFC9113-8.2.2-1#2", "RFC9114-4.2-3#2", "RFC9114-4.3-3#3")]
    public void AreNotToldWhereOneBreaksARule(int version, string name, string value, int rule)
    {
        var asked = new Gate();
        int connections = TrailerWire.Over(version, wire =>
        {
            wire.Send(wire.Head());
            asked.Pass();
            wire.End(wire.Content("body"u8), wire.Target == "/broken" ? [("x-sound", "1"), (name, value)] : [("x-sound", "1")]);
        }, (streams, upstream) =>
        {
            StreamCall broken = streams.Post(upstream, "/broken", pull: true);
            broken.WaitHead();
            asked.Open();
            Assert.Equal(-(Rule + rule), broken.ReadToEnd(100));
            broken.WaitEnd();
            Assert.Null(broken.Trailers);

            StreamCall sound = streams.Post(upstream, "/sound", pull: true);
            sound.WaitHead();
            asked.Open();
            Assert.Equal(1, sound.ReadToEnd(100));
            Assert.Equal(1, sound.WaitEnd());
            Assert.Equal(["x-sound: 1"], sound.Trailers!);
        });
        Assert.Equal(version == 11 ? 2 : 1, connections);
    }

    /// <summary>
    /// Behind an HTTP/1.1 body stands what its server wrote there, told as it is and never obeyed: a length, a coding, a word on the connection change nothing of the message they came behind (RFC 9110 6.5.1), nor of the connection, which
    /// the next answer comes over. Whoever hands them on judges them.
    /// </summary>
    [Fact]
    public void AreToldAndNotObeyedOverHttp1()
    {
        var asked = new Gate();
        (string, string)[] fields = [("Content-Length", "5"), ("Transfer-Encoding", "gzip"), ("Connection", "close"), ("Set-Cookie", "a=1")];
        int connections = TrailerWire.Over(11, wire =>
        {
            wire.Send(wire.Head());
            asked.Pass();
            wire.End(wire.Content("body"u8), fields);
        }, (streams, upstream) =>
        {
            for (int i = 0; i < 2; i++)
            {
                StreamCall call = streams.Post(upstream, "/", pull: true);
                call.WaitHead();
                asked.Open();
                Assert.Equal(1, call.ReadToEnd(100));
                Assert.Equal(1, call.WaitEnd());
                Assert.Equal("body", Encoding.ASCII.GetString(call.Body));
                Assert.Equal(fields.Select(f => $"{f.Item1}: {f.Item2}"), call.Trailers);
            }
        });
        Assert.Equal(1, connections);
    }

    /// <summary>
    /// A drain tells them where its worker read that far: over HTTP/1.1 it reads the rest to its end; over the other two it reads nothing, so a stream whose end had come has them, and one still open has none - its status is
    /// 1 all the same, for the connection is kept.
    /// </summary>
    /// <param name="version">The answer's version.</param>
    /// <param name="ended">The whole answer came before the drain.</param>
    [Theory]
    [InlineData(11, false)]
    [InlineData(11, true)]
    [InlineData(20, false)]
    [InlineData(20, true)]
    [InlineData(30, false)]
    [InlineData(30, true)]
    public void AreThereAfterADrainThatReadThatFar(int version, bool ended)
    {
        Gate asked = new(), drained = new();
        var sent = new ManualResetEventSlim();
        TrailerWire.Over(version, wire =>
        {
            wire.Send(wire.Head());
            asked.Pass();
            wire.Send(wire.Content("body"u8));
            if (!ended)
            {
                drained.Pass();
            }

            try
            {
                wire.End([], [("grpc-status", "0")]);
            }
            catch (InvalidOperationException) when (version == 30 && !ended)
            {
                // (the drain reset the stream: the origin's own QUIC writes nothing on it any more)
            }

            sent.Set();
        }, (streams, upstream) =>
        {
            StreamCall call = streams.Post(upstream, "/", pull: true);
            call.WaitHead();
            asked.Open();
            if (ended)
            {
                Assert.True(sent.Wait(10_000, TestContext.Current.CancellationToken), "the origin never sent the rest");
                Pause.AtLeast(200);
            }

            Assert.Equal(0, call.Drain(1000, 10_000));
            if (version == 11 || ended)
            {
                drained.Open();
                Assert.Equal(1, call.WaitEnd());
                Assert.Equal(["grpc-status: 0"], call.Trailers!);
            }
            else
            {
                Assert.Equal(1, call.WaitEnd());
                Assert.Empty(call.Trailers!);
                drained.Open();
                Assert.True(sent.Wait(10_000, TestContext.Current.CancellationToken), "the origin never came to its end");     // (the connection goes with the test: not before)
            }
        });
    }

    /// <summary>A body given up by a cancel, or by its engine's stop, while its trailers wait with it for a reader who will not come: its end is -ECANCELED, and tells none.</summary>
    /// <param name="version">The answer's version.</param>
    /// <param name="stop">The engine stops, or the call is cancelled.</param>
    [Theory]
    [InlineData(11, false)]
    [InlineData(11, true)]
    [InlineData(20, false)]
    [InlineData(20, true)]
    [InlineData(30, false)]
    [InlineData(30, true)]
    public void GoWithABodyGivenUp(int version, bool stop)
    {
        var asked = new Gate();
        var sent = new ManualResetEventSlim();
        TrailerWire.Over(version, wire =>
        {
            wire.Send(wire.Head());
            asked.Pass();
            wire.End(wire.Content("0123456789"u8), [("grpc-status", "0")]);
            sent.Set();
        }, (streams, upstream) =>
        {
            StreamCall call = streams.Post(upstream, "/", pull: true);
            call.WaitHead();
            asked.Open();
            Assert.True(sent.Wait(10_000, TestContext.Current.CancellationToken), "the origin never sent the rest");
            Pause.AtLeast(200);
            Assert.Equal((3, 0), call.Read(3));                             // (over HTTP/1.1: the trailers are read, and wait in the input)
            if (stop)
            {
                Native.ServerStop(streams.Server);
            }
            else
            {
                Assert.Equal(0, call.Cancel());
            }

            Assert.Equal(Ecanceled, call.WaitEnd());
            Assert.Null(call.Trailers);
        });
    }

    /// <summary>An answer that came whole has them in its response, not in a stream's end: head() gets it over HTTP/1.1 when all of it came in one read.</summary>
    [Fact]
    public void AreInTheResponseOfAWholeAnswer()
    {
        TrailerWire.Over(11, wire => wire.End([.. wire.Head(), .. wire.Content("body"u8)], [("grpc-status", "0")]), (streams, upstream) =>
        {
            StreamCall call = streams.Post(upstream, "/", pull: true);
            call.WaitHead();
            Assert.Equal(0, call.Stream);
            Assert.Equal("body", call.WholeBody);
            Assert.Equal(["grpc-status: 0"], call.Trailers!);
        });
    }

    /// <summary>
    /// Over HTTP/2 and HTTP/3 too an answer whose head, content and trailers came in one read is told whole, in one callback, with its trailers in the response: so a server answers every unary gRPC call, and as a stream it took three ways
    /// between two threads where this is one. With a content and without, its length said, and with a section that has nothing in it. Where a trailer breaks a rule the whole answer fails, for nobody had heard of its head.
    /// </summary>
    /// <param name="version">The answer's version.</param>
    /// <param name="pull">What the post would have streamed by.</param>
    [Theory]
    [InlineData(20, false)]
    [InlineData(20, true)]
    [InlineData(30, false)]
    [InlineData(30, true)]
    public void AreInTheResponseWhereTheyCameWithTheHead(int version, bool pull)
    {
        int connections = TrailerWire.Over(version, wire =>
        {
            byte[] head = wire.Target == "/length" ? wire.Head(("content-length", "4")) : wire.Head();
            wire.End([.. head, .. wire.Target == "/no-content" ? [] : wire.Content("body"u8)], wire.Target switch
            {
                "/nothing-in-it" => [],
                "/broken" => [("connection", "close")],
                _ => [("grpc-status", "0"), ("grpc-message", "")],
            }, emptySection: wire.Target == "/nothing-in-it");
        }, (streams, upstream) =>
        {
            foreach (string target in new[] { "/", "/length", "/no-content", "/nothing-in-it", "/broken", "/" })
            {
                StreamCall call = streams.Post(upstream, target, pull);
                call.WaitHead();
                Assert.Equal((target, 0), (target, call.Stream));
                if (target == "/broken")
                {
                    Assert.Equal(-(Rule + (int)ParseError.H2ConnectionField), call.HeadError);
                }
                else
                {
                    Assert.Equal((target, 0, 200, target == "/no-content" ? "" : "body"), (target, call.HeadError, call.Status, call.WholeBody));
                    Assert.Equal(target == "/nothing-in-it" ? [] : ["grpc-status: 0", "grpc-message: "], call.Trailers!);
                }

                Assert.Empty(call.Calls);                                   // (no on_body)
            }
        });
        Assert.Equal(1, connections);
    }

    /// <summary>
    /// What came in one read streams all the same where it is not surely a whole answer, or more than one that is held may be: content in two pieces, content that misses its length, which fails its reader as ever, and one octet more than
    /// max_response, 100 here. With as much as that it is whole.
    /// </summary>
    /// <param name="version">The answer's version.</param>
    [Theory]
    [InlineData(20)]
    [InlineData(30)]
    public void ComeWithAStreamWhereTheAnswerMayNotBeHeld(int version)
    {
        TrailerWire.Over(version, wire =>
        {
            byte[] head = wire.Target == "/misses" ? wire.Head(("content-length", "5")) : wire.Head();
            wire.End(wire.Target switch
            {
                "/two" => [.. head, .. wire.Content("bo"u8), .. wire.Content("dy"u8)],
                "/misses" => [.. head, .. wire.Content("body"u8)],
                _ => [.. head, .. wire.Content(new byte[int.Parse(wire.Target.AsSpan(1), CultureInfo.InvariantCulture)])],
            }, [("grpc-status", "0")]);
        }, (streams, upstream) =>
        {
            foreach ((string target, bool whole, int length, int end) in new[] { ("/two", false, 4, 1), ("/misses", false, 4, -(Rule + (int)ParseError.ContentLength)), ("/100", true, 100, 0), ("/101", false, 101, 1) })
            {
                StreamCall call = streams.Post(upstream, target, pull: true);
                call.WaitHead();
                Assert.Equal((target, 0, whole), (target, call.HeadError, call.Stream == 0));
                if (whole)
                {
                    Assert.Equal((target, length), (target, call.WholeBody?.Length));
                }
                else
                {
                    Assert.Equal((target, end, length), (target, call.ReadToEnd(1000), call.Body.Length));
                }

                Assert.Equal(end < 0 ? null : ["grpc-status: 0"], call.Trailers);
            }
        }, o => o with { MaxResponse = 100 });
    }

    /// <summary>
    /// And over HTTP/2 where the frames behind the head are not that one HEADERS that ends everything: a PING between, a section that a CONTINUATION ends, one that does not end its stream (malformed, 8.1), a padding, a priority, one that
    /// the read cut off, a frame of another kind whose flags say what theirs would - on a WINDOW_UPDATE they mean nothing (4.1) -, and another stream's answer. Each streams, and its trailers come with the end; behind the last three they come only
    /// once the head was heard.
    /// </summary>
    /// <param name="shape">Which.</param>
    [Theory]
    [InlineData("ping")]
    [InlineData("continuation")]
    [InlineData("no end")]
    [InlineData("padding")]
    [InlineData("priority")]
    [InlineData("cut")]
    [InlineData("window update")]
    [InlineData("another's")]
    public void ComeWithAStreamWhereTheirFrameIsNotTheLast(string shape)
    {
        Platform.RequireLinuxX64();
        using var heard = new ManualResetEventSlim();
        using var origin = new RawH2Origin((peer, _) =>
        {
            peer.Handshake();
            int s = peer.ReadRequest()!.Stream;
            const int Ends = H2Peer.EndStream | H2Peer.EndHeaders;
            byte[] head = [.. H2Peer.Frame(H2Peer.Headers, H2Peer.EndHeaders, s, peer.Block((":status", "200"))), .. H2Peer.Frame(H2Peer.Data, 0, s, "body"u8.ToArray())];
            byte[] between = shape switch
            {
                "window update" => H2Peer.Frame(H2Peer.WindowUpdate, Ends, s, [0, 0, 0, 1]),
                "another's" => H2Peer.Frame(H2Peer.Headers, Ends, peer.ReadRequest()!.Stream, peer.Block((":status", "204"))),
                _ => [],
            };
            byte[] section = peer.Block(("grpc-status", "0"));
            byte[] trailers = shape switch
            {
                "ping" => [.. H2Peer.Frame(H2Peer.Ping, 0, 0, new byte[8]), .. H2Peer.Frame(H2Peer.Headers, Ends, s, section)],
                "continuation" => [.. H2Peer.Frame(H2Peer.Headers, H2Peer.EndStream, s, section[..1]), .. H2Peer.Frame(H2Peer.Continuation, H2Peer.EndHeaders, s, section[1..])],
                "no end" => H2Peer.Frame(H2Peer.Headers, H2Peer.EndHeaders, s, section),
                "padding" => H2Peer.Frame(H2Peer.Headers, Ends | H2Peer.Padded, s, [3, .. section, 0, 0, 0]),
                "priority" => H2Peer.Frame(H2Peer.Headers, Ends | 0x20, s, [0, 0, 0, 0, 15, .. section]),
                _ => H2Peer.Frame(H2Peer.Headers, Ends, s, section),
            };
            int now = shape == "cut" ? trailers.Length - 1 : between.Length != 0 ? 0 : trailers.Length;
            peer.SendRaw([.. head, .. between, .. trailers[..now]]);
            if (now != trailers.Length)
            {
                Assert.True(heard.Wait(10_000), "the head never came");
                peer.SendRaw(trailers[now..]);
            }

            peer.WaitForClose();
        });
        nint upstream = UpstreamH2Tests.Upstream(origin.Port);
        using (var streams = new StreamEngine(workers: 1))
        {
            StreamCall call = streams.Post(upstream, "/", pull: true);
            StreamCall? another = shape == "another's" ? streams.Post(upstream, "/another", pull: true) : null;
            call.WaitHead();
            Assert.Equal(0, call.HeadError);
            Assert.NotEqual(0, call.Stream);
            another?.WaitHead();
            Assert.Equal(another is null ? null : 204, another?.Status);
            heard.Set();
            Assert.Equal(shape == "no end" ? CodeError.Broken(H2Peer.ProtocolError) : 1, call.ReadToEnd(100));
            if (shape != "no end")
            {
                Assert.Equal("body", Encoding.ASCII.GetString(call.Body));
                Assert.Equal(["grpc-status: 0"], call.Trailers!);
            }

            Native.UpstreamDestroy(upstream);
        }

        origin.AssertNoFailures();
    }

    /// <summary>
    /// And over HTTP/3 where the end of the stream cuts them off, behind their type or in their fields: a frame that is none, which ends the connection (RFC 9114 7.1). The head had come, and is told; its reader hears the rest. So it is where the
    /// content before them is cut: what is missing of it is never told as if it had come.
    /// </summary>
    /// <param name="cut">How many octets of their frame are there.</param>
    /// <param name="missing">How many are missing of the content's.</param>
    [Theory]
    [InlineData(1, 0)]
    [InlineData(4, 0)]
    [InlineData(0, 1)]
    public void FailTheReaderWhereTheStreamsEndCutsThem(int cut, int missing)
    {
        TrailerWire.Over(30, wire =>
        {
            byte[] frame = wire.Head(("grpc-status", "0"));                 // (any section: it is never read)
            wire.End([.. wire.Head(), .. wire.Content("body"u8)[..^missing], .. frame[..cut]], []);
        }, (streams, upstream) =>
        {
            StreamCall call = streams.Post(upstream, "/", pull: true);
            call.WaitHead();
            Assert.Equal(0, call.HeadError);
            Assert.NotEqual(0, call.Stream);
            Assert.Equal(CodeError.Broken(H3Codes.FrameError), call.ReadToEnd(100));
        });
    }

    /// <summary>No stream has none: NULL and 0, whatever the count held; and no count is asked for where it is NULL.</summary>
    [Fact]
    public void AreNoneOfNoStream()
    {
        Platform.RequireLinuxX64();
        uint count = 7;
        Assert.True(Native.UpstreamTrailers(0, &count) is null);
        Assert.Equal(0u, count);
        Assert.True(Native.UpstreamTrailers(0, null) is null);
    }
}

/// <summary>
/// (M5's client, C5) What the trailers of streamed bodies give back, measured as the C library's heap in use, in the serial collection for what <see cref="UpstreamH3MemoryTests"/> says. Over HTTP/2 and HTTP/3 a section
/// that nobody may have asked for yet is a block of the stream's, and there are many ways to end a stream.
/// </summary>
[Collection(nameof(SerialCollection))]
public sealed class UpstreamTrailerMemoryTests
{
    /// <summary>
    /// Rounds of streams that end in every way that has trailers with it - read to the end by a reader who is there, by one who comes late, drained once ended, cancelled once ended, refused for their trailers -, and of answers that came whole with them, sound and not,
    /// leave the heap as it was: 16,000 octets of trailers each, twenty of a way in a round, so one way that keeps them shows as 320,000 in every round (<see cref="HeapRounds"/>; HTTP/3's whole ones as 150,000).
    /// </summary>
    /// <param name="version">The answers' version.</param>
    [Theory]
    [InlineData(20)]
    [InlineData(30)]
    public void KeepNothingOfTheTrailersWhicheverWayTheyWent(int version)
    {
        string value = new('v', 16_000), shorter = new('v', version == 20 ? 16_000 : 300);  // (what is to come whole over HTTP/3 has to be in one packet, with whatever else goes: less of it, and more often)
        using var sent = new SemaphoreSlim(0);
        var heard = new Gate();
        TrailerWire.Over(version, wire =>
        {
            if (wire.Target.StartsWith("/whole", StringComparison.Ordinal))
            {
                wire.End([.. wire.Head(), .. wire.Content("0123456789"u8)], wire.Target == "/whole-refused" ? [("x-long", shorter), ("connection", "close")] : [("x-long", shorter)]);
                return;
            }

            wire.Send(wire.Head());
            heard.Pass();
            wire.End(wire.Content("0123456789"u8), wire.Target == "/refused" ? [("x-long", value), ("connection", "close")] : [("x-long", value)]);
            sent.Release();
        }, (streams, upstream) =>
        {
            void Round()
            {
                for (int i = 0; i < (version == 20 ? 20 : 500); i++)
                {
                    foreach (string way in new[] { "/whole", "/whole-refused" })
                    {
                        StreamCall call = streams.Post(upstream, way, pull: true);
                        call.WaitHead();
                        Assert.Equal((way, 0), (way, call.Stream));
                        Assert.Equal(way == "/whole" ? 0 : -(0x3000 + (int)ParseError.H2ConnectionField), call.HeadError);
                        if (way == "/whole")
                        {
                            Assert.Equal([$"x-long: {shorter}"], call.Trailers!);
                        }

                        streams.Retire(call);
                    }
                }

                for (int i = 0; i < 20; i++)
                {
                    foreach (string way in new[] { "/read", "/late", "/drained", "/cancelled", "/refused" })
                    {
                        StreamCall call = streams.Post(upstream, way, pull: true);
                        call.WaitHead();
                        heard.Open();
                        if (way != "/read")
                        {
                            Assert.True(sent.Wait(10_000, TestContext.Current.CancellationToken), "the origin never sent the rest");
                            Assert.Equal((3, 0), call.Read(3));
                            Pause.AtLeast(1);                               // (most ends are there by then; one that is not is another way out)
                        }

                        switch (way)
                        {
                            case "/drained":
                                Assert.Equal(0, call.Drain(0, 1000));
                                Assert.Equal(1, call.WaitEnd());
                                break;
                            case "/cancelled":
                                Assert.Equal(0, call.Cancel());
                                Assert.Equal(-125, call.WaitEnd());
                                break;
                            case "/refused":
                                Assert.Equal(-(0x3000 + (int)ParseError.H2ConnectionField), call.ReadToEnd(100));
                                break;
                            default:
                                Assert.Equal(1, call.ReadToEnd(100));
                                Assert.Equal(1, call.WaitEnd());
                                Assert.Equal([$"x-long: {value}"], call.Trailers!);
                                break;
                        }

                        if (way == "/read")
                        {
                            Assert.True(sent.Wait(10_000, TestContext.Current.CancellationToken), "the origin never said that it sent the rest");
                        }

                        streams.Retire(call);
                    }
                }
            }

            HeapRounds.AssertNoGrowth(400, Round);                      // (malloc's smallest block has 24 octets: one of each stream of one way would be 480)
        });
    }
}

/// <summary>
/// An answer as its server writes it, in any of the three versions: a test scripts it once - the head, content, the end with its trailers -, and what goes out in one call goes out together, as one segment or datagram as far
/// as it fits.
/// </summary>
internal sealed class TrailerWire
{
    /// <summary>The version: 11, 20 or 30.</summary>
    private readonly int version;

    /// <summary>Sends octets of the answer; true: they are its last.</summary>
    private readonly Action<byte[], bool> send;

    /// <summary>Encodes a field section for HTTP/2 or HTTP/3, framed, whole; true: the answer ends with it.</summary>
    private readonly Func<(string Name, string Value)[], bool, byte[]> section;

    /// <summary>HTTP/2's stream.</summary>
    private readonly int stream;

    /// <summary>Finds a field of the request.</summary>
    private readonly Func<string, string?>? asked;

    /// <summary>Takes one request's answer.</summary>
    /// <param name="version">The version.</param>
    /// <param name="target">The request's target.</param>
    /// <param name="send">Sends octets; true: the last.</param>
    /// <param name="section">Encodes and frames a field section; true: the last thing of the answer (null for HTTP/1.1).</param>
    /// <param name="stream">HTTP/2's stream (0 for the others).</param>
    /// <param name="asked">Finds a field of the request by its name, written small; null: a script that asks for none.</param>
    internal TrailerWire(int version, string target, Action<byte[], bool> send, Func<(string Name, string Value)[], bool, byte[]>? section = null, int stream = 0, Func<string, string?>? asked = null)
    {
        this.version = version;
        this.send = send;
        this.section = section ?? ((_, _) => throw new InvalidOperationException("HTTP/1.1 frames no field section"));
        this.stream = stream;
        this.asked = asked;
        Target = target;
    }

    /// <summary>The request's target.</summary>
    public string Target { get; }

    /// <summary>What the request said in a field.</summary>
    /// <param name="name">The field's name, written small.</param>
    /// <returns>Its value - HTTP/1.1's lines of one name joined by " & ", so that a second one shows -, or null where it has none.</returns>
    public string? Asked(string name) => asked?.Invoke(name);

    /// <summary>Runs a test on an engine of one worker against an origin of a version, whose every answer the script writes, on the origin's thread.</summary>
    /// <param name="version">The version: 11 (in the clear, chunked), 20 (in the clear, prior knowledge) or 30.</param>
    /// <param name="script">Writes an answer.</param>
    /// <param name="test">The test: the engine and the upstream.</param>
    /// <param name="change">Changes the upstream's options, over HTTP/2 and HTTP/3; null: as they are.</param>
    /// <returns>How many connections the origin took.</returns>
    public static int Over(int version, Action<TrailerWire> script, Action<StreamEngine, nint> test, Func<UpstreamOptions, UpstreamOptions>? change = null)
    {
        Platform.RequireLinuxX64();
        using var origin = new TrailerOrigin(version, script);
        using H3UpstreamConfig? http3 = version == 30 ? new H3UpstreamConfig() : null;
        nint upstream = version switch { 11 => TestProxy.Upstream(origin.Port), 20 => UpstreamH2Tests.Upstream(origin.Port, change), _ => http3!.Upstream(origin.Port, change) };
        using (var streams = new StreamEngine(workers: 1))
        {
            try
            {
                test(streams, upstream);
            }
            finally
            {
                Native.UpstreamDestroy(upstream);
            }
        }

        origin.AssertNoFailure();
        return origin.Connections;
    }

    /// <summary>The answer's head: 200, its content's length unknown.</summary>
    /// <param name="fields">What else it has.</param>
    /// <returns>Its octets.</returns>
    public byte[] Head(params (string Name, string Value)[] fields) => version == 11
        ? Encoding.Latin1.GetBytes($"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n{string.Concat(fields.Select(f => $"{f.Name}: {f.Value}\r\n"))}\r\n")
        : section([(":status", "200"), .. fields], false);

    /// <summary>Content: a chunk, or a DATA frame.</summary>
    /// <param name="content">The content.</param>
    /// <returns>Its octets, framed.</returns>
    public byte[] Content(ReadOnlySpan<byte> content) => version switch
    {
        11 => [.. Encoding.ASCII.GetBytes($"{content.Length:x}\r\n"), .. content, .. "\r\n"u8],
        20 => H2Peer.Frame(H2Peer.Data, 0, stream, content.ToArray()),
        _ => H3Peer.Data(content.ToArray()),
    };

    /// <summary>Sends octets of the answer, more to come.</summary>
    /// <param name="octets">They.</param>
    public void Send(byte[] octets) => send(octets, false);

    /// <summary>Sends the answer's last octets, its trailers and its end, all in one go.</summary>
    /// <param name="before">What goes before the end in the same go: the last content, or nothing.</param>
    /// <param name="trailers">The trailers, names and values as the test wants them, sound or not; none: HTTP/2 ends with an empty DATA frame, HTTP/3 with its FIN.</param>
    /// <param name="emptySection">With no trailers: a section of no fields all the same (HTTP/1.1 has no other way to end).</param>
    public void End(byte[] before, (string Name, string Value)[] trailers, bool emptySection = false) => send([.. before, .. version switch
    {
        11 => Encoding.Latin1.GetBytes($"0\r\n{string.Concat(trailers.Select(f => $"{f.Name}: {f.Value}\r\n"))}\r\n"),
        _ when trailers.Length > 0 || emptySection => section(trailers, true),
        20 => H2Peer.Frame(H2Peer.Data, H2Peer.EndStream, stream, []),
        _ => [],
    }], true);

    /// <summary>HTTP/2's frames of a field section: HEADERS, and CONTINUATION past the 16,384 octets that our client takes in a frame.</summary>
    /// <param name="peer">The connection, whose encoder's table the section is written with: it has to be sent, and before the next.</param>
    /// <param name="stream">The stream.</param>
    /// <param name="fields">The fields.</param>
    /// <param name="end">The stream ends with it.</param>
    /// <returns>The frames.</returns>
    internal static byte[] Frames(H2Peer peer, int stream, (string Name, string Value)[] fields, bool end)
    {
        byte[][] pieces = [.. peer.Block(fields).Chunk(16_384).DefaultIfEmpty([])];
        return [.. pieces.SelectMany((piece, i) => H2Peer.Frame(i == 0 ? H2Peer.Headers : H2Peer.Continuation,
            (i == 0 && end ? H2Peer.EndStream : 0) | (i == pieces.Length - 1 ? H2Peer.EndHeaders : 0), stream, piece))];
    }
}

/// <summary>An origin on 127.0.0.1 that speaks one version of HTTP, whose every answer a script writes (<see cref="TrailerWire"/>): the library's tests and the handler's stand before the same one.</summary>
internal sealed unsafe class TrailerOrigin : IDisposable
{
    /// <summary>The origin of the version's own kind.</summary>
    private readonly IDisposable origin;

    /// <summary>How many connections it took.</summary>
    private readonly Func<int> connections;

    /// <summary>Asserts that no script failed.</summary>
    private readonly Action check;

    /// <summary>
    /// What HTTP/3's origin sent, one native copy of every different piece, by its octets. The connection reads them again until they are acknowledged, and the endpoint of the tests keeps a copy of each write for as long as it lives
    /// (<see cref="QuicEndpoint.Write"/>): beside a hundred answers, whose trailers a test looks for in the heap, it would find those. The origin's one thread writes them all.
    /// </summary>
    private readonly Dictionary<string, NativeOctets> pieces = [];

    /// <summary>Starts it.</summary>
    /// <param name="version">The version: 11 (in the clear, chunked), 20 (in the clear, prior knowledge) or 30.</param>
    /// <param name="script">Writes an answer, on the connection's thread.</param>
    /// <param name="credential">HTTP/3's certificate and key, for a client that asks; null: the one that <see cref="H3UpstreamConfig"/> takes.</param>
    public TrailerOrigin(int version, Action<TrailerWire> script, TlsInteropTests.Credential? credential = null)
    {
        switch (version)
        {
            case 11:
            {
                var http1 = new StreamOrigin((socket, request) =>
                {
                    script(new TrailerWire(11, request.Target, (octets, _) => socket.Send(octets), asked: name => request.All(name) is { Count: > 0 } lines ? string.Join(" & ", lines) : null));
                    return StreamOrigin.Next.Serve;
                });
                (origin, Port, connections, check) = (http1, http1.Port, () => http1.Connections, () => { });
                break;
            }

            case 20:
            {
                var http2 = new RawH2Origin((peer, _) =>
                {
                    peer.Handshake();
                    while (peer.ReadRequest() is { } request)
                    {
                        script(new TrailerWire(20, request.Pseudo(":path"), (octets, _) => peer.SendRaw(octets), (fields, end) => TrailerWire.Frames(peer, request.Stream, fields, end), request.Stream, request.Get));
                    }
                });
                (origin, Port, connections, check) = (http2, http2.Port, () => http2.Connections, http2.AssertNoFailures);
                break;
            }

            default:
            {
                var http3 = new RawH3Origin((peer, request) => script(new TrailerWire(30, request.Path, (octets, end) =>
                {
                    string piece = Convert.ToHexString(octets);
                    if (!pieces.TryGetValue(piece, out NativeOctets? kept))
                    {
                        pieces.Add(piece, kept = new NativeOctets(octets));
                    }

                    Assert.Equal(0, peer.Connection.WriteNative(request.Stream, kept.Pointer, (nuint)kept.Length, end));
                    peer.Flush();
                }, (fields, _) => peer.Head(request.Stream, fields), asked: request.Field)), settings: RawH3Origin.NoSettings, credential: credential);
                (origin, Port, connections, check) = (http3, http3.Port, () => http3.Peers().Count, http3.AssertNoFailure);
                break;
            }
        }
    }

    /// <summary>Its port.</summary>
    public int Port { get; }

    /// <summary>How many connections it took so far.</summary>
    public int Connections => connections();

    /// <summary>Asserts that no script failed. (HTTP/1.1's origin keeps none: a script of its that throws closes the connection, which its client sees.)</summary>
    public void AssertNoFailure() => check();

    /// <summary>Stops it and closes its connections; then nobody reads the pieces any more.</summary>
    public void Dispose()
    {
        origin.Dispose();
        foreach (NativeOctets piece in pieces.Values)
        {
            piece.Dispose();
        }
    }
}

/// <summary>(M5's client, C5) What a call heard behind its answer's body.</summary>
internal sealed unsafe partial class StreamCall
{
    /// <summary>HTTPASM_FIELD_FLAG_TRAILER.</summary>
    private const ushort TrailerFlag = 1;

    /// <summary>The answer's trailer fields, "name: value" in their order, from on_body's call with status 1 or from the response of an answer that came whole; null before that, and for one that failed.</summary>
    public string[]? Trailers { get; private set; }

    /// <summary>on_body, whatever its status, on the worker: asks for the trailers as httpasm.h lets it, and holds the answer to it - each a trailer's record, with a count or without the same, and none but in the
    /// call with status 1.</summary>
    /// <param name="status">The call's status.</param>
    /// <exception cref="InvalidOperationException">The library told what it may not.</exception>
    partial void Told(int status)
    {
        uint* counts = stackalloc uint[] { 7, 7 };                          // (the second is nobody's: a count is four octets)
        HttpField* fields = Native.UpstreamTrailers(Stream, counts);
        uint count = counts[0];
        if ((fields is null) != (count == 0) || (status != 1 && count != 0) || counts[1] != 7 || Native.UpstreamTrailers(Stream, null) != fields)
        {
            throw new InvalidOperationException($"status {status}: {count} trailers at {(nint)fields:x}, and {counts[1]} behind the count");
        }

        if (status == 1)
        {
            Trailers = Texts(fields, count);
        }
    }

    /// <summary>Records as text, held to be trailers'.</summary>
    /// <param name="fields">They.</param>
    /// <param name="count">How many.</param>
    /// <returns>"name: value" each.</returns>
    /// <exception cref="InvalidOperationException">One is not flagged as a trailer.</exception>
    private static string[] Texts(HttpField* fields, uint count)
    {
        string[] texts = new string[count];
        for (uint i = 0; i < count; i++)
        {
            if ((fields[i].Flags & TrailerFlag) == 0)
            {
                throw new InvalidOperationException($"trailer {i} is not flagged as one");
            }

            texts[i] = Encoding.Latin1.GetString(fields[i].Name, (int)fields[i].NameLength) + ": " + Encoding.Latin1.GetString(fields[i].Value, (int)fields[i].ValueLength);
        }

        return texts;
    }
}
