using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>What a client speaks to a server that lends its content (<see cref="LoanServer"/>).</summary>
public enum LentOver
{
    /// <summary>HTTP/1.1 in the clear.</summary>
    Http1,

    /// <summary>HTTP/1.1 over TLS 1.3.</summary>
    Http1Tls,

    /// <summary>HTTP/2 in the clear, with prior knowledge.</summary>
    Http2,

    /// <summary>HTTP/2 over TLS 1.3.</summary>
    Http2Tls,

    /// <summary>HTTP/3.</summary>
    Http3,
}

/// <summary>Who answers a <see cref="LoanServer"/>'s requests.</summary>
public enum LentBy
{
    /// <summary>The handler itself, on its worker's thread.</summary>
    Handler,

    /// <summary>Another thread, behind httpasm_exchange_defer.</summary>
    Thread,

    /// <summary>The one that takes from the worker's ring.</summary>
    Ring,
}

/// <summary>
/// Content that a test lends to a server (httpasm_exchange_respond_borrowed): memory of its own, which is written over at the moment when done() says that it
/// is the program's again, with a page behind it that nobody may read. So an octet that the server reads of it later arrives wrong, and one that it reads behind it
/// ends the process.
/// </summary>
/// <remarks>Dispose it behind its server: until then done() may come. How often it came is asked last of all, when the server is gone (<see cref="AssertOver"/>).</remarks>
internal sealed unsafe class Lent : IDisposable
{
    /// <summary>What a body has in every octet once it is the program's again.</summary>
    public const byte Over = 0xEE;

    /// <summary>The mapping, the page that nobody may read at its end.</summary>
    private readonly nint mapping;

    /// <summary>The mapping's octets.</summary>
    private readonly nuint mapped;

    /// <summary>What done()'s context is.</summary>
    private GCHandle self;

    /// <summary>How often done() came.</summary>
    private int done;

    /// <summary>The thread it came on last.</summary>
    private int thread;

    /// <summary>Makes a content whose every four octets tell where they are, and which content they are of.</summary>
    /// <param name="length">Its length.</param>
    /// <param name="salt">Tells contents apart.</param>
    /// <param name="then">What done() does behind writing the content over, on whatever thread that is; null: nothing.</param>
    /// <exception cref="InvalidOperationException">mmap or mprotect failed (the errno is in the message).</exception>
    public Lent(int length, int salt = 0, Action? then = null)
        : this(Octets(length, salt), then)
    {
    }

    /// <summary>Makes a content of a test's own.</summary>
    /// <param name="content">What it holds.</param>
    /// <param name="then">What done() does behind writing the content over, on whatever thread that is; null: nothing.</param>
    /// <exception cref="InvalidOperationException">mmap or mprotect failed (the errno is in the message).</exception>
    public Lent(ReadOnlySpan<byte> content, Action? then = null)
    {
        int length = content.Length;
        nuint pages = ((nuint)length + GuardedBuffer.PageSize - 1) / GuardedBuffer.PageSize * GuardedBuffer.PageSize;
        mapped = pages + GuardedBuffer.PageSize;
        mapping = Native.Mmap(0, mapped, Native.ProtReadWrite, Native.MapPrivateAnonymous, -1, 0);
        if (mapping == -1)
        {
            throw new InvalidOperationException($"mmap failed: errno {Marshal.GetLastPInvokeError()}");
        }

        if (Native.Mprotect(mapping + (nint)pages, GuardedBuffer.PageSize, Native.ProtNone) != 0)
        {
            throw new InvalidOperationException($"mprotect failed: errno {Marshal.GetLastPInvokeError()}");
        }

        Body = (byte*)(mapping + (nint)pages - length);
        Length = length;
        Then = then;
        Content = content.ToArray();
        Content.CopyTo(new Span<byte>(Body, length));
        self = GCHandle.Alloc(this);
    }

    /// <summary>Its first octet, for the server.</summary>
    public byte* Body { get; }

    /// <summary>Its length.</summary>
    public int Length { get; }

    /// <summary>What it held when it was lent: what the client has to get.</summary>
    public byte[] Content { get; }

    /// <summary>What done() does behind writing the content over.</summary>
    private Action? Then { get; }

    /// <summary>How often done() came so far.</summary>
    public int Done => Volatile.Read(ref done);

    /// <summary>The managed thread it came on last (0: it never came).</summary>
    public int DoneOn => Volatile.Read(ref thread);

    /// <summary>What a content of this length and salt holds.</summary>
    /// <param name="length">The length.</param>
    /// <param name="salt">The salt.</param>
    /// <returns>The octets.</returns>
    public static byte[] Octets(int length, int salt)
    {
        byte[] content = new byte[length + 3];
        Span<uint> words = MemoryMarshal.Cast<byte, uint>(content.AsSpan());
        for (int i = 0; i < words.Length; i++)
        {
            words[i] = (((uint)i * 2654435761u) ^ ((uint)salt * 40503u)) + (uint)salt;
        }

        return content[..length];
    }

    /// <summary>Answers an exchange with this content.</summary>
    /// <param name="exchange">The exchange.</param>
    /// <param name="status">The status.</param>
    /// <param name="fields">The answer's fields.</param>
    /// <returns>What httpasm_exchange_respond_borrowed said: 0, and done() comes once; or a negative error, and it never does.</returns>
    public int Answer(nint exchange, int status = 200, params (string Name, string Value)[] fields) =>
        Answer(exchange, status, Body, (nuint)Length, fields);

    /// <summary>Answers an exchange with this content's done(), but NULL for a body and a length of its own: an answer that has no content (a HEAD's), or that is refused.</summary>
    /// <param name="exchange">The exchange.</param>
    /// <param name="status">The status.</param>
    /// <param name="length">The length that it says.</param>
    /// <returns>What httpasm_exchange_respond_borrowed said.</returns>
    public int AnswerWithoutIt(nint exchange, int status, nuint length) => Answer(exchange, status, null, length, []);

    /// <summary>Lends this content as a part of an answer (httpasm_exchange_part).</summary>
    /// <param name="exchange">The exchange, deferred.</param>
    /// <param name="flags"><see cref="AnswerPart.Begin"/>, <see cref="AnswerPart.End"/>, both or 0.</param>
    /// <param name="length">With <see cref="AnswerPart.Begin"/>: the content's octets, all parts' together.</param>
    /// <param name="flag">The address of the uint32_t that becomes 1 in the place of done(); 0: done() comes.</param>
    /// <returns>What it said: the octets that wait, and done() comes once; or a negative error, and it never does.</returns>
    public long Part(nint exchange, uint flags, ulong length = AnswerPart.Unknown, nint flag = 0)
    {
        var part = new AnswerPart
        {
            Flags = flags | AnswerPart.Lent,
            Status = 200,
            Length = length,
            Octets = Body,
            Size = (nuint)Length,
            Done = flag == 0 ? &OnDone : null,
            DoneContext = flag == 0 ? GCHandle.ToIntPtr(self) : flag,
        };
        return Native.ExchangePart(exchange, &part);
    }

    /// <summary>Answers an exchange with this content and no function: a flag says that it is the program's again.</summary>
    /// <param name="exchange">The exchange.</param>
    /// <param name="flag">The address of the uint32_t that becomes 1; 0: nobody is told.</param>
    /// <returns>What httpasm_exchange_respond_borrowed said.</returns>
    public int AnswerWithFlag(nint exchange, nint flag) => Native.ExchangeRespondBorrowed(exchange, 200, null, 0, Body, (nuint)Length, null, flag);

    /// <summary>The call itself.</summary>
    /// <param name="exchange">The exchange.</param>
    /// <param name="status">The status.</param>
    /// <param name="body">The body.</param>
    /// <param name="length">Its length.</param>
    /// <param name="fields">The answer's fields.</param>
    /// <returns>What it said.</returns>
    private int Answer(nint exchange, int status, byte* body, nuint length, (string Name, string Value)[] fields)
    {
        HttpField* records = stackalloc HttpField[fields.Length + 1];
        byte[][] names = [.. fields.Select(f => Encoding.Latin1.GetBytes(f.Name))], values = [.. fields.Select(f => Encoding.Latin1.GetBytes(f.Value))];
        var pins = new List<GCHandle>();
        try
        {
            for (int i = 0; i < fields.Length; i++)
            {
                GCHandle name = GCHandle.Alloc(names[i], GCHandleType.Pinned), value = GCHandle.Alloc(values[i], GCHandleType.Pinned);
                pins.AddRange([name, value]);
                records[i] = new HttpField
                {
                    Name = (byte*)name.AddrOfPinnedObject(),
                    NameLength = (uint)names[i].Length,
                    Value = (byte*)value.AddrOfPinnedObject(),
                    ValueLength = (uint)values[i].Length,
                };
            }

            return Native.ExchangeRespondBorrowed(exchange, (ushort)status, records, (uint)fields.Length, body, length, &OnDone, GCHandle.ToIntPtr(self));
        }
        finally
        {
            foreach (GCHandle pin in pins)
            {
                pin.Free();
            }
        }
    }

    /// <summary>Holds what came against what was lent.</summary>
    /// <param name="came">What the client got.</param>
    /// <param name="what">Names the case in a failure.</param>
    public void AssertCame(ReadOnlySpan<byte> came, string what) =>
        Assert.True(came.SequenceEqual(Content), $"{what}: {came.Length} octets for {Length}, the first other one at {came.CommonPrefixLength(Content)}");

    /// <summary>
    /// Holds the records of an HTTP/2 connection over TLS against what was lent to its stream 1: the content arrived whole, and no record that has some of it ends in the middle of a frame, so
    /// that a client can use all that it opened.
    /// </summary>
    /// <param name="records">What each record had, in order.</param>
    /// <param name="most">The most octets that a record may have.</param>
    /// <returns>How many records brought it.</returns>
    public int AssertCameInRecords(IEnumerable<byte[]> records, int most)
    {
        var came = new MemoryStream();
        int brought = 0, ended = 0;
        foreach (byte[] record in records)
        {
            Assert.InRange(record.Length, 1, most);
            long before = came.Length;
            int at = 0;
            while (at + 9 <= record.Length)
            {
                int length = record[at] << 16 | record[at + 1] << 8 | record[at + 2];
                if (record[at + 3] == H2Connection.Data && record[at + 8] == 1)
                {
                    Assert.InRange(length, 1, record.Length - at - 9);
                    came.Write(record.AsSpan(at + 9, length));
                    ended += record[at + 4] & H2Connection.EndStream;
                }

                at += 9 + length;
            }

            brought += came.Length > before ? 1 : 0;
            Assert.True(at == record.Length || came.Length == before, "a record that brought some of it ends in the middle of a frame");
        }

        AssertCame(came.ToArray(), $"in {brought} records");
        Assert.Equal(1, ended);
        return brought;
    }

    /// <summary>Lets nobody read the content, or everybody again. Whoever reads it in between ends the process, which is how a test shows that nobody does.</summary>
    /// <param name="readable">Whether it may be read, and written, from now on.</param>
    /// <exception cref="InvalidOperationException">mprotect failed (the errno is in the message).</exception>
    public void Protect(bool readable)
    {
        if (Native.Mprotect(mapping, mapped - GuardedBuffer.PageSize, readable ? Native.ProtReadWrite : Native.ProtNone) != 0)
        {
            throw new InvalidOperationException($"mprotect failed: errno {Marshal.GetLastPInvokeError()}");
        }
    }

    /// <summary>Waits until done() came, and says whether it did. It comes on the server's thread, a moment behind what the client sees.</summary>
    /// <param name="timeoutMs">How long to wait.</param>
    /// <returns>Whether it came.</returns>
    public bool IsOver(int timeoutMs = 10_000) => SpinWait.SpinUntil(() => Done != 0, timeoutMs);

    /// <summary>Once the server is gone: done() came exactly so often.</summary>
    /// <param name="times">1 for a content that an answer took; 0 for one that none did.</param>
    public void AssertOver(int times = 1) => Assert.True(Done == times, $"done() came {Done} times for a content of {Length} octets, not {times}");

    /// <summary>Unmaps the content. The server must be gone, or done() must have come.</summary>
    public void Dispose()
    {
        self.Free();
        _ = Native.Munmap(mapping, mapped);
    }

    /// <summary>done(): the content is the program's again, and is written over at once.</summary>
    /// <param name="context">The <see cref="GCHandle"/> of the content.</param>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnDone(nint context)
    {
        var lent = (Lent)GCHandle.FromIntPtr(context).Target!;
        new Span<byte>(lent.Body, lent.Length).Fill(Over);
        Volatile.Write(ref lent.thread, Environment.CurrentManagedThreadId);
        Interlocked.Increment(ref lent.done);
        lent.Then?.Invoke();
    }
}

/// <summary>Flags that a server writes (httpasm_exchange_respond_borrowed without a function), in memory that no collection moves.</summary>
/// <param name="count">How many; each is 0 at first.</param>
internal sealed unsafe class NativeFlags(int count) : IDisposable
{
    /// <summary>The flags.</summary>
    private readonly uint* flags = (uint*)NativeMemory.AllocZeroed((nuint)count, sizeof(uint));

    /// <summary>What a flag is now.</summary>
    /// <param name="index">Which.</param>
    /// <returns>0, or 1 once the server wrote it.</returns>
    public uint this[int index] => Volatile.Read(ref flags[index]);

    /// <summary>A flag's address, for the call.</summary>
    /// <param name="index">Which.</param>
    /// <returns>The address.</returns>
    public nint At(int index) => (nint)(flags + index);

    /// <summary>Frees them: the servers that write them must be gone.</summary>
    public void Dispose() => NativeMemory.Free(flags);
}

/// <summary>A server for tests of lent content: it listens for what its clients speak, and one function answers every request, called by whoever answers.</summary>
internal sealed class LoanServer : IDisposable
{
    /// <summary>The library's server, for what this one has no word for.</summary>
    public nint Pointer => handled?.Pointer ?? ringed!.Pointer;

    /// <summary>What its clients speak.</summary>
    private readonly LentOver over;

    /// <summary>HTTPS' configuration, or null.</summary>
    private readonly HttpsConfig? tls;

    /// <summary>QUIC's configuration, or null.</summary>
    private readonly QuicServerConfig? quic;

    /// <summary>The server with a handler, or null.</summary>
    private readonly TestServer? handled;

    /// <summary>The server with a ring, or null.</summary>
    private readonly DeliveryServer? ringed;

    /// <summary>The requests that wait for the thread that answers, and the events for who hears of them.</summary>
    private readonly BlockingCollection<RingEntry> owed = [];

    /// <summary>Who hears of events (httpasm_exchange_watch), or null.</summary>
    private readonly Action<nint>? hears;

    /// <summary>That thread.</summary>
    private readonly Task answering;

    /// <summary>Makes and starts it.</summary>
    /// <param name="over">What its clients speak.</param>
    /// <param name="by">Who answers.</param>
    /// <param name="answer">Answers one request. What it throws, a failed assertion say, is thrown where the server is disposed.</param>
    /// <param name="workers">Its workers.</param>
    /// <param name="idleMs">Its idle timeout (0: the default).</param>
    /// <param name="edit">Changes its options last; null: nothing.</param>
    /// <param name="configure">Changes its QUIC configuration (<see cref="LentOver.Http3"/>); null: nothing.</param>
    /// <param name="hears">Hears of an event that the answering asked for (httpasm_exchange_watch), by its word, wherever requests are answered: on the worker, on the thread that answers, or on the ring's; null: nobody may ask.</param>
    /// <exception cref="InvalidOperationException">It could not be created or started.</exception>
    public unsafe LoanServer(LentOver over, LentBy by, Action<Exchange> answer, uint workers = 1, uint idleMs = 0, TestServer.OptionsEdit? edit = null,
        QuicConfigSetter? configure = null, Action<nint>? hears = null)
    {
        this.over = over;
        this.hears = hears;
        tls = over is LentOver.Http1Tls or LentOver.Http2Tls ? HttpsServerTests.Config() : null;
        quic = over == LentOver.Http3 ? new QuicServerConfig(protocols: ["h3"], configure: configure) : null;
        TestServer.OptionsEdit? udp = quic?.Options();
        nint config = tls?.Pointer ?? 0;
        void Edit(ref ServerOptions o)
        {
            o.Tls = config;
            o.IdleTimeoutMs = idleMs;
            udp?.Invoke(ref o);
            edit?.Invoke(ref o);
        }

        if (by == LentBy.Ring)
        {
            ringed = DeliveryServer.Ringed(64, workers, edit: Edit);
            answering = Task.WhenAll(Enumerable.Range(0, (int)workers).Select(worker => OwnThread.Run(() => TakeAll((uint)worker, answer))));
        }
        else
        {
            handled = new TestServer(x =>
            {
                if (by == LentBy.Handler)
                {
                    Guarded(() => answer(x));
                }
                else if (x.Defer() == 0)
                {
                    owed.Add(new RingEntry { Exchange = x.Pointer });
                }
            }, workers, tls: tls, edit: (ref ServerOptions o) =>
            {
                // (The server's context is its handler's: the event finds this one by its own word. So each word that a test gives is wrapped in one of this server's.)
                if (hears is not null)
                {
                    o.Event = (nint)(delegate* unmanaged[Cdecl]<nint, nint, void>)&OnEvent;
                }

                Edit(ref o);
            });
            heardByWorker = by == LentBy.Handler;
            answering = OwnThread.Run(() =>
            {
                foreach (RingEntry entry in owed.GetConsumingEnumerable())
                {
                    Guarded(() => Take(entry, answer));
                }
            });
        }
    }

    /// <summary>Whether events are heard on the worker itself, as its handler is called.</summary>
    private readonly bool heardByWorker;

    /// <summary>What a server with a handler is told to say with an event: this server, and the test's own word.</summary>
    /// <param name="Server">This server.</param>
    /// <param name="Word">The test's word.</param>
    private sealed record Word(LoanServer Server, nint Said);

    /// <summary>The words that were asked with, kept until the server is gone: an event may come late.</summary>
    private readonly ConcurrentBag<GCHandle> words = [];

    /// <summary>Asks for events of an exchange of this server's (httpasm_exchange_watch).</summary>
    /// <param name="x">The exchange.</param>
    /// <param name="events"><see cref="ExchangeEvents"/>.</param>
    /// <param name="room">How many octets may wait at the most for <see cref="ExchangeEvents.Room"/>.</param>
    /// <param name="word">What the event says to <c>hears</c>.</param>
    /// <returns>Those that are so already, or <see cref="ExchangeEvents.Failed"/>.</returns>
    public uint Watch(Exchange x, uint events, int room = 0, nint word = 0)
    {
        var said = GCHandle.Alloc(new Word(this, word));
        words.Add(said);
        return x.Watch(events, room, GCHandle.ToIntPtr(said));
    }

    /// <summary>An event reached whoever it is for.</summary>
    /// <param name="context">The word that <see cref="Watch"/> gave.</param>
    private static void Heard(nint context)
    {
        var word = (Word)GCHandle.FromIntPtr(context).Target!;
        word.Server.Guarded(() => word.Server.hears!(word.Said));
    }

    /// <summary>httpasm_event_fn, on the worker.</summary>
    /// <param name="context">The server's own context.</param>
    /// <param name="said">The word that <see cref="Watch"/> gave.</param>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static void OnEvent(nint context, nint said)
    {
        LoanServer server = ((Word)GCHandle.FromIntPtr(said).Target!).Server;
        if (server.heardByWorker)
        {
            Heard(said);
        }
        else
        {
            server.Queue(new RingEntry { Context = said });
        }
    }

    /// <summary>Gives the thread that answers something to do, unless the server is on its way out and nobody waits for more.</summary>
    /// <param name="entry">An event.</param>
    private void Queue(RingEntry entry)
    {
        try
        {
            owed.Add(entry);
        }
        catch (InvalidOperationException)
        {
            // (Dispose ended the queue: whoever asked has its request answered.)
        }
    }

    /// <summary>Does what an entry asks for.</summary>
    /// <param name="entry">A request, or an event.</param>
    /// <param name="answer">Answers a request.</param>
    private static void Take(RingEntry entry, Action<Exchange> answer)
    {
        if (entry.Exchange != 0)
        {
            answer(new Exchange(entry.Exchange));
        }
        else
        {
            Heard(entry.Context);
        }
    }

    /// <summary>Its port.</summary>
    public int Port => handled?.Port ?? ringed!.Port;

    /// <summary>What went wrong in answering first, or null.</summary>
    public Exception? Failure { get; private set; }

    /// <summary>Makes a client of its own kind, connected.</summary>
    /// <param name="receiveBuffer">Its socket's receive buffer (TCP; 0: the kernel's own).</param>
    /// <returns>The client.</returns>
    public LoanClient Connect(int receiveBuffer = 0) => new(over, Port, receiveBuffer);

    /// <summary>Makes a client that speaks HTTP/2 frame by frame, in the clear or over TLS as the server does.</summary>
    /// <param name="setting">The client's one setting.</param>
    /// <param name="value">Its value.</param>
    /// <returns>The client, its handshake done.</returns>
    /// <exception cref="InvalidOperationException">The server speaks something else.</exception>
    public H2Connection Connect(int setting, uint value) => over switch
    {
        LentOver.Http2 => new H2Connection(Port, true, (setting, value)),
        LentOver.Http2Tls => TlsVisitor.Connect(Port).Http2((setting, value)),
        _ => throw new InvalidOperationException($"{over} is not HTTP/2"),
    };

    /// <summary>Stops it: a grace of five seconds at the most.</summary>
    public void Stop()
    {
        handled?.Stop();
        ringed?.Stop();
    }

    /// <summary>Ends it, whoever answers first: every request that came is answered by then.</summary>
    /// <exception cref="Xunit.Sdk.XunitException">An assertion failed in answering.</exception>
    public void Dispose()
    {
        owed.CompleteAdding();
        if (handled is not null)
        {
            answering.GetAwaiter().GetResult();
            handled.Dispose();
        }
        else
        {
            ringed!.Stop();                                                 // the takers end behind the last one that came
            answering.GetAwaiter().GetResult();
            ringed.Dispose();
        }

        quic?.Dispose();
        tls?.Dispose();
        owed.Dispose();
        foreach (GCHandle word in words)
        {
            word.Free();
        }

        if (Failure is { } failure)
        {
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Throw(failure);
        }
    }

    /// <summary>Takes a worker's requests from its ring and has each answered, until the server stopped and the ring is empty.</summary>
    /// <param name="worker">The worker.</param>
    /// <param name="answer">Answers one.</param>
    private void TakeAll(uint worker, Action<Exchange> answer)
    {
        var taken = new RingEntry[64];
        while (ringed!.Take(worker, taken, -1) is var n and > 0)
        {
            for (int i = 0; i < n; i++)
            {
                RingEntry entry = taken[i];
                Guarded(() => Take(entry, answer));
            }
        }
    }

    /// <summary>Does something for the server, and keeps what that throws for <see cref="Dispose"/>.</summary>
    /// <param name="what">What to do.</param>
    private void Guarded(Action what)
    {
        try
        {
            what();
        }
        catch (Exception e)
        {
            Failure ??= e;
        }
    }
}

/// <summary>What a <see cref="LoanClient"/> got.</summary>
/// <param name="Status">The status.</param>
/// <param name="Body">The content.</param>
/// <param name="Fields">The answer's fields.</param>
internal sealed record LoanAnswer(int Status, byte[] Body, IReadOnlyList<(string Name, string Value)> Fields)
{
    /// <summary>A field's first value.</summary>
    /// <param name="name">The name (compared without case).</param>
    /// <returns>The value, or null.</returns>
    public string? Field(string name) => Fields.FirstOrDefault(f => f.Name.Equals(name, StringComparison.OrdinalIgnoreCase)).Value;
}

/// <summary>
/// One connection to a <see cref="LoanServer"/>, for whole answers: HTTP/1.1 over a socket or .NET's TLS, HTTP/2 with .NET's own handler, whose windows are its own, and HTTP/3 with the library's
/// QUIC core under the tests' reader.
/// </summary>
internal sealed class LoanClient : IDisposable
{
    /// <summary>HTTP/1.1's connection, or null.</summary>
    private readonly LoanWire? one;

    /// <summary>HTTP/2's client, or null.</summary>
    private readonly HttpClient? two;

    /// <summary>HTTP/3's connection, or null.</summary>
    private readonly H3Client? three;

    /// <summary>The server's address for <see cref="two"/>.</summary>
    private readonly Uri? address;

    /// <summary>Connects (HTTP/2: with the first request).</summary>
    /// <param name="over">What it speaks.</param>
    /// <param name="port">The server's port.</param>
    /// <param name="receiveBuffer">The socket's receive buffer (HTTP/1.1; 0: the kernel's own).</param>
    public LoanClient(LentOver over, int port, int receiveBuffer = 0)
    {
        switch (over)
        {
            case LentOver.Http1 or LentOver.Http1Tls:
                one = new LoanWire(port, over == LentOver.Http1Tls, receiveBuffer);
                break;
            case LentOver.Http2 or LentOver.Http2Tls:
                two = HttpsServerTests.Client(HttpVersion.Version20);
                address = new Uri($"{(over == LentOver.Http2Tls ? "https" : "http")}://127.0.0.1:{port}/");
                break;
            default:
                three = new H3Client(port);
                Assert.True(three.Connect());
                break;
        }
    }

    /// <summary>One request, and its answer whole.</summary>
    /// <param name="target">The request's target.</param>
    /// <param name="method">Its method.</param>
    /// <returns>The answer.</returns>
    /// <exception cref="IOException">The connection ended first.</exception>
    public async Task<LoanAnswer> Get(string target, string method = "GET")
    {
        if (one is not null)
        {
            one.Send($"{method} {target} HTTP/1.1\r\nHost: t\r\n\r\n");
            return one.Read(head: method == "HEAD");
        }

        if (two is not null)
        {
            using var request = new HttpRequestMessage(new HttpMethod(method), new Uri(address!, target)) { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
            using HttpResponseMessage response = await two.SendAsync(request, TestContext.Current.CancellationToken);
            byte[] body = await response.Content.ReadAsByteArrayAsync(TestContext.Current.CancellationToken);
            return new((int)response.StatusCode, body, [.. response.Headers.Concat(response.Content.Headers).Select(f => (f.Key, string.Join(", ", f.Value)))]);
        }

        H3Answer answer = three!.Await(three.Send(H3Client.Request(method, target)), 20_000);
        Assert.True(answer.Fin, $"{target}: the stream ended without its FIN, reset {answer.Reset}");
        return new(answer.Code, answer.Body, [.. (answer.Head ?? []).Select(f => (f.Name, f.Value))]);
    }

    /// <summary>Asks, over HTTP/2, reads a part of the answer and wants no more of it: the stream is reset, and the connection ends with this client.</summary>
    /// <param name="target">The request's target.</param>
    /// <returns>Its end.</returns>
    public async Task GoInTheMiddle(string target)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(address!, target)) { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
        using HttpResponseMessage response = await two!.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, TestContext.Current.CancellationToken);
        await using Stream body = await response.Content.ReadAsStreamAsync(TestContext.Current.CancellationToken);
        await body.ReadExactlyAsync(new byte[300_000], TestContext.Current.CancellationToken);
    }

    /// <summary>Waits until a content is over. Over HTTP/3 that takes the client's acknowledgments: it goes on with the connection meanwhile.</summary>
    /// <param name="lent">The content.</param>
    public void AwaitOver(Lent lent)
    {
        if (three is not null)
        {
            three.Quic.Pump(() => lent.Done != 0, 10_000, "done()");
        }

        Assert.True(lent.IsOver(), $"done() never came for a content of {lent.Length} octets");
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        one?.Dispose();
        two?.Dispose();
        three?.Dispose();
    }
}

/// <summary>A connection of a test's own, in the clear or over .NET's TLS: HTTP/1.1, whose answers it reads octet by octet where a test wants it so, or HTTP/2's frames, whose field blocks it does not look into.</summary>
internal sealed class LoanWire : IDisposable
{
    /// <summary>A stream that counts the TLS records which are read through it: what one of the server's seals put into one record is how it gathers what it sends. For <see cref="SslStream"/>'s synchronous calls
    /// alone.</summary>
    /// <param name="inner">What it reads from and writes to.</param>
    private sealed class RecordStream(Stream inner) : Stream
    {
        /// <summary>The header of the record that begins next, as far as it came.</summary>
        private readonly byte[] header = new byte[5];

        /// <summary>How much of it.</summary>
        private int headed;

        /// <summary>What is still to come of the record at hand.</summary>
        private int left;

        /// <summary>How many records of application data have begun (their type is 23, which TLS 1.3 gives everything that it encrypts).</summary>
        public int Count { get; private set; }

        /// <summary>How long the last record was that came whole, without its header (0: none did).</summary>
        public int Last { get; private set; }

        /// <summary>The length of the record at hand.</summary>
        private int length;

        /// <inheritdoc/>
        public override bool CanRead => true;

        /// <inheritdoc/>
        public override bool CanSeek => false;

        /// <inheritdoc/>
        public override bool CanWrite => true;

        /// <inheritdoc/>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override long Length => throw new NotSupportedException();

        /// <inheritdoc/>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        /// <inheritdoc/>
        public override int Read(Span<byte> buffer)
        {
            int n = inner.Read(buffer);
            foreach (byte octet in buffer[..n])
            {
                if (left > 0)
                {
                    left--;
                    Last = left == 0 ? length : Last;
                    continue;
                }

                header[headed++] = octet;
                if (headed == header.Length)
                {
                    headed = 0;
                    left = length = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(3));
                    Count += header[0] == 23 ? 1 : 0;
                }
            }

            return n;
        }

        /// <inheritdoc/>
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

        /// <inheritdoc/>
        public override void Write(ReadOnlySpan<byte> buffer) => inner.Write(buffer);

        /// <inheritdoc/>
        public override void Write(byte[] buffer, int offset, int count) => inner.Write(buffer, offset, count);

        /// <inheritdoc/>
        public override void Flush() => inner.Flush();

        /// <inheritdoc/>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        /// <inheritdoc/>
        /// <exception cref="NotSupportedException">Always.</exception>
        public override void SetLength(long value) => throw new NotSupportedException();

        /// <inheritdoc/>
        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                inner.Dispose();
            }

            base.Dispose(disposing);
        }
    }

    /// <summary>The socket.</summary>
    private readonly Socket socket;

    /// <summary>What it reads from and writes to: the socket's stream, or TLS over it.</summary>
    private readonly Stream stream;

    /// <summary>What lies between TLS and the socket; null in the clear.</summary>
    private readonly RecordStream? records;

    /// <summary>Whether it speaks HTTP/2.</summary>
    private readonly bool speaksFrames;

    /// <summary>Octets that came and were not taken yet: from <see cref="start"/> to <see cref="end"/>.</summary>
    private byte[] buffer = new byte[1 << 16];

    /// <summary>The first of them, and behind the last.</summary>
    private int start, end;

    /// <summary>Connects, and shakes hands.</summary>
    /// <param name="port">The server's port on 127.0.0.1.</param>
    /// <param name="tls">Whether over TLS 1.3.</param>
    /// <param name="receiveBuffer">The socket's receive buffer, set before it connects (0: the kernel's own): a small one leaves an answer with the server.</param>
    /// <param name="versions">The versions of TLS (default: 1.3).</param>
    /// <param name="http2">Whether it speaks HTTP/2: ALPN's choice over TLS, and its preface with windows of a gibibyte, for each stream and for the connection.</param>
    /// <param name="window">HTTP/2: another first window for each stream.</param>
    /// <param name="maxSegment">The longest segment that it takes (0: the kernel's own). Small ones keep the server's send buffer small, whose size follows from them (<see cref="H2Connection.WithSmallSegments"/>).</param>
    public LoanWire(int port, bool tls, int receiveBuffer = 0, SslProtocols versions = SslProtocols.Tls13, bool http2 = false, uint window = 1 << 30, int maxSegment = 0)
    {
        socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true, ReceiveTimeout = 20_000, SendTimeout = 20_000 };
        if (maxSegment > 0)
        {
            socket.SetRawSocketOption(6, 2, BitConverter.GetBytes(maxSegment));    // TCP_MAXSEG
        }

        if (receiveBuffer > 0)
        {
            socket.ReceiveBufferSize = receiveBuffer;
        }

        socket.Connect(IPAddress.Loopback, port);
        stream = new NetworkStream(socket);
        if (tls)
        {
            stream = records = new RecordStream(stream);
            var ssl = new SslStream(stream, false, (_, _, _, _) => true);
            ssl.AuthenticateAsClient(new SslClientAuthenticationOptions
            {
                TargetHost = "localhost",
                EnabledSslProtocols = versions,
                ApplicationProtocols = [http2 ? SslApplicationProtocol.Http2 : SslApplicationProtocol.Http11],
            });
            stream = ssl;
        }

        speaksFrames = http2;
        if (http2)
        {
            byte[] first = new byte[6];
            first[1] = 4;                                                   // SETTINGS_INITIAL_WINDOW_SIZE
            BinaryPrimitives.WriteUInt32BigEndian(first.AsSpan(2), window);
            stream.Write([.. H2Connection.Preface, .. Frame(H2Connection.Settings, 0, 0, first), .. Frame(H2Connection.WindowUpdate, 0, 0, [0x40, 0, 0, 0])]);
        }
    }

    /// <summary>Its own port, by which the server's socket for it is found (<see cref="OwnSocket.Find"/>).</summary>
    public int LocalPort => ((IPEndPoint)socket.LocalEndPoint!).Port;

    /// <summary>Over TLS: how many records of application data the server has sent, as far as they were read, those of its handshake and its tickets among them. In the clear 0.</summary>
    public int Records => records?.Count ?? 0;

    /// <summary>Over TLS: how long the last record was that came whole, without its header. An alert of TLS 1.3's, close_notify among them, has 19 octets: its two, their type and the seal. In the clear 0.</summary>
    public int LastRecord => records?.Last ?? 0;

    /// <summary>Sends a frame of HTTP/2's.</summary>
    /// <param name="type">Its type.</param>
    /// <param name="flags">Its flags.</param>
    /// <param name="id">Its stream.</param>
    /// <param name="payload">Its payload, shorter than 256 octets.</param>
    public void SendFrame(int type, int flags, int id, byte[] payload) => stream.Write(Frame(type, flags, id, payload));

    /// <summary>Sends frames in one piece: what a server reads at once, it judges before it sends anything.</summary>
    /// <param name="frames">The frames (<see cref="Frame"/>, <see cref="Request"/>), one behind the other.</param>
    public void SendTogether(params byte[][] frames) => stream.Write([.. frames.SelectMany(frame => frame)]);

    /// <summary>A frame of HTTP/2's.</summary>
    /// <param name="type">Its type.</param>
    /// <param name="flags">Its flags.</param>
    /// <param name="id">Its stream, below 256.</param>
    /// <param name="payload">Its payload, shorter than 256 octets.</param>
    /// <returns>Its octets.</returns>
    public static byte[] Frame(int type, int flags, int id, byte[] payload) => [0, 0, (byte)payload.Length, (byte)type, (byte)flags, 0, 0, 0, (byte)id, .. payload];

    /// <summary>A request over HTTP/2: GET, without a content.</summary>
    /// <param name="id">The stream.</param>
    /// <param name="path">The path.</param>
    /// <returns>Its HEADERS frame.</returns>
    public static byte[] Request(int id, string path) => Frame(H2Connection.Headers, H2Connection.EndHeaders | H2Connection.EndStream, id,
        [0x82, 0x86, 0x04, (byte)path.Length, .. Encoding.ASCII.GetBytes(path), 0x01, 0x01, (byte)'t']);  // GET, http, :path and :authority as literals

    /// <summary>Reads a frame of HTTP/2's.</summary>
    /// <returns>The frame; null: the server ended the connection, between two frames.</returns>
    /// <exception cref="IOException">It ended inside one, or 20 seconds passed without an octet.</exception>
    public H2Frame? ReadFrame()
    {
        byte[] head = new byte[9];
        int first = ReadSome(head);
        if (first == 0)
        {
            return null;
        }

        ReadExactly(head.AsSpan(first));
        byte[] payload = new byte[head[0] << 16 | head[1] << 8 | head[2]];
        ReadExactly(payload);
        return new(head[3], head[4], (head[5] & 0x7F) << 24 | head[6] << 16 | head[7] << 8 | head[8], payload);
    }

    /// <summary>Asks for something over HTTP/2.</summary>
    /// <param name="id">The stream.</param>
    /// <param name="path">The path.</param>
    public void Ask(int id, string path) => stream.Write(Request(id, path));

    /// <summary>Sends something that asks for nothing, for who wants to know whether the connection is there still: a letter over HTTP/1.1, and over HTTP/2 an empty frame of a type that nobody knows, which has to be passed over (RFC 9113 5.5).</summary>
    /// <remarks>It is read, perhaps: an HTTP/2 connection is while content that was lent is on its way over it. (Until 2027-01-02 it was letters there too. Nine of them are a frame that is too long, so the server gave the connection up in the middle of the answer: less was left
    /// to take, and the time for that was shorter.)</remarks>
    /// <exception cref="IOException">There is no connection any more.</exception>
    public void Nudge()
    {
        if (speaksFrames)
        {
            SendFrame(0xFE, 0, 0, []);
        }
        else
        {
            Send("x");
        }
    }

    /// <summary>Sends text as Latin-1.</summary>
    /// <param name="text">The text.</param>
    public void Send(string text) => stream.Write(Encoding.Latin1.GetBytes(text));

    /// <summary>Ends this side's sending: the server reads the end, and may answer still.</summary>
    public void ShutdownSend() => socket.Shutdown(SocketShutdown.Send);

    /// <summary>Reads one answer: its head, and the content that its Content-Length says.</summary>
    /// <param name="head">It answers a HEAD: no content follows.</param>
    /// <returns>The answer.</returns>
    /// <exception cref="IOException">The connection ended before it was whole, or 20 seconds passed without an octet.</exception>
    public LoanAnswer Read(bool head = false)
    {
        (int status, List<(string Name, string Value)> fields) = ReadHead();
        string? length = fields.FirstOrDefault(f => f.Name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase)).Value;
        byte[] body = new byte[head || status is < 200 or 204 or 304 ? 0 : int.Parse(length ?? "0", CultureInfo.InvariantCulture)];
        ReadExactly(body);
        return new(status, body, fields);
    }

    /// <summary>Reads an answer's head alone; its content follows (<see cref="ReadExactly"/>).</summary>
    /// <returns>The status and the fields.</returns>
    /// <exception cref="IOException">The connection ended before it was whole.</exception>
    public (int Status, List<(string Name, string Value)> Fields) ReadHead()
    {
        int length;
        while ((length = buffer.AsSpan(start, end - start).IndexOf("\r\n\r\n"u8)) < 0)
        {
            if (!Fill())
            {
                throw new IOException($"the connection ended after {end - start} octets of a head");
            }
        }

        string[] lines = Encoding.Latin1.GetString(buffer, start, length).Split("\r\n");
        start += length + 4;
        return (int.Parse(lines[0].Split(' ')[1], CultureInfo.InvariantCulture), [.. lines[1..].Select(line => (line[..line.IndexOf(':')], line[(line.IndexOf(':') + 1)..].Trim()))]);
    }

    /// <summary>Reads so many octets.</summary>
    /// <param name="into">What they go into: as many as it holds.</param>
    /// <exception cref="IOException">The connection ended first.</exception>
    public void ReadExactly(Span<byte> into)
    {
        for (int had = 0; had < into.Length;)
        {
            int n = ReadSome(into[had..]);
            had += n > 0 ? n : throw new IOException($"the connection ended after {had} of {into.Length} octets");
        }
    }

    /// <summary>Reads what there is.</summary>
    /// <param name="into">What it goes into.</param>
    /// <returns>How many octets; 0: the server ended the connection.</returns>
    public int ReadSome(Span<byte> into)
    {
        if (start < end)
        {
            int n = Math.Min(into.Length, end - start);
            buffer.AsSpan(start, n).CopyTo(into);
            start += n;
            return n;
        }

        return stream.Read(into);
    }

    /// <summary>Puts octets back that were read, so that they come again, first: for a test that counted octets where the next reader wants frames.</summary>
    /// <param name="octets">The octets: all that was read since the connection began, or since a frame's end.</param>
    /// <exception cref="InvalidOperationException">There are others that came and were not taken yet.</exception>
    public void PutBack(byte[] octets)
    {
        if (start != end)
        {
            throw new InvalidOperationException("others wait already");
        }

        (buffer, start, end) = (octets, 0, octets.Length);
    }

    /// <summary>Whether the server ends the connection now, in order: nothing more comes, and no reset.</summary>
    /// <returns>True for an end; false for more octets.</returns>
    public bool Ended() => start == end && stream.Read(new byte[1]) == 0;

    /// <summary>Ends the connection with a reset.</summary>
    public void Abort()
    {
        socket.LingerState = new LingerOption(true, 0);
        socket.Close();
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        stream.Dispose();
        socket.Dispose();
    }

    /// <summary>Reads more behind what is there.</summary>
    /// <returns>False at the end.</returns>
    private bool Fill()
    {
        if (start == end)
        {
            start = end = 0;
        }
        else if (end == buffer.Length)
        {
            buffer = [.. buffer.AsSpan(start, end - start), .. new byte[buffer.Length]];
            (start, end) = (0, end - start);
        }

        int n = stream.Read(buffer, end, buffer.Length - end);
        end += n;
        return n > 0;
    }
}
