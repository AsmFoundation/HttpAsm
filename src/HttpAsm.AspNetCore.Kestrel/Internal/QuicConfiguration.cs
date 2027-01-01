using System.Runtime.InteropServices;
using System.Security.Cryptography;
using HttpAsm.AspNetCore.Kestrel.Interop;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// How an endpoint's connections over QUIC behave, which carry HTTP/3: what a client may have open and on its way at once, and two keys of the server's own.
/// </summary>
/// <remarks>
/// <para>The keys are new with each start. One seals the proofs of their addresses that clients bring back, where many come at once (a Retry), or with their next connection; the other lets a client know that the server which
/// it speaks to has forgotten it. So a client that comes from before a restart proves its address again, and waits out a connection that is no more, as on Kestrel.</para>
/// <para>Workers read it, and connections for as long as they live. Footgun: free it only behind the server.</para>
/// </remarks>
internal sealed unsafe class QuicConfiguration : IDisposable
{
    /// <summary>How many connections a worker holds at once at the most. (Kestrel has no such limit. The library has to have one, for its table: 16 MiB of addresses a worker, of which the kernel gives memory only to what is
    /// used.)</summary>
    internal const uint Connections = 65_536;

    /// <summary>From how many handshakes on that a worker has in progress a new client is asked to prove its address first, which costs it a round trip: whoever sends first packets in the name of others gets no more memory
    /// than these have.</summary>
    /// <remarks>Measured on 2027-01-01, with 100 requests a client: one that has sent its first packets and nothing more holds some 86 KiB (450 are asked for, most of which nothing is ever written to), so 256 hold 22 MiB. A client that means
    /// it is half-way in for one round trip: at 100 milliseconds a worker takes 2,500 new clients a second before the next ones are asked.</remarks>
    internal const uint RetryAbove = 256;

    /// <summary>The most requests that a client may be allowed to have open at once, and the most streams of the other kind. A connection has places for 65,536 streams, 16 of which are the server's own, and each takes memory
    /// from its beginning: some 660 octets are asked for, of which a tenth to a quarter is written to. (By measurement: a client that may have 10,000 requests holds 1.5 MiB of an idle server's.)</summary>
    internal const int Requests = 65_000, Others = 500;

    /// <summary>The streams of a client's own that HTTP/3 has open for good: it could not begin with fewer.</summary>
    private const int OwnStreams = 3;

    /// <summary>The configuration, and behind it, in one block, the two keys.</summary>
    private HttpAsmQuicConfig* _config;
    /// <summary>The block's octets.</summary>
    private readonly nuint _size;

    /// <summary>Makes a configuration.</summary>
    /// <param name="tls">The TLS that connections start with, for HTTP/3, with the room that any other needs which their client's name may lead to: it is this one's to read from here on, and somebody else's to free, behind this.</param>
    /// <param name="requests">How many requests a client may have open at once: 1 to <see cref="Requests"/>.</param>
    /// <param name="streams">How many streams that go one way, up to <see cref="Others"/>; fewer than HTTP/3's three count as those.</param>
    /// <exception cref="NotSupportedException">The library refuses it. (The start has looked at both numbers before.)</exception>
    internal QuicConfiguration(TlsConfiguration tls, int requests, int streams)
    {
        // (The key of the proofs lies at a multiple of 16, for the library loads it with aligned moves: the structure in front has 496 octets, 31 times 16, and the other key 32.)
        nuint resetAt = (nuint)sizeof(HttpAsmQuicConfig), tokenAt = resetAt + 32;
        _size = tokenAt + Native.StructSize(Native.StructAesGcmKey);
        byte* block = (byte*)NativeMemory.AlignedAlloc(_size, 64);
        new Span<byte>(block, (int)_size).Clear();
        _config = (HttpAsmQuicConfig*)block;
        RandomNumberGenerator.Fill(new Span<byte>(block + resetAt, 32));
        Span<byte> token = stackalloc byte[16];
        RandomNumberGenerator.Fill(token);
        fixed (byte* octets = token)
            Native.AesGcmInit(block + tokenAt, octets, 16);
        CryptographicOperations.ZeroMemory(token);
        _config->Flags = Native.QuicServer;
        _config->TlsServer = tls.Pointer;
        // As on Kestrel QUIC has no idle timeout of this side's: it would end a connection without a word, whose client waits in silence for an answer that takes the app longer. Whom nobody need wait for any longer the
        // limits say (NativeServer.TimesOf), and a client may have a timeout of its own. As over TCP a client may send 16 MiB on a connection that nobody has read yet, and 256 KiB of them for one request.
        _config->MaxData = 16 << 20;
        _config->MaxStreamDataBidiRemote = 256 << 10;
        _config->MaxStreamDataUni = 64 << 10;
        _config->MaxStreamsBidi = (ulong)requests;
        _config->MaxStreamsUni = (ulong)Math.Max(OwnStreams, streams);
        // (Each by its number in RFC 9000 18.2, as they stand above. What is not said counts as none.)
        _config->Present = 1ul << 0x04 | 1ul << 0x06 | 1ul << 0x07 | 1ul << 0x08 | 1ul << 0x09;
        _config->FirstVersion = Native.QuicVersion1;
        _config->SecondVersion = Native.QuicVersion2;
        _config->Random = Native.FunctionOf("httpasm_tls_random");
        _config->ResetKey = block + resetAt;
        _config->TokenKey = block + tokenAt;
        if (Native.QuicConfigInit(_config) != 0)
        {
            Dispose();
            throw new NotSupportedException($"HttpAsm's QUIC refuses connections with {requests} requests and {streams} other streams of a client's at once.");
        }
    }

    /// <summary>The configuration as the library takes it.</summary>
    internal HttpAsmQuicConfig* Pointer => _config;

    /// <summary>Wipes the keys, and frees all of it. Footgun: only once no connection can read it any more.</summary>
    public void Dispose()
    {
        if (_config == null)
            return;
        CryptographicOperations.ZeroMemory(new Span<byte>(_config, (int)_size));
        NativeMemory.AlignedFree(_config);
        _config = null;
    }
}
