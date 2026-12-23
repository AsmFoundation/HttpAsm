namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C4g) The network that stopped .NET's uploads (2026-12-23), for a sender of the library's: every packet with a stream's first octets is
/// lost, each copy of them, until the peer acknowledged so many of those behind them. A receiver that holds what its flow control let come (RFC
/// 9000 2.2) acknowledges them, and the first octets' next copy makes the stream whole; one that drops them never does, and the test's wait for
/// the answer ends in its timeout.
/// </summary>
/// <param name="sender">The connection that sends the stream; judged on the thread that runs it.</param>
/// <param name="fromClient">It is the client's.</param>
/// <param name="stream">The stream.</param>
/// <param name="behind">The octets behind the first ones that must be acknowledged before a copy of the first ones passes.</param>
internal sealed unsafe class FirstLost(QuicEndpoint sender, bool fromClient, ulong stream, ulong behind)
{
    /// <summary>What the datagrams before this one left: the packet numbers.</summary>
    private readonly QuicWire.Track track = new();

    /// <summary>The datagrams lost.</summary>
    public int Lost { get; private set; }

    /// <summary>A copy of the first octets passed.</summary>
    public bool Passed { get; private set; }

    /// <summary>Judges a datagram the sender just made: <see cref="QuicUdpClient.DropOutgoing"/>, <see cref="RawH3Origin.LoseSent"/> or
    /// <see cref="H3ScriptServer.LoseSent"/>.</summary>
    /// <param name="datagram">The datagram.</param>
    /// <returns>True when it is lost.</returns>
    public bool Judge(byte[] datagram)
    {
        bool first = QuicWire.Sent(datagram, fromClient, sender, 8, track).Any(p => p.Frames.Any(f =>
            f.Type is >= 0x08 and <= 0x0f && f.V1 == stream && f.V2 == 0 && f.Data is { Length: > 0 }));
        if (!first)
        {
            return false;
        }

        if (Passed || QuicLoss.AckedBehind(sender.Connection, stream) >= behind)
        {
            Passed = true;
            return false;
        }

        Lost++;
        return true;
    }
}
