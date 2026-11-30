using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// Resumption and 0-RTT (M2 step 4e) against OpenSSL, written apart from the engine, over loopback
/// TCP: the engine's client takes openssl s_server's tickets and resumes with them, its early data
/// accepted (s_server -early_data prints it); the engine's server issues tickets openssl s_client
/// saves (-sess_out), resumes s_client with them (-sess_in), and takes its early data
/// (-early_data), the PSKs and binders each side computes checked by the other. OpenSSL reads the
/// real clock, so the world's clocks follow real time here (<see cref="Follow"/>): 0-RTT is taken
/// only when both sides' ages of a ticket agree (RFC 9846 8.3).
/// </summary>
public sealed class TlsResumptionInteropTests
{
    /// <summary>
    /// Moves a world's clocks on by the real time a stopwatch measured since the ticket came,
    /// before a resumption: OpenSSL measures a ticket's age on the real clock (s_server refuses
    /// 0-RTT when the client's age is more than 9 s short of its own, s_client reports its real
    /// age), and a fixed test clock would report 0 - a test that passes only while the machine is
    /// fast (CI's emulated tiers were not: s_server refused our 0-RTT there).
    /// </summary>
    /// <param name="world">The world whose clocks move.</param>
    /// <param name="start">Their reading when the stopwatch started.</param>
    /// <param name="since">The stopwatch, started as the tickets came.</param>
    private static void Follow(TlsTickets world, ulong start, Stopwatch since)
    {
        ulong now = start + (ulong)since.ElapsedMilliseconds;
        world.Server.Now = now;
        world.Client.Now = now;
    }

    /// <summary>
    /// The engine's client against s_server (two connections, -early_data): the first a full
    /// handshake whose tickets (OpenSSL sends two, allowing 16,384 octets of 0-RTT) the client
    /// saves; the second offers the first ticket with early data - s_server prints it as "Early
    /// data received" - and connects RESUMED and EARLY_ACCEPTED; a line goes each way after.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.7.1-2#1", "RFC9846-4.3.10-1", "RFC9846-4.6-2#1")]
    public void ResumesWithOpenSslAndSendsItEarlyData()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        using var server = new TlsClientInteropTests.SServer(TlsOpenSslCliTests.Make("p256"), "-naccept 2 -early_data");
        byte[] session;
        ulong start = world.Client.Now;
        Stopwatch since;
        using (var first = new TlsClientHarness(configure: world.ClientSettings()))
        using (var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp))
        {
            socket.NoDelay = true;
            socket.Connect(IPAddress.Loopback, server.Port);
            var driven = new TlsClientInteropTests.SocketClient(first, socket);
            Assert.True(driven.Until(c => c.Connected), $"not connected: alert {driven.Failed}\n{server.Printed}");
            Assert.Equal(0u, driven.ConnectedFlags);
            TlsClientInteropTests.Lines(server, driven);
            Assert.True(driven.Until(_ => first.Sessions.Count >= 2), $"no tickets: {first.Sessions.Count}\n{server.Printed}");
            since = Stopwatch.StartNew();
            Assert.Equal(16384u, BitConverter.ToUInt32(first.Sessions[0], TlsSession.Early));
            session = first.Sessions[0];
            Assert.Equal(0, first.Close());
            driven.Flush();
        }

        Follow(world, start, since);           // (the ticket's real age, as s_server measures it)
        using var second = new TlsClientHarness(configure: world.ClientSettings(), session: session, resumeFlags: TlsEngine.ResumeEarlyData);
        Assert.Equal(0, second.InitAnswer);
        TlsClientInteropTests.Connect(server, second, c =>
        {
            Assert.True(c.ConnectedFlags == (TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted), $"flags {c.ConnectedFlags}\n{server.Printed}");
            TlsClientInteropTests.Lines(server, c);
        }, before: c => c.Send(Encoding.ASCII.GetBytes("early from httpasm\n")));
        Assert.Contains("Early data received:", server.Printed);
        Assert.Contains("early from httpasm", server.Printed);
        Assert.Equal(2, second.Resumed().Answer);
    }

    /// <summary>
    /// openssl s_client against the engine's server (its tickets sealed under a world's keys, 0-RTT
    /// allowed): the first run saves a session (-sess_out) from the engine's tickets; the second
    /// resumes with it (-sess_in): the server reports resumed (no client certificate behind it);
    /// the third sends early data (-early_data), which the server hands over as EARLY_DATA, and
    /// resumes with 0-RTT accepted. Each run's line comes back.
    /// </summary>
    [Fact]
    [Requirement("RFC9846-4.7.1-1", "RFC9846-4.3.11-8#1", "RFC9846-4.3.10-10#1")]
    public void ResumesOpenSslAndTakesItsEarlyData()
    {
        Platform.RequireLinuxX64();
        using var world = new TlsTickets();
        TlsInteropTests.Credential credential = TlsOpenSslCliTests.Make("p256");
        string directory = Directory.CreateTempSubdirectory("httpasm-resume-").FullName;
        try
        {
            string sessionFile = Path.Combine(directory, "session.pem");
            string earlyFile = Path.Combine(directory, "early.txt");
            File.WriteAllText(earlyFile, "early from openssl\n");
            ConfigSetter settings = world.ServerSettings(maxEarlyData: 16384);
            int resumed = -1;
            TlsOpenSslCliTests.SClientRun run = TlsOpenSslCliTests.SClient(credential, $"-sess_out {sessionFile}", ["first\n"],
                configure: settings, inspect: s => resumed = s.Resumed().Answer);
            Assert.Contains("first", run.Out);
            Assert.Equal(0, resumed);
            Assert.True(File.Exists(sessionFile), $"no session saved:\n{run.Err}");
            var since = Stopwatch.StartNew();       // (s_client ages its ticket on the real clock)
            ulong start = world.Server.Now;

            Follow(world, start, since);

            run = TlsOpenSslCliTests.SClient(credential, $"-sess_in {sessionFile}", ["second\n"], configure: settings, inspect: s => resumed = s.Resumed().Answer);
            Assert.Contains("second", run.Out);
            Assert.Equal(1, resumed);

            var seen = new List<TlsServerHarness.Received>();
            Follow(world, start, since);
            run = TlsOpenSslCliTests.SClient(credential, $"-sess_in {sessionFile} -early_data {earlyFile}", ["third\n"], configure: settings, seen: seen,
                inspect: s => resumed = s.Resumed().Answer);
            Assert.Contains("third", run.Out);
            Assert.Equal(1, resumed);
            Assert.Equal("early from openssl\n", Encoding.ASCII.GetString([.. seen.Where(r => r.Event.Kind == TlsEngine.EventEarlyData).SelectMany(r => r.Data)]));
            TlsServerHarness.Received connected = seen.Single(r => r.Event.Kind == TlsEngine.EventConnected);
            Assert.Equal(TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted, connected.Event.Flags);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }
}
