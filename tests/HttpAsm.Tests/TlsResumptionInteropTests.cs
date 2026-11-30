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
/// real clock, so the engine does too here (TlsTickets.UseRealTime: the library's own
/// CLOCK_REALTIME): 0-RTT is taken only when both sides' ages of a ticket agree (RFC 9846 8.3), and
/// a test clock standing still while a slow machine works (CI's emulated tiers spend seconds on a
/// hello's ML-KEM share) would report an age seconds short of OpenSSL's.
/// </summary>
public sealed class TlsResumptionInteropTests
{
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
        world.UseRealTime();                    // (s_server ages its tickets on the real clock)
        using var server = new TlsClientInteropTests.SServer(TlsOpenSslCliTests.Make("p256"), "-naccept 2 -early_data");
        byte[] session;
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
            Assert.Equal(16384u, BitConverter.ToUInt32(first.Sessions[0], TlsSession.Early));
            session = first.Sessions[0];
            Assert.Equal(0, first.Close());
            driven.Flush();
        }

        using var second = new TlsClientHarness(configure: world.ClientSettings(), session: session, resumeFlags: TlsEngine.ResumeEarlyData);
        Assert.Equal(0, second.InitAnswer);
        TlsClientInteropTests.Connect(server, second, c =>
        {
            Assert.True(c.ConnectedFlags == (TlsEngine.EventResumed | TlsEngine.EventEarlyAccepted), $"flags {c.ConnectedFlags}\n{server.Printed}");
            TlsClientInteropTests.Lines(server, c);
        }, before: c => c.Send(Encoding.ASCII.GetBytes("early from httpasm\n")));
        // s_server writes the early data itself unbuffered and its header through a buffered BIO,
        // read here line by line on another thread: waited for, as every s_server line is (CI's
        // slow tiers saw the header missing at a bare look, after our client had seen the 0-RTT
        // accepted); the whole output in the message when it never comes
        Assert.True(server.WaitFor("Early data received:"), $"s_server printed no early data:\n{server.Printed}");
        Assert.True(server.WaitFor("early from httpasm"), $"s_server printed another early data:\n{server.Printed}");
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
        world.UseRealTime();                    // (s_client ages its ticket on the real clock)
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

            run = TlsOpenSslCliTests.SClient(credential, $"-sess_in {sessionFile}", ["second\n"], configure: settings, inspect: s => resumed = s.Resumed().Answer);
            Assert.Contains("second", run.Out);
            // (once, under a whole suite's load in the coverage gate, this run was a full
            // handshake: s_client's own words then say whether it offered the session at all)
            Assert.True(resumed == 1, $"not resumed ({resumed}):\n{run.Out}\n{run.Err}");

            var seen = new List<TlsServerHarness.Received>();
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
