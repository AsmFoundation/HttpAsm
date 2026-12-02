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
            DateTime firstEnded = DateTime.UtcNow;

            run = TlsOpenSslCliTests.SClient(credential, $"-sess_in {sessionFile}", ["second\n"], configure: settings, inspect: s => resumed = s.Resumed().Answer);
            Assert.Contains("second", run.Out);
            // Twice under the coverage gate's whole-suite load (M2 step 4f4's, 2026-11-30, and
            // 2026-12-03's at v1 on io_uring) this run was a full handshake, passing every time
            // alone. s_client's -brief summary does not say whether it offered the session, so the
            // failure shows what it held - the saved session as openssl reads it: its ticket, the
            // ticket's lifetime hint, its start time and timeout - and how long after the first
            // run, by the real clock both sides read (WSL steps it every few seconds).
            if (resumed != 1)
            {
                Assert.Fail($"not resumed ({resumed}), {(DateTime.UtcNow - firstEnded).TotalMilliseconds:F0} ms after the first run "
                    + $"ended:\n{run.Out}\n{run.Err}\nthe session s_client offered from:\n{SessionText(sessionFile)}");
            }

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

    /// <summary>
    /// A saved session as OpenSSL reads it (<c>openssl sess_id -noout -text</c>): whether it holds
    /// a ticket, the ticket's lifetime hint, its start time and timeout - what decides whether
    /// s_client offers it. Called only to explain a failure, so it never throws: what cannot be
    /// read is said in the text instead.
    /// </summary>
    /// <param name="sessionFile">The PEM session s_client wrote with <c>-sess_out</c>.</param>
    /// <returns>openssl's text, its error output after it, or why there is none.</returns>
    private static string SessionText(string sessionFile)
    {
        try
        {
            var start = new System.Diagnostics.ProcessStartInfo("openssl", $"sess_id -in {sessionFile} -noout -text")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            using var p = System.Diagnostics.Process.Start(start)!;
            Task<string> output = p.StandardOutput.ReadToEndAsync();
            Task<string> error = p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit(10000))
            {
                p.Kill();
                return "(openssl sess_id did not end in 10 s)";
            }

            return output.Result + error.Result;
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or IOException or InvalidOperationException)
        {
            // no openssl to run (Win32Exception), a pipe that broke, a process gone: the failure's
            // own message stands without this part
            return $"(openssl sess_id could not run: {e.Message})";
        }
    }
}
