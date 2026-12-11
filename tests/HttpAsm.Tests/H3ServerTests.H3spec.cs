using System.Diagnostics;
using System.Globalization;
using System.Text.RegularExpressions;

namespace HttpAsm.Tests;

/// <summary>(M4 step 12b) h3spec against the server: kazu-yamamoto's conformance tester for HTTP/3 and QUIC, its own QUIC
/// stack sending what a server must refuse - frames and streams out of place, malformed values, broken QPACK - and
/// judging the error the server closes or resets with.</summary>
public sealed partial class H3ServerTests
{
    /// <summary>
    /// The h3spec cases this server answers by another reading of the RFCs than h3spec's, each skipped (-s) for the
    /// reason given - every one a test of its own here:
    /// <list type="bullet">
    /// <item>A KeyUpdate message after the client's Finished, in the same Handshake-level CRYPTO data: h3spec expects
    /// CRYPTO_ERROR with unexpected_message (RFC 9001 6-5#2); the server closes with PROTOCOL_VIOLATION, RFC 9001
    /// 4.1.3-10.3's MUST - the Finished gives TLS the keys for a higher level while data of the Handshake level is left
    /// unconsumed, which is decided before TLS reads the next message (TlsQuicTests).</item>
    /// <item>A repeated setting identifier unknown to the server (h3spec's own case, not a MUST): RFC 9114 7.2.4-6#2's MAY
    /// is taken for every identifier the server knows (a peer that says two things means neither); the unknown ones are
    /// ignored without a record of them, which would grow with whatever a peer sends (H3FrameTests).</item>
    /// <item>A GOAWAY claiming 2^30 octets of payload and sending none: h3spec accepts H3_EXCESSIVE_LOAD alone; the server
    /// refuses it at its header with H3_FRAME_ERROR, RFC 9114 7.1-5#2's code for a payload with octets after its fields
    /// - one varint can never fill more than 8 (H3FrameTests).</item>
    /// </list>
    /// </summary>
    private static readonly string[] H3specSkipped =
    [
        "KeyUpdate in Handshake",
        "treats a repeated setting identifier",
        "MUST NOT buffer an over-long frame",
    ];

    /// <summary>
    /// h3spec 0.1.15, every case but <see cref="H3specSkipped"/> - 83 of its 86: the server, offering "h3" with 0-RTT,
    /// passes them all - each malformed frame, stream, field section or transport parameter met with the connection or
    /// stream error RFC 9000, 9001, 9114 and 9204 name for it. Four cases stay pending, as h3spec itself decides: a second
    /// control, encoder or decoder stream and a client's push stream cannot be opened against a server that allows a
    /// client the three unidirectional streams it needs and no more. h3spec's whole report goes to the test's output. It runs when HTTPASM_H3SPEC names the binary (tests/tools.sh
    /// fetches the pinned release; tests/run-linux.sh and CI set it); HTTPASM_REQUIRE_H3SPEC=1 makes a missing binary a
    /// failure. h3spec is told not to validate the test's self-signed certificate (-n).
    /// </summary>
    /// <returns>The test.</returns>
    /// <exception cref="InvalidOperationException">The h3spec process could not be started.</exception>
    [Fact]
    [Requirement("RFC9114-4.1.2-4#2", "RFC9114-7.1-5#2")]
    public async Task PassesH3spec()
    {
        Platform.RequireLinuxX64();
        var ct = TestContext.Current.CancellationToken;
        string? h3spec = Environment.GetEnvironmentVariable("HTTPASM_H3SPEC");
        if (string.IsNullOrEmpty(h3spec) || !File.Exists(h3spec))
        {
            const string reason = "h3spec is not installed (HTTPASM_H3SPEC); tests/tools.sh fetches it.";
            if (Environment.GetEnvironmentVariable("HTTPASM_REQUIRE_H3SPEC") == "1")
            {
                Assert.Fail(reason);
            }

            Assert.Skip(reason);
        }

        // (Tickets that allow 0-RTT, on the real clock h3spec's connections run on: its 0-RTT case needs one.)
        using var world = new QuicWorld(Protocols.List(H3Client.Alpn));
        world.Tickets.UseRealTime();
        using var quic = new QuicServerConfig(protocols: ["h3"], tlsSettings: world.Tickets.ServerSettings(0xFFFFFFFF));
        using var server = new TestServer(x => x.Respond(200, "Hello, World!\n", ("Content-Type", "text/plain")), workers: 1,
            edit: quic.Options());
        // (h3spec's own case timeout, 2 s - h2spec's here too: a case expecting an error ends when it comes, but each of
        // the four pending cases waits the whole timeout before h3spec finds its stream was never opened, so -t 10000
        // made a run 13.7 s -> 45.7 s, measured, and the suite runs this at every tier on both backends.)
        List<string> arguments = ["-n"];
        foreach (string skipped in H3specSkipped)
        {
            arguments.AddRange(["-s", skipped]);
        }

        arguments.AddRange(["127.0.0.1", server.Port.ToString(CultureInfo.InvariantCulture)]);
        var start = new ProcessStartInfo(h3spec, arguments)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        using var process = Process.Start(start) ?? throw new InvalidOperationException("h3spec did not start.");
        Task<string> output = process.StandardOutput.ReadToEndAsync(ct);
        Task<string> errors = process.StandardError.ReadToEndAsync(ct);
        // (Every case has h3spec's own 2-second timeout; a run past 5 minutes is killed - its streams then end, and what it
        // printed so far is the failure's message.)
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(TimeSpan.FromMinutes(5));
        bool finished = true;
        try
        {
            await process.WaitForExitAsync(limit.Token);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            finished = false;
            process.Kill(entireProcessTree: true);
        }

        string text = await output + await errors;
        // (The whole report goes to the test's output too: a passing run's log then still shows each case h3spec ran.)
        TestContext.Current.TestOutputHelper?.WriteLine(text);
        Assert.True(finished, "h3spec did not finish in 5 minutes:\n" + text);
        Match summary = H3specSummary().Match(text);
        Assert.True(summary.Success, "No h3spec summary in:\n" + text);
        // (The count is pinned with the binary: 86 cases less the 3 skipped - a skip that matched more than its own case,
        // or a run cut short, shows here rather than passing on fewer cases.)
        Assert.True(summary.Groups[1].Value == "83", "examples other than h3spec 0.1.15's 86 less the 3 skipped:\n" + text);
        Assert.True(summary.Groups[2].Value == "0" && process.ExitCode == 0, text);
        Assert.True(summary.Groups[3].Value == "4", "pending other than the four unidirectional streams':\n" + text);
        Assert.DoesNotContain("0-RTT is not possible", text);
    }

    /// <summary>h3spec's last line (hspec's): "N examples, M failures, K pending" (the pending part only when some are).</summary>
    [GeneratedRegex(@"(\d+) examples?, (\d+) failures?(?:, (\d+) pending)?")]
    private static partial Regex H3specSummary();
}
