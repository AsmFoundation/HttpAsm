using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

namespace HttpAsm.Tests;

/// <summary>
/// x509-limbo (C2SP's X.509 path validation suite, pinned by tests/tools.sh; M3 step 6g): every one
/// of its cases through the library as a TLS client meets a chain - the case's trusted
/// certificates in a trust store (each an anchor, self-signed or not, as limbo means them), the
/// peer certificate and the untrusted intermediates as the received list, httpasm_chain_verify at
/// the case's time for its purpose (the engines' when it names none: serverAuth for a server's
/// chain, clientAuth for a client's), then its constraints on the end entity (keyUsage) and the
/// peer's name through 6e's identity functions - and each verdict held to limbo's, unless
/// data/limbo/deviations.tsv lists the case with the verdict this library gives and why. A listed
/// case whose verdict now agrees with limbo's fails too (the list is stale: the entry goes), as a
/// listed case whose verdict moved does: every difference is a decision on record, never drift.
/// </summary>
public sealed unsafe class LimboTests
{
    /// <summary>
    /// The time a case without one is validated at: the pin's commit time (2026-11-17T15:57:29Z),
    /// inside every such case's validity - limbo means "now", which would make the suite's verdicts
    /// move with the calendar (OpenSSL's limbo harness skips time checks instead: X509_V_FLAG_NO_CHECK_TIME).
    /// </summary>
    private static readonly long PinTime = DateTimeOffset.Parse("2026-11-17T15:57:29Z", System.Globalization.CultureInfo.InvariantCulture).ToUnixTimeSeconds();

    /// <summary>HTTPASM_PATH_STRICT: every case is validated under RFC 5280's profile.</summary>
    private const uint Strict = 16;

    /// <summary>HTTPASM_PATH_DEPTH: a case's max_chain_depth bounds the intermediates.</summary>
    private const uint Depth = 32;

    /// <summary>
    /// Every case agrees with limbo's expected result, or is listed in data/limbo/deviations.tsv
    /// with the verdict the library gives (and why); no listed case agrees, and no listed case's
    /// verdict moved. The message names every difference (up to 60) with the library's reason.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-1-p5", "RFC5280-6-p2")]
    public void AgreesWithLimboOrSaysWhy()
    {
        Platform.RequireLinuxX64();
        Dictionary<string, (bool Success, string Reason)> listed = Deviations();
        var problems = new List<string>();
        int cases = 0, agreed = 0, deviated = 0;
        List<(LimboCase Case, bool Success, string Why)> all = Results.Value;
        foreach ((LimboCase c, bool success, string why) in all)
        {
            cases++;
            bool agrees = success == c.ExpectSuccess;
            if (listed.TryGetValue(c.Id, out (bool Success, string Reason) entry))
            {
                if (agrees)
                {
                    problems.Add($"{c.Id}: listed, but now agrees with limbo ({Verdict(success)}): the entry is stale");
                }
                else if (entry.Success != success)
                {
                    problems.Add($"{c.Id}: listed as {Verdict(entry.Success)}, now {Verdict(success)} ({why})");
                }
                else
                {
                    deviated++;
                }
            }
            else if (agrees)
            {
                agreed++;
            }
            else
            {
                problems.Add($"{c.Id}: expected {Verdict(c.ExpectSuccess)}, got {Verdict(success)} ({why}; features [{string.Join(", ", c.Features)}])");
            }
        }

        foreach (string id in listed.Keys.Except(all.Select(r => r.Case.Id)))
        {
            problems.Add($"{id}: listed, but limbo has no such case");
        }

        Assert.True(cases > 9000, $"only {cases} cases read: not the pinned suite");
        Assert.True(problems.Count == 0,
            $"{cases} cases: {agreed} agree, {deviated} listed; {problems.Count} problems:\n" + string.Join('\n', problems.Take(60)));
    }

    /// <summary>
    /// The differential against OpenSSL's verify (M3 step 6g): data/limbo/openssl-3.5.9.tsv holds
    /// OpenSSL 3.5.9's verdict on every case, put to it as the library is asked here
    /// (tests/limbo/openssl.py: -x509_strict, -partial_chain, the time, the purpose, the name, the
    /// depth). The file names every case of the pinned suite and no other; where the library and
    /// OpenSSL disagree, limbo's verdict decides - siding with the library (OpenSSL's own
    /// deviation, counted here), or with OpenSSL, when the case must be one of
    /// data/limbo/deviations.tsv's: no disagreement with OpenSSL is left unexplained.
    /// </summary>
    [Fact]
    public void AgreesWithOpenSslWhereLimboSidesWithIt()
    {
        Platform.RequireLinuxX64();
        Dictionary<string, (bool Success, string Message)> openssl = OpenSslVerdicts();
        Dictionary<string, (bool Success, string Reason)> listed = Deviations();
        List<(LimboCase Case, bool Success, string Why)> all = Results.Value;
        var problems = new List<string>();
        int agree = 0, opensslAlone = 0, oursListed = 0;
        foreach ((LimboCase c, bool success, string why) in all)
        {
            if (!openssl.TryGetValue(c.Id, out (bool Success, string Message) theirs))
            {
                problems.Add($"{c.Id}: no OpenSSL verdict (regenerate the file: tests/limbo/openssl.py)");
                continue;
            }

            if (theirs.Success == success)
            {
                agree++;
            }
            else if (success == c.ExpectSuccess)
            {
                opensslAlone++;                     // OpenSSL's deviation from limbo: the library sides with limbo
            }
            else if (listed.ContainsKey(c.Id))
            {
                oursListed++;                       // the library's documented deviation; OpenSSL sides with limbo
            }
            else
            {
                problems.Add($"{c.Id}: OpenSSL {Verdict(theirs.Success)} as limbo, the library {Verdict(success)} ({why}) - not listed");
            }
        }

        foreach (string id in openssl.Keys.Except(all.Select(r => r.Case.Id)))
        {
            problems.Add($"{id}: an OpenSSL verdict for no case of the pinned suite");
        }

        Assert.True(problems.Count == 0,
            $"{agree} agree with OpenSSL, {opensslAlone} OpenSSL's own deviations, {oursListed} the library's listed ones; "
            + $"{problems.Count} problems:\n" + string.Join('\n', problems.Take(60)));
    }

    /// <summary>
    /// Writes every case that does not agree with limbo, as deviations.tsv lines with the
    /// library's verdict and reason, to HTTPASM_LIMBO_WRITE (a file): the start of a curation,
    /// never the list itself (each line's reason is replaced by the decision behind it); and, when
    /// HTTPASM_LIMBO_WRITE_OPENSSL names a file, every case the library and OpenSSL answer
    /// differently: "id TAB ours TAB OpenSSL's TAB limbo's TAB OpenSSL's message TAB the library's
    /// reason" - the differential's record; and, when HTTPASM_LIMBO_WRITE_REASONS names a file,
    /// every case in that form - where both refuse, the two reasons side by side, so a verdict
    /// that agrees for another reason than OpenSSL's (an ML-DSA case refused for its key's kind,
    /// not its keyUsage) can be told apart. Explicit: run it with -method when the library or a
    /// pin changes.
    /// </summary>
    /// <exception cref="InvalidOperationException">HTTPASM_LIMBO_WRITE is not set.</exception>
    [Fact(Explicit = true)]
    public void WritesTheDifferences()
    {
        Platform.RequireLinuxX64();
        string path = Environment.GetEnvironmentVariable("HTTPASM_LIMBO_WRITE")
            ?? throw new InvalidOperationException("HTTPASM_LIMBO_WRITE: the file to write");
        var lines = new List<string>();
        foreach ((LimboCase c, bool success, string why) in Results.Value)
        {
            if (success != c.ExpectSuccess)
            {
                lines.Add($"{c.Id}\t{Verdict(success)}\t{why}; features [{string.Join(", ", c.Features)}]");
            }
        }

        File.WriteAllLines(path, lines);
        string? opensslPath = Environment.GetEnvironmentVariable("HTTPASM_LIMBO_WRITE_OPENSSL");
        if (opensslPath is not null)
        {
            Dictionary<string, (bool Success, string Message)> openssl = OpenSslVerdicts();
            File.WriteAllLines(opensslPath, Results.Value
                .Where(r => openssl.TryGetValue(r.Case.Id, out (bool Success, string Message) o) && o.Success != r.Success)
                .Select(r => $"{r.Case.Id}\t{Verdict(r.Success)}\t{Verdict(openssl[r.Case.Id].Success)}\t{Verdict(r.Case.ExpectSuccess)}"
                    + $"\t{openssl[r.Case.Id].Message}\t{r.Why}"));
        }

        string? reasonsPath = Environment.GetEnvironmentVariable("HTTPASM_LIMBO_WRITE_REASONS");
        if (reasonsPath is not null)
        {
            Dictionary<string, (bool Success, string Message)> openssl = OpenSslVerdicts();
            File.WriteAllLines(reasonsPath, Results.Value
                .Where(r => openssl.ContainsKey(r.Case.Id))
                .Select(r => $"{r.Case.Id}\t{Verdict(r.Success)}\t{Verdict(openssl[r.Case.Id].Success)}\t{Verdict(r.Case.ExpectSuccess)}"
                    + $"\t{openssl[r.Case.Id].Message}\t{r.Why}"));
        }
    }

    /// <summary>
    /// Every case's verdict under the gate's settings, made once per process: both tests read
    /// the same pass (about five seconds at the best tier).
    /// </summary>
    private static readonly Lazy<List<(LimboCase Case, bool Success, string Why)>> Results = new(() =>
        [.. Cases().Select(c =>
        {
            (bool success, string why) = Run(c);
            return (c, success, why);
        })]);

    /// <summary>
    /// data/limbo/openssl-3.5.9.tsv: OpenSSL's verdict on every case ("id TAB SUCCESS|FAILURE TAB
    /// its first error line", "#" comments left out), as tests/limbo/openssl.py wrote it.
    /// </summary>
    /// <returns>The verdicts by id.</returns>
    /// <exception cref="InvalidDataException">A line without its three fields, or an id twice.</exception>
    private static Dictionary<string, (bool Success, string Message)> OpenSslVerdicts()
    {
        var verdicts = new Dictionary<string, (bool, string)>(StringComparer.Ordinal);
        foreach (string line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "data", "limbo", "openssl-3.5.9.tsv")))
        {
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            string[] fields = line.Split('\t');
            if (fields.Length != 3 || fields[1] is not ("SUCCESS" or "FAILURE") || !verdicts.TryAdd(fields[0], (fields[1] == "SUCCESS", fields[2])))
            {
                throw new InvalidDataException($"openssl-3.5.9.tsv: a line that is not \"id TAB verdict TAB message\", or an id twice: {line}");
            }
        }

        return verdicts;
    }

    /// <summary>A verdict's word, as limbo writes it.</summary>
    /// <param name="success">Whether the chain was taken.</param>
    /// <returns>"SUCCESS" or "FAILURE".</returns>
    private static string Verdict(bool success) => success ? "SUCCESS" : "FAILURE";

    /// <summary>One limbo testcase, as this harness uses it.</summary>
    /// <param name="Id">Its id.</param>
    /// <param name="Features">Its features (optional behavior it tests).</param>
    /// <param name="Client">CLIENT validation (a server judging a client's chain), else SERVER.</param>
    /// <param name="Trusted">The trusted certificates (DER).</param>
    /// <param name="Received">The peer certificate, then the untrusted intermediates (DER).</param>
    /// <param name="Time">The validation time (seconds since 1970), or null.</param>
    /// <param name="KeyUsage">The key usages the end entity must allow (limbo's names).</param>
    /// <param name="Purposes">The extended key usages asked (limbo's names or OIDs).</param>
    /// <param name="PeerKind">The expected peer name's kind (DNS, IP, RFC822), or null.</param>
    /// <param name="PeerName">Its value, or null.</param>
    /// <param name="MaxDepth">max_chain_depth, or null.</param>
    /// <param name="Crls">The CRLs the case supplies (DER), consulted since step 7a (RFC 5280 6.3).</param>
    /// <param name="ExpectSuccess">limbo's verdict: SUCCESS.</param>
    private sealed record LimboCase(string Id, string[] Features, bool Client, byte[][] Trusted, byte[][] Received, long? Time,
        string[] KeyUsage, string[] Purposes, string? PeerKind, string? PeerName, int? MaxDepth, byte[][] Crls, bool ExpectSuccess);

    /// <summary>The pinned limbo.json (tests/tools.sh's), or the test ends (Vectors.Path's rule).</summary>
    /// <returns>Its path.</returns>
    private static string LimboPath() => Vectors.Path("limbo/limbo.json");

    /// <summary>The suite's cases (read once per call: 41 MB of JSON, about half a second).</summary>
    /// <returns>Each case, in the file's order.</returns>
    /// <exception cref="InvalidDataException">A certificate that is not PEM.</exception>
    private static List<LimboCase> Cases()
    {
        using var document = JsonDocument.Parse(File.ReadAllBytes(LimboPath()));
        var cases = new List<LimboCase>();
        foreach (JsonElement t in document.RootElement.GetProperty("testcases").EnumerateArray())
        {
            string[] Strings(string name) => t.TryGetProperty(name, out JsonElement e) && e.ValueKind == JsonValueKind.Array
                ? [.. e.EnumerateArray().Select(x => x.GetString() ?? "")]
                : [];
            string? kind = null, value = null;
            if (t.TryGetProperty("expected_peer_name", out JsonElement peer) && peer.ValueKind == JsonValueKind.Object)
            {
                kind = peer.GetProperty("kind").GetString();
                value = peer.GetProperty("value").GetString();
            }

            long? time = t.TryGetProperty("validation_time", out JsonElement when) && when.ValueKind == JsonValueKind.String
                ? DateTimeOffset.Parse(when.GetString()!, System.Globalization.CultureInfo.InvariantCulture).ToUnixTimeSeconds()
                : null;
            int? depth = t.TryGetProperty("max_chain_depth", out JsonElement d) && d.ValueKind == JsonValueKind.Number ? d.GetInt32() : null;
            cases.Add(new LimboCase(
                t.GetProperty("id").GetString()!,
                Strings("features"),
                t.GetProperty("validation_kind").GetString() == "CLIENT",
                [.. Strings("trusted_certs").Select(Pem)],
                [Pem(t.GetProperty("peer_certificate").GetString()!), .. Strings("untrusted_intermediates").Select(Pem)],
                time,
                Strings("key_usage"),
                Strings("extended_key_usage"),
                kind,
                value,
                depth,
                [.. Strings("crls").Select(Pem)],
                t.GetProperty("expected_result").GetString() == "SUCCESS"));
        }

        return cases;
    }

    /// <summary>A PEM block's DER (limbo's certificates and, 7a, CRLs: one block each).</summary>
    /// <param name="pem">The block's text.</param>
    /// <returns>Its octets.</returns>
    /// <exception cref="InvalidDataException">No PEM block.</exception>
    private static byte[] Pem(string pem)
    {
        int begin = pem.IndexOf("-----BEGIN ", StringComparison.Ordinal);
        int start = begin < 0 ? -1 : pem.IndexOf('\n', begin);
        int end = pem.IndexOf("-----END ", StringComparison.Ordinal);
        if (start < 0 || end < start)
        {
            throw new InvalidDataException("a certificate or CRL that is not PEM");
        }

        return Convert.FromBase64String(string.Concat(pem[start..end].Where(ch => !char.IsWhiteSpace(ch))));
    }

    /// <summary>
    /// data/limbo/deviations.tsv: "id TAB SUCCESS|FAILURE TAB reason" per line ("#" comments and
    /// blank lines left out): the cases this library answers otherwise than limbo, with its
    /// verdict.
    /// </summary>
    /// <returns>The entries by id.</returns>
    /// <exception cref="InvalidDataException">A line without the three fields, a verdict of
    /// another word, an id listed twice, or a reason left empty.</exception>
    private static Dictionary<string, (bool Success, string Reason)> Deviations()
    {
        var entries = new Dictionary<string, (bool, string)>(StringComparer.Ordinal);
        foreach (string line in File.ReadLines(Path.Combine(AppContext.BaseDirectory, "data", "limbo", "deviations.tsv")))
        {
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            string[] fields = line.Split('\t');
            if (fields.Length != 3 || fields[1] is not ("SUCCESS" or "FAILURE") || fields[2].Trim().Length == 0
                || !entries.TryAdd(fields[0], (fields[1] == "SUCCESS", fields[2])))
            {
                throw new InvalidDataException($"deviations.tsv: a line that is not \"id TAB verdict TAB reason\", or an id twice: {line}");
            }
        }

        return entries;
    }

    /// <summary>
    /// One case through the library, in the engines' order (tls/verify.asm, 6g): the anchors into
    /// a store (an anchor the store refuses - a key it cannot use - is left out, as a client's
    /// bundle leaves it); the end entity's names against the peer name first (a DNS-ID by
    /// httpasm_identity_dns, an IP-ID by httpasm_identity_ip; an RFC822 name, which TLS never asks
    /// for, is not checked), as a client judges them before any search; then the chain built and
    /// validated (httpasm_chain_verify: the case's time, or <see cref="PinTime"/>; the purpose it
    /// names, else the engines' - serverAuth for SERVER validation, clientAuth for CLIENT); then the
    /// end entity's keyUsage against the case's key_usage. The verdict is the order's no matter
    /// what (every check must pass); the reason a refusal gives is the first that fails.
    /// </summary>
    /// <param name="c">The case.</param>
    /// <returns>Whether the chain was taken, and why not (the path error, or the check that refused).</returns>
    /// <exception cref="InvalidOperationException">The store refused its own room.</exception>
    private static (bool Success, string Why) Run(LimboCase c)
    {
        nuint room = Native.TrustStoreRoom((nuint)Math.Max(1, c.Trusted.Length), (nuint)Math.Max(1, c.Trusted.Sum(a => a.Length)));
        void* storeRoom = NativeMemory.Alloc(room);
        var copies = new byte*[c.Received.Length];
        var lengths = new nuint[c.Received.Length];
        nuint size = Native.ChainWork((nuint)c.Received.Length);
        // past HTTPASM_CHAIN_MAX the size is SIZE_MAX: the library judges the count first, so a
        // token room serves (the verdict is LENGTH)
        nuint allocation = size == nuint.MaxValue ? 1 : Math.Max(size, 1);
        void* work = NativeMemory.AlignedAlloc(allocation, 64);
        try
        {
            TrustStore store;
            if (Native.TrustStoreInit(&store, storeRoom, room) != 0)
            {
                throw new InvalidOperationException("the trust store refused its room");
            }

            int refused = 0;
            foreach (byte[] anchor in c.Trusted)
            {
                fixed (byte* a = anchor)
                {
                    refused += Native.TrustStoreAdd(&store, a, (nuint)anchor.Length) < 0 ? 1 : 0;
                }
            }

            for (int i = 0; i < c.Received.Length; i++)
            {
                copies[i] = (byte*)NativeMemory.Alloc((nuint)Math.Max(1, c.Received[i].Length));
                c.Received[i].CopyTo(new Span<byte>(copies[i], c.Received[i].Length));
                lengths[i] = (nuint)c.Received[i].Length;
            }

            (bool named, string unnamed) = Named(c, copies[0], lengths[0]);
            if (!named)
            {
                return (false, unnamed);
            }

            // (7a) the case's CRLs, consulted for every certificate of a path, hard (limbo's harnesses check the
            // chain: OpenSSL's -crl_check_all; webpki's RevocationCheckDepth::Chain with UnknownStatusPolicy::Deny) -
            // a CRL the store refuses stays out of it, and the refusal is part of the reason
            using NativeCrlStore? crls = c.Crls.Length > 0 ? new NativeCrlStore(c.Crls) : null;
            var revocation = new Revocation { Crls = crls is null ? null : crls.Store };
            string crlRefusals = crls is null || crls.Added.All(a => a == 1)
                ? ""
                : $", CRLs added {string.Join(" ", crls.Added)}";
            ChainResult result;
            int status;
            fixed (byte** certificates = copies)
            fixed (nuint* sizes = lengths)
            {
                // the purpose a TLS engine asks (6f): serverAuth for a server's chain, clientAuth
                // for a client's - unless the case names its own (BetterTLS's path building cases
                // count on it: a branch whose intermediate's extKeyUsage lacks serverAuth is a
                // dead end, which an unconstrained purpose would take)
                uint purpose = Purpose(c.Purposes);
                // under RFC 5280's profile (HTTPASM_PATH_STRICT, 16: limbo's own OpenSSL harness
                // runs X509_V_FLAG_X509_STRICT likewise), and the case's max_chain_depth as the
                // bound on intermediates (HTTPASM_PATH_DEPTH, 32)
                var options = new PathOptions
                {
                    Time = c.Time ?? PinTime,
                    Purpose = purpose != 0 ? purpose : c.Client ? 1u << 2 : 1u << 1,
                    Flags = Strict | (c.MaxDepth is null ? 0u : Depth),
                    Depth = (uint)(c.MaxDepth ?? 0),
                    Revocation = crls is null ? null : &revocation,
                };
                status = Native.ChainVerify(&result, &store, certificates, sizes, (nuint)c.Received.Length, &options, work, size);
            }

            if (status != 0)
            {
                string reason = result.Path.Error is 22 or 23 ? $" ({result.Path.Reason})" : "";
                return (false, $"{PathError(result.Path.Error)}{reason} at {result.Path.Index}{(refused > 0 ? $", {refused} anchors refused by the store" : "")}{crlRefusals}");
            }

            return Usages(c, copies[0], lengths[0]);
        }
        finally
        {
            foreach (byte* copy in copies)
            {
                NativeMemory.Free(copy);
            }

            NativeMemory.AlignedFree(work);
            NativeMemory.Free(storeRoom);
        }
    }

    /// <summary>
    /// The end entity's names against the case's peer name, before any path is searched (the
    /// engines' order since 6g): a DNS-ID by httpasm_identity_dns, an IP-ID by
    /// httpasm_identity_ip; no name, or an RFC822 one (which TLS never asks for), passes unread.
    /// </summary>
    /// <param name="c">The case.</param>
    /// <param name="der">The end entity's DER (the received copy).</param>
    /// <param name="length">Its octets.</param>
    /// <returns>Whether it names the peer, and why not (it does not read: the engines'
    /// bad_certificate, as the search's MALFORMED would be).</returns>
    private static (bool Success, string Why) Named(LimboCase c, byte* der, nuint length)
    {
        if (c.PeerKind is not ("DNS" or "IP") || c.PeerName is null)
        {
            return (true, "");
        }

        Certificate certificate;
        X509Extensions extensions;
        if (Native.CertificateRead(&certificate, der, length) != 0 || Native.CertificateExtensions(&extensions, &certificate) != 0)
        {
            return (false, "the end entity does not read");
        }

        byte[] name = Encoding.UTF8.GetBytes(c.PeerName);
        fixed (byte* n = name)
        {
            if (c.PeerKind == "DNS")
            {
                int dns = Native.IdentityDns(&extensions, n, (nuint)name.Length);
                return dns == 1 ? (true, "") : (false, $"identity_dns {dns}");
            }

            byte* address = stackalloc byte[16];
            int family = Native.IpParse(address, n, (nuint)name.Length);
            if (family < 0)
            {
                return (false, "an IP peer name that does not parse");
            }

            int ip = Native.IdentityIp(&extensions, address, (nuint)family);
            return ip == 1 ? (true, "") : (false, $"identity_ip {ip}");
        }
    }

    /// <summary>The end entity's keyUsage after a valid path, against the usages the case asks.</summary>
    /// <param name="c">The case.</param>
    /// <param name="der">The end entity's DER (the received copy).</param>
    /// <param name="length">Its octets.</param>
    /// <returns>Whether it allows them, and why not.</returns>
    private static (bool Success, string Why) Usages(LimboCase c, byte* der, nuint length)
    {
        Certificate certificate;
        X509Extensions extensions;
        if (Native.CertificateRead(&certificate, der, length) != 0 || Native.CertificateExtensions(&extensions, &certificate) != 0)
        {
            return (false, "the end entity does not read after its path did");
        }

        // key_usage: the end entity's keyUsage, when present, must allow each asked (RFC 5280
        // 4.2.1.3; limbo's cases ask for digitalSignature alone, as a TLS 1.3 peer's key needs)
        foreach (string usage in c.KeyUsage)
        {
            uint bit = usage switch
            {
                "digitalSignature" => 1u << 0,
                "contentCommitment" => 1u << 1,
                "keyEncipherment" => 1u << 2,
                "dataEncipherment" => 1u << 3,
                "keyAgreement" => 1u << 4,
                "keyCertSign" => 1u << 5,
                "cRLSign" => 1u << 6,
                "encipherOnly" => 1u << 7,
                "decipherOnly" => 1u << 8,
                _ => 0,
            };
            if (bit == 0 || (extensions.KeyUsage != 0 && (extensions.KeyUsage & bit) == 0))
            {
                return (false, $"keyUsage without {usage}");
            }
        }

        return (true, "");
    }

    /// <summary>The one HTTPASM_EKU_* bit a case names, or 0 when it names none (the caller then
    /// asks the engines' purpose for the validation's kind).</summary>
    /// <param name="purposes">limbo's extended_key_usage (names, or OIDs).</param>
    /// <returns>The bit; the first known one when several are given.</returns>
    private static uint Purpose(string[] purposes)
    {
        foreach (string p in purposes)
        {
            uint bit = p switch
            {
                "serverAuth" or "1.3.6.1.5.5.7.3.1" => 1u << 1,
                "clientAuth" or "1.3.6.1.5.5.7.3.2" => 1u << 2,
                "codeSigning" or "1.3.6.1.5.5.7.3.3" => 1u << 3,
                "emailProtection" or "1.3.6.1.5.5.7.3.4" => 1u << 4,
                "timeStamping" or "1.3.6.1.5.5.7.3.8" => 1u << 5,
                "OCSPSigning" or "1.3.6.1.5.5.7.3.9" => 1u << 6,
                _ => 0,
            };
            if (bit != 0)
            {
                return bit;
            }
        }

        return 0;
    }

    /// <summary>HTTPASM_PATH_ERROR_*'s name.</summary>
    /// <param name="error">The error.</param>
    /// <returns>Its name, or the number for one this table does not know.</returns>
    private static string PathError(int error) => error switch
    {
        0 => "NONE",
        1 => "MALFORMED",
        2 => "UNSIGNED",
        3 => "ALGORITHM",
        4 => "SIGNATURE",
        5 => "KEY",
        6 => "NOT_YET_VALID",
        7 => "EXPIRED",
        8 => "ISSUER",
        9 => "NOT_CA",
        10 => "PATH_LENGTH",
        11 => "KEY_USAGE",
        12 => "NAME",
        13 => "NAME_FORM",
        14 => "POLICY",
        15 => "CRITICAL",
        16 => "PURPOSE",
        17 => "LENGTH",
        18 => "WORK",
        19 => "DUPLICATE",
        20 => "UNTRUSTED",
        21 => "PROFILE",
        22 => "REVOKED",
        23 => "REVOCATION_UNKNOWN",
        _ => error.ToString(System.Globalization.CultureInfo.InvariantCulture),
    };
}
