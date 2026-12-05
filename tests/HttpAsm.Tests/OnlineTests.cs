using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using static HttpAsm.Tests.Ocsps;
using static HttpAsm.Tests.Revocations;

namespace HttpAsm.Tests;

/// <summary>
/// The online verification (M3 step 7d: online.asm's httpasm_online_* and httpasm_chain_verify_online): path building
/// that fetches what its verdict lacks - an OCSP response from the certificate's responder, its distribution points'
/// CRLs, its missing issuer from caIssuers - from a loopback responder the test PKI's certificates name, behind the
/// online object's cache: what is fetched kept for the next verification, what decided nothing dropped, the bounds
/// (fetches, octets) kept, the flags (CACHED, NO_OCSP, NO_CRLS, NO_ISSUERS) and the soft rule honored.
/// </summary>
public sealed unsafe class OnlineTests
{
    /// <summary>HTTPASM_PATH_ERROR_UNTRUSTED.</summary>
    private const int Untrusted = 20;

    /// <summary>HTTPASM_PATH_ERROR_WORK.</summary>
    private const int Work = 18;

    /// <summary>HTTPASM_PATH_ERROR_LENGTH.</summary>
    private const int Length = 17;

    /// <summary>HTTPASM_ONLINE_* bits.</summary>
    private const uint NoOcsp = 1, NoCrls = 2, NoIssuers = 4, Cached = 8;

    /// <summary>HTTPASM_FETCH_ALLOW_LOOPBACK: the responder lives on 127.0.0.1.</summary>
    private const uint AllowLoopback = 1;

    /// <summary>-EINVAL.</summary>
    private const int Einval = -22;

    /// <summary>
    /// A PKI whose certificates name a loopback responder - a root (the anchor), a CA and a leaf, each CA and the leaf
    /// with an authorityInfoAccess (its OCSP responder at /ocsp/&lt;name&gt;, its issuer at /&lt;issuer&gt;.cer) and a
    /// cRLDistributionPoints (/&lt;issuer&gt;.crl) - and the responder, answering each request by the longest route
    /// that starts its target (an OCSP GET's base64 follows the responder's path): by default every CRL and response
    /// current and good, the CA's certificate at /ca.cer; 404 for anything else.
    /// </summary>
    private sealed class OnlinePki : IDisposable
    {
        /// <summary>The routes: a target's prefix and its reply.</summary>
        private readonly ConcurrentDictionary<string, FetchResponder.Reply> routes = new();

        /// <summary>Starts the responder, makes the PKI naming it, and serves the default answers.</summary>
        /// <param name="leafExtensions">The leaf's extensions instead of its authorityInfoAccess and
        /// cRLDistributionPoints (given the PKI, for its <see cref="Url"/>).</param>
        /// <param name="caExtensions">The CA's extensions beside <see cref="Pki.CaExtensions"/>, instead of its
        /// authorityInfoAccess and cRLDistributionPoints.</param>
        public OnlinePki(Func<OnlinePki, X509Extension[]>? leafExtensions = null, Func<OnlinePki, X509Extension[]>? caExtensions = null)
        {
            Responder = new FetchResponder(Answer);
            Root = Pki.Root("CN=Online Root");
            Ca = Root.Issue("CN=Online CA", [.. Pki.CaExtensions(), .. caExtensions?.Invoke(this) ?? [AuthorityInfoAccess([Url("/ocsp/ca")], [Url("/root.cer")]),
                DistributionPoints(new Point([Gn.Uri(Url("/root.crl"))]))]]);
            Leaf = Ca.IssueLeaf("CN=Online Leaf", leafExtensions?.Invoke(this) ?? [AuthorityInfoAccess([Url("/ocsp/leaf")], [Url("/ca.cer")]),
                DistributionPoints(new Point([Gn.Uri(Url("/ca.crl"))]))]);
            Leaf2 = Ca.IssueLeaf("CN=Online Leaf 2", AuthorityInfoAccess([Url("/ocsp/second")], [Url("/ca.cer")]),
                DistributionPoints(new Point([Gn.Uri(Url("/ca.crl"))])));
            Serve("/root.crl", Crl(Root));
            Serve("/ca.crl", Crl(Ca));
            Serve("/ocsp/leaf", Response(Ca, Single(Leaf, Ca)));
            Serve("/ocsp/ca", Response(Root, Single(Ca, Root)));
            Serve("/ocsp/second", Response(Ca, Single(Leaf2, Ca)));
            Serve("/ca.cer", Ca.Der);
            Serve("/root.cer", Root.Der);
        }

        /// <summary>The responder.</summary>
        public FetchResponder Responder { get; }

        /// <summary>The anchor.</summary>
        public Cert Root { get; }

        /// <summary>The CA the root issued.</summary>
        public Cert Ca { get; }

        /// <summary>The end entity the CA issued.</summary>
        public Cert Leaf { get; }

        /// <summary>A second end entity of the CA (its responder at /ocsp/second).</summary>
        public Cert Leaf2 { get; }

        /// <summary>The URL of a path on the responder.</summary>
        /// <param name="path">The path, "/" first.</param>
        /// <returns>The http URL.</returns>
        public string Url(string path) => $"http://127.0.0.1:{Responder.Port}{path}";

        /// <summary>Serves a body (a 200, Content-Length) at a prefix.</summary>
        /// <param name="prefix">The targets it answers.</param>
        /// <param name="body">The body.</param>
        public void Serve(string prefix, byte[] body) => routes[prefix] = FetchResponder.Reply.Ok(body);

        /// <summary>Serves a reply at a prefix.</summary>
        /// <param name="prefix">The targets it answers.</param>
        /// <param name="reply">The reply.</param>
        public void Serve(string prefix, FetchResponder.Reply reply) => routes[prefix] = reply;

        /// <summary>Answers 500 at a prefix - a responder that fails - every longer route under it removed (the longest
        /// route answers: a route left under the prefix would still be served).</summary>
        /// <param name="prefix">The targets it answers.</param>
        public void Fail(string prefix)
        {
            foreach (string route in routes.Keys.Where(r => r.StartsWith(prefix, StringComparison.Ordinal)))
            {
                routes.TryRemove(route, out _);
            }

            routes[prefix] = FetchResponder.Reply.Of("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n");
        }

        /// <summary>The requests whose target starts with a prefix, so far.</summary>
        /// <param name="prefix">The prefix.</param>
        /// <returns>Their count.</returns>
        public int Hits(string prefix) => Responder.Requests.Count(r => r.Target.StartsWith(prefix, StringComparison.Ordinal));

        /// <summary>Stops the responder, disposes the keys.</summary>
        public void Dispose()
        {
            Responder.Dispose();
            Leaf2.Dispose();
            Leaf.Dispose();
            Ca.Dispose();
            Root.Dispose();
        }

        /// <summary>The longest route starting the request's target, or a 404.</summary>
        /// <param name="request">The request.</param>
        /// <returns>The reply.</returns>
        private FetchResponder.Reply Answer(FetchResponder.Received request)
        {
            foreach ((string prefix, FetchResponder.Reply reply) in routes.OrderByDescending(r => r.Key.Length))
            {
                if (request.Target.StartsWith(prefix, StringComparison.Ordinal))
                {
                    return reply;
                }
            }

            return FetchResponder.Reply.Of("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
        }
    }

    /// <summary>An online object, destroyed at disposal.</summary>
    private sealed class Online : IDisposable
    {
        /// <summary>Creates one that may fetch from loopback (the responder's address), unless told otherwise.</summary>
        /// <param name="flags">HTTPASM_ONLINE_*.</param>
        /// <param name="maxFetches">max_fetches (0: the default, 4).</param>
        /// <param name="maxOctets">max_octets (0: the default, 64 MiB).</param>
        /// <param name="maxBody">max_body (0: the default, 16 MiB).</param>
        /// <param name="loopback">Whether the fetch policy opens loopback.</param>
        public Online(uint flags = 0, uint maxFetches = 0, ulong maxOctets = 0, uint maxBody = 0, bool loopback = true)
        {
            var options = new OnlineOptions { Flags = flags, MaxFetches = maxFetches, MaxOctets = maxOctets, MaxBody = maxBody };
            options.Fetch.Flags = loopback ? AllowLoopback : 0;
            options.Fetch.TimeoutMs = 5000;
            int error = 0;
            Handle = Native.OnlineCreate(&options, &error);
            Assert.True(Handle != 0, $"httpasm_online_create: {error}");
        }

        /// <summary>The object.</summary>
        public nint Handle { get; }

        /// <summary>Its numbers now.</summary>
        public OnlineStats Stats
        {
            get
            {
                OnlineStats stats;
                Native.OnlineStatsGet(Handle, &stats);
                return stats;
            }
        }

        /// <summary>Destroys it.</summary>
        public void Dispose() => Native.OnlineDestroy(Handle);
    }

    /// <summary>A verification's answer as plain values.</summary>
    /// <param name="Status">0, -1, -2.</param>
    /// <param name="Error">result.path.error.</param>
    /// <param name="Index">result.path.index.</param>
    /// <param name="Ocsp">result.path.ocsp.</param>
    /// <param name="Order">The path (or the kept one) as indices into the list, empty without one.</param>
    private sealed record Answer(int Status, int Error, int Index, int Ocsp, int[] Order)
    {
        /// <summary>The path's indices, space-separated.</summary>
        public string Path => string.Join(' ', Order);
    }

    /// <summary>
    /// httpasm_chain_verify_online over received certificates under the PKI's root, at <see cref="Pki.Now"/> (or the
    /// time given), with revocation judged hard for every certificate unless told otherwise, the stapled responses
    /// given, a work room of httpasm_online_work's size (or the size given) filled with 0xA5 first - nothing the
    /// verification did not write may be read there.
    /// </summary>
    /// <param name="online">The object.</param>
    /// <param name="p">The PKI (its root the anchor).</param>
    /// <param name="received">The received certificates, the end entity first.</param>
    /// <param name="flags">The revocation flags (HTTPASM_REVOCATION_*).</param>
    /// <param name="revocation">Whether revocation is asked at all.</param>
    /// <param name="time">The verification's time.</param>
    /// <param name="stapled">OCSP responses given with the chain.</param>
    /// <param name="workSize">The work room's size instead of httpasm_online_work's.</param>
    /// <returns>The answer.</returns>
    private static Answer Verify(Online online, OnlinePki p, byte[][] received, uint flags = 0, bool revocation = true, long? time = null,
        byte[][]? stapled = null, nuint? workSize = null)
    {
        nuint room = Native.TrustStoreRoom(1, (nuint)p.Root.Der.Length);
        void* storeRoom = NativeMemory.Alloc(room);
        var copies = new byte*[received.Length];
        var lengths = new nuint[received.Length];
        nuint size = workSize ?? Native.OnlineWork((nuint)received.Length);
        void* work = NativeMemory.AlignedAlloc(size == nuint.MaxValue || size == 0 ? 1 : size, 64);
        // (7d3b) the room filled with 0xA5 first: the verification must read nothing in it it did not write (a fresh
        // allocation's zeros would hide a read of an index it never set)
        NativeMemory.Fill(work, size == nuint.MaxValue || size == 0 ? 1 : size, 0xA5);
        using NativeOcsp? ocsp = stapled is null ? null : new NativeOcsp(stapled);
        try
        {
            TrustStore store;
            Assert.Equal(0, Native.TrustStoreInit(&store, storeRoom, room));
            fixed (byte* a = p.Root.Der)
            {
                Assert.True(Native.TrustStoreAdd(&store, a, (nuint)p.Root.Der.Length) >= 0);
            }

            for (int i = 0; i < received.Length; i++)
            {
                copies[i] = (byte*)NativeMemory.Alloc((nuint)received[i].Length);
                received[i].CopyTo(new Span<byte>(copies[i], received[i].Length));
                lengths[i] = (nuint)received[i].Length;
            }

            var judge = new Revocation { Flags = flags };
            ocsp?.Fill(ref judge);
            fixed (byte** certificates = copies)
            fixed (nuint* sizes = lengths)
            {
                var options = new PathOptions { Time = time ?? Pki.Now, Revocation = revocation ? &judge : null };
                ChainResult result;
                int status = Native.ChainVerifyOnline(&result, online.Handle, &store, certificates, sizes, (nuint)received.Length, &options,
                    (byte*)work, size);
                int[] order = result.Order is null ? [] : [.. new ReadOnlySpan<uint>(result.Order, (int)result.Length).ToArray().Select(i => (int)i)];
                return new Answer(status, result.Path.Error, result.Path.Index, result.Path.Ocsp, order);
            }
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
    /// The ABI: httpasm_online_options and httpasm_online_stats registered (struct ids 75, 76: 64 and 56 octets; the table
    /// goes on with M3 step 8a's structs, whose class checks it and the table's end); the
    /// work room the searches' for the list's longest (count and HTTPASM_ONLINE_ISSUERS, HTTPASM_CHAIN_MAX at most) and
    /// one fixed part beside (the state and four 16 KiB issuers' copies); SIZE_MAX for 0 and past 64.
    /// </summary>
    [Fact]
    public void RegistersItsStructsAndItsWorkRoom()
    {
        Platform.RequireLinuxX64();
        Assert.Equal((uint)sizeof(OnlineOptions), Native.StructSize(75));
        Assert.Equal(64u, Native.StructSize(75));
        Assert.Equal((uint)sizeof(OnlineStats), Native.StructSize(76));
        Assert.Equal(56u, Native.StructSize(76));
        Assert.Equal(nuint.MaxValue, Native.OnlineWork(0));
        Assert.Equal(nuint.MaxValue, Native.OnlineWork(65));
        nuint fixedPart = Native.OnlineWork(1) - Native.ChainWork(5);
        Assert.True(fixedPart >= 4 * 16384, $"{fixedPart}");
        Assert.Equal(Native.ChainWork(6) + fixedPart, Native.OnlineWork(2));
        Assert.Equal(Native.ChainWork(64) + fixedPart, Native.OnlineWork(60));
        Assert.Equal(Native.ChainWork(64) + fixedPart, Native.OnlineWork(64));     // the list's most: 64
    }

    /// <summary>
    /// httpasm_online_create takes the defaults with NULL options and refuses (-EINVAL, NULL) a reserved field set, an
    /// unknown flag, the fetch options' reserved field or unknown flag, and a max_body past max_octets; destroy takes
    /// NULL.
    /// </summary>
    [Fact]
    public void RefusesSettingsItCannotTake()
    {
        Platform.RequireLinuxX64();
        int error = 0;
        nint defaults = Native.OnlineCreate(null, &error);
        Assert.True(defaults != 0);
        OnlineStats stats;
        Native.OnlineStatsGet(defaults, &stats);
        Assert.Equal(default, stats);
        Native.OnlineDestroy(defaults);
        Native.OnlineDestroy(0);
        foreach (Func<OnlineOptions, OnlineOptions> breaks in new Func<OnlineOptions, OnlineOptions>[]
        {
            o => { o.Reserved[0] = 1; return o; },
            o => { o.Reserved[2] = 1; return o; },
            o => { o.Flags = 0x10; return o; },
            o => { o.Fetch.Reserved = 1; return o; },
            o => { o.Fetch.Flags = 0x20; return o; },
            o => { o.MaxOctets = 1000; o.MaxBody = 1001; return o; },
            o => { o.MaxOctets = 1000; return o; },          // the default max_body, 16 MiB, past it
        })
        {
            OnlineOptions options = breaks(default);
            error = 0;
            Assert.Equal(0, Native.OnlineCreate(&options, &error));
            Assert.Equal(Einval, error);
        }

        var fits = new OnlineOptions { MaxOctets = 1000, MaxBody = 1000 };
        nint taken = Native.OnlineCreate(&fits, null);
        Assert.True(taken != 0);
        Native.OnlineDestroy(taken);
        // a refusal with no error pointer: NULL, nothing written
        var flagged = new OnlineOptions { Flags = 0x10 };
        Assert.Equal(0, Native.OnlineCreate(&flagged, null));
    }

    /// <summary>
    /// The cache's store grows by rebuilding when a CRL does not fit its room (httpasm_crl_store_add's -2): three CRLs of
    /// 12,000 entries each (about 400 KB, each in scope for one leaf alone: its issuing distribution point names its
    /// URI), fetched by three verifications - the first making the room, the next ones filling it until one does not
    /// fit and the store is rebuilt larger with all three - every verdict valid, every CRL kept; the room is the last
    /// rebuild's: twice what every CRL it held needed, their entries counted (httpasm_crl_store_room), 1 MiB at least.
    /// </summary>
    [Fact]
    public void RebuildsTheStoreLargerWhenItsRoomIsFull()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        p.Fail("/ocsp/");
        var leaves = new List<Cert>();
        var crls = new List<byte[]>();
        try
        {
            for (int i = 0; i < 3; i++)
            {
                string path = $"/big{i}.crl";
                leaves.Add(p.Ca.IssueLeaf($"CN=Online Big {i}", DistributionPoints(new Point([Gn.Uri(p.Url(path))]))));
                CrlEntrySpec[] entries = [.. Enumerable.Range(0, 12000).Select(k => Entry([0x01, (byte)i, (byte)(k >> 8), (byte)k], 1))];
                crls.Add(Crl(p.Ca, entries, extensions: [Idp([Gn.Uri(p.Url(path))])]));
                p.Serve(path, crls[^1]);
            }

            using var online = new Online();
            foreach (Cert leaf in leaves)
            {
                Answer answer = Verify(online, p, [leaf.Der, p.Ca.Der], flags: EndEntity);
                Assert.True(answer is { Status: 0 }, answer.ToString());
            }

            Assert.Equal((3ul, 0ul, 3ul), (online.Stats.Entries, online.Stats.Dropped, online.Stats.Crls));
            // the last rebuild's room - after the first CRL, the second or the third, whichever did not fit - and one that
            // holds all three
            ulong[] rooms = [.. Enumerable.Range(1, 3).Select(k => Math.Max(1ul << 20,
                2 * (ulong)Native.CrlStoreRoom((nuint)k, (nuint)(12000 * k), (nuint)crls.Take(k).Sum(c => c.Length))))];
            Assert.Contains(online.Stats.Room, rooms);
            Assert.True(online.Stats.Room >= rooms[2] / 2, $"a room of {online.Stats.Room} for all three's {rooms[2] / 2}");
            foreach (Cert leaf in leaves)
            {
                Assert.Equal(0, Verify(online, p, [leaf.Der, p.Ca.Der], flags: EndEntity).Status);
            }

            Assert.Equal(3ul, online.Stats.Fetches);                    // each CRL fetched once, all three kept
        }
        finally
        {
            foreach (Cert leaf in leaves)
            {
                leaf.Dispose();
            }
        }
    }

    /// <summary>
    /// A chain whose statuses nothing given determines: each certificate's responder asked (the leaf's request to its
    /// CA's responder, the CA's to the root's), the verdict valid, both responses kept - three searches: one at first,
    /// one after each response taken; a second verification answers from the cache, fetching nothing; the end
    /// entity's word the cache's response (path.ocsp past the caller's none).
    /// </summary>
    [Fact]
    [Requirement("RFC9919-4.1-1#1", "RFC9919-4.1-1#2", "RFC9919-7.1-1")]
    public void AsksTheRespondersAndKeepsTheirAnswers()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        using var online = new Online();
        Answer first = Verify(online, p, [p.Leaf.Der, p.Ca.Der]);
        Assert.True(first is { Status: 0, Error: 0 }, first.ToString());
        Assert.Equal((1, 1, 0, 0), (p.Hits("/ocsp/leaf"), p.Hits("/ocsp/ca"), p.Hits("/ca.crl"), p.Hits("/root.crl")));
        Assert.Equal(new OnlineStats { Entries = 2, Octets = online.Stats.Octets, Fetches = 2, Dropped = 0, Searches = 3 }, online.Stats);
        // the end entity's word: the response taken second - path validation judges the CA (the anchor's issued
        // certificate) first, so the CA's response was the first one taken
        Assert.Equal(1, first.Ocsp);
        int requests = p.Responder.Requests.Count;
        Answer second = Verify(online, p, [p.Leaf.Der, p.Ca.Der]);
        Assert.True(second is { Status: 0, Error: 0 }, second.ToString());
        Assert.Equal(requests, p.Responder.Requests.Count);
        Assert.Equal(2ul, online.Stats.Fetches);
        Assert.Equal(4ul, online.Stats.Searches);                       // (the cache's answers taken before one search)
        Assert.Equal(0, second.Ocsp);                                   // (the leaf's, taken first)
    }

    /// <summary>
    /// (M3 step 10a) RFC 9919 4.2: a certificate's signature is verified before its status is asked of anyone. The
    /// leaf's signature broken (its last octet changed: the certificate still reads), the verdict is the signature's
    /// (HTTPASM_PATH_ERROR_SIGNATURE, the leaf named) and nothing is asked about the leaf - neither its responder nor
    /// its CRL. Path validation judges from the anchor down, each certificate's signature before its status: the
    /// first search ends at the CA's status (its signature verified), which is fetched and kept - one fetch, one
    /// entry - and the second ends at the leaf's signature, before its status: two searches, nothing more.
    /// </summary>
    [Fact]
    [Requirement("RFC9919-4.2-1#1", "RFC9919-4.2-1#2")]
    public void AsksNoResponderForAChainItCannotVerify()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        using var online = new Online();
        byte[] leaf = (byte[])p.Leaf.Der.Clone();
        leaf[^1] ^= 0x01;
        Answer answer = Verify(online, p, [leaf, p.Ca.Der]);
        Assert.True(answer is { Status: -1, Error: 4, Index: 0 }, answer.ToString());       // HTTPASM_PATH_ERROR_SIGNATURE
        Assert.Equal((0, 0, 1), (p.Hits("/ocsp/leaf"), p.Hits("/ca.crl"), p.Hits("/ocsp/ca")));
        Assert.True((online.Stats.Entries, online.Stats.Fetches, online.Stats.Searches) == (1, 1, 2),
            $"{online.Stats.Entries} entries, {online.Stats.Fetches} fetches, {online.Stats.Searches} searches");
    }

    /// <summary>
    /// The cache's responses join the first search when the certificates chain as they most likely do: each one under
    /// the next in the list (its subject the certificate's issuer name) and under the trust store's anchors of that
    /// name - [leaf, CA] and [leaf, sub-CA, CA], fetched once (three and four searches), then verified again in one
    /// search each, nothing fetched. A list in another order takes the guess for the certificates it fits ([leaf, an
    /// unrelated certificate, CA]: the CA's response at once, the leaf's when its status is the verdict - two searches).
    /// A response the cache holds that decides nothing at this verification's moment (its thisUpdate a day ahead) is
    /// taken, tried and not asked for again in it, and stays kept - it decided when it was fetched: the CRLs decide.
    /// </summary>
    [Fact]
    public void TakesTheCachesAnswersBeforeTheFirstSearch()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        using (var online = new Online(NoCrls))
        {
            Assert.Equal(0, Verify(online, p, [p.Leaf.Der, p.Ca.Der]).Status);
            Assert.Equal(3ul, online.Stats.Searches);
            Assert.Equal(0, Verify(online, p, [p.Leaf.Der, p.Ca.Der]).Status);
            Assert.Equal((4ul, 2ul), (online.Stats.Searches, online.Stats.Fetches));
            // another order: [leaf, a stranger, CA] - the leaf's next is no issuer of it (a name of another length, and
            // one of the issuer's length that differs in its octets)
            using Cert stranger = Pki.Root("CN=Online Stranger Between");
            Assert.Equal(0, Verify(online, p, [p.Leaf.Der, stranger.Der, p.Ca.Der]).Status);
            Assert.Equal((6ul, 2ul), (online.Stats.Searches, online.Stats.Fetches));
            using Cert twin = Pki.Root("CN=Online CB");
            Assert.Equal(0, Verify(online, p, [p.Leaf.Der, twin.Der, p.Ca.Der]).Status);
            Assert.Equal((8ul, 2ul), (online.Stats.Searches, online.Stats.Fetches));
            // the root in the list too: the CA's response found under its next (the root) and again under the anchor -
            // one key, taken once; and a list holding octets that are no certificate, passed over
            Assert.Equal(0, Verify(online, p, [p.Leaf.Der, p.Ca.Der, p.Root.Der]).Status);
            Assert.Equal((9ul, 2ul), (online.Stats.Searches, online.Stats.Fetches));
            Assert.Equal(0, Verify(online, p, [p.Leaf.Der, p.Ca.Der, [0x30, 0x00]]).Status);
            Assert.Equal((10ul, 2ul), (online.Stats.Searches, online.Stats.Fetches));
        }

        // [leaf, sub-CA, CA]: three responders
        using Cert sub = p.Ca.Issue("CN=Online Sub CA", [.. Pki.CaExtensions(), AuthorityInfoAccess([p.Url("/ocsp/sub")], [])]);
        using Cert deep = sub.IssueLeaf("CN=Online Deep Leaf", AuthorityInfoAccess([p.Url("/ocsp/deep")], []));
        p.Serve("/ocsp/sub", Response(p.Ca, Single(sub, p.Ca)));
        p.Serve("/ocsp/deep", Response(sub, Single(deep, sub)));
        using (var online = new Online(NoCrls))
        {
            Assert.Equal(0, Verify(online, p, [deep.Der, sub.Der, p.Ca.Der]).Status);
            Assert.Equal((4ul, 3ul), (online.Stats.Searches, online.Stats.Fetches));
            Assert.Equal(0, Verify(online, p, [deep.Der, sub.Der, p.Ca.Der]).Status);
            Assert.Equal((5ul, 3ul), (online.Stats.Searches, online.Stats.Fetches));
        }

        // a cached response not yet valid at this verification's moment: taken, deciding nothing, not asked for
        // again, not dropped - the CA's CRL decides the leaf
        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(Pki.Now);
        p.Serve("/ocsp/leaf", Response(p.Ca, Single(p.Leaf, p.Ca) with { ThisUpdate = now.AddDays(1), NextUpdate = now.AddDays(7) }));
        using (var later = new Online())
        {
            Assert.Equal(0, Verify(later, p, [p.Leaf.Der, p.Ca.Der], flags: EndEntity, time: Pki.Now + 2 * 86400).Status);
            int asked = p.Hits("/ocsp/leaf"), crls = p.Hits("/ca.crl");
            Answer earlier = Verify(later, p, [p.Leaf.Der, p.Ca.Der], flags: EndEntity);
            Assert.True(earlier is { Status: 0 }, earlier.ToString());
            Assert.Equal((asked, crls + 1), (p.Hits("/ocsp/leaf"), p.Hits("/ca.crl")));
            Assert.Equal((2ul, 0ul), (later.Stats.Entries, later.Stats.Dropped));
        }
    }

    /// <summary>
    /// When the responders fail (500), the distribution points' CRLs decide: each certificate's CRL fetched once and
    /// kept, the verdict valid; a revoked leaf the CA's CRL lists is REVOKED (its reason the entry's).
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.2.1.13-p5#1", "RFC9919-4.1-2#2")]
    public void FallsBackToTheCrlsWhenTheRespondersFail()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        p.Fail("/ocsp/");
        using (var online = new Online())
        {
            Answer valid = Verify(online, p, [p.Leaf.Der, p.Ca.Der]);
            Assert.True(valid is { Status: 0, Error: 0 }, valid.ToString());
            Assert.Equal((1, 1), (p.Hits("/ca.crl"), p.Hits("/root.crl")));
            Assert.Equal(2ul, online.Stats.Entries);
        }

        p.Serve("/ca.crl", Crl(p.Ca, [Entry(p.Leaf, 1)]));
        using (var online = new Online())
        {
            Answer revoked = Verify(online, p, [p.Leaf.Der, p.Ca.Der]);
            Assert.True(revoked is { Status: -1, Error: Revoked, Index: 0 }, revoked.ToString());
        }
    }

    /// <summary>
    /// The responder's word decides when it is the issuer's: a revoked leaf is REVOKED by the CA's response, and that
    /// response is kept (it decided) beside the CA's own good one.
    /// </summary>
    [Fact]
    public void FindsTheRevocationTheResponderStates()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        p.Serve("/ocsp/leaf", Response(p.Ca, Single(p.Leaf, p.Ca, StatusRevoked, 1)));
        using var online = new Online();
        Answer revoked = Verify(online, p, [p.Leaf.Der, p.Ca.Der]);
        Assert.True(revoked is { Status: -1, Error: Revoked, Index: 0 }, revoked.ToString());
        Assert.Equal((2ul, 0ul), (online.Stats.Entries, online.Stats.Dropped));
    }

    /// <summary>
    /// An answer that decides nothing is not kept: the leaf's responder answers with a response no authorized key
    /// signed (an on-path forger's) - the leaf's status still undetermined after it, so it is dropped - and the CA's CRL
    /// then decides. A second verification asks the forger no more (its CRL is in the cache).
    /// </summary>
    [Fact]
    public void DropsAnAnswerThatDecidesNothing()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        using Cert forger = Pki.Root("CN=Forger");
        p.Serve("/ocsp/leaf", Response(forger, Single(p.Leaf, p.Ca)));
        using var online = new Online();
        Answer answer = Verify(online, p, [p.Leaf.Der, p.Ca.Der]);
        Assert.True(answer is { Status: 0, Error: 0 }, answer.ToString());
        Assert.Equal((1, 1), (p.Hits("/ocsp/leaf"), p.Hits("/ca.crl")));
        Assert.Equal(1ul, online.Stats.Dropped);
        int leafAsks = p.Hits("/ocsp/leaf");
        Answer again = Verify(online, p, [p.Leaf.Der, p.Ca.Der]);
        Assert.True(again is { Status: 0, Error: 0 }, again.ToString());
        Assert.Equal(leafAsks, p.Hits("/ocsp/leaf"));
    }

    /// <summary>
    /// A missing intermediate is fetched from the leaf's caIssuers - one DER certificate, and a certs-only message - and
    /// joins the list past the received ones (the path's second index is 1, past the count); the body is kept for a day
    /// (no max-age given), so a verification an hour later fetches it no more, one a day and a second later fetches it
    /// again.
    /// </summary>
    [Fact]
    [Requirement("RFC5280-4.2.2.1-p14#1", "RFC5280-4.2.2.1-p14#2")]
    public void FetchesAMissingIssuer()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        foreach (bool message in new[] { false, true })
        {
            if (message)
            {
                p.Serve("/ca.cer", CertsOnly(p.Ca.Der));
            }

            using var online = new Online(maxFetches: 8);
            Answer answer = Verify(online, p, [p.Leaf.Der], revocation: false);
            Assert.True(answer is { Status: 0, Error: 0, Path: "0 1" }, answer.ToString());
            int fetched = p.Hits("/ca.cer");
            Answer again = Verify(online, p, [p.Leaf.Der], revocation: false, time: Pki.Now + 3600);
            Assert.True(again is { Status: 0, Path: "0 1" }, again.ToString());
            Assert.Equal(fetched, p.Hits("/ca.cer"));
            Answer dayAfter = Verify(online, p, [p.Leaf.Der], revocation: false, time: Pki.Now + 86400 + 1);
            Assert.True(dayAfter is { Status: 0, Path: "0 1" }, dayAfter.ToString());
            Assert.Equal(fetched + 1, p.Hits("/ca.cer"));
        }
    }

    /// <summary>
    /// The fetch bound: with max_fetches 1 and every responder and distribution point failing, one fetch is made and the
    /// status stays undetermined (hard: REVOCATION_UNKNOWN); CACHED makes none at all; NO_OCSP asks no responder, NO_CRLS
    /// fetches no CRL, NO_ISSUERS no missing issuer.
    /// </summary>
    [Fact]
    public void KeepsToItsBoundsAndFlags()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        p.Fail("/ocsp/");
        p.Fail("/ca.crl");
        p.Fail("/root.crl");
        using (var one = new Online(maxFetches: 1))
        {
            // (path validation judges the CA - the anchor's issued certificate - first: its status is the one left
            // undetermined)
            Answer answer = Verify(one, p, [p.Leaf.Der, p.Ca.Der]);
            Assert.True(answer is { Status: -1, Error: Unknown, Index: 1 }, answer.ToString());
            Assert.Equal(1ul, one.Stats.Fetches);
        }

        int before = p.Responder.Requests.Count;
        using (var cached = new Online(Cached))
        {
            Answer answer = Verify(cached, p, [p.Leaf.Der, p.Ca.Der]);
            Assert.True(answer is { Status: -1, Error: Unknown }, answer.ToString());
            Assert.Equal(before, p.Responder.Requests.Count);
        }

        p.Serve("/ocsp/leaf", Response(p.Ca, Single(p.Leaf, p.Ca)));
        p.Serve("/ca.crl", Crl(p.Ca));
        int leafAsks = p.Hits("/ocsp/leaf");
        using (var noOcsp = new Online(NoOcsp))
        {
            Answer answer = Verify(noOcsp, p, [p.Leaf.Der, p.Ca.Der], flags: EndEntity);
            Assert.True(answer is { Status: 0 }, answer.ToString());
            Assert.Equal(leafAsks, p.Hits("/ocsp/leaf"));
        }

        int crlFetches = p.Hits("/ca.crl");
        using (var noCrls = new Online(NoCrls))
        {
            p.Fail("/ocsp/leaf");
            Answer answer = Verify(noCrls, p, [p.Leaf.Der, p.Ca.Der], flags: EndEntity);
            Assert.True(answer is { Status: -1, Error: Unknown, Index: 0 }, answer.ToString());
            Assert.Equal(crlFetches, p.Hits("/ca.crl"));
        }

        int issuerFetches = p.Hits("/ca.cer");
        using (var noIssuers = new Online(NoIssuers))
        {
            Answer answer = Verify(noIssuers, p, [p.Leaf.Der], revocation: false);
            Assert.True(answer is { Status: -1, Error: Untrusted }, answer.ToString());
            Assert.Equal(issuerFetches, p.Hits("/ca.cer"));
        }
    }

    /// <summary>
    /// Soft failure is the last search's: with every source failing, the searches judge hard (so the sources are tried)
    /// and the answer is soft's - valid; hard's is REVOCATION_UNKNOWN.
    /// </summary>
    [Fact]
    public void JudgesSoftOnlyAtTheEnd()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        p.Fail("/");
        using var online = new Online();
        Answer soft = Verify(online, p, [p.Leaf.Der, p.Ca.Der], flags: Soft);
        Assert.True(soft is { Status: 0, Error: 0 }, soft.ToString());
        Assert.True(online.Stats.Fetches > 0, "soft judged without trying");
        Answer hard = Verify(online, p, [p.Leaf.Der, p.Ca.Der]);
        Assert.True(hard is { Status: -1, Error: Unknown }, hard.ToString());
    }

    /// <summary>
    /// What the caller owes, refused as httpasm_chain_verify refuses it (-2, the verdict WORK at -1): NULL arguments, a
    /// room below httpasm_online_work, a revocation block with its own more_crls; a count of 0 is LENGTH, nothing
    /// fetched; a NULL result is -2 with nothing written.
    /// </summary>
    [Fact]
    public void RefusesWhatTheCallerOwes()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        using var online = new Online();
        Answer small = Verify(online, p, [p.Leaf.Der, p.Ca.Der], workSize: Native.OnlineWork(2) - 1);
        Assert.True(small is { Status: -2, Error: Work, Index: -1 }, small.ToString());
        Assert.Empty(p.Responder.Requests);
        Assert.Equal(-2, Native.ChainVerifyOnline(null, online.Handle, null, null, null, 1, null, null, 0));
        ChainResult result;
        var options = new PathOptions { Time = Pki.Now };
        byte* work = stackalloc byte[16];
        Assert.Equal(-2, Native.ChainVerifyOnline(&result, 0, null, null, null, 1, &options, work, 16));
        Assert.Equal((Work, -1), (result.Path.Error, result.Path.Index));
        Assert.Equal(-1, Native.ChainVerifyOnline(&result, online.Handle, null, null, null, 0, &options, work, 16));
        Assert.Equal(Length, result.Path.Error);
        using var crls = new NativeCrlStore([]);
        var judge = new Revocation { MoreCrls = crls.Store };
        var withMore = new PathOptions { Time = Pki.Now, Revocation = &judge };
        nuint size = Native.OnlineWork(1);
        byte* room = (byte*)NativeMemory.Alloc(size);
        try
        {
            fixed (byte* leaf = p.Leaf.Der)
            {
                byte* list = leaf;
                nuint length = (nuint)p.Leaf.Der.Length;
                TrustStore store;
                nuint storeRoom = Native.TrustStoreRoom(1, (nuint)p.Root.Der.Length);
                byte* storeMemory = (byte*)NativeMemory.Alloc(storeRoom);
                try
                {
                    Assert.Equal(0, Native.TrustStoreInit(&store, storeMemory, storeRoom));
                    Assert.Equal(-2, Native.ChainVerifyOnline(&result, online.Handle, &store, &list, &length, 1, &withMore, room, size));
                    Assert.Equal((Work, -1), (result.Path.Error, result.Path.Index));
                }
                finally
                {
                    NativeMemory.Free(storeMemory);
                }
            }
        }
        finally
        {
            NativeMemory.Free(room);
        }
    }

    /// <summary>
    /// An answer past its freshness is fetched again, with Cache-Control: no-cache (RFC 9919 7.2: a proxy must not
    /// answer with what expired): the leaf's response kept until its nextUpdate, a verification a day after it asks the
    /// responder again.
    /// </summary>
    [Fact]
    public void RefetchesAnExpiredAnswerWithNoCache()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(Pki.Now);
        p.Serve("/ocsp/leaf", Response(p.Ca, Single(p.Leaf, p.Ca) with { ThisUpdate = now.AddDays(-1), NextUpdate = now.AddDays(1) }));
        using var online = new Online();
        Answer first = Verify(online, p, [p.Leaf.Der, p.Ca.Der], flags: EndEntity);
        Assert.True(first is { Status: 0 }, first.ToString());
        Assert.Equal(1, p.Hits("/ocsp/leaf"));
        Assert.Null(p.Responder.Requests.Last(r => r.Target.StartsWith("/ocsp/leaf", StringComparison.Ordinal)).Field("cache-control"));
        p.Serve("/ocsp/leaf", Response(p.Ca, Single(p.Leaf, p.Ca) with { ThisUpdate = now.AddDays(1), NextUpdate = now.AddDays(5) }));
        Answer later = Verify(online, p, [p.Leaf.Der, p.Ca.Der], flags: EndEntity, time: Pki.Now + 2 * 86400);
        Assert.True(later is { Status: 0 }, later.ToString());
        Assert.Equal(2, p.Hits("/ocsp/leaf"));
        Assert.Equal("no-cache", p.Responder.Requests.Last(r => r.Target.StartsWith("/ocsp/leaf", StringComparison.Ordinal)).Field("cache-control"));
    }

    /// <summary>
    /// The cache's bound: with max_octets holding one chain's two responses, the first chain verifies with both kept -
    /// a bound of exactly their octets holds both too (a body fits when the octets reach the bound, not only below it);
    /// a second chain's response then pushes out the one fetched longest ago (the CA's) - dropped counted, the bodies'
    /// octets within the bound after every verification.
    /// </summary>
    [Fact]
    public void KeepsItsBodiesWithinMaxOctets()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        byte[] leaf = Response(p.Ca, Single(p.Leaf, p.Ca)), ca = Response(p.Root, Single(p.Ca, p.Root)), second = Response(p.Ca, Single(p.Leaf2, p.Ca));
        p.Serve("/ocsp/leaf", leaf);
        p.Serve("/ocsp/ca", ca);
        p.Serve("/ocsp/second", second);
        using (var exact = new Online(maxOctets: (uint)(leaf.Length + ca.Length), maxBody: (uint)(leaf.Length + ca.Length)))
        {
            Assert.Equal(0, Verify(exact, p, [p.Leaf.Der, p.Ca.Der]).Status);
            Assert.Equal((2ul, 0ul, (ulong)(leaf.Length + ca.Length)), (exact.Stats.Entries, exact.Stats.Dropped, exact.Stats.Octets));
        }

        uint bound = (uint)(leaf.Length + ca.Length + 16);
        using var online = new Online(maxOctets: bound, maxBody: bound);
        Answer first = Verify(online, p, [p.Leaf.Der, p.Ca.Der]);
        Assert.True(first is { Status: 0 }, first.ToString());
        Assert.Equal(new OnlineStats { Entries = 2, Octets = (ulong)(leaf.Length + ca.Length), Fetches = 2, Searches = 3 }, online.Stats);
        Verify(online, p, [p.Leaf2.Der, p.Ca.Der]);
        OnlineStats stats = online.Stats;
        Assert.True(stats.Dropped >= 1 && stats.Octets <= bound, $"dropped {stats.Dropped}, octets {stats.Octets} of {bound}");
    }

    /// <summary>
    /// A CRL pushes another out when max_octets holds one alone: the CA's CRL, fetched for the leaf, makes the root's
    /// (fetched for the CA) leave - the store rebuilt without it, so it is consulted no more, and the CA's status is
    /// undetermined again in the search after (its distribution point tried already: REVOCATION_UNKNOWN at the CA).
    /// </summary>
    [Fact]
    public void PushesACrlOutForAnother()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        p.Fail("/ocsp/");
        byte[] root = Crl(p.Root), ca = Crl(p.Ca);
        p.Serve("/root.crl", root);
        p.Serve("/ca.crl", ca);
        uint bound = (uint)(Math.Max(root.Length, ca.Length) + 16);
        using var online = new Online(maxOctets: bound, maxBody: bound);
        Answer answer = Verify(online, p, [p.Leaf.Der, p.Ca.Der]);
        Assert.True(answer is { Status: -1, Error: Unknown, Index: 1 }, answer.ToString());
        Assert.Equal((1, 1), (p.Hits("/root.crl"), p.Hits("/ca.crl")));
        Assert.Equal((1ul, 1ul, 1ul), (online.Stats.Entries, online.Stats.Dropped, online.Stats.Crls));
    }

    /// <summary>
    /// A rebuild renumbers the records of the CRLs that stay: three partition CRLs (each in scope for one leaf alone)
    /// under a bound holding two, so the third pushes the first out and the store is rebuilt - the second's record
    /// now 0. A minute past the second's max-age, a certificate it cannot decide names its distribution point: the
    /// same DER fetched again is recognized under the second's record (nothing new: nothing dropped, both CRLs kept) -
    /// a record left as it was would name the third's DER, and the second would be replaced by itself.
    /// </summary>
    [Fact]
    public void RenumbersTheRecordsAfterARebuild()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        p.Fail("/ocsp/");
        var leaves = new List<Cert>();
        var crls = new List<byte[]>();
        try
        {
            for (int i = 0; i < 3; i++)
            {
                string path = $"/part{i}.crl";
                leaves.Add(p.Ca.IssueLeaf($"CN=Online Part {i}", DistributionPoints(new Point([Gn.Uri(p.Url(path))]))));
                crls.Add(Crl(p.Ca, extensions: [Idp([Gn.Uri(p.Url(path))])]));
                p.Serve(path, i == 1 ? FetchResponder.Reply.Ok(crls[i], "Cache-Control: max-age=60") : FetchResponder.Reply.Ok(crls[i]));
            }

            uint bound = (uint)(crls[1].Length + crls[2].Length + 16);
            using var online = new Online(maxOctets: bound, maxBody: bound);
            foreach (Cert leaf in leaves)
            {
                Answer answer = Verify(online, p, [leaf.Der, p.Ca.Der], flags: EndEntity);
                Assert.True(answer is { Status: 0 }, answer.ToString());
            }

            Assert.Equal((2ul, 1ul, 2ul), (online.Stats.Entries, online.Stats.Dropped, online.Stats.Crls));
            using Cert stray = p.Root.IssueLeaf("CN=Online Stray Part", DistributionPoints(new Point([Gn.Uri(p.Url("/part1.crl"))])));
            Answer undecided = Verify(online, p, [stray.Der], flags: EndEntity, time: Pki.Now + 120);
            Assert.True(undecided is { Status: -1, Error: Unknown, Index: 0 }, undecided.ToString());
            Assert.Equal(2, p.Hits("/part1.crl"));
            Assert.Equal((2ul, 1ul, 2ul), (online.Stats.Entries, online.Stats.Dropped, online.Stats.Crls));
        }
        finally
        {
            foreach (Cert leaf in leaves)
            {
                leaf.Dispose();
            }
        }
    }

    /// <summary>
    /// The cache holds many entries (its array grows past the 16 it starts with, twice over): 40 leaves under the CA,
    /// each with a responder of its own, verified one after the other - 40 responses fetched and kept - then all
    /// verified again from the cache alone, the object whole after.
    /// </summary>
    [Fact]
    public void HoldsManyEntries()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        var leaves = new List<Cert>();
        try
        {
            for (int i = 0; i < 40; i++)
            {
                leaves.Add(p.Ca.IssueLeaf($"CN=Online Many {i}", AuthorityInfoAccess([p.Url($"/ocsp/many{i}")], [])));
                p.Serve($"/ocsp/many{i}", Response(p.Ca, Single(leaves[i], p.Ca)));
            }

            using var online = new Online();
            foreach (Cert leaf in leaves)
            {
                Answer answer = Verify(online, p, [leaf.Der, p.Ca.Der], flags: EndEntity);
                Assert.True(answer is { Status: 0 }, answer.ToString());
            }

            Assert.Equal((40ul, 40ul, 0ul), (online.Stats.Entries, online.Stats.Fetches, online.Stats.Dropped));
            foreach (Cert leaf in leaves)
            {
                Assert.Equal(0, Verify(online, p, [leaf.Der, p.Ca.Der], flags: EndEntity).Status);
            }

            Assert.Equal((40ul, 40ul), (online.Stats.Entries, online.Stats.Fetches));
        }
        finally
        {
            foreach (Cert leaf in leaves)
            {
                leaf.Dispose();
            }
        }
    }

    /// <summary>
    /// A URI's key holds its kind (the octet before the URI): one URI a leaf names both as its caIssuers and as its
    /// distribution point is fetched for each - the CA's certificate it serves joins the list as an issuer, and as a
    /// CRL it is refused (the leaf's status stays undetermined) - two fetches, not one taken for the other.
    /// </summary>
    [Fact]
    public void KeysEachUriByItsKind()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki(q => [AuthorityInfoAccess([], [q.Url("/both")]), DistributionPoints(new Point([Gn.Uri(q.Url("/both"))]))]);
        p.Serve("/both", p.Ca.Der);
        using var online = new Online(NoOcsp);
        Answer answer = Verify(online, p, [p.Leaf.Der], flags: EndEntity);
        Assert.True(answer is { Status: -1, Error: Unknown, Index: 0, Path: "0 1" }, answer.ToString());
        Assert.Equal(2, p.Hits("/both"));
    }

    /// <summary>
    /// Each request names its certificate under the issuer the kept path gives it (RFC 9919 3.1's request): one Request,
    /// no requestExtensions (no nonce), its CertID SHA-256's - the leaf's issuerNameHash over the leaf's issuer field and
    /// issuerKeyHash over the CA's key bits; the CA's over the CA's issuer field and the root's (the anchor's) key bits -
    /// and each certificate's own serial.
    /// </summary>
    [Fact]
    [Requirement("RFC9919-5-3#1")]
    public void NamesEachCertificateUnderItsIssuer()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        using var online = new Online();
        Assert.Equal(0, Verify(online, p, [p.Leaf.Der, p.Ca.Der]).Status);
        foreach ((string responder, Cert certificate, Cert issuer) in new[] { ("/ocsp/leaf", p.Leaf, p.Ca), ("/ocsp/ca", p.Ca, p.Root) })
        {
            FetchResponder.Received asked = p.Responder.Requests.Single(r => r.Target == responder
                || r.Target.StartsWith(responder + "/", StringComparison.Ordinal));
            // a GET (RFC 9919 6: the responder's URI, "/", the request's DER in base64, "+", "/" and "=" percent-encoded)
            // or a POST's body
            byte[] der = asked.Body.Length > 0 ? asked.Body : Convert.FromBase64String(Uri.UnescapeDataString(asked.Target[(responder.Length + 1)..]));
            var request = new System.Formats.Asn1.AsnReader(der, System.Formats.Asn1.AsnEncodingRules.DER).ReadSequence();
            var tbs = request.ReadSequence();
            var list = tbs.ReadSequence();
            Assert.False(tbs.HasData, "requestExtensions");             // (no version, no requestorName either)
            Assert.False(request.HasData, "optionalSignature");
            var one = list.ReadSequence();
            Assert.False(list.HasData, "a second Request");
            var certId = one.ReadSequence();
            Assert.False(one.HasData, "singleRequestExtensions");
            Assert.Equal("2.16.840.1.101.3.4.2.1", certId.ReadSequence().ReadObjectIdentifier());
            Assert.Equal(System.Security.Cryptography.SHA256.HashData(Ocsps.IssuerField(certificate.Der)), certId.ReadOctetString());
            Assert.Equal(System.Security.Cryptography.SHA256.HashData(Ocsps.KeyBits(issuer.Der)), certId.ReadOctetString());
            using var parsed = X509CertificateLoader.LoadCertificate(certificate.Der);
            Assert.Equal(parsed.SerialNumberBytes.ToArray(), certId.ReadIntegerBytes().ToArray());   // (both as encoded: big-endian)
        }
    }

    /// <summary>
    /// One object, many verifications at once on many threads, while the first fetch fills the cache: every answer
    /// valid, no response fetched more than once per verification's need (the cache shared), the object whole after.
    /// </summary>
    [Fact]
    public void ServesManyVerificationsAtOnce()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        using var online = new Online();
        var answers = new ConcurrentBag<Answer>();
        Parallel.For(0, 64, new ParallelOptions { MaxDegreeOfParallelism = 8 }, _ => answers.Add(Verify(online, p, [p.Leaf.Der, p.Ca.Der])));
        Assert.All(answers, a => Assert.True(a is { Status: 0, Error: 0 }, a.ToString()));
        Assert.Equal(2ul, online.Stats.Entries);
        Assert.True(online.Stats.Fetches <= 16, $"{online.Stats.Fetches} fetches");
    }

    /// <summary>
    /// A response no verification could judge is never kept: one without nextUpdate (RFC 9919 5: the client MUST
    /// reject it) and one stale already - the responder asked once, the CA's CRL deciding and the cache's one entry.
    /// </summary>
    [Fact]
    public void KeepsNoResponseItCouldNotJudge()
    {
        Platform.RequireLinuxX64();
        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(Pki.Now);
        using var p = new OnlinePki();
        foreach (OcspSingleSpec single in new[]
        {
            Single(p.Leaf, p.Ca) with { NextUpdate = null },
            Single(p.Leaf, p.Ca) with { ThisUpdate = now.AddDays(-3), NextUpdate = now.AddDays(-1) },
        })
        {
            p.Serve("/ocsp/leaf", Response(p.Ca, single));
            using var online = new Online();
            int asked = p.Hits("/ocsp/leaf");
            Answer answer = Verify(online, p, [p.Leaf.Der, p.Ca.Der], flags: EndEntity);
            Assert.True(answer is { Status: 0 }, answer.ToString());
            Assert.Equal(asked + 1, p.Hits("/ocsp/leaf"));
            Assert.Equal(1ul, online.Stats.Entries);                  // the CA's CRL alone
            Assert.Equal(0ul, online.Stats.Dropped);                  // (never added: nothing to drop)
        }
    }

    /// <summary>
    /// A CRL that decides nothing is dropped from the cache's store as a response is: the CA's distribution point
    /// answers with a CRL a forger signed (the leaf's status still undetermined after it), so it leaves again -
    /// dropped counted, nothing kept, the store emptied (no CRL in it that no entry lists: such a one would still be
    /// consulted, and would refuse its own DER fetched again) - and the verdict stays REVOCATION_UNKNOWN.
    /// </summary>
    [Fact]
    public void DropsACrlThatDecidesNothing()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        using Cert forger = Pki.Root("CN=Online CA");                    // the CA's own name, another key
        p.Fail("/ocsp/");
        p.Serve("/ca.crl", Crl(p.Ca, key: forger.Key));
        using var online = new Online();
        Answer answer = Verify(online, p, [p.Leaf.Der, p.Ca.Der], flags: EndEntity);
        Assert.True(answer is { Status: -1, Error: Unknown, Index: 0 }, answer.ToString());
        Assert.Equal((0ul, 1ul, 0ul, 0ul), (online.Stats.Entries, online.Stats.Dropped, online.Stats.Crls, online.Stats.Room));
    }

    /// <summary>
    /// The response's Cache-Control max-age bounds how long it is kept (RFC 9919 7.1: fetch again on or after it):
    /// a response good until nextUpdate, served with max-age=60, is asked for again (with no-cache) two minutes later.
    /// A CRL so served stays in the store - path validation consults it until its own nextUpdate - but its entry expires
    /// at the max-age: two minutes later, a certificate it cannot decide (another issuer's, naming the same
    /// distribution point) has it fetched again, with no-cache, where a fresh entry would have been "consulted
    /// already"; the same DER fetched again changes nothing.
    /// </summary>
    [Fact]
    [Requirement("RFC9919-7.1-2#2", "RFC9919-8.5-1#2")]
    public void HonorsTheResponsesMaxAge()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        p.Serve("/ocsp/leaf", FetchResponder.Reply.Ok(Response(p.Ca, Single(p.Leaf, p.Ca)), "Cache-Control: max-age=60"));
        using (var online = new Online())
        {
            Assert.Equal(0, Verify(online, p, [p.Leaf.Der, p.Ca.Der], flags: EndEntity).Status);
            Assert.Equal(0, Verify(online, p, [p.Leaf.Der, p.Ca.Der], flags: EndEntity, time: Pki.Now + 30).Status);
            Assert.Equal(1, p.Hits("/ocsp/leaf"));
            Assert.Equal(0, Verify(online, p, [p.Leaf.Der, p.Ca.Der], flags: EndEntity, time: Pki.Now + 120).Status);
            Assert.Equal(2, p.Hits("/ocsp/leaf"));
            Assert.Equal("no-cache", p.Responder.Requests.Last(r => r.Target.StartsWith("/ocsp/leaf", StringComparison.Ordinal)).Field("cache-control"));
        }

        p.Serve("/ca.crl", FetchResponder.Reply.Ok(Crl(p.Ca), "Cache-Control: max-age=60"));
        // the root's own leaf, naming the CA's distribution point: the CA's CRL can never decide it
        using Cert stray = p.Root.IssueLeaf("CN=Online Stray Leaf", DistributionPoints(new Point([Gn.Uri(p.Url("/ca.crl"))])));
        using (var crls = new Online(NoOcsp))
        {
            Assert.Equal(0, Verify(crls, p, [p.Leaf.Der, p.Ca.Der], flags: EndEntity).Status);
            Assert.Equal(1, p.Hits("/ca.crl"));
            Answer fresh = Verify(crls, p, [stray.Der], flags: EndEntity, time: Pki.Now + 30);
            Assert.True(fresh is { Status: -1, Error: Unknown, Index: 0 }, fresh.ToString());
            Assert.Equal(1, p.Hits("/ca.crl"));                         // fresh: consulted already, not fetched
            Answer expired = Verify(crls, p, [stray.Der], flags: EndEntity, time: Pki.Now + 120);
            Assert.True(expired is { Status: -1, Error: Unknown, Index: 0 }, expired.ToString());
            Assert.Equal(2, p.Hits("/ca.crl"));
            Assert.Equal("no-cache", p.Responder.Requests.Last(r => r.Target == "/ca.crl").Field("cache-control"));
            Assert.Equal((1ul, 1ul), (crls.Stats.Entries, crls.Stats.Crls));
        }
    }

    /// <summary>
    /// A CRL past its nextUpdate is fetched again and the newer one replaces it in the cache's store (the store rebuilt:
    /// the older leaves, dropped counted); the same CRL fetched again under its key is nothing new.
    /// </summary>
    [Fact]
    public void ReplacesAnExpiredCrl()
    {
        Platform.RequireLinuxX64();
        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(Pki.Now);
        using var p = new OnlinePki();
        p.Fail("/ocsp/");
        p.Serve("/ca.crl", Crl(p.Ca, thisUpdate: now.AddDays(-1), nextUpdate: now.AddDays(1)));
        using var online = new Online();
        Assert.Equal(0, Verify(online, p, [p.Leaf.Der, p.Ca.Der], flags: EndEntity).Status);
        Assert.Equal((1ul, 0ul), (online.Stats.Entries, online.Stats.Dropped));
        p.Serve("/ca.crl", Crl(p.Ca, number: 2, thisUpdate: now.AddDays(1), nextUpdate: now.AddDays(5)));
        Assert.Equal(0, Verify(online, p, [p.Leaf.Der, p.Ca.Der], flags: EndEntity, time: Pki.Now + 2 * 86400).Status);
        Assert.Equal(2, p.Hits("/ca.crl"));
        Assert.Equal((1ul, 1ul), (online.Stats.Entries, online.Stats.Dropped));
    }

    /// <summary>
    /// Only http URIs are fetched (RFC 5280's: https would need a validation of its own, ldap is not spoken): an
    /// https and an ldap responder and an ldap distribution point are passed over without a fetch counted, the http
    /// ones taken; freshestCRL's points are tried after cRLDistributionPoints' (a delta CRL alone decides nothing, and
    /// is dropped).
    /// </summary>
    [Fact]
    public void FetchesHttpUrisAlone()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki(q => [
            AuthorityInfoAccess(["https://127.0.0.1/ocsp", "ldap://127.0.0.1/ocsp", q.Url("/ocsp/leaf")], []),
            DistributionPoints(new Point([Gn.Uri("ldap://127.0.0.1/cn=ca"), Gn.Uri(q.Url("/ca.crl"))])),
            new X509Extension("2.5.29.46", DistributionPoints(new Point([Gn.Uri(q.Url("/delta.crl"))])).RawData, false),
        ]);
        using (var online = new Online())
        {
            Answer answer = Verify(online, p, [p.Leaf.Der, p.Ca.Der], flags: EndEntity);
            Assert.True(answer is { Status: 0 }, answer.ToString());
            Assert.Equal(1ul, online.Stats.Fetches);                  // the http responder alone
        }

        p.Fail("/ocsp/");
        p.Fail("/ca.crl");
        p.Serve("/delta.crl", Crl(p.Ca, number: 2, extensions: [Delta(1)]));
        using (var online = new Online())
        {
            Answer answer = Verify(online, p, [p.Leaf.Der, p.Ca.Der], flags: EndEntity);
            Assert.True(answer is { Status: -1, Error: Unknown, Index: 0 }, answer.ToString());
            Assert.Equal(1, p.Hits("/delta.crl"));
            Assert.Equal(3ul, online.Stats.Fetches);                  // the responder, the CRL, the delta
            Assert.Equal(0ul, online.Stats.Entries);
        }
    }

    /// <summary>
    /// The fetch's address policy holds: an object that does not open loopback fetches nothing from the responder on
    /// 127.0.0.1 (every fetch refused before a connect) - the status undetermined, the responder never reached.
    /// </summary>
    [Fact]
    public void FetchesOnlyWhereThePolicyAllows()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        using var online = new Online(loopback: false);
        Answer answer = Verify(online, p, [p.Leaf.Der, p.Ca.Der]);
        Assert.True(answer is { Status: -1, Error: Unknown }, answer.ToString());
        Assert.Empty(p.Responder.Requests);
        OnlineStats stats = online.Stats;
        Assert.True(stats.Fetches > 0 && stats.Entries == 0, $"{stats.Fetches} {stats.Entries}");
    }

    /// <summary>
    /// A stapled response is judged first: the leaf's own response given with the chain, its responder is never asked
    /// (the CA's is), and path.ocsp names the stapled one (index 0). (7d3) The cache's newer response for the leaf - a
    /// verification without the staple fetched it (thisUpdate 2026-05-01, the staple's 2026-01-01) - does not take the
    /// staple's word: the end entity is left out of the speculation when responses are given, so the next verification
    /// with the staple searches once (the CA's response the cache's) and path.ocsp names the staple again.
    /// </summary>
    [Fact]
    public void JudgesTheStapledResponseFirst()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        using var online = new Online();
        byte[] staple = Response(p.Ca, Single(p.Leaf, p.Ca));
        Answer answer = Verify(online, p, [p.Leaf.Der, p.Ca.Der], stapled: [staple]);
        Assert.True(answer is { Status: 0, Ocsp: 0 }, answer.ToString());
        Assert.Equal((0, 1), (p.Hits("/ocsp/leaf"), p.Hits("/ocsp/ca")));

        var newer = new DateTimeOffset(2026, 5, 1, 0, 0, 0, TimeSpan.Zero);
        p.Serve("/ocsp/leaf", OcspFactory.Make(Shape(p.Ca, Single(p.Leaf, p.Ca) with { ThisUpdate = newer }) with { ProducedAt = newer }));
        Answer fetched = Verify(online, p, [p.Leaf.Der, p.Ca.Der]);
        Assert.True(fetched is { Status: 0, Ocsp: 1 }, fetched.ToString());     // the leaf's fetched response, after the CA's
        ulong before = online.Stats.Searches;
        Answer again = Verify(online, p, [p.Leaf.Der, p.Ca.Der], stapled: [staple]);
        Assert.True(again is { Status: 0, Ocsp: 0 }, again.ToString());
        Assert.Equal((1ul, 1, 1), (online.Stats.Searches - before, p.Hits("/ocsp/leaf"), p.Hits("/ocsp/ca")));
    }

    /// <summary>
    /// A caIssuers body that holds no certificate is not kept and adds nothing: the leaf stays UNTRUSTED; a body whose
    /// certificate the list holds already adds nothing either.
    /// </summary>
    [Fact]
    public void TakesOnlyCertificatesFromCaIssuers()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        p.Serve("/ca.cer", [0x30, 0x03, 0x02, 0x01, 0x00]);
        using (var online = new Online())
        {
            Answer answer = Verify(online, p, [p.Leaf.Der], revocation: false);
            Assert.True(answer is { Status: -1, Error: Untrusted }, answer.ToString());
            Assert.Equal(0ul, online.Stats.Entries);
        }

        using var stranger = Pki.Root("CN=Stranger");
        p.Serve("/ca.cer", CertsOnly(stranger.Der, p.Leaf.Der));
        using (var online = new Online())
        {
            Answer answer = Verify(online, p, [p.Leaf.Der], revocation: false);
            Assert.True(answer is { Status: -1, Error: Untrusted }, answer.ToString());
            Assert.Equal(1ul, online.Stats.Dropped);                  // the stranger joined, decided nothing
        }
    }

    /// <summary>
    /// Every key is tried once a verification, and the list of keys tried is bounded (64): a leaf naming 70 failing
    /// distribution points stops when the list is full, whatever max_fetches allows - 63 fetches, the leaf's OCSP
    /// request (no responder named) the list's first key.
    /// </summary>
    [Fact]
    public void StopsWhenItsTriedListIsFull()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki(q => [DistributionPoints(new Point([.. Enumerable.Range(0, 70).Select(i => Gn.Uri(q.Url($"/dp/{i}.crl")))]))]);
        using var online = new Online(maxFetches: 200);
        Answer answer = Verify(online, p, [p.Leaf.Der, p.Ca.Der], flags: EndEntity);
        Assert.True(answer is { Status: -1, Error: Unknown, Index: 0 }, answer.ToString());
        Assert.Equal(63ul, online.Stats.Fetches);
        Assert.Equal(63, p.Hits("/dp/"));
    }

    /// <summary>
    /// Each argument the caller owes, refused alone (-2, WORK at -1) with every other one valid: a NULL store,
    /// certificates, lengths, options or work; and the stapled blocks httpasm_chain_verify itself refuses (a count past
    /// HTTPASM_REVOCATION_OCSP_MAX - 65, and 2^40 over arrays of one, which nothing may read - a count without its
    /// pointers' array or its lengths' array); a count of 0 or past HTTPASM_CHAIN_MAX is LENGTH, judged before anything
    /// else - a room claimed as SIZE_MAX is never written.
    /// </summary>
    [Fact]
    public void RefusesEachArgumentItIsOwed()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        using var online = new Online();
        nuint storeRoom = Native.TrustStoreRoom(1, (nuint)p.Root.Der.Length);
        byte* storeMemory = (byte*)NativeMemory.Alloc(storeRoom);
        nuint size = Native.OnlineWork(1);
        byte* room = (byte*)NativeMemory.Alloc(size);
        try
        {
            TrustStore store;
            Assert.Equal(0, Native.TrustStoreInit(&store, storeMemory, storeRoom));
            fixed (byte* root = p.Root.Der, leaf = p.Leaf.Der)
            {
                Assert.True(Native.TrustStoreAdd(&store, root, (nuint)p.Root.Der.Length) >= 0);
                byte* list = leaf;
                nuint length = (nuint)p.Leaf.Der.Length;
                var options = new PathOptions { Time = Pki.Now };
                ChainResult result;
                // (each answer and its verdict as a tuple: a local whose address is taken cannot be read in a lambda)
                var refusals = new List<(int Status, int Error, int Index)>();
                refusals.Add((Native.ChainVerifyOnline(&result, online.Handle, null, &list, &length, 1, &options, room, size), result.Path.Error, result.Path.Index));
                refusals.Add((Native.ChainVerifyOnline(&result, online.Handle, &store, null, &length, 1, &options, room, size), result.Path.Error, result.Path.Index));
                refusals.Add((Native.ChainVerifyOnline(&result, online.Handle, &store, &list, null, 1, &options, room, size), result.Path.Error, result.Path.Index));
                refusals.Add((Native.ChainVerifyOnline(&result, online.Handle, &store, &list, &length, 1, null, room, size), result.Path.Error, result.Path.Index));
                refusals.Add((Native.ChainVerifyOnline(&result, online.Handle, &store, &list, &length, 1, &options, null, size), result.Path.Error, result.Path.Index));
                byte* response = stackalloc byte[1];
                nuint responseLength = 1;
                // (2^40 over arrays of one: refused before anything reads them - a copy of the block first would run far
                // past both arrays and the state's lists)
                foreach ((ulong count, bool pointers, bool lengths) in new[] { (65ul, true, true), (1ul << 40, true, true), (1ul, false, true), (1ul, true, false) })
                {
                    var judge = new Revocation { OcspCount = count, Ocsp = pointers ? &response : null, OcspLengths = lengths ? &responseLength : null };
                    var stapling = new PathOptions { Time = Pki.Now, Revocation = &judge };
                    refusals.Add((Native.ChainVerifyOnline(&result, online.Handle, &store, &list, &length, 1, &stapling, room, size), result.Path.Error,
                        result.Path.Index));
                }

                Assert.All(refusals, r => Assert.Equal((-2, Work, -1), r));

                Assert.Equal(-1, Native.ChainVerifyOnline(&result, online.Handle, &store, &list, &length, 65, &options, room, size));
                Assert.Equal(Length, result.Path.Error);

                // a count of 0 or past 64 is LENGTH before anything else is judged - even a room claimed as SIZE_MAX (a
                // caller's lie) is never written: a canary as large as the largest room (httpasm_online_work(64): wherever a
                // verification's state could land) stands for it
                int canarySize = checked((int)Native.OnlineWork(64));
                byte* canary = (byte*)NativeMemory.Alloc((nuint)canarySize);
                try
                {
                    foreach (nuint count in new nuint[] { 0, 65 })
                    {
                        new Span<byte>(canary, canarySize).Fill(0xA5);
                        Assert.Equal(-1, Native.ChainVerifyOnline(&result, online.Handle, &store, &list, &length, count, &options, canary,
                            nuint.MaxValue));
                        Assert.Equal(Length, result.Path.Error);
                        Assert.True(new ReadOnlySpan<byte>(canary, canarySize).IndexOfAnyExcept((byte)0xA5) < 0, $"count {count}: the room written");
                    }
                }
                finally
                {
                    NativeMemory.Free(canary);
                }
            }
        }
        finally
        {
            NativeMemory.Free(room);
            NativeMemory.Free(storeMemory);
        }

        Assert.Empty(p.Responder.Requests);
    }

    /// <summary>
    /// The stapled responses all go first in the list judged, and the cache's join them only while the list has room
    /// (HTTPASM_REVOCATION_OCSP_MAX): two stapled ones (the leaf's and the CA's) leave nothing to ask; 64 stapled ones
    /// that name neither certificate fill the list, so no responder is asked and the CRLs decide - and the cache's own
    /// responses for the chain, which would join the first search, find no room either (the CRLs decide again).
    /// </summary>
    [Fact]
    public void JudgesStapledResponsesBesideTheCaches()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        using (var online = new Online())
        {
            Answer both = Verify(online, p, [p.Leaf.Der, p.Ca.Der],
                stapled: [Response(p.Root, Single(p.Ca, p.Root)), Response(p.Ca, Single(p.Leaf, p.Ca))]);
            Assert.True(both is { Status: 0, Ocsp: 1 }, both.ToString());
            Assert.Empty(p.Responder.Requests);
        }

        byte[] unrelated = Response(p.Ca, Single(p.Leaf2, p.Ca));
        using (var online = new Online(maxFetches: 8))
        {
            Answer full = Verify(online, p, [p.Leaf.Der, p.Ca.Der], stapled: [.. Enumerable.Repeat(unrelated, 64)]);
            Assert.True(full is { Status: 0 }, full.ToString());
            Assert.Equal((0, 0, 1, 1), (p.Hits("/ocsp/leaf"), p.Hits("/ocsp/ca"), p.Hits("/ca.crl"), p.Hits("/root.crl")));
        }

        // the chain's responses in the cache (a first verification asked for them), then 64 stapled ones again - the end
        // entity left to the stapled ones (7d3), the room found full at the CA's anchor, at the CA's next certificate when
        // the root's own follows it, and never asked when the CA comes alone (the end entity then: nothing speculated)
        using (var online = new Online(NoCrls))
        {
            Assert.Equal(0, Verify(online, p, [p.Leaf.Der, p.Ca.Der]).Status);
            Answer full = Verify(online, p, [p.Leaf.Der, p.Ca.Der], stapled: [.. Enumerable.Repeat(unrelated, 64)]);
            Assert.True(full is { Status: -1, Error: Unknown, Index: 1 }, full.ToString());   // NO_CRLS: nothing decides
            Answer rooted = Verify(online, p, [p.Leaf.Der, p.Ca.Der, p.Root.Der], stapled: [.. Enumerable.Repeat(unrelated, 64)]);
            Assert.True(rooted is { Status: -1, Error: Unknown, Index: 1 }, rooted.ToString());
            Answer alone = Verify(online, p, [p.Ca.Der], stapled: [.. Enumerable.Repeat(unrelated, 64)]);
            Assert.True(alone is { Status: -1, Error: Unknown, Index: 0 }, alone.ToString());
        }
    }

    /// <summary>
    /// Soft judges only an undetermined status: a leaf the CA's CRL revokes is REVOKED under soft too (the last
    /// search's verdict is no REVOCATION_UNKNOWN, so no soft search follows).
    /// </summary>
    [Fact]
    public void LeavesSoftToTheUndetermined()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        p.Fail("/ocsp/");
        p.Serve("/ca.crl", Crl(p.Ca, [Entry(p.Leaf, 1)]));
        using var online = new Online();
        Answer answer = Verify(online, p, [p.Leaf.Der, p.Ca.Der], flags: Soft);
        Assert.True(answer is { Status: -1, Error: Revoked, Index: 0 }, answer.ToString());
    }

    /// <summary>
    /// Soft judges only a last verdict of REVOCATION_UNKNOWN - stricter than httpasm_chain_verify under SOFT (httpasm.h's
    /// footgun). Two certificates of the CA's name and key: the first, as the fixture issues it, is the first path to
    /// reach the anchor, and the CA's CRL revokes the leaf there; the second has no cRLSign, so on its path the same CRL
    /// cannot be judged and the leaf's status is undetermined. The online verification answers REVOKED under soft as
    /// under hard; httpasm_chain_verify itself, under SOFT with the same two CRLs, takes the second path and answers
    /// valid.
    /// </summary>
    [Fact]
    public void KeepsADeterminedVerdictUnderSoft()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        p.Fail("/ocsp/");
        byte[] revoking = Crl(p.Ca, [Entry(p.Leaf, 1)]);
        p.Serve("/ca.crl", revoking);
        // (the CA's own key: this certificate disposes it as well when the test ends - twice is a no-op)
        using Cert noCrlSign = p.Root.Issue("CN=Online CA", [Pki.BasicConstraints(true), Pki.KeyUsage(X509KeyUsageFlags.KeyCertSign),
            DistributionPoints(new Point([Gn.Uri(p.Url("/root.crl"))]))], key: p.Ca.Key);
        byte[][] received = [p.Leaf.Der, p.Ca.Der, noCrlSign.Der];
        using var online = new Online();
        Answer soft = Verify(online, p, received, flags: Soft);
        Assert.True(soft is { Status: -1, Error: Revoked, Index: 0, Path: "0 1" }, soft.ToString());
        Answer hard = Verify(online, p, received);
        Assert.True(hard is { Status: -1, Error: Revoked, Index: 0, Path: "0 1" }, hard.ToString());
        Assert.Equal((0, "0 2"), DirectlyUnderSoft(p, received, [Crl(p.Root), revoking]));
    }

    /// <summary>
    /// httpasm_chain_verify itself, as the online verification's last pass would be asked under SOFT: the fixture's root
    /// the one anchor, the CRLs given in a store of their own, the fixture's time.
    /// </summary>
    /// <param name="p">The fixture (its root).</param>
    /// <param name="received">The certificates, end entity first.</param>
    /// <param name="crls">The CRLs.</param>
    /// <returns>Its status and the path's order (received indices, space-separated; empty when none was answered).</returns>
    private static (int Status, string Path) DirectlyUnderSoft(OnlinePki p, byte[][] received, byte[][] crls)
    {
        using var store = new NativeCrlStore(crls);
        nuint room = Native.TrustStoreRoom(1, (nuint)p.Root.Der.Length);
        void* storeRoom = NativeMemory.Alloc(room);
        nuint size = Native.ChainWork((nuint)received.Length);
        void* work = NativeMemory.AlignedAlloc(size, 64);
        var copies = new byte*[received.Length];
        var lengths = new nuint[received.Length];
        try
        {
            TrustStore trust;
            Assert.Equal(0, Native.TrustStoreInit(&trust, storeRoom, room));
            fixed (byte* a = p.Root.Der)
            {
                Assert.True(Native.TrustStoreAdd(&trust, a, (nuint)p.Root.Der.Length) >= 0);
            }

            for (int i = 0; i < received.Length; i++)
            {
                copies[i] = (byte*)NativeMemory.Alloc((nuint)received[i].Length);
                received[i].CopyTo(new Span<byte>(copies[i], received[i].Length));
                lengths[i] = (nuint)received[i].Length;
            }

            fixed (byte** certificates = copies)
            fixed (nuint* sizes = lengths)
            {
                var judge = new Revocation { Crls = store.Store, Flags = Soft };
                var options = new PathOptions { Time = Pki.Now, Revocation = &judge };
                ChainResult result;
                int status = Native.ChainVerify(&result, &trust, certificates, sizes, (nuint)received.Length, &options, work, size);
                string path = result.Order is null ? "" : string.Join(' ', new ReadOnlySpan<uint>(result.Order, (int)result.Length).ToArray());
                return (status, path);
            }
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
    /// A certificate whose OCSP request does not fit ONLINE_REQUEST_MAX (512 octets: a serial number of 600, far past
    /// RFC 5280 4.1.2.2's 20 - which path validation takes) asks no responder; its CRLs decide.
    /// </summary>
    [Fact]
    public void AsksNoResponderForARequestPastItsRoom()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        byte[] leaf = WithSerial(p.Leaf.Der, [0x01, .. Enumerable.Repeat((byte)0x5A, 599)], p.Ca);
        using var online = new Online();
        Answer answer = Verify(online, p, [leaf, p.Ca.Der]);
        Assert.True(answer is { Status: 0, Path: "0 1" }, answer.ToString());
        Assert.Equal((0, 1, 1), (p.Hits("/ocsp/leaf"), p.Hits("/ocsp/ca"), p.Hits("/ca.crl")));
        // again, the cache's answers looked for before the first search: none for the leaf either
        Assert.Equal(0, Verify(online, p, [leaf, p.Ca.Der]).Status);
        Assert.Equal((0, 1, 1), (p.Hits("/ocsp/leaf"), p.Hits("/ocsp/ca"), p.Hits("/ca.crl")));
    }

    /// <summary>
    /// A certificate with another serial number, signed again by its issuer (ECDSA with SHA-256, as the test PKI signs):
    /// the TBSCertificate's serialNumber replaced, everything else as it was.
    /// </summary>
    /// <param name="der">The certificate.</param>
    /// <param name="serial">The new serial's INTEGER contents (minimal: no redundant leading octet).</param>
    /// <param name="issuer">Its issuer (the key that signs).</param>
    /// <returns>The certificate.</returns>
    /// <exception cref="System.Formats.Asn1.AsnContentException">The certificate does not read as one.</exception>
    private static byte[] WithSerial(byte[] der, byte[] serial, Cert issuer)
    {
        var certificate = new System.Formats.Asn1.AsnReader(der, System.Formats.Asn1.AsnEncodingRules.DER).ReadSequence();
        var tbs = certificate.ReadSequence();
        byte[] algorithm = certificate.ReadEncodedValue().ToArray();
        var w = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
        w.PushSequence();
        w.WriteEncodedValue(tbs.ReadEncodedValue().Span);       // version [0]: the test PKI's are v3
        tbs.ReadEncodedValue();                                 // serialNumber: replaced
        w.WriteInteger(serial);
        while (tbs.HasData)
        {
            w.WriteEncodedValue(tbs.ReadEncodedValue().Span);   // signature .. extensions, as they were
        }

        w.PopSequence();
        byte[] signed = w.Encode();
        var c = new System.Formats.Asn1.AsnWriter(System.Formats.Asn1.AsnEncodingRules.DER);
        c.PushSequence();
        c.WriteEncodedValue(signed);
        c.WriteEncodedValue(algorithm);
        c.WriteBitString(issuer.Key.SignData(signed, System.Security.Cryptography.HashAlgorithmName.SHA256,
            System.Security.Cryptography.DSASignatureFormat.Rfc3279DerSequence));
        c.PopSequence();
        return c.Encode();
    }

    /// <summary>
    /// Bodies a responder answers that are no response to keep - not an OCSPResponse at all, an unsuccessful one
    /// (tryLater, RFC 6960 4.2.1), a successful one with no single response - are not kept; the CRLs decide.
    /// </summary>
    [Fact]
    public void KeepsOnlySuccessfulResponses()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        byte[] noSingle = OcspFactory.Make(Shape(p.Ca));
        foreach (byte[] body in new[] { [0x30, 0x03, 0x02, 0x01, 0x00], [0x30, 0x03, 0x0A, 0x01, 0x03], noSingle })
        {
            p.Serve("/ocsp/leaf", body);
            using var online = new Online();
            Answer answer = Verify(online, p, [p.Leaf.Der, p.Ca.Der], flags: EndEntity);
            Assert.True(answer is { Status: 0 }, answer.ToString());
            Assert.Equal((1ul, 0ul), (online.Stats.Entries, online.Stats.Dropped));   // the CA's CRL alone, nothing dropped
        }
    }

    /// <summary>
    /// What one fetch brings must fit the cache whole to be kept: with max_octets (and max_body) below every answer, a
    /// response and a CRL are kept nowhere and so judge nothing - responses and CRLs reach a search through the cache
    /// alone - the status undetermined; a caIssuers body's certificates still serve the verification that fetched
    /// them (they are copied into its room) but are not kept: the next verification fetches them again.
    /// </summary>
    [Fact]
    public void KeepsNothingPastMaxOctets()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        using var online = new Online(maxOctets: 100, maxBody: 100);
        Answer status = Verify(online, p, [p.Leaf.Der, p.Ca.Der], flags: EndEntity);
        Assert.True(status is { Status: -1, Error: Unknown, Index: 0 }, status.ToString());
        Assert.Equal((1, 1), (p.Hits("/ocsp/leaf"), p.Hits("/ca.crl")));
        Answer issuer = Verify(online, p, [p.Leaf.Der], revocation: false);
        Assert.True(issuer is { Status: 0, Path: "0 1" }, issuer.ToString());
        Assert.Equal(0ul, online.Stats.Entries);
        Verify(online, p, [p.Leaf.Der], revocation: false);
        Assert.Equal(2, p.Hits("/ca.cer"));
    }

    /// <summary>
    /// A CRL the cache's store cannot take is not kept: a body that is no CRL, one without nextUpdate (its freshness
    /// unknowable), a v2 CRL without cRLNumber (httpasm_crl_store_add's -3: RFC 5280 5.2.3) - the last refused by the
    /// store itself, as the first CRL it would hold: no room is kept for it.
    /// </summary>
    [Fact]
    public void KeepsOnlyCrlsTheStoreTakes()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        p.Fail("/ocsp/");
        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(Pki.Now);
        foreach (byte[] body in new[] { [0x30, 0x03, 0x02, 0x01, 0x00], CrlFactory.Make(new CrlShape { Key = p.Ca.Key,
            Algorithm = [0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02], Issuer = p.Ca.Name.RawData,
            ThisUpdate = now.AddDays(-1), NextUpdate = null, Extensions = [CrlNumber(1)] }), Crl(p.Ca, number: null) })
        {
            p.Serve("/ca.crl", body);
            using var online = new Online();
            Answer answer = Verify(online, p, [p.Leaf.Der, p.Ca.Der], flags: EndEntity);
            Assert.True(answer is { Status: -1, Error: Unknown, Index: 0 }, answer.ToString());
            Assert.Equal((0ul, 0ul, 0ul), (online.Stats.Entries, online.Stats.Crls, online.Stats.Room));
        }
    }

    /// <summary>
    /// A CRL fetched again under its key: the very same CRL (still stale) is nothing new - its entry stands; a CRL of
    /// another length replaces it; a replacement the store refuses (no cRLNumber) still takes the old one out - the
    /// store rebuilt beside the cache's other entries (the CA's response).
    /// </summary>
    [Fact]
    public void FetchesACrlAgainUnderItsKey()
    {
        Platform.RequireLinuxX64();
        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(Pki.Now);
        using var p = new OnlinePki();
        p.Fail("/ocsp/leaf");
        byte[] first = Crl(p.Ca, thisUpdate: now.AddDays(-1), nextUpdate: now.AddDays(1));
        p.Serve("/ca.crl", first);
        using var online = new Online();
        Assert.Equal(0, Verify(online, p, [p.Leaf.Der, p.Ca.Der]).Status);
        Assert.Equal(2ul, online.Stats.Entries);                         // the CA's response, the CA's CRL
        long later = Pki.Now + 2 * 86400;
        Verify(online, p, [p.Leaf.Der, p.Ca.Der], flags: EndEntity, time: later);
        Assert.Equal(2, p.Hits("/ca.crl"));
        Assert.Equal((2ul, 0ul), (online.Stats.Entries, online.Stats.Dropped)); // the same CRL: its entry stands
        p.Serve("/ca.crl", Crl(p.Ca, [Entry(p.Leaf2, 1)], number: 2, thisUpdate: now.AddDays(1), nextUpdate: now.AddDays(5)));
        Assert.Equal(0, Verify(online, p, [p.Leaf.Der, p.Ca.Der], flags: EndEntity, time: later).Status);
        Assert.Equal((2ul, 1ul), (online.Stats.Entries, online.Stats.Dropped)); // replaced: the older dropped
        p.Serve("/ca.crl", Crl(p.Ca, number: null, thisUpdate: now.AddDays(2), nextUpdate: now.AddDays(9)));
        Answer refused = Verify(online, p, [p.Leaf.Der, p.Ca.Der], flags: EndEntity, time: Pki.Now + 6 * 86400);
        Assert.True(refused is { Status: -1, Error: Unknown, Index: 0 }, refused.ToString());
        Assert.Equal((1ul, 2ul), (online.Stats.Entries, online.Stats.Dropped)); // the old one out, the new one refused
        Assert.Equal((0ul, 0ul), (online.Stats.Crls, online.Stats.Room));         // no CRL left: no room kept
    }

    /// <summary>
    /// A CRL the cache holds fresh was consulted already, so its URI is not fetched again: the CA's CRL, kept when it
    /// decided the leaf, cannot decide a second leaf whose distribution point names another CRL issuer (RFC 5280
    /// 6.3.3 (b): out of its scope) - its URI there is passed over, a mirror serving the very same CRL is fetched (the
    /// store holds that CRL under the other key already: nothing kept), and the status stays undetermined. Points named
    /// relative to the CRL issuer, and fullNames that are no URI, are passed over.
    /// </summary>
    [Fact]
    public void FetchesNoCrlTheCacheHoldsFresh()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        p.Fail("/ocsp/");
        // the CRL's issuing distribution point names its URI: in scope for the leaf's point (that URI), not for RFC
        // 5280 6.3.3's last resort - a point of the certificate issuer's own name - which an IDP-less CRL would serve
        byte[] crl = Crl(p.Ca, extensions: [Idp([Gn.Uri(p.Url("/ca.crl"))])]);
        p.Serve("/ca.crl", crl);
        p.Serve("/mirror.crl", crl);
        // (every point names the other CRL issuer: the CA's CRL, IDP-less, would cover any point naming the CA)
        Gn[] other = [Gn.Directory("CN=Other Signer")];
        using Cert indirect = p.Ca.IssueLeaf("CN=Online Indirect Leaf", AuthorityInfoAccess([p.Url("/ocsp/indirect")], []),
            DistributionPoints(new Point(Relative: "CN=Partition 1", CrlIssuer: other), new Point([Gn.Directory("CN=Nowhere")], CrlIssuer: other),
                new Point([Gn.Uri(p.Url("/ca.crl")), Gn.Uri(p.Url("/mirror.crl"))], CrlIssuer: other)));
        using var online = new Online(maxFetches: 8);
        Assert.Equal(0, Verify(online, p, [p.Leaf.Der, p.Ca.Der], flags: EndEntity).Status);
        Assert.Equal((1, 1ul), (p.Hits("/ca.crl"), online.Stats.Entries));
        Answer answer = Verify(online, p, [indirect.Der, p.Ca.Der], flags: EndEntity);
        Assert.True(answer is { Status: -1, Error: Unknown, Index: 0 }, answer.ToString());
        Assert.Equal((1, 1), (p.Hits("/ca.crl"), p.Hits("/mirror.crl")));
        Assert.Equal(1ul, online.Stats.Entries);
    }

    /// <summary>
    /// The authority information access read as RFC 5280 4.2.2.1 has it: a description of another method (a one-arc
    /// OID, another length) and a caIssuers location that is no URI are passed over; an https caIssuers is not
    /// fetched (no fetch counted); a caIssuers answering 404 is tried and passed over - the http one after them
    /// fetched.
    /// </summary>
    [Fact]
    [Requirement("RFC9919-4.1-1#1", "RFC9919-4.1-1#2")]
    public void ReadsTheAuthorityInformationAccess()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki(q => [
            Aia(("2.5.29.99", Gn.Uri(q.Url("/other"))), (CaIssuersMethod, Gn.Directory("CN=Online CA")), (CaIssuersMethod, Gn.Uri("https://127.0.0.1/ca.cer")),
                (CaIssuersMethod, Gn.Uri(q.Url("/missing.cer"))), (CaIssuersMethod, Gn.Uri(q.Url("/ca.cer")))),
        ]);
        using var online = new Online();
        Answer answer = Verify(online, p, [p.Leaf.Der], revocation: false);
        Assert.True(answer is { Status: 0, Path: "0 1" }, answer.ToString());
        Assert.Equal((1, 1, 0), (p.Hits("/missing.cer"), p.Hits("/ca.cer"), p.Hits("/other")));
        Assert.Equal(2ul, online.Stats.Fetches);
    }

    /// <summary>
    /// The issuers one verification may add are bounded (HTTPASM_ONLINE_ISSUERS: 4): a leaf under five intermediates,
    /// each fetched from the certificate below's caIssuers, stays UNTRUSTED after four; a certs-only message of more
    /// certificates than the room left copies what fits - its first four, or fewer when earlier fetches filled part of
    /// the room (the bound met inside the message); a message's certificates past its first four are never read, even
    /// when some of the four were held already; a certificate past HTTPASM_ONLINE_CERTIFICATE_MAX octets is passed
    /// over; with CACHED, nothing is fetched for a missing issuer.
    /// </summary>
    [Fact]
    public void AddsIssuersUpToItsBound()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        var chain = new List<Cert> { p.Root };
        try
        {
            for (int i = 1; i <= 5; i++)
            {
                chain.Add(chain[^1].Issue($"CN=Deep {i}", [.. Pki.CaExtensions(), AuthorityInfoAccess([], [p.Url($"/deep{i - 1}.cer")])]));
                p.Serve($"/deep{i}.cer", chain[^1].Der);
            }

            p.Serve("/deep0.cer", p.Root.Der);
            using Cert leaf = chain[^1].IssueLeaf("CN=Deep Leaf", AuthorityInfoAccess([], [p.Url("/deep5.cer")]));
            using (var online = new Online(maxFetches: 16))
            {
                Answer deep = Verify(online, p, [leaf.Der], revocation: false);
                Assert.True(deep is { Status: -1, Error: Untrusted }, deep.ToString());
                Assert.Equal(4ul, online.Stats.Fetches);
            }

            // all five in one message: the four that fit copied, the path still one short
            p.Serve("/deep5.cer", CertsOnly([.. chain.Skip(1).Reverse().Select(c => c.Der)]));
            using (var online = new Online(maxFetches: 16))
            {
                Answer message = Verify(online, p, [leaf.Der], revocation: false);
                Assert.True(message is { Status: -1, Error: Untrusted }, message.ToString());
            }

            // the bound met inside a message: two copied from the first, then of the second's three only the two that
            // still fit - the fifth intermediate (Deep 1) left out, the path one short at Deep 2 (the list's index 4)
            p.Serve("/deep5.cer", CertsOnly([chain[5].Der, chain[4].Der]));
            p.Serve("/deep3.cer", CertsOnly([chain[3].Der, chain[2].Der, chain[1].Der]));
            using (var online = new Online(maxFetches: 16))
            {
                Answer split = Verify(online, p, [leaf.Der], revocation: false);
                Assert.True(split is { Status: -1, Error: Untrusted, Index: 4 }, split.ToString());
                Assert.Equal(2ul, online.Stats.Fetches);
            }

            // a message of five whose first the list holds: only the four found are read (the fifth never looked
            // for past them), three of them new; the last intermediate then fetched alone - valid at the bound
            p.Serve("/deep4.cer", CertsOnly([.. chain.Skip(1).Reverse().Select(c => c.Der)]));
            p.Serve("/deep3.cer", chain[3].Der);
            using (var online = new Online(maxFetches: 16))
            {
                Answer held = Verify(online, p, [leaf.Der, chain[5].Der], revocation: false);
                Assert.True(held is { Status: 0, Path: "0 1 2 3 4 5" }, held.ToString());
                Assert.Equal(2ul, online.Stats.Fetches);
            }

            using (var cached = new Online(Cached))
            {
                Answer none = Verify(cached, p, [leaf.Der], revocation: false);
                Assert.True(none is { Status: -1, Error: Untrusted }, none.ToString());
                Assert.Equal(0ul, cached.Stats.Fetches);
            }

            // a certificate past 16 KiB (a 17,000-octet extension) is never copied
            using Cert large = p.Root.Issue("CN=Large CA", [.. Pki.CaExtensions(), new X509Extension("1.3.6.1.4.1.55555.99", new byte[17000], false)]);
            using Cert under = large.IssueLeaf("CN=Under Large", AuthorityInfoAccess([], [p.Url("/large.cer")]));
            p.Serve("/large.cer", large.Der);
            using (var online = new Online())
            {
                Answer answer = Verify(online, p, [under.Der], revocation: false);
                Assert.True(answer is { Status: -1, Error: Untrusted }, answer.ToString());
            }
        }
        finally
        {
            foreach (Cert c in chain.Skip(1))
            {
                c.Dispose();
            }
        }
    }

    /// <summary>
    /// A caIssuers body whose certificates the list holds already adds nothing - fetched (and kept: another
    /// verification may lack them), or taken from the cache by a second verification: the leaf whose caIssuers serves a
    /// stranger the list holds stays UNTRUSTED, the body fetched once.
    /// </summary>
    [Fact]
    public void AddsNoIssuerTheListHolds()
    {
        Platform.RequireLinuxX64();
        using var p = new OnlinePki();
        using Cert stranger = Pki.Root("CN=Online Stranger");
        p.Serve("/ca.cer", stranger.Der);
        using var online = new Online();
        Answer first = Verify(online, p, [p.Leaf.Der, stranger.Der], revocation: false);
        Assert.True(first is { Status: -1, Error: Untrusted, Index: 0 }, first.ToString());
        Assert.Equal(1ul, online.Stats.Entries);
        Answer second = Verify(online, p, [p.Leaf.Der, stranger.Der], revocation: false);
        Assert.True(second is { Status: -1, Error: Untrusted, Index: 0 }, second.ToString());
        Assert.Equal(1, p.Hits("/ca.cer"));
    }

    /// <summary>
    /// The list of keys tried fills (64) at any point: a CA whose 63 distribution points fail but the last fills it
    /// while its status is determined - the leaf's OCSP request then finds no room, and the verification ends
    /// undetermined at the leaf; a leaf naming 70 caIssuers that fail stops there too.
    /// </summary>
    [Fact]
    public void EndsWhenItsTriedListFills()
    {
        Platform.RequireLinuxX64();
        using (var p = new OnlinePki(caExtensions: q => [DistributionPoints(new Point([.. Enumerable.Range(0, 62).Select(i => Gn.Uri(q.Url($"/dp/{i}.crl"))),
            Gn.Uri(q.Url("/root.crl"))]))]))
        {
            using var online = new Online(maxFetches: 200);
            Answer answer = Verify(online, p, [p.Leaf.Der, p.Ca.Der]);
            Assert.True(answer is { Status: -1, Error: Unknown, Index: 0 }, answer.ToString());
            Assert.Equal(0, p.Hits("/ocsp/leaf"));
        }

        using (var p = new OnlinePki(q => [AuthorityInfoAccess([], [.. Enumerable.Range(0, 70).Select(i => q.Url($"/ca/{i}.cer"))])]))
        {
            using var online = new Online(maxFetches: 200);
            Answer answer = Verify(online, p, [p.Leaf.Der], revocation: false);
            Assert.True(answer is { Status: -1, Error: Untrusted }, answer.ToString());
            Assert.Equal(64ul, online.Stats.Fetches);
        }
    }

    /// <summary>
    /// The store rebuilt around the CRLs that stay: the root's CRL (for the CA) and the CA's (for the leaf) kept; a
    /// day after the CA's nextUpdate its CRL is fetched again and replaced, the root's added again into the new room
    /// beside it (the verdict valid with both); then a caIssuers body too large for what is left pushes out the oldest
    /// CRL (the root's), the store rebuilt around the CA's - dropped counted, the octets within the bound, the store
    /// holding the CA's CRL alone (the root's, left in it, would still be consulted).
    /// </summary>
    [Fact]
    public void RebuildsTheStoreAroundTheCrlsThatStay()
    {
        Platform.RequireLinuxX64();
        DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(Pki.Now);
        using var p = new OnlinePki();
        p.Fail("/ocsp/");
        byte[] root = Crl(p.Root), first = Crl(p.Ca, thisUpdate: now.AddDays(-1), nextUpdate: now.AddDays(1));
        byte[] second = Crl(p.Ca, number: 2, thisUpdate: now.AddDays(1), nextUpdate: now.AddDays(5));
        p.Serve("/root.crl", root);
        p.Serve("/ca.crl", first);
        // room for the two CRLs, and for the CA's CRL and the CA's certificate - not for all three: the caIssuers body
        // pushes out exactly one CRL, the root's (the oldest)
        uint bound = (uint)(Math.Max(root.Length + Math.Max(first.Length, second.Length), second.Length + p.Ca.Der.Length) + 16);
        using var online = new Online(maxOctets: bound, maxBody: bound);
        Assert.Equal(0, Verify(online, p, [p.Leaf.Der, p.Ca.Der]).Status);
        Assert.Equal((2ul, 0ul, 2ul), (online.Stats.Entries, online.Stats.Dropped, online.Stats.Crls));
        p.Serve("/ca.crl", second);
        Answer replaced = Verify(online, p, [p.Leaf.Der, p.Ca.Der], time: Pki.Now + 2 * 86400);
        Assert.True(replaced is { Status: 0 }, replaced.ToString());
        Assert.Equal((2, 1), (p.Hits("/ca.crl"), p.Hits("/root.crl")));
        Assert.Equal((2ul, 1ul, 2ul), (online.Stats.Entries, online.Stats.Dropped, online.Stats.Crls));
        Answer issuer = Verify(online, p, [p.Leaf.Der], revocation: false, time: Pki.Now + 2 * 86400);
        Assert.True(issuer is { Status: 0, Path: "0 1" }, issuer.ToString());
        OnlineStats stats = online.Stats;
        Assert.True(stats.Dropped >= 2 && stats.Octets <= bound, $"dropped {stats.Dropped}, octets {stats.Octets} of {bound}");
        Assert.Equal((2ul, 1ul), (stats.Entries, stats.Crls));          // the CA's CRL and the caIssuers body
        Answer after = Verify(online, p, [p.Leaf.Der, p.Ca.Der], flags: EndEntity, time: Pki.Now + 2 * 86400);
        Assert.True(after is { Status: 0 }, after.ToString());
        Assert.Equal(2, p.Hits("/ca.crl"));                             // the CA's CRL stayed through the rebuild
    }

    // ---- the engines' search (M3 step 7d3): a TLS configuration's verify -------------------------------------------

    /// <summary>certificate_revoked (RFC 9846 6.2).</summary>
    private const uint CertificateRevoked = 44;

    /// <summary>certificate_unknown.</summary>
    private const uint CertificateUnknown = 46;

    /// <summary>internal_error.</summary>
    private const uint InternalError = 80;

    /// <summary>The engine's search type: httpasm_chain_verify_fn.</summary>
    private static delegate* unmanaged<void*, ChainResult*, TrustStore*, byte**, nuint*, nuint, PathOptions*, void*, nuint, int> OnlineVerify =>
        (delegate* unmanaged<void*, ChainResult*, TrustStore*, byte**, nuint*, nuint, PathOptions*, void*, nuint, int>)NativeLibrary.GetExport(
            NativeLibrary.Load("httpasm", typeof(Native).Assembly, null), "httpasm_online_verify");

    /// <summary>A PKI whose leaf serves www.example.com (its subjectAltName, serverAuth) and names the responder.</summary>
    /// <returns>The PKI.</returns>
    private static OnlinePki ServingPki() => new(q => [Pki.SubjectAltName(Gn.Dns("www.example.com")), Pki.ExtendedKeyUsage("1.3.6.1.5.5.7.3.1"),
        AuthorityInfoAccess([q.Url("/ocsp/leaf")], [q.Url("/ca.cer")]), DistributionPoints(new Point([Gn.Uri(q.Url("/ca.crl"))]))]);

    /// <summary>A server of the engine sending the PKI's chain (or the leaf alone), signing with the leaf's key.</summary>
    /// <param name="p">The PKI.</param>
    /// <param name="leafAlone">Sends [leaf] alone (its issuer for the client's search to find).</param>
    /// <returns>The server.</returns>
    private static TlsServerHarness Serving(OnlinePki p, bool leafAlone = false) =>
        new(p.Leaf.Key.ExportPkcs8PrivateKey(), leafAlone ? [p.Leaf.Der] : [p.Leaf.Der, p.Ca.Der]);

    /// <summary>A validating client for www.example.com whose search is the online object's (verify = httpasm_online_verify,
    /// verify_room = httpasm_online_work(chain_max)), asking for staples so revocation is judged (none come: the server staples
    /// nothing) under the flags given.</summary>
    /// <param name="online">The object.</param>
    /// <param name="trust">The store.</param>
    /// <param name="clock">The clock.</param>
    /// <param name="revocation">The revocation flags (0: every certificate, hard).</param>
    /// <param name="room">The verify_room instead of httpasm_online_work(16).</param>
    /// <returns>The client.</returns>
    private static TlsClientHarness OnlineClient(Online online, NativeTrust trust, TlsClock clock, uint revocation = 0, nuint? room = null) =>
        new(serverName: "www.example.com", flags: TlsEngine.StatusRequest, configure: c =>
        {
            c->Time = &TlsClock.Read;
            c->TimeContext = clock.Cell;
            c->Trust = trust.Store;
            c->Revocation = revocation;
            c->Verify = OnlineVerify;
            c->VerifyContext = (void*)online.Handle;
            c->VerifyRoom = room ?? Native.OnlineWork(16);
        });

    /// <summary>
    /// A client whose configuration's search is the online verification validates a server that staples nothing: each
    /// certificate's responder asked (the CA's, the leaf's) and the handshake VERIFIED; a second connection's search takes
    /// both from the cache before its first search (one search, nothing fetched).
    /// </summary>
    [Fact]
    public void FetchesWhatTheHandshakesVerdictLacks()
    {
        Platform.RequireLinuxX64();
        using var p = ServingPki();
        using var clock = new TlsClock((ulong)Pki.Now * 1000);
        using var trust = new NativeTrust(p.Root.Der);
        using var online = new Online(NoCrls);
        for (int i = 0; i < 2; i++)
        {
            using TlsServerHarness server = Serving(p);
            using TlsClientHarness client = OnlineClient(online, trust, clock);
            Assert.Equal(0, client.InitAnswer);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected == TlsEngine.EventVerified, $"connection {i}: client {seen.ClientConnected} / alert {seen.ClientAlert}");
            Assert.Equal(1, client.Verified().Answer);
        }

        Assert.Equal((1, 1), (p.Hits("/ocsp/leaf"), p.Hits("/ocsp/ca")));
        Assert.Equal((2ul, 4ul), (online.Stats.Fetches, online.Stats.Searches));
    }

    /// <summary>
    /// The search's verdicts are the handshake's alerts as httpasm_chain_verify's are: the leaf's responder stating it revoked
    /// ends the handshake certificate_revoked; every responder down (500) leaves the statuses undetermined -
    /// certificate_unknown under hard revocation, VERIFIED under soft.
    /// </summary>
    [Fact]
    public void EndsTheHandshakeAsTheSearchJudges()
    {
        Platform.RequireLinuxX64();
        using var clock = new TlsClock((ulong)Pki.Now * 1000);
        using (var p = ServingPki())
        {
            p.Serve("/ocsp/leaf", Response(p.Ca, Single(p.Leaf, p.Ca, StatusRevoked, 1)));
            using var trust = new NativeTrust(p.Root.Der);
            using var online = new Online(NoCrls);
            using TlsServerHarness server = Serving(p);
            using TlsClientHarness client = OnlineClient(online, trust, clock);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected is null && seen.ClientAlert == CertificateRevoked && seen.ServerAlert == CertificateRevoked,
                $"client {seen.ClientConnected} / alert {seen.ClientAlert}, server saw {seen.ServerAlert}");
        }

        using (var p = ServingPki())
        {
            p.Fail("/ocsp/");
            using var trust = new NativeTrust(p.Root.Der);
            foreach ((uint revocation, uint alert) in new[] { (0u, CertificateUnknown), (Soft, 0u) })
            {
                using var online = new Online(NoCrls);
                using TlsServerHarness server = Serving(p);
                using TlsClientHarness client = OnlineClient(online, trust, clock, revocation);
                TlsPump.Seen seen = TlsPump.Run(client, server);
                if (alert == 0)
                {
                    Assert.True(seen.ClientConnected == TlsEngine.EventVerified, $"soft: client {seen.ClientConnected} / alert {seen.ClientAlert}");
                }
                else
                {
                    Assert.True(seen.ClientConnected is null && seen.ClientAlert == alert, $"hard: client {seen.ClientConnected} / alert {seen.ClientAlert}");
                }
            }
        }
    }

    /// <summary>
    /// A server's configuration searches the same way (both roles' fields): requiring a client certificate and asking for
    /// staples (none come), its search fetches the client's chain's statuses - the CA's and the client leaf's responders
    /// asked - and the handshake is VERIFIED on the server's side.
    /// </summary>
    [Fact]
    public void FetchesWhatAClientsChainLacks()
    {
        Platform.RequireLinuxX64();
        using var p = ServingPki();
        using Cert clientLeaf = p.Ca.IssueLeaf("CN=Online Client", Pki.ExtendedKeyUsage("1.3.6.1.5.5.7.3.2"),
            AuthorityInfoAccess([p.Url("/ocsp/client")], [p.Url("/ca.cer")]));
        p.Serve("/ocsp/client", Response(p.Ca, Single(clientLeaf, p.Ca)));
        using var clock = new TlsClock((ulong)Pki.Now * 1000);
        using var trust = new NativeTrust(p.Root.Der);
        using var online = new Online(NoCrls);
        using TlsServerHarness server = new(p.Leaf.Key.ExportPkcs8PrivateKey(), [p.Leaf.Der, p.Ca.Der],
            flags: TlsEngine.ClientAuthRequire | TlsEngine.StatusRequest, configure: c =>
            {
                c->Time = &TlsClock.Read;
                c->TimeContext = clock.Cell;
                c->Trust = trust.Store;
                c->Verify = OnlineVerify;
                c->VerifyContext = (void*)online.Handle;
                c->VerifyRoom = Native.OnlineWork(16);
            });
        Assert.Equal(0, server.ConfigAnswer);
        using TlsClientHarness client = new(clientLeaf.Key.ExportPkcs8PrivateKey(), [clientLeaf.Der, p.Ca.Der], serverName: "www.example.com",
            configure: c =>
            {
                c->Time = &TlsClock.Read;
                c->TimeContext = clock.Cell;
            });
        TlsPump.Seen seen = TlsPump.Run(client, server);
        Assert.True(seen.ServerConnected == TlsEngine.EventVerified, $"server {seen.ServerConnected} / alert {seen.ServerAlert}");
        Assert.Equal(1, server.Verified().Answer);
        Assert.Equal((1, 1), (p.Hits("/ocsp/client"), p.Hits("/ocsp/ca")));
    }

    /// <summary>
    /// A server sending its leaf alone: the search fetches the CA from the leaf's caIssuers and the handshake is VERIFIED -
    /// httpasm_tls13_peer_verified's path then names index 1, past the peer's one certificate (the issuer the search found,
    /// in its work room).
    /// </summary>
    [Fact]
    public void FindsTheIssuerAServerLeftOut()
    {
        Platform.RequireLinuxX64();
        using var p = ServingPki();
        using var clock = new TlsClock((ulong)Pki.Now * 1000);
        using var trust = new NativeTrust(p.Root.Der);
        using var online = new Online(NoCrls);
        using TlsServerHarness server = Serving(p, leafAlone: true);
        using TlsClientHarness client = OnlineClient(online, trust, clock);
        TlsPump.Seen seen = TlsPump.Run(client, server);
        Assert.True(seen.ClientConnected == TlsEngine.EventVerified, $"client {seen.ClientConnected} / alert {seen.ClientAlert}");
        (int answer, ChainResult result) = client.Verified();
        Assert.Equal(1, answer);
        Assert.Equal([0u, 1u], new ReadOnlySpan<uint>(result.Order, (int)result.Length).ToArray());
        Assert.Equal(1, p.Hits("/ca.cer"));
    }

    /// <summary>
    /// The end entity's own staple keeps its word over the cache's newer response for it: a first connection, whose server
    /// staples nothing, fetches the leaf's response (thisUpdate 2026-05-01) and the CA's into the cache; the next server
    /// staples an older, current response for its leaf (thisUpdate 2026-01-01) - the cache's is left out of the first search
    /// (the end entity is the caller's responses' to speak for), so the staple decides, path.ocsp names it (0) and the
    /// handshake is VERIFIED in one search; a stale staple (its nextUpdate 2026-02-01) is still not satisfactory - the
    /// cache's response decides the leaf's status then (a second search), and the handshake ends
    /// bad_certificate_status_response (RFC 6066 8), as it does with httpasm_chain_verify searching. Nothing is fetched again.
    /// </summary>
    [Fact]
    public void KeepsTheStaplesWordOverTheCaches()
    {
        Platform.RequireLinuxX64();
        using var p = ServingPki();
        var newer = new DateTimeOffset(2026, 5, 1, 0, 0, 0, TimeSpan.Zero);
        p.Serve("/ocsp/leaf", OcspFactory.Make(Shape(p.Ca, Single(p.Leaf, p.Ca) with { ThisUpdate = newer }) with { ProducedAt = newer }));
        using var clock = new TlsClock((ulong)Pki.Now * 1000);
        using var trust = new NativeTrust(p.Root.Der);
        using var online = new Online(NoCrls);
        using (TlsServerHarness server = Serving(p))
        using (TlsClientHarness client = OnlineClient(online, trust, clock))
        {
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected == TlsEngine.EventVerified, $"unstapled: client {seen.ClientConnected} / alert {seen.ClientAlert}");
        }

        Assert.Equal((1, 1, 3ul), (p.Hits("/ocsp/leaf"), p.Hits("/ocsp/ca"), online.Stats.Searches));
        (string What, OcspSingleSpec Staple, uint? Alert, ulong Searches)[] cases =
        [
            ("a current staple", Single(p.Leaf, p.Ca), null, 1),
            ("a stale staple", Single(p.Leaf, p.Ca) with { NextUpdate = new DateTimeOffset(2026, 2, 1, 0, 0, 0, TimeSpan.Zero) },
                TlsEngine.BadCertificateStatusResponse, 2),
        ];
        foreach ((string what, OcspSingleSpec staple, uint? alert, ulong searches) in cases)
        {
            ulong before = online.Stats.Searches;
            byte[][] chain = [p.Leaf.Der, p.Ca.Der];
            using var staples = new NativeStaples([Response(p.Ca, staple), null]);
            using TlsServerHarness server = new(p.Leaf.Key.ExportPkcs8PrivateKey(), chain,
                certificateExtra: TlsStaplingTests.Extra(chain, staples.Responses), configure: c => staples.Set(c));
            Assert.True(server.ConfigAnswer == 0, $"{what}: init {server.ConfigAnswer}");
            using TlsClientHarness client = OnlineClient(online, trust, clock);
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected == (alert is null ? (uint?)TlsEngine.EventVerified : null) && seen.ClientAlert == alert,
                $"{what}: client {seen.ClientConnected} / alert {seen.ClientAlert}");
            (int answer, ChainResult result) = client.Verified();
            Assert.True(alert is not null || (answer, result.Path.Ocsp) == (1, 0), $"{what}: answer {answer}, path.ocsp {result.Path.Ocsp}");
            Assert.Equal(searches, online.Stats.Searches - before);
        }

        Assert.Equal((1, 1), (p.Hits("/ocsp/leaf"), p.Hits("/ocsp/ca")));
    }

    /// <summary>
    /// The search's fields as init judges them: a verify needs the trust store (alone, or with its context and room); a
    /// context or a room without a verify, or a room past HTTPASM_TLS_VERIFY_ROOM_MAX (16 MiB), is refused (-1); the
    /// connection's memory counts the search's room (the larger of it and httpasm_chain_work's); a room the search finds too
    /// small (below httpasm_online_work: its -2) ends the handshake internal_error; a room edited past its most after the
    /// configuration's init - one that would wrap the memory's sum - is refused by client_init and server_init.
    /// </summary>
    [Fact]
    public void HoldsTheSearchsFieldsTogether()
    {
        Platform.RequireLinuxX64();
        using var p = ServingPki();
        using var clock = new TlsClock((ulong)Pki.Now * 1000);
        using var trust = new NativeTrust(p.Root.Der);
        using var online = new Online(NoCrls);
        foreach ((string what, ClientConfigSetter edit) in new (string, ClientConfigSetter)[]
        {
            ("a verify without a store", c => { c->Trust = null; c->Revocation = 0; c->Flags = 0; }),
            ("a verify alone without a store", c => { c->Trust = null; c->Revocation = 0; c->Flags = 0; c->VerifyContext = null; c->VerifyRoom = 0; }),
            ("a context without a verify", c => c->Verify = null),
            ("a room without a verify", c => { c->Verify = null; c->VerifyContext = null; }),
            ("a room past its most", c => c->VerifyRoom = (1u << 24) + 1),
        })
        {
            using TlsClientHarness refused = new(serverName: "www.example.com", flags: TlsEngine.StatusRequest, configure: c =>
            {
                c->Time = &TlsClock.Read;
                c->TimeContext = clock.Cell;
                c->Trust = trust.Store;
                c->Verify = OnlineVerify;
                c->VerifyContext = (void*)online.Handle;
                c->VerifyRoom = Native.OnlineWork(16);
                edit(c);
            });
            Assert.True(refused.ConfigAnswer == -1, $"{what}: {refused.ConfigAnswer}");
        }

        // the connection's memory counts the search's room: 464 + 32 chain_max + the larger of httpasm_chain_work(chain_max) and
        // verify_room, rounded up to 64 (464: the room's head, 8b's CT result and SCT list among it)
        static ulong Room(nuint search) => (464 + (32 * 16ul) + (ulong)search + 63) & ~63ul;
        using (TlsClientHarness plain = new(serverName: "www.example.com", flags: TlsEngine.StatusRequest, configure: c =>
        {
            c->Time = &TlsClock.Read;
            c->TimeContext = clock.Cell;
            c->Trust = trust.Store;
        }))
        using (TlsClientHarness searching = OnlineClient(online, trust, clock))
        using (TlsClientHarness modest = OnlineClient(online, trust, clock, room: 4096))
        {
            Assert.Equal(Room(Native.OnlineWork(16)) - Room(Native.ChainWork(16)), searching.Config.Memory - plain.Config.Memory);
            Assert.Equal(plain.Config.Memory, modest.Config.Memory);                // (a room below httpasm_chain_work's adds nothing)
        }

        using TlsServerHarness server = Serving(p);
        using TlsClientHarness small = OnlineClient(online, trust, clock, room: Native.ChainWork(16));
        Assert.Equal(0, small.InitAnswer);
        TlsPump.Seen seen = TlsPump.Run(small, server);
        Assert.True(seen.ClientConnected is null && seen.ClientAlert == InternalError, $"client {seen.ClientConnected} / alert {seen.ClientAlert}");

        // a room edited past its most after the configuration's init - one that would wrap the connection's memory sum to a
        // few hundred octets: client_init refuses it (-1), and server_init (the harness throws when the connection does not
        // start)
        using (TlsClientHarness edited = new(serverName: "www.example.com", flags: TlsEngine.StatusRequest, configure: c =>
        {
            c->Time = &TlsClock.Read;
            c->TimeContext = clock.Cell;
            c->Trust = trust.Store;
            c->Verify = OnlineVerify;
            c->VerifyContext = (void*)online.Handle;
            c->VerifyRoom = Native.OnlineWork(16);
        }, beforeStart: c => c->VerifyRoom = nuint.MaxValue - 100))
        {
            Assert.Equal((0, -1), (edited.ConfigAnswer, edited.InitAnswer));
        }

        Assert.Throws<InvalidOperationException>(() => new TlsServerHarness(p.Leaf.Key.ExportPkcs8PrivateKey(), [p.Leaf.Der, p.Ca.Der],
            flags: TlsEngine.ClientAuthRequire, configure: c =>
            {
                c->Time = &TlsClock.Read;
                c->TimeContext = clock.Cell;
                c->Trust = trust.Store;
                c->Verify = OnlineVerify;
                c->VerifyContext = (void*)online.Handle;
                c->VerifyRoom = Native.OnlineWork(16);
            }, beforeStart: c => c->VerifyRoom = nuint.MaxValue - 100));
    }

    /// <summary>The arguments a recording search saw (one call: the tests run one handshake at a time).</summary>
    private static (nint Context, nuint Count, long Time, uint Purpose, ulong Staples, bool Revocation, nuint WorkSize) seenBySearch;

    /// <summary>
    /// A search of the caller's own: records what the engine handed it, then answers as httpasm_chain_verify does over the
    /// same arguments (httpasm_chain_verify_fn's contract).
    /// </summary>
    /// <param name="context">The configuration's verify_context.</param>
    /// <param name="result">The result.</param>
    /// <param name="store">The trust store.</param>
    /// <param name="certificates">The received list.</param>
    /// <param name="lengths">Its lengths.</param>
    /// <param name="count">Its count.</param>
    /// <param name="options">The options.</param>
    /// <param name="work">The work room.</param>
    /// <param name="workSize">Its octets.</param>
    /// <returns>httpasm_chain_verify's answer.</returns>
    [UnmanagedCallersOnly]
    private static int RecordingSearch(void* context, ChainResult* result, TrustStore* store, byte** certificates, nuint* lengths, nuint count,
        PathOptions* options, void* work, nuint workSize)
    {
        seenBySearch = ((nint)context, count, options->Time, options->Purpose, options->Revocation is null ? 0 : options->Revocation->OcspCount,
            options->Revocation is not null, workSize);
        return Native.ChainVerify(result, store, certificates, lengths, count, options, work, workSize);
    }

    /// <summary>
    /// The engine hands a search of the caller's what it would hand httpasm_chain_verify: verify_context first, the received
    /// list's two certificates, the clock's time in seconds, the serverAuth purpose, the revocation block it asked for (no
    /// staples came), and the room it asked for - the larger of verify_room and httpasm_chain_work(chain_max).
    /// </summary>
    [Fact]
    public void HandsTheSearchWhatTheEngineWouldJudge()
    {
        Platform.RequireLinuxX64();
        using var p = ServingPki();
        using var clock = new TlsClock((ulong)Pki.Now * 1000);
        using var trust = new NativeTrust(p.Root.Der);
        foreach (nuint room in new nuint[] { 0, Native.ChainWork(16) + 4096 })
        {
            seenBySearch = default;
            using TlsServerHarness server = Serving(p);
            using TlsClientHarness client = new(serverName: "www.example.com", flags: TlsEngine.StatusRequest, configure: c =>
            {
                c->Time = &TlsClock.Read;
                c->TimeContext = clock.Cell;
                c->Trust = trust.Store;
                c->Revocation = Soft;
                c->Verify = &RecordingSearch;
                c->VerifyContext = (void*)0x5A5A;
                c->VerifyRoom = room;
            });
            TlsPump.Seen seen = TlsPump.Run(client, server);
            Assert.True(seen.ClientConnected == TlsEngine.EventVerified, $"room {room}: client {seen.ClientConnected} / alert {seen.ClientAlert}");
            Assert.Equal(((nint)0x5A5A, (nuint)2, Pki.Now, 2u, 0ul, true, room == 0 ? Native.ChainWork(16) : room), seenBySearch);
        }
    }

    // ---- a server's staple from the online object (M3 step 7d3b) ---------------------------------------------------

    /// <summary>-EMSGSIZE: a staple longer than the room given.</summary>
    private const long Emsgsize = -90;

    /// <summary>A staple's outcome as plain values.</summary>
    /// <param name="Answer">httpasm_online_staple's answer: the octets, -1, -2 or -EMSGSIZE.</param>
    /// <param name="Error">result.path.error.</param>
    /// <param name="Ocsp">result.path.ocsp.</param>
    /// <param name="Expires">*expires (-7 when it was not written).</param>
    /// <param name="Octets">The octets copied (empty without a response).</param>
    private sealed record Stapled(long Answer, int Error, int Ocsp, long Expires, byte[] Octets);

    /// <summary>
    /// httpasm_online_staple over received certificates under an anchor (the PKI's root unless told otherwise), at
    /// <see cref="Pki.Now"/> (or the time given), into a room of the capacity given - 64 octets of 0xC3 past it must stay
    /// untouched - with a work room of httpasm_online_work's size (or the size given), filled with 0xA5 first (an index
    /// the verification never set would read those octets, not a fresh allocation's zeros).
    /// </summary>
    /// <param name="online">The object.</param>
    /// <param name="p">The PKI.</param>
    /// <param name="received">The server's chain, its end entity first.</param>
    /// <param name="capacity">The room's octets.</param>
    /// <param name="anchor">The store's one certificate instead of the root (the CA: the issuer alone).</param>
    /// <param name="time">The staple's time.</param>
    /// <param name="noOut">Passes a null room (its capacity as given).</param>
    /// <param name="noResult">Passes a null result.</param>
    /// <param name="noExpires">Passes a null expires.</param>
    /// <param name="workSize">The work room's octets instead of httpasm_online_work's.</param>
    /// <returns>The outcome.</returns>
    private static Stapled Staple(Online online, OnlinePki p, byte[][] received, nuint capacity = 4096, byte[]? anchor = null,
        long? time = null, bool noOut = false, bool noResult = false, bool noExpires = false, nuint? workSize = null)
    {
        byte[] root = anchor ?? p.Root.Der;
        nuint room = Native.TrustStoreRoom(1, (nuint)root.Length);
        void* storeRoom = NativeMemory.Alloc(room);
        var copies = new byte*[received.Length];
        var lengths = new nuint[received.Length];
        nuint size = workSize ?? Native.OnlineWork((nuint)received.Length);
        void* work = NativeMemory.AlignedAlloc(size == nuint.MaxValue || size == 0 ? 1 : size, 64);
        // (7d3b) the room filled with 0xA5 first: the verification must read nothing in it it did not write (a fresh
        // allocation's zeros would hide a read of an index it never set)
        NativeMemory.Fill(work, size == nuint.MaxValue || size == 0 ? 1 : size, 0xA5);
        byte* output = (byte*)NativeMemory.Alloc(capacity + 64);
        new Span<byte>(output, (int)capacity + 64).Fill(0xC3);
        try
        {
            TrustStore store;
            Assert.Equal(0, Native.TrustStoreInit(&store, storeRoom, room));
            fixed (byte* a = root)
            {
                Assert.True(Native.TrustStoreAdd(&store, a, (nuint)root.Length) >= 0);
            }

            for (int i = 0; i < received.Length; i++)
            {
                copies[i] = (byte*)NativeMemory.Alloc((nuint)received[i].Length);
                received[i].CopyTo(new Span<byte>(copies[i], received[i].Length));
                lengths[i] = (nuint)received[i].Length;
            }

            ChainResult result = default;
            long expires = -7;
            fixed (byte** certificates = copies)
            fixed (nuint* sizes = lengths)
            {
                long answer = Native.OnlineStaple(online.Handle, noResult ? null : &result, &store, certificates, sizes, (nuint)received.Length,
                    time ?? Pki.Now, noOut ? null : output, capacity, noExpires ? null : &expires, (byte*)work, size);
                Assert.True(new ReadOnlySpan<byte>(output + capacity, 64).IndexOfAnyExcept((byte)0xC3) < 0, "a write past the room's capacity");
                byte[] octets = answer > 0 ? new ReadOnlySpan<byte>(output, (int)answer).ToArray() : [];
                if (answer <= 0)
                {
                    Assert.True(new ReadOnlySpan<byte>(output, (int)capacity).IndexOfAnyExcept((byte)0xC3) < 0, $"{answer}: the room written");
                }

                return new Stapled(answer, result.Path.Error, result.Path.Ocsp, expires, octets);
            }
        }
        finally
        {
            foreach (byte* copy in copies)
            {
                NativeMemory.Free(copy);
            }

            NativeMemory.Free(output);
            NativeMemory.AlignedFree(work);
            NativeMemory.Free(storeRoom);
        }
    }

    /// <summary>
    /// A server's staple (httpasm_online_staple): its chain judged at the time given, the end entity's status alone - its
    /// responder asked once, the CA's never - and the response copied whole (the responder's octets exactly), *expires its
    /// nextUpdate; the next call takes the same staple from the cache (nothing fetched), and so does one whose store holds
    /// the CA alone (a server's store of its issuer). Fed to a server configuration (7c's ocsp), the staple serves a
    /// validating client asking for staples: VERIFIED, the leaf's status the staple's word (path.ocsp 0).
    /// </summary>
    [Fact]
    public void StaplesTheEndEntitysResponse()
    {
        Platform.RequireLinuxX64();
        using var p = ServingPki();
        byte[] response = Response(p.Ca, Single(p.Leaf, p.Ca));
        p.Serve("/ocsp/leaf", response);
        using var online = new Online(NoCrls);
        Stapled first = Staple(online, p, [p.Leaf.Der, p.Ca.Der]);
        Assert.True(first.Answer == response.Length && first.Error == 0 && first.Ocsp == 0, first.ToString());
        Assert.Equal(response, first.Octets);
        Assert.Equal(Revocations.NextUpdate.ToUnixTimeSeconds(), first.Expires);
        Assert.Equal(response, Staple(online, p, [p.Leaf.Der, p.Ca.Der]).Octets);
        Assert.Equal(response, Staple(online, p, [p.Leaf.Der, p.Ca.Der], anchor: p.Ca.Der).Octets);
        Assert.Equal((1, 0), (p.Hits("/ocsp/leaf"), p.Hits("/ocsp/ca")));

        using var clock = new TlsClock((ulong)Pki.Now * 1000);
        using var trust = new NativeTrust(p.Root.Der);
        byte[][] chain = [p.Leaf.Der, p.Ca.Der];
        using var staples = new NativeStaples([first.Octets, null]);
        using TlsServerHarness server = new(p.Leaf.Key.ExportPkcs8PrivateKey(), chain,
            certificateExtra: TlsStaplingTests.Extra(chain, staples.Responses), configure: c => staples.Set(c));
        using TlsClientHarness client = new(serverName: "www.example.com", flags: TlsEngine.StatusRequest, configure: c =>
        {
            c->Time = &TlsClock.Read;
            c->TimeContext = clock.Cell;
            c->Trust = trust.Store;
            c->Revocation = EndEntity;
        });
        TlsPump.Seen seen = TlsPump.Run(client, server);
        Assert.True(seen.ClientConnected == TlsEngine.EventVerified, $"client {seen.ClientConnected} / alert {seen.ClientAlert}");
        (int answer, ChainResult result) = client.Verified();
        Assert.Equal((1, 0), (answer, result.Path.Ocsp));
    }

    /// <summary>
    /// What httpasm_online_staple does not staple (-1, nothing written in the room): a leaf its responder states revoked
    /// (REVOKED: the chain is not valid - not a certificate to serve); a responder that fails (500: REVOCATION_UNKNOWN, no
    /// response decided); an object that fetches CRLs alone (NO_OCSP: the CA's CRL decides the leaf - valid, no error, and
    /// nothing of a responder's to staple); a chain under no anchor of the store (UNTRUSTED).
    /// </summary>
    [Fact]
    public void StaplesNothingItCannotStandBy()
    {
        Platform.RequireLinuxX64();
        using var p = ServingPki();
        p.Serve("/ocsp/leaf", Response(p.Ca, Single(p.Leaf, p.Ca, StatusRevoked, 1)));
        using (var online = new Online(NoCrls))
        {
            Stapled revoked = Staple(online, p, [p.Leaf.Der, p.Ca.Der]);
            Assert.True(revoked is { Answer: -1, Error: Revoked, Expires: -7 }, revoked.ToString());
        }

        p.Fail("/ocsp/");
        using (var online = new Online(NoCrls))
        {
            Stapled down = Staple(online, p, [p.Leaf.Der, p.Ca.Der]);
            Assert.True(down is { Answer: -1, Error: Unknown }, down.ToString());
        }

        using (var crls = new Online(NoOcsp))
        {
            Stapled decided = Staple(crls, p, [p.Leaf.Der, p.Ca.Der]);
            Assert.True(decided is { Answer: -1, Error: 0, Ocsp: -1 }, decided.ToString());
            Assert.True(p.Hits("/ca.crl") >= 1, "the CA's CRL was not fetched");
        }

        using (var online = new Online(NoCrls))
        using (Cert other = Pki.Root("CN=Online Other Root"))
        {
            Stapled untrusted = Staple(online, p, [p.Leaf.Der, p.Ca.Der], anchor: other.Der);
            Assert.True(untrusted is { Answer: -1, Error: Untrusted }, untrusted.ToString());
        }
    }

    /// <summary>
    /// The room: a staple one octet longer than the room is -EMSGSIZE, nothing written past or in it; a room of its exact
    /// size takes it; a null room with no capacity is -EMSGSIZE (the response exists), with a capacity -2 - refused before
    /// anything is asked; a null expires is allowed; under the responder's max-age (60 s) *expires is the staple's time plus
    /// 60, earlier than the nextUpdate.
    /// </summary>
    [Fact]
    public void KeepsTheStapleWithinItsRoom()
    {
        Platform.RequireLinuxX64();
        using var p = ServingPki();
        byte[] response = Response(p.Ca, Single(p.Leaf, p.Ca));
        p.Serve("/ocsp/leaf", FetchResponder.Reply.Ok(response, "Cache-Control: max-age=60"));
        using var online = new Online(NoCrls);
        Stapled shorter = Staple(online, p, [p.Leaf.Der, p.Ca.Der], capacity: (nuint)response.Length - 1);
        Assert.True(shorter is { Answer: Emsgsize, Error: 0, Expires: -7 }, shorter.ToString());
        Stapled exact = Staple(online, p, [p.Leaf.Der, p.Ca.Der], capacity: (nuint)response.Length, noExpires: true);
        Assert.Equal(response, exact.Octets);
        Assert.Equal(Emsgsize, Staple(online, p, [p.Leaf.Der, p.Ca.Der], capacity: 0, noOut: true).Answer);
        int before = p.Responder.Requests.Count;
        Assert.Equal(-2, Staple(online, p, [p.Leaf.Der, p.Ca.Der], capacity: 16, noOut: true).Answer);
        Assert.Equal(before, p.Responder.Requests.Count);
        Assert.Equal(Pki.Now + 60, Staple(online, p, [p.Leaf.Der, p.Ca.Der]).Expires);
        Assert.Equal(1, p.Hits("/ocsp/leaf"));
    }

    /// <summary>
    /// The staple's expiry is the deciding response's entry's, wherever it stands among the cache's: with the CA's response
    /// cached first (a verification of the CA alone asked for it; its max-age 600 s) and the leaf's fetched by the staple
    /// itself, the responses judged are [the CA's, the leaf's] - the staple is the leaf's (index 1), *expires its nextUpdate,
    /// not the CA's entry's 600 s; the next staple takes both from the cache before its first search, the leaf's first
    /// (the speculation's order: [the leaf's, the CA's]) - index 0, the same octets and expiry.
    /// </summary>
    [Fact]
    public void TakesTheExpiryOfTheResponseThatDecided()
    {
        Platform.RequireLinuxX64();
        using var p = ServingPki();
        byte[] leafResponse = Response(p.Ca, Single(p.Leaf, p.Ca));
        p.Serve("/ocsp/leaf", leafResponse);
        p.Serve("/ocsp/ca", FetchResponder.Reply.Ok(Response(p.Root, Single(p.Ca, p.Root)), "Cache-Control: max-age=600"));
        using var online = new Online(NoCrls);
        Assert.Equal(0, Verify(online, p, [p.Ca.Der]).Status);
        Assert.Equal((0, 1), (p.Hits("/ocsp/leaf"), p.Hits("/ocsp/ca")));
        foreach ((int index, string what) in new[] { (1, "fetched after the CA's"), (0, "from the cache, the leaf's first") })
        {
            Stapled staple = Staple(online, p, [p.Leaf.Der, p.Ca.Der]);
            Assert.True(staple.Answer == leafResponse.Length && staple.Ocsp == index, $"{what}: {staple}");
            Assert.Equal(leafResponse, staple.Octets);
            Assert.Equal(Revocations.NextUpdate.ToUnixTimeSeconds(), staple.Expires);
        }

        Assert.Equal((1, 1), (p.Hits("/ocsp/leaf"), p.Hits("/ocsp/ca")));
    }

    /// <summary>
    /// The staple's expiry past a key whose entry left the cache: the CA's response cached first, the object's max_octets
    /// room for one response alone - the staple takes the CA's key before its first search, then fetches the leaf's, whose
    /// add evicts the CA's (the oldest); the next search finds the leaf's alone (index 0), and the walk for its expiry passes
    /// over the CA's key that finds nothing - the leaf's entry's nextUpdate, the octets the leaf's.
    /// </summary>
    [Fact]
    public void FindsTheExpiryPastAnEvictedResponse()
    {
        Platform.RequireLinuxX64();
        using var p = ServingPki();
        byte[] leafResponse = Response(p.Ca, Single(p.Leaf, p.Ca));
        byte[] caResponse = Response(p.Root, Single(p.Ca, p.Root));
        p.Serve("/ocsp/leaf", leafResponse);
        p.Serve("/ocsp/ca", caResponse);
        uint bound = (uint)Math.Max(leafResponse.Length, caResponse.Length);
        using var online = new Online(NoCrls, maxOctets: bound, maxBody: bound);
        Assert.Equal(0, Verify(online, p, [p.Ca.Der]).Status);
        Assert.Equal(1ul, online.Stats.Entries);
        Stapled staple = Staple(online, p, [p.Leaf.Der, p.Ca.Der]);
        Assert.True(staple.Answer == leafResponse.Length && staple.Ocsp == 0, staple.ToString());
        Assert.Equal(leafResponse, staple.Octets);
        Assert.Equal(Revocations.NextUpdate.ToUnixTimeSeconds(), staple.Expires);
        Assert.Equal((1ul, 1ul), (online.Stats.Entries, online.Stats.Dropped));
    }

    /// <summary>
    /// What httpasm_online_staple is owed, refused as httpasm_chain_verify_online refuses it (-2): a null result (nothing
    /// written), a work room one octet short (the result's WORK verdict), a null object; a count of 0 is the list's own
    /// failure (-1, LENGTH), nothing fetched.
    /// </summary>
    [Fact]
    public void RefusesWhatTheStapleIsOwed()
    {
        Platform.RequireLinuxX64();
        using var p = ServingPki();
        using var online = new Online(NoCrls);
        Assert.Equal(-2, Staple(online, p, [p.Leaf.Der, p.Ca.Der], noResult: true).Answer);
        Stapled small = Staple(online, p, [p.Leaf.Der, p.Ca.Der], workSize: Native.OnlineWork(2) - 1);
        Assert.True(small is { Answer: -2, Error: Work }, small.ToString());
        Stapled none = Staple(online, p, [], workSize: 4096);
        Assert.True(none is { Answer: -1, Error: Length }, none.ToString());
        Assert.Empty(p.Responder.Requests);
    }

    /// <summary>
    /// Writes tests/native/online.h (HTTPASM_ONLINE_FIXTURES names the file): the native checks' online PKI as templates
    /// - a root's, a CA's and a leaf's TBSCertificates (the CA's and the leaf's authorityInfoAccess and
    /// cRLDistributionPoints naming http://127.0.0.1:00000/..., the port's five digits tests/native/online_pki.h writes
    /// in), the root's and the CA's TBSCertLists, and the ResponseData of the root's response about the CA and the CA's
    /// about the leaf - each for online_pki.h to sign with the fuzzers' fixed Ed25519 key (the seed 01 02 ... 20), whose
    /// public key every certificate holds (so the root, the CA and the leaf share one key, as the fuzzers' PKIs do).
    /// Explicit: the header is committed; run this when the fixtures must change. The octets are the same on every run.
    /// </summary>
    /// <exception cref="InvalidOperationException">HTTPASM_ONLINE_FIXTURES is not set.</exception>
    [Fact(Explicit = true)]
    public void WritesTheNativeFixtures()
    {
        string file = Environment.GetEnvironmentVariable("HTTPASM_ONLINE_FIXTURES")
            ?? throw new InvalidOperationException("HTTPASM_ONLINE_FIXTURES: tests/native/online.h's path");
        byte[] publicKey = new byte[32], seed = [.. Enumerable.Range(1, 32).Select(i => (byte)i)];
        fixed (byte* pub = publicKey, s = seed)
        {
            Native.Ed25519PublicKey(pub, s);
        }

        byte[] ed25519 = [0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70];
        static string Url(string path) => "http://127.0.0.1:00000" + path;
        const string root = "CN=Online Fixture Root", ca = "CN=Online Fixture CA", leaf = "CN=Online Fixture Leaf";
        byte[] Serial(string subject, string issuer) =>
            Pki.Der(w => w.WriteInteger(BitConverter.ToInt32(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(subject + "|" + issuer))) & 0x7FFFFFFF))[2..];
        byte[] CrlTbs(string issuer) => CrlFactory.Tbs(new CrlShape
        {
            Algorithm = ed25519,
            Issuer = new X500DistinguishedName(issuer).RawData,
            ThisUpdate = Revocations.ThisUpdate,
            NextUpdate = Revocations.NextUpdate,
            Entries = null,
            Extensions = [AuthorityKeyId([1, 2, 3, 4]), CrlNumber(1)],
        });
        byte[] ResponseTbs(string subject, string issuer) => OcspFactory.Tbs(new OcspShape
        {
            Responder = System.Security.Cryptography.SHA1.HashData(publicKey),
            Singles = [new OcspSingleSpec { Serial = Serial(subject, issuer), IssuerName = new X500DistinguishedName(issuer).RawData, IssuerKeyBits = publicKey }],
            Algorithm = ed25519,
            Signature = new byte[64],
        });
        (string Name, byte[] Octets, string What)[] fixtures =
        [
            ("on_root_tbs", PathTests.FuzzTbs(publicKey, root, root, Pki.CaExtensions()), "the root's TBSCertificate (self-issued: the anchor)"),
            ("on_ca_tbs", PathTests.FuzzTbs(publicKey, ca, root, [.. Pki.CaExtensions(), AuthorityInfoAccess([Url("/ocsp/ca")], [Url("/root.cer")]),
                DistributionPoints(new Point([Gn.Uri(Url("/root.crl"))]))]), "the CA's (its responder /ocsp/ca, its issuer /root.cer, its CRL /root.crl)"),
            ("on_leaf_tbs", PathTests.FuzzTbs(publicKey, leaf, ca, [AuthorityInfoAccess([Url("/ocsp/leaf")], [Url("/ca.cer")]),
                DistributionPoints(new Point([Gn.Uri(Url("/ca.crl"))]))]), "the leaf's (its responder /ocsp/leaf, its issuer /ca.cer, its CRL /ca.crl)"),
            ("on_root_crl_tbs", CrlTbs(root), "the root's TBSCertList (empty, current at ON_TIME)"),
            ("on_ca_crl_tbs", CrlTbs(ca), "the CA's"),
            ("on_ca_ocsp_tbs", ResponseTbs(ca, root), "the root's ResponseData about the CA (good, byKey, a SHA-256 CertID)"),
            ("on_leaf_ocsp_tbs", ResponseTbs(leaf, ca), "the CA's about the leaf"),
        ];
        var text = new System.Text.StringBuilder();
        text.Append("""
            /*
             * online.h - the online verification's fixtures for the native checks (M3 step 7d): templates that
             * online_pki.h makes real for a responder at a port - a root's, a CA's and a leaf's TBSCertificates (the CA's
             * and the leaf's authorityInfoAccess and cRLDistributionPoints naming http://127.0.0.1:00000/..., the port's
             * five digits written in at run time, so no length moves), the root's and the CA's TBSCertLists, and the
             * ResponseData of the root's response about the CA and the CA's about the leaf - each signed at run time by
             * the fuzzers' fixed Ed25519 key (the seed 01 02 ... 20), whose public key every certificate holds. Written
             * by OnlineTests.WritesTheNativeFixtures (HTTPASM_ONLINE_FIXTURES=tests/native/online.h): do not edit.
             */
            #ifndef HTTPASM_TESTS_ONLINE_H
            #define HTTPASM_TESTS_ONLINE_H

            #include <stdint.h>

            """);
        text.Append($"\n/* a time inside every validity, CRL and response: 2026-06-01T00:00:00Z */\n#define ON_TIME {Pki.Now}ll\n");
        foreach ((string name, byte[] octets, string what) in fixtures)
        {
            text.Append($"\n/* {name} ({octets.Length} octets): {what} */\nstatic const uint8_t {name}[{octets.Length}] = {{\n");
            for (int i = 0; i < octets.Length; i += 16)
            {
                text.Append("    ").Append(string.Join(", ", octets.Skip(i).Take(16).Select(b => $"0x{b:x2}"))).Append(",\n");
            }

            text.Append("};\n");
        }

        text.Append("\n#endif\n");
        File.WriteAllText(file, text.ToString().Replace("\r\n", "\n", StringComparison.Ordinal));
    }

    /// <summary>The id-ad-caIssuers access method.</summary>
    private const string CaIssuersMethod = "1.3.6.1.5.5.7.48.2";

    /// <summary>authorityInfoAccess from raw descriptions: each method and location as given, in order.</summary>
    /// <param name="descriptions">The AccessDescriptions.</param>
    /// <returns>The certificate extension, not critical.</returns>
    private static X509Extension Aia(params (string Method, Gn Location)[] descriptions) =>
        new("1.3.6.1.5.5.7.1.1", Pki.Der(w =>
        {
            w.PushSequence();
            foreach ((string method, Gn location) in descriptions)
            {
                w.PushSequence();
                w.WriteObjectIdentifier(method);
                location.Write(w);
                w.PopSequence();
            }

            w.PopSequence();
        }), false);

    /// <summary>A certs-only CMS message holding certificates (DER, as `openssl crl2pkcs7 -nocrl` writes it).</summary>
    /// <param name="certificates">The certificates' DER.</param>
    /// <returns>The message.</returns>
    private static byte[] CertsOnly(params byte[][] certificates)
    {
        static byte[] Tlv(byte tag, params byte[][] parts)
        {
            byte[] body = [.. parts.SelectMany(x => x)];
            byte[] length = body.Length switch
            {
                < 0x80 => [(byte)body.Length],
                <= 0xFF => [0x81, (byte)body.Length],
                _ => [0x82, (byte)(body.Length >> 8), (byte)body.Length],
            };
            return [tag, .. length, .. body];
        }

        byte[] signedData = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
        byte[] data = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01];
        return Tlv(0x30, signedData, Tlv(0xA0, Tlv(0x30, [0x02, 0x01, 0x01], Tlv(0x31), Tlv(0x30, data), Tlv(0xA0, certificates), Tlv(0x31))));
    }
}
