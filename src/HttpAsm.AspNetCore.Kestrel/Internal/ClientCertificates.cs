using System.Buffers.Binary;
using System.Net.Security;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using HttpAsm.AspNetCore.Kestrel.Interop;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.Logging;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>
/// Judges the certificates that an endpoint's clients show, as Kestrel has .NET's TLS do it: a chain is built of what the client sent, what the machine has and whom it trusts, and the app's <see
/// cref="HttpsConnectionAdapterOptions.ClientCertificateValidation"/> has the last word where there is one.
/// </summary>
/// <remarks>
/// <para>The library has checked by then that the client holds the certificate's key. It asks with every connection whose client shows a certificate, on that connection's worker, which goes on with its other connections at
/// once: the judging is the thread pool's, for it may wait, for a certificate that is missing in the chain, for a revocation list, for the app's own database. The client waits for the answer, and nothing else that it says is
/// read until then.</para>
/// <para>What comes of it stays with the connection (<see cref="ClientConnection"/>). A client that is refused is told why, by an alert. (Kestrel on Linux closes the connection without a word, for .NET cannot send one there;
/// on Windows it sends these.)</para>
/// </remarks>
internal sealed unsafe class ClientCertificates : IDisposable
{
    /// <summary>What a certificate has to be for that says what it is for: to authenticate a client. (Its name is its number, as in the policy that .NET's TLS builds chains by, which a callback may look at.)</summary>
    private static readonly Oid s_forClients = new("1.3.6.1.5.5.7.3.2", "1.3.6.1.5.5.7.3.2");

    /// <summary>What a chain has that nobody here knows the issuer of.</summary>
    private const X509ChainStatusFlags NoIssuer = X509ChainStatusFlags.UntrustedRoot | X509ChainStatusFlags.PartialChain | X509ChainStatusFlags.Cyclic;
    /// <summary>One whose issuer took a certificate back, or cannot be asked whether it did.</summary>
    private const X509ChainStatusFlags TakenBack = X509ChainStatusFlags.Revoked | X509ChainStatusFlags.OfflineRevocation;
    /// <summary>One whose time is over, or has not come.</summary>
    private const X509ChainStatusFlags NotNow = X509ChainStatusFlags.CtlNotTimeValid | X509ChainStatusFlags.NotTimeNested | X509ChainStatusFlags.NotTimeValid;

    /// <summary>The endpoint's name, for the log.</summary>
    private readonly string _name;
    /// <summary>The endpoint's settings. (Asked with each client, as Kestrel does: an app may change what they say of certificates while it runs.)</summary>
    private readonly HttpsConnectionAdapterOptions _settings;
    /// <summary>Where the server logs. It never throws: nobody on a thread of the pool would catch it, and the process would end.</summary>
    private readonly QuietLogger _logger;
    /// <summary>This, where the library finds it.</summary>
    private GCHandle _handle;
    /// <summary>The questions that are not answered yet.</summary>
    private int _open;

    /// <summary>Makes the judge of an endpoint's clients.</summary>
    /// <param name="name">The endpoint's name.</param>
    /// <param name="settings">What the endpoint goes by. (Where the configuration has names, "Sni", what these say of certificates counts for each of them, as on Kestrel.)</param>
    /// <param name="logger">Where the server logs.</param>
    internal ClientCertificates(string name, HttpsConnectionAdapterOptions settings, ILogger logger)
    {
        _name = name;
        _settings = settings;
        _logger = new QuietLogger(logger);
        _handle = GCHandle.Alloc(this);
    }

    /// <summary>How many clients are being judged now. The library's server may not be freed before there are none, for each answer goes to one of its connections.</summary>
    internal int Open => Volatile.Read(ref _open);

    /// <summary>Has a server ask here.</summary>
    /// <param name="settings">Its settings, before it is made.</param>
    internal void Install(ref NativeServerOptions settings)
    {
        settings.TlsJudge = &OnClient;
        settings.TlsJudgeContext = (void*)GCHandle.ToIntPtr(_handle);
        settings.ConnectionEnd = &ClientConnection.End;
    }

    /// <summary>The library's question, on a worker's thread: it is passed on, and the worker goes on.</summary>
    /// <param name="context">This judge's <see cref="GCHandle"/>.</param>
    /// <param name="question">The question.</param>
    /// <param name="tls">The client's connection, which may be read until the question is answered.</param>
    /// <param name="config">The configuration that serves it. (One endpoint judges all of its clients alike.)</param>
    /// <returns><see cref="Native.TlsLater"/>; or the alert that ends the connection, where there is no memory to pass it on.</returns>
    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static int OnClient(void* context, nint question, nint tls, nint config)
    {
        var judge = Unsafe.As<ClientCertificates>(GCHandle.FromIntPtr((nint)context).Target!);
        Interlocked.Increment(ref judge._open);         // (before anybody could answer)
        try
        {
            ThreadPool.UnsafeQueueUserWorkItem(new Question(judge, question, tls), preferLocal: false);
            return Native.TlsLater;
        }
        catch
        {
            Interlocked.Decrement(ref judge._open);
            return Native.AlertInternalError;           // (nothing of .NET's may go on into assembly)
        }
    }

    /// <summary>One client's question, on its way through the thread pool.</summary>
    /// <param name="judge">Who answers it.</param>
    /// <param name="question">The library's question.</param>
    /// <param name="tls">The client's connection.</param>
    private sealed class Question(ClientCertificates judge, nint question, nint tls) : IThreadPoolWorkItem
    {
        /// <summary>Judges the client, and says what came of it, in any case: one that nobody answers would hold up the server's end.</summary>
        void IThreadPoolWorkItem.Execute()
        {
            int alert = Native.AlertInternalError;
            nint kept = 0;
            try
            {
                byte* list;
                nuint length;
                Native.TlsPeerCertificates(tls, &list, &length);
                alert = judge.Judge(new ReadOnlySpan<byte>(list, (int)length), out X509Certificate2? certificate);
                if (certificate is not null)
                    kept = new ClientConnection(certificate).Keep();
            }
            catch (Exception e)
            {
                judge._logger.LogError(e, "{Endpoint}: a client's certificate could not be judged, or the ClientCertificateValidation failed; the client was refused.", judge._name);
                alert = Native.AlertInternalError;
            }
            Native.TlsAnswer(question, (uint)alert, Native.TlsForget, kept);
            Interlocked.Decrement(ref judge._open);     // (behind the answer, which writes to the server's memory)
        }
    }

    /// <summary>Judges one client's certificate.</summary>
    /// <param name="sent">What the client sent, as <see cref="Native.TlsPeerCertificates"/> has it.</param>
    /// <param name="certificate">The client's own certificate, where it may come in; null: it may not.</param>
    /// <returns>0: it may come in; else the alert that says why not.</returns>
    /// <exception cref="Exception">What the app's callback throws.</exception>
    private int Judge(ReadOnlySpan<byte> sent, out X509Certificate2? certificate)
    {
        certificate = null;
        var others = new List<X509Certificate2>();
        var chain = new X509Chain();
        bool isSeen = false;
        try
        {
            X509Certificate2 own;
            try
            {
                own = Next(ref sent);
                while (!sent.IsEmpty)
                    others.Add(Next(ref sent));
            }
            catch (CryptographicException e)
            {
                _logger.LogDebug(e, "{Endpoint}: a client's certificate was refused: .NET cannot read it, or one that came with it.", _name);
                return Native.AlertBadCertificate;
            }
            // As .NET's TLS sets it up: a callback that has a chain of its own built, from the one that it is handed, relies on what it finds there.
            chain.ChainPolicy.ExtraStore.AddRange(others.ToArray());
            chain.ChainPolicy.RevocationMode = _settings.CheckCertificateRevocation ? X509RevocationMode.Online : X509RevocationMode.NoCheck;
            chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
            chain.ChainPolicy.ApplicationPolicy.Add(s_forClients);
            SslPolicyErrors errors = chain.Build(own) ? SslPolicyErrors.None : SslPolicyErrors.RemoteCertificateChainErrors;
            Func<X509Certificate2, X509Chain?, SslPolicyErrors, bool>? validation = _settings.ClientCertificateValidation;
            isSeen = validation is not null;
            if (validation is null ? errors == SslPolicyErrors.None : validation(own, chain, errors))
            {
                certificate = own;
                return 0;
            }
            if (_logger.IsEnabled(LogLevel.Debug))
                _logger.LogDebug("{Endpoint}: a client's certificate was refused: {Subject}, {Thumbprint} ({Why}).", _name, own.Subject, own.Thumbprint,
                    errors == SslPolicyErrors.None ? "the ClientCertificateValidation says no" : string.Join(", ", chain.ChainStatus.Select(static status => status.Status)));
            if (!isSeen)
                own.Dispose();
            return errors == SslPolicyErrors.None ? Native.AlertCertificateUnknown : AlertOf(chain.ChainStatus);
        }
        finally
        {
            // What a callback has seen it may have kept, any of these as well as the client's own, and what it added to the chain is the app's: the collector frees them when nobody has them any more. (So does .NET's TLS since a release of
            // 10.0; before it an app that gave each chain the same certificate found it gone with its second client.)
            if (!isSeen)
            {
                foreach (X509ChainElement element in chain.ChainElements)
                    element.Certificate.Dispose();
                foreach (X509Certificate2 other in others)
                    other.Dispose();
            }
            chain.Dispose();
        }
    }

    /// <summary>Reads the next of a client's certificates.</summary>
    /// <param name="sent">What is left of what the client sent; behind this, what comes behind the certificate.</param>
    /// <returns>The certificate.</returns>
    /// <exception cref="CryptographicException">.NET cannot read it.</exception>
    private static X509Certificate2 Next(ref ReadOnlySpan<byte> sent)
    {
        // (The library has walked the list, and every length in it fits.)
        int length = sent[0] << 16 | BinaryPrimitives.ReadUInt16BigEndian(sent[1..]);
        ReadOnlySpan<byte> octets = sent.Slice(3, length);
        sent = sent[(3 + length)..];
        sent = sent[(2 + BinaryPrimitives.ReadUInt16BigEndian(sent))..];
        return X509CertificateLoader.LoadCertificate(octets);
    }

    /// <summary>The alert for a chain that is not in order: the one that .NET's TLS sends where it can, by the first thing that is wrong.</summary>
    /// <param name="wrong">What is wrong with it.</param>
    /// <returns>The alert.</returns>
    internal static int AlertOf(X509ChainStatus[] wrong)
    {
        X509ChainStatusFlags first = wrong.Select(static status => status.Status).FirstOrDefault(static status => status != X509ChainStatusFlags.NoError);
        return (first & NoIssuer) != 0 ? Native.AlertUnknownCa
            : (first & TakenBack) != 0 ? Native.AlertCertificateRevoked
            : (first & NotNow) != 0 ? Native.AlertCertificateExpired
            : Native.AlertBadCertificate;
    }

    /// <summary>Lets go of the handle. Footgun: only behind the server, whose workers ask by it.</summary>
    public void Dispose()
    {
        if (_handle.IsAllocated)
            _handle.Free();
    }
}
