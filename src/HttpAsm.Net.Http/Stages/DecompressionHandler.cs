// Licensed to the .NET Foundation under one or more agreements.
// The .NET Foundation licenses this file to you under the MIT license.
// (Changed since for HttpAsm: THIRD-PARTY-NOTICES.txt says where it comes from, the history how.)

using System.Buffers;
using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using HttpAsm.Net.Http.Interop;
using HttpAsm.Net.Http.Internal;

namespace HttpAsm.Net.Http.Stages;

/// <summary>
/// (C5) The stage that undoes an answer's content codings: what its Content-Encoding names is decoded as the content is read, by the library's own decoder, and the field and the
/// Content-Length, which spoke of the coded octets, are gone. The outermost stage, so that only the answer the caller gets is decoded; in the chain only while
/// <see cref="HttpAsmClientOptions.Decompression"/> names a coding.
/// </summary>
/// <remarks>
/// <para>
/// There are two rules, by whether a program set that option. <b>Nobody set it:</b> a request asks for the codings where its head is written (<see cref="Everything"/>,
/// <see cref="RequestScratch.Encode"/>), never in the program's own message, for a message that is sent again would then seem to name codings itself; and one that does name them gets its answer as it
/// came. <b>A program set it:</b> .NET's rule - what the option names and the request does not is added to the request's own Accept-Encoding, and every answer in one of these codings is decoded.
/// </para>
/// <para>
/// Departures from .NET's stage, each the same under both rules: a list of codings is undone whole, not its last one alone; zstd (as from .NET 11 on) and "x-gzip" are known; a request for a range
/// asks for no coding, and a 206 is never decoded, for a part of a coded content cannot be; and an answer that has no content - to HEAD, a 204, a 304 - keeps its fields, which speak of the
/// content a GET would have brought.
/// </para>
/// </remarks>
internal sealed class DecompressionHandler : HttpMessageHandlerStage
{
    /// <summary>The next stage, which sends the request: the redirects', the credentials' or the connection's.</summary>
    private readonly HttpMessageHandlerStage _innerHandler;

    /// <summary>The codings undone: at least one of <see cref="Known"/>.</summary>
    private readonly DecompressionMethods _decompressionMethods;

    /// <summary>Whether a program chose them (<see cref="HttpAsmClientOptions.DecompressionIsSet"/>), and with them .NET's rule.</summary>
    private readonly bool _chosen;

    /// <summary>What a request without an Accept-Encoding gets, where the stage writes it: the codings' names, as one list.</summary>
    private readonly string _acceptEncoding;

    /// <summary>zstd among .NET's methods: a member of the enumeration from .NET 11 on, and a bit without a name before.</summary>
    internal const DecompressionMethods Zstandard = (DecompressionMethods)8;

    /// <summary>The methods there is a decoder for. Every other bit of the option asks for nothing, as in .NET's handler.</summary>
    internal const DecompressionMethods Known = DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli | Zstandard;

    /// <summary>gzip's name in both fields (RFC 1952). "x-gzip" is only ever read, never asked for.</summary>
    private const string Gzip = "gzip";

    /// <summary>deflate's: the ZLIB format, or raw DEFLATE from servers that take the name for that; the library tells them apart.</summary>
    private const string Deflate = "deflate";

    /// <summary>Brotli's (RFC 7932).</summary>
    private const string Brotli = "br";

    /// <summary>Zstandard's (RFC 8878).</summary>
    private const string Zstd = "zstd";

    /// <summary>No coding (RFC 9110 8.4.1): what a request for a range asks for.</summary>
    internal const string Identity = "identity";

    /// <summary>Every coding, as a request asks for them: in the order of .NET 11's handler.</summary>
    internal const string Everything = $"{Gzip}, {Deflate}, {Brotli}, {Zstd}";

    /// <summary>The field a request asks for codings in.</summary>
    internal const string AcceptEncodingName = "Accept-Encoding";

    /// <summary>The field an answer names its content's codings in.</summary>
    private const string ContentEncodingName = "Content-Encoding";

    /// <summary>The field that counts the coded octets: wrong about the decoded ones.</summary>
    private const string ContentLengthName = "Content-Length";

    /// <summary>The field that asks for a part of a content.</summary>
    internal const string RangeName = "Range";

    /// <summary>As many codings of one content are undone, each with a decoder and its memory: without a bound a server could make a client hold memory by the length of one field. What is left stays in
    /// the field.</summary>
    private const int MostLayers = 4;

    /// <summary>gzip, as it is added to a request's own Accept-Encoding; one object for every request, and never changed.</summary>
    private static readonly StringWithQualityHeaderValue s_gzipHeaderValue = new StringWithQualityHeaderValue(Gzip);

    /// <summary>deflate, likewise.</summary>
    private static readonly StringWithQualityHeaderValue s_deflateHeaderValue = new StringWithQualityHeaderValue(Deflate);

    /// <summary>br, likewise.</summary>
    private static readonly StringWithQualityHeaderValue s_brotliHeaderValue = new StringWithQualityHeaderValue(Brotli);

    /// <summary>zstd, likewise.</summary>
    private static readonly StringWithQualityHeaderValue s_zstandardHeaderValue = new StringWithQualityHeaderValue(Zstd);

    /// <summary>A stage around another one.</summary>
    /// <param name="decompressionMethods">The codings undone, one of <see cref="Known"/> at the least.</param>
    /// <param name="chosen">Whether a program chose them: .NET's rule then, else the handler's own.</param>
    /// <param name="innerHandler">Sends the request.</param>
    public DecompressionHandler(DecompressionMethods decompressionMethods, bool chosen, HttpMessageHandlerStage innerHandler)
    {
        Debug.Assert((decompressionMethods & Known) != DecompressionMethods.None);
        Debug.Assert(innerHandler != null);

        _decompressionMethods = decompressionMethods;
        _chosen = chosen;
        _innerHandler = innerHandler;

        List<string> names = [];
        if (GZipEnabled) names.Add(Gzip);
        if (DeflateEnabled) names.Add(Deflate);
        if (BrotliEnabled) names.Add(Brotli);
        if (ZstandardEnabled) names.Add(Zstd);
        _acceptEncoding = string.Join(", ", names);
    }

    /// <summary>Whether gzip is asked for and undone.</summary>
    internal bool GZipEnabled => (_decompressionMethods & DecompressionMethods.GZip) != 0;

    /// <summary>Whether deflate is, in either of its two formats.</summary>
    internal bool DeflateEnabled => (_decompressionMethods & DecompressionMethods.Deflate) != 0;

    /// <summary>Whether br is.</summary>
    internal bool BrotliEnabled => (_decompressionMethods & DecompressionMethods.Brotli) != 0;

    /// <summary>Whether zstd is: with <see cref="DecompressionMethods.All"/> under .NET 10 too, whose All is every bit.</summary>
    internal bool ZstandardEnabled => (_decompressionMethods & Zstandard) != 0;

    /// <summary>Whether a request's Accept-Encoding names a coding, with whatever weight: a program that wrote "gzip;q=0" has said what it wants of gzip.</summary>
    /// <param name="acceptEncodingHeader">The field.</param>
    /// <param name="encoding">The coding's name.</param>
    /// <returns>True when it does.</returns>
    private static bool EncodingExists(HttpHeaderValueCollection<StringWithQualityHeaderValue> acceptEncodingHeader, string encoding)
    {
        foreach (StringWithQualityHeaderValue existingEncoding in acceptEncodingHeader)
        {
            if (string.Equals(existingEncoding.Value, encoding, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <inheritdoc/>
    /// <remarks>Where a program chose the codings, its own message is changed, as .NET's handler changes it: its Accept-Encoding names them afterwards.</remarks>
    internal override async ValueTask<HttpResponseMessage> SendAsync(HttpRequestMessage request, bool async, CancellationToken cancellationToken)
    {
        Ask(request);
        HttpResponseMessage response = await _innerHandler.SendAsync(request, async, cancellationToken).ConfigureAwait(false);
        Undo(request, response);
        return response;
    }

    /// <summary>What the stage does before a request goes out: where a program chose the codings, its message asks for them. (Where nobody did, the head does: <see cref="RequestScratch.Encode"/>.)</summary>
    /// <param name="request">The request; its Accept-Encoding is changed then.</param>
    internal void Ask(HttpRequestMessage request)
    {
        if (_chosen)
        {
            Ask(request.Headers);
        }
    }

    /// <summary>What the stage does with an answer: its content is decoded from now on, where that is this stage's to do. One look for the answer that came as it is.</summary>
    /// <param name="request">The request as the caller sent it.</param>
    /// <param name="response">The answer that the caller gets, its content changed.</param>
    internal void Undo(HttpRequestMessage request, HttpResponseMessage response)
    {
        if (IsCoded(response) && response.Content.Headers.NonValidated.TryGetValues(ContentEncodingName, out HeaderStringValues contentEncodings) && IsDecoded(request, response))
        {
            Undo(response, contentEncodings);
        }
    }

    /// <summary>Whether an answer may name a coding of its content: one look at what its builder noted (<see cref="AnswerMessage.IsCoded"/>), and not at its headers.</summary>
    /// <param name="response">The answer.</param>
    /// <returns>False where it has no Content-Encoding. True where it has one, whatever that says, and for a message that nobody noted anything of, whose headers <see cref="Undo(HttpRequestMessage, HttpResponseMessage)"/> reads.</returns>
    internal static bool IsCoded(HttpResponseMessage response) => response is not AnswerMessage { IsCoded: false };

    /// <summary>.NET's rule for a request: every coding of the option that it does not name is added to its Accept-Encoding, behind what it names.</summary>
    /// <param name="headers">The request's own headers, changed.</param>
    private void Ask(HttpRequestHeaders headers)
    {
        // A part of a coded content decodes to nothing, so a request for a range asks for none; .NET's asks for them all, and its caller gets an exception or half a text. One that names codings itself
        // has a program that knows what it does with them.
        bool range = headers.NonValidated.Contains(RangeName);
        if (!headers.NonValidated.Contains(AcceptEncodingName))
        {
            headers.TryAddWithoutValidation(AcceptEncodingName, range ? Identity : _acceptEncoding);
            return;
        }

        if (range)
        {
            return;
        }

        if (GZipEnabled && !EncodingExists(headers.AcceptEncoding, Gzip))
        {
            headers.AcceptEncoding.Add(s_gzipHeaderValue);
        }

        if (DeflateEnabled && !EncodingExists(headers.AcceptEncoding, Deflate))
        {
            headers.AcceptEncoding.Add(s_deflateHeaderValue);
        }

        if (BrotliEnabled && !EncodingExists(headers.AcceptEncoding, Brotli))
        {
            headers.AcceptEncoding.Add(s_brotliHeaderValue);
        }

        if (ZstandardEnabled && !EncodingExists(headers.AcceptEncoding, Zstd))
        {
            headers.AcceptEncoding.Add(s_zstandardHeaderValue);
        }
    }

    /// <summary>Whether an answer with a Content-Encoding is the stage's to decode.</summary>
    /// <param name="request">The request as the caller sent it.</param>
    /// <param name="response">Its answer.</param>
    /// <returns>False for an answer without content, for a part of one, and - while nobody chose the codings - for a request that names its own.</returns>
    private bool IsDecoded(HttpRequestMessage request, HttpResponseMessage response)
    {
        if (response.StatusCode is HttpStatusCode.PartialContent or HttpStatusCode.NoContent or HttpStatusCode.NotModified or < HttpStatusCode.OK)
        {
            return false;
        }

        // The request that was answered in the end: after a redirect a POST may have become a GET.
        HttpRequestMessage answered = response.RequestMessage ?? request;
        return answered.Method != HttpMethod.Head && (_chosen || !answered.Headers.NonValidated.Contains(AcceptEncodingName));
    }

    /// <summary>Puts the decoded content in the place of the coded one, where the option allows its coding. The content is read later, by the caller; nothing is decoded here.</summary>
    /// <param name="response">The answer, its content changed.</param>
    /// <param name="contentEncodings">Its Content-Encoding.</param>
    private void Undo(HttpResponseMessage response, HeaderStringValues contentEncodings)
    {
        HttpContent content = response.Content;

        // Nearly every answer that is coded at all: one name, looked up without .NET's parsed collection.
        if (contentEncodings.Count == 1 && contentEncodings.ToString() is string only && !only.Contains(','))
        {
            if (CodingOf(only) is not 0 and uint coding)
            {
                response.Content = new DecompressedContent(content, coding, _chosen);
            }
            return;
        }

        // The codings stand in the order they were applied (RFC 9110 8.4), so they are undone from the last on - up to one that nobody can undo here, whose octets nothing in front of it can read either.
        // The collection leaves out what is no name at all, as for .NET's stage.
        string[] names = [.. content.Headers.ContentEncoding];
        int left = names.Length;
        while (left > 0 && names.Length - left < MostLayers && CodingOf(names[left - 1]) is not 0 and uint next)
        {
            content = new DecompressedContent(content, next, _chosen);
            left--;
        }

        if (left == names.Length)
        {
            return;
        }

        for (int i = 0; i < left; i++)
        {
            content.Headers.ContentEncoding.Add(names[i]);
        }
        response.Content = content;
    }

    /// <summary>The library's id of a coding that is to be undone.</summary>
    /// <param name="name">A name from a Content-Encoding field, in letters of either case.</param>
    /// <returns>The id (<see cref="Native.CodingGzip"/> and the others); 0 for a name nobody knows, and for one the option does not allow.</returns>
    private unsafe uint CodingOf(string name)
    {
        // As long as the longest name there is; a longer one is none of them.
        Span<byte> octets = stackalloc byte[8];
        if (Ascii.FromUtf16(name, octets, out int length) != OperationStatus.Done)
        {
            return 0;
        }

        uint coding;
        fixed (byte* first = octets)
        {
            coding = Native.Coding(first, (nuint)length);
        }

        return coding switch
        {
            Native.CodingGzip when GZipEnabled => coding,
            Native.CodingDeflate when DeflateEnabled => coding,
            Native.CodingBr when BrotliEnabled => coding,
            Native.CodingZstd when ZstandardEnabled => coding,
            _ => 0,
        };
    }

    /// <summary>
    /// A coded content as its reader sees it: decoded while it is read (<see cref="DecompressedStream"/>), its headers the original's without the ones that spoke of the coded octets.
    /// </summary>
    /// <remarks>
    /// It can be read once, like every content that comes off the network: <see cref="HttpContent.ReadAsStreamAsync()"/> gives the same stream again, and a second copy is refused. Read whole by
    /// <see cref="HttpContent.LoadIntoBufferAsync()"/> - which <see cref="HttpClient"/> does unless it is asked for the headers alone -, it is decoded once and read as often as one likes. The original
    /// belongs to it, and goes with it.
    /// </remarks>
    private sealed class DecompressedContent : HttpContent
    {
        /// <summary>The decoded content. Made here, not at the first read, so that a disposal from another thread always finds it.</summary>
        private readonly DecompressedStream _decompressedStream;

        /// <summary>1 once the stream was handed out, or its content written.</summary>
        private int _contentConsumed;

        /// <summary>The decoded content of a coded one.</summary>
        /// <param name="originalContent">The content as it came, not read yet.</param>
        /// <param name="coding">Its coding: the last one its field names, where it names several.</param>
        /// <param name="chosen">Whether a program chose the codings: a content that cannot be decoded fails as in .NET's handler then.</param>
        public DecompressedContent(HttpContent originalContent, uint coding, bool chosen)
        {
            _decompressedStream = new DecompressedStream(originalContent, coding, chosen);
            _contentConsumed = 0;

            // Copy original response headers, but with the following changes:
            //   Content-Length is removed, since it no longer applies to the decompressed content
            //   Content-Encoding is removed, since we are processing that here (what is not undone the stage puts back).
            foreach (KeyValuePair<string, HeaderStringValues> header in originalContent.Headers.NonValidated)
            {
                if (string.Equals(header.Key, ContentLengthName, StringComparison.OrdinalIgnoreCase) || string.Equals(header.Key, ContentEncodingName, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                foreach (string value in header.Value)
                {
                    Headers.TryAddWithoutValidation(header.Key, value);
                }
            }

            // Said to be unknown, not merely left out: HttpContent would else compute one, once the content is buffered.
            Headers.ContentLength = null;
        }

        /// <summary>The decoded content, for the one who reads it.</summary>
        /// <returns>The stream.</returns>
        /// <exception cref="InvalidOperationException">It was handed out already.</exception>
        private DecompressedStream GetDecompressedStream()
        {
            if (Interlocked.Exchange(ref _contentConsumed, 1) != 0)
            {
                throw new InvalidOperationException("The response's content was already read: a content that comes off the network can be read once.");
            }

            return _decompressedStream;
        }

        /// <summary>Writes the decoded content to a stream, blocking the calling thread until its end.</summary>
        /// <param name="stream">The target.</param>
        /// <param name="context">Unused.</param>
        /// <param name="cancellationToken">Looked at between two pieces.</param>
        /// <exception cref="InvalidOperationException">The content was read already.</exception>
        /// <exception cref="InvalidDataException">It cannot be decoded, and a program chose the codings.</exception>
        /// <exception cref="HttpIOException">It cannot be decoded, and nobody chose them; or the message was cut short.</exception>
        /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
        protected override void SerializeToStream(Stream stream, TransportContext? context, CancellationToken cancellationToken)
        {
            using DecompressedStream decompressedStream = GetDecompressedStream();
            decompressedStream.CopyTo(stream, cancellationToken);
        }

        /// <summary>Writes the decoded content to a stream as it comes.</summary>
        /// <param name="stream">The target.</param>
        /// <param name="context">Unused.</param>
        /// <returns>When its end was written.</returns>
        /// <exception cref="InvalidOperationException">As the other's.</exception>
        /// <exception cref="InvalidDataException">As the other's.</exception>
        /// <exception cref="HttpIOException">As the other's.</exception>
        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) =>
            SerializeToStreamAsync(stream, context, CancellationToken.None);

        /// <summary>Writes the decoded content to a stream as it comes: what <see cref="HttpClient"/> buffers an answer with.</summary>
        /// <param name="stream">The target.</param>
        /// <param name="context">Unused.</param>
        /// <param name="cancellationToken">Cancels it, and with it the body.</param>
        /// <returns>When its end was written.</returns>
        /// <exception cref="InvalidOperationException">The content was read already.</exception>
        /// <exception cref="InvalidDataException">It cannot be decoded, and a program chose the codings.</exception>
        /// <exception cref="HttpIOException">It cannot be decoded, and nobody chose them; or the message was cut short.</exception>
        /// <exception cref="OperationCanceledException">The token was cancelled.</exception>
        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context, CancellationToken cancellationToken)
        {
            using (DecompressedStream decompressedStream = GetDecompressedStream())
            {
                await decompressedStream.CopyToAsync(stream, cancellationToken).ConfigureAwait(false);
            }
        }

        /// <summary>The decoded content's stream.</summary>
        /// <param name="cancellationToken">Unused: nothing waits.</param>
        /// <returns>The stream; its reader disposes it, or the answer.</returns>
        /// <exception cref="InvalidOperationException">The content was read already.</exception>
        protected override Stream CreateContentReadStream(CancellationToken cancellationToken) => GetDecompressedStream();

        /// <summary>The decoded content's stream.</summary>
        /// <returns>The stream; its reader disposes it, or the answer.</returns>
        /// <exception cref="InvalidOperationException">The content was read already.</exception>
        protected override Task<Stream> CreateContentReadStreamAsync() => Task.FromResult<Stream>(GetDecompressedStream());

        /// <summary>Unknown until the content is read: no coding is trusted with saying how long what it holds is.</summary>
        /// <param name="length">0.</param>
        /// <returns>False.</returns>
        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }

        /// <summary>Ends the content, whoever reads it: what is left of the body is given up, as without a coding.</summary>
        /// <param name="disposing">True from <see cref="IDisposable.Dispose"/>.</param>
        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _decompressedStream.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
