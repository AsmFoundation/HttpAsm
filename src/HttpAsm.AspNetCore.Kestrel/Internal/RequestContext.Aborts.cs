using HttpAsm.AspNetCore.Kestrel.Interop;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;

namespace HttpAsm.AspNetCore.Kestrel.Internal;

/// <summary>A request that has asked the library to tell it of something, by a word that stands for it (<see cref="EventWords{T}"/>).</summary>
internal interface IHears
{
    /// <summary>Something has happened that the request asked for: it looks how things stand. On the thread of a worker's that heard it, for which every connection of that one waits: footgun: nothing of the app's may run here.</summary>
    /// <param name="word">What the library calls the request by. It may come late: where that is over, or another request's object by now, nothing happens.</param>
    void Hears(nint word);
}

/// <summary>Cancels a request's token on a thread of the pool, for whoever finds that the client is gone must not run what an app has registered with it: that is a worker, a ring's taker or the <see cref="Caretaker"/>, or holds the answer's lock.</summary>
/// <param name="token">The token's source.</param>
/// <param name="logger">Where it is logged what such a callback throws.</param>
internal sealed class TokenFiring(CancellationTokenSource token, ILogger logger) : IThreadPoolWorkItem
{
    /// <summary>Cancels it. Never throws.</summary>
    void IThreadPoolWorkItem.Execute()
    {
        try
        {
            token.Cancel();
        }
        catch (Exception e)
        {
            logger.LogError(e, "An unhandled exception was thrown by the application.");
        }
    }
}

/// <content>
/// Where one of the two lets go of the request before its answer is whole. The client leaves, resets its stream or ends its side of the connection, and the app hears of it by a token (<see cref="RequestAborted"/>); or the app ends the request itself (<see cref="Abort()"/>, <see cref="ResetStream"/>).
/// <para>An aborted request has no answer, or no more of it, whatever its app still writes. Hosting hears of 499 where nothing had started, and an app that ends with a cancellation then has done nothing wrong. All of it is as on Kestrel.</para>
/// <para>The library tells whoever asks it, and that costs an allocation and a word (<see cref="EventWords{T}"/>). But nearly every app asks for the token, for .NET's JSON writer does, and nearly every one is done within a millisecond. So the library is not asked before the <see cref="Caretaker"/> comes by, 10 ms behind
/// the app's question at the most, and a request that is over by then has paid for a small object and a look. So the token may be that much late.</para>
/// </content>
internal sealed unsafe partial class RequestContext<TContext> : IHears
{
    /// <summary>The token that the app has put in the place of the request's (null: none).</summary>
    private CancellationToken? _ownToken;
    /// <summary>What the token belongs to that the app was given (null: nobody has asked for it). Never another request's as well: whoever keeps a token would hear of a client that is none of its business.</summary>
    private CancellationTokenSource? _fires;
    /// <summary>Whether the library was asked to tell of the client (<see cref="Listen"/>).</summary>
    private bool _listens;
    /// <summary>Whether somebody has let go of the request before its last word, as far as anybody has looked: then there is no answer, or no more of it. It stays so.</summary>
    private bool _isAborted;
    /// <summary>Whether the app has ended behind that as one does which was told to stop: with an <see cref="OperationCanceledException"/>, or an <see cref="IOException"/>.</summary>
    private bool _wasTold;
    /// <summary>The code that the app resets its stream with, or what ends an HTTP/1.1 connection at once (null: the app has not aborted the request).</summary>
    private ulong? _abortCode;

    /// <summary>
    /// Fires once the request is aborted: its client is gone, has reset the stream or ended its side of the connection, or the app has aborted the request itself. Not behind the last octet of an answer, for a client may go as it has that. Or the token that the app has put in its place.
    /// </summary>
    /// <remarks>
    /// <para>What is registered with it runs on a thread of the pool. It is this request's alone: one that is kept never fires for another client.</para>
    /// <para>Footgun: under Inlined nobody hears of a client before the app has waited for something, for its thread is the worker that would hear of it.</para>
    /// </remarks>
    public CancellationToken RequestAborted
    {
        get
        {
            if (_ownToken is { } own)
                return own;
            using (Hold())
            {
                if (_isAborted)
                    return _fires?.Token ?? new CancellationToken(canceled: true);
                if (!_writable || IsLastSaid)
                    return default;
                if (_fires is null)
                {
                    if (LookAtClient())
                        return new CancellationToken(canceled: true);
                    _fires = new CancellationTokenSource();
                    if (_deferred)
                        LookAfterThis();        // (else as the worker is back from the app: GoesOn)
                }
                return _fires.Token;
            }
        }
        set => _ownToken = value;
    }

    /// <summary>Whether the app has given the last octet that it announced, or said that its answer is whole. Its client may go from then on, and no token says so (as on Kestrel). For who holds <see cref="_writing"/>.</summary>
    private bool IsLastSaid => _answered || _completed || (HasStarted && _responseHeaders.ContentLength is long announced && announced > 0 && announced == Written);

    /// <summary>Looks whether the client is there still, and lets go of the request where it is not. For who holds <see cref="_writing"/>, before the last word. It reads a word of the library's memory.</summary>
    /// <returns>Whether it is gone, or has ended its side. False too where nobody can know: inside an Inlined request's handler, for it is the worker that would hear of it.</returns>
    private bool LookAtClient()
    {
        uint client = _deferred ? Native.ExchangeClient(_exchange) : 0;
        if (client == 0)
            return false;
        LetGo(isGone: (client & Native.EventGone) != 0);
        return true;
    }

    /// <summary>Asks the library to tell of the client, once, unless it can say something right away. For who holds <see cref="_writing"/>, before the last word, where the library knows that the answer comes later.</summary>
    private void Listen()
    {
        if (_word == 0)
            _word = _lane.Words.Give(this);
        uint now = Native.ExchangeWatch(_exchange, Native.EventGone | Native.EventLeft, 0, _word);
        if (now == Native.EventFailed)
            LookAfterThis();                    // (no memory to remember the question: it is asked again in a while)
        else if (now != 0)
            LetGo(isGone: (now & Native.EventGone) != 0);
        else
            _listens = true;
    }

    /// <inheritdoc/>
    void IHears.Hears(nint word)
    {
        using (Hold())
        {
            // (In this order. A request's word is its own, so behind the second look this is that request; and behind the first one it is not over, and cannot be before the lock is let go of.)
            if (!Volatile.Read(ref _writable) || _word != word || _answered)
                return;
            // (A word says "look again", and not at what. So everything is asked again that somebody waits for.)
            uint events = (_listens ? Native.EventGone | Native.EventLeft : 0) | (_waiting is not null ? Native.EventRoom : 0);
            uint now = events == 0 ? 0 : Native.ExchangeWatch(_exchange, events, RoomAgain(MostWaiting), _word);
            if ((now & (Native.EventGone | Native.EventLeft)) != 0)
            {
                _listens = false;
                LetGo(isGone: (now & Native.EventGone) != 0);
            }
            if ((now & Native.EventRoom) != 0)
                GoOn();
        }
    }

    /// <summary>The client has let go of the request, or the app has: the app's token fires, unless the app has given all of its answer by then. For who holds <see cref="_writing"/>, or is alone behind <see cref="Close"/>. May be called again.</summary>
    /// <param name="isGone">Whether nobody takes anything more of the answer. Not so for a client that has ended its side alone, as far as anybody knows: what is written behind that is sent, until the app is done.</param>
    private void LetGo(bool isGone)
    {
        _gone |= isGone;
        if (_isAborted || IsLastSaid)
            return;
        _isAborted = true;
        if (_fires is { } fires)
            ThreadPool.UnsafeQueueUserWorkItem(new TokenFiring(fires, _dispatcher.Logger), preferLocal: false);
    }

    /// <summary>Whether the request is aborted, for an app that has failed: it may be the first to have noticed.</summary>
    /// <returns>Whether it is.</returns>
    private bool IsAborted()
    {
        using (Hold())
            return _isAborted || (!_answered && LookAtClient());
    }

    /// <summary>The last word on a request that somebody has let go of: no answer, or no more of it. For who holds <see cref="_writing"/>, or is alone behind <see cref="Close"/>, where that may leave (<see cref="MayLeave"/>) and has not.</summary>
    private void Drop()
    {
        DropContent();
        CountOut();
        SaidAll();
        Defer();                                // (an app that aborts its request in the worker's own handler, and is done)
        if (Native.ExchangeAbort(_exchange, _abortCode ?? BreakCode) < 0)
            Native.ExchangeRespond(_exchange, 500, null, 0, null, 0);       // (no memory for the one: the other needs none, and the exchange needs a last word)
    }

    /// <summary>Ends the request at once, without an answer or without the rest of it: over HTTP/1.1 the connection is reset, over HTTP/2 and HTTP/3 the stream with an internal error. The app's token fires, its content cannot be read any more, and what it writes goes nowhere.</summary>
    /// <remarks>Behind the last word of the answer nothing happens. (On Kestrel an HTTP/1.1 connection ends then too.)</remarks>
    public void Abort() => Abort(AbortedByApp, _isOverQuic ? 0x102u : 2u);

    /// <summary>The same with a code of the app's own, over HTTP/2 and HTTP/3.</summary>
    /// <param name="code">The code: RFC 9113 7's, or RFC 9114 8.1's.</param>
    internal void ResetStream(int code) =>
        Abort($"The {(_isOverQuic ? "HTTP/3" : "HTTP/2")} stream was reset by the application with error code {(_isOverQuic ? ResetCodes.OverHttp3(code) : ResetCodes.OverHttp2(code))}.", (uint)code);

    /// <summary>The app aborts its request.</summary>
    /// <param name="why">What it is told as it reads on in the request's content, in Kestrel's words.</param>
    /// <param name="code">What the stream is reset with. Over HTTP/1.1 any but 0 resets the connection.</param>
    private void Abort(string why, ulong code)
    {
        using (Hold())
        {
            if (!_writable || _answered || _abortCode is not null)
                return;
            if (_flushed && MayLeave())
                SendKept();                     // (what it has flushed has left by now on Kestrel, and its client may have that much)
            if (_answered)
                return;
            _unsaid += () => _dispatcher.Logger.Log(_multiplexed ? LogLevel.Debug : LogLevel.Information, "The application aborted the request.");
            _abortCode = code;
            LetGo(isGone: true);
            (_received ??= new RequestBody(null, 0, this)).Break(why);
            if (_waiting is not null)
                EndWait(Flushed());
            if (MayLeave())
                Drop();
            else
                _endsLater = true;              // (as the worker is back from the app's first run: GoesOn)
        }
    }

    /// <summary>What of this a request leaves behind: nothing. A token that an app keeps is never fired any more.</summary>
    private void ForgetAborts()
    {
        _ownToken = null;
        _fires = null;
        _listens = _isAborted = _wasTold = false;
        _abortCode = null;
    }
}
