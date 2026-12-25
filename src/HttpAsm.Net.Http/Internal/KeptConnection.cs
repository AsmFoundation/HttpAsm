namespace HttpAsm.Net.Http.Internal;

/// <summary>
/// (C5) A connection that waits for one request and takes no other: NTLM and Negotiate prove who asks for a connection, message after message, so whatever came between two messages, or went over another connection, would end the
/// proof. An engine makes one when an answer asks for the next message (<see cref="Stages.RequestHop.Kept"/>); the sending that names it (<see cref="Stages.RequestHop.Connection"/>) goes over it or not at all.
/// </summary>
/// <param name="origin">The origin its engine keeps it under.</param>
/// <remarks>
/// It is used once: by the sending it is given to (<see cref="Take"/>), by <see cref="Release"/> or by <see cref="Close"/>, whichever comes first; the answer to that sending makes a new one where the connection waits again. So whoever holds one
/// may let it go at any time, and more than once, and never takes a connection away under a request. One that is forgotten holds its place among its origin's connections: for two minutes with the workers' engine, whose library gives it up then,
/// and for good with the blocking one. Footgun: <see cref="Release"/> only while the server waits for nothing - from the first message on, <see cref="Close"/>.
/// </remarks>
internal abstract class KeptConnection(Origin origin)
{
    /// <summary>1 once it was given to a sending, or given back.</summary>
    private int _used;

    /// <summary>
    /// The origin whose connections it is one of, as the engine chose it for the request before. The next sending must go there too, though the engine would choose another one by now: what an origin's first answer over HTTP/1.1 tells
    /// (<see cref="WorkersEngine.Route"/>) moves its later requests elsewhere, and a connection is never found from there.
    /// </summary>
    internal Origin Origin { get; } = origin;

    /// <summary>Whether it waits still: nobody took it, and nobody gave it back.</summary>
    internal bool Waits => Volatile.Read(ref _used) == 0;

    /// <summary>Takes the connection for the sending that names it. From then on it is that request's, as any request's connection is, and <see cref="Release"/> does nothing.</summary>
    /// <returns>True the first time; false where it was taken or given back before.</returns>
    internal bool Take() => Interlocked.Exchange(ref _used, 1) == 0;

    /// <summary>Gives the connection back to its pool for any request, when nobody has an answer to its challenge. After <see cref="Take"/>, or a second time, it does nothing.</summary>
    internal void Release()
    {
        if (Take())
            GiveBack();
    }

    /// <summary>
    /// Closes the connection instead: its server waits on it for a message that nobody will send, or failed to prove who it is. Given back, it would be the next request's, a stranger in the middle of a conversation, or one that takes the
    /// server's word for granted. After <see cref="Take"/>, or a second time, it does nothing.
    /// </summary>
    internal void Close()
    {
        if (Take())
            Drop();
    }

    /// <summary>The engine's part of <see cref="Close"/>, under the same rules as <see cref="GiveBack"/>. An answer that still comes over the connection comes to its end first: the program may be reading it.</summary>
    protected abstract void Drop();

    /// <summary>The engine's part of <see cref="Release"/>, called once at most. It may come after the engine was disposed, and must not throw then: the connection is closed already, or closes here.</summary>
    protected abstract void GiveBack();
}
