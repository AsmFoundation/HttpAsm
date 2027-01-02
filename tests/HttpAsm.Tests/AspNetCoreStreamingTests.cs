using System.Collections.Concurrent;
using System.Net;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Server.Kestrel.Core;
using AppResponse = Microsoft.AspNetCore.Http.HttpResponse;

namespace HttpAsm.Tests;

/// <summary>
/// Answers that leave while their app goes on, beside Kestrel: what a client has of one and when, in which pieces it comes, and how it ends. One app has a path for every way there is to write one, and in each the app and its client wait for each other (<see cref="Talk"/>): the app goes on only once
/// the client has what was written before. So a server that keeps something back does not pass here by being fast.
/// </summary>
/// <remarks>
/// <para><see cref="AspNetCoreAnswersTests"/> has the same for apps that are done before they wait for anything. Until 2027-01-02 the server kept every answer whole until its app was done: events came all at once behind the last one, and an app that waited for its client waited for good.</para>
/// <para>What becomes of an app that is faster than its client has <see cref="AspNetCoreSlowClientsTests"/>.</para>
/// <para>Kestrel's HTTP/3 stands on Microsoft's msquic: where the machine has none, this server alone is held to what is said of that version here. Run alone, as <see cref="AspNetCoreServerTests"/> is, and for its reason.</para>
/// </remarks>
/// <param name="certificates">The certificate of the endpoints that have HTTPS.</param>
[Collection(nameof(SerialCollection))]
public sealed partial class AspNetCoreStreamingTests(AspNetCoreHttp3Tests.Certificates certificates) : IClassFixture<AspNetCoreHttp3Tests.Certificates>
{
    /// <summary>Kestrel, and every way this server runs an app.</summary>
    public static TheoryData<string> Servers => AspNetCoreApp.Servers;

    /// <summary>The running test's cancellation.</summary>
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>
    /// What a client gets for each way to answer: from Kestrel over HTTP/1.1, from Kestrel over HTTP/2 and HTTP/3, and from this server over either. "=" in the second column is what the first has, and in the others what Kestrel has over the same version.
    /// The status; Content-Length in parentheses, "-" where there is none; the content, with "|" between two pieces of the framing (chunks, DATA frames); how the answer ended, if that was not in order: "cut", with its connection, or "reset", its stream, with the code's name; the fields behind the content; in
    /// brackets what the app was told on the way; and "and closes" where the connection ended behind an answer that was in order. "or" stands between two that are as good, for it hangs on who is faster; "*": not compared.
    /// </summary>
    /// <remarks>
    /// Where the columns differ, there is one of these reasons:
    /// <list type="bullet">
    /// <item>What an app flushes between two waits comes in one piece here, as it waits again. Kestrel sends each flush by itself. And an app that is done by then, or has completed its answer, and had nothing leave before, has a length here that it did not say.</item>
    /// <item>An answer is over for its client here as soon as all is there that the app has announced, and what the app does behind it is no business of its client's. Kestrel says so over HTTP/2 and HTTP/3 once the app is done, and resets the whole answer of one that fails meanwhile; over HTTP/1.1 it
    /// ends the connection behind that, and behind an app that tried to write more.</item>
    /// <item>A HEAD's answer is over with its head here, over every version. So nobody is told of what fails behind it, and no fields follow.</item>
    /// <item>A write of nothing sends the head here over every version.</item>
    /// <item>A flush behind a completed answer does nothing; Kestrel's stream refuses it over HTTP/2 and HTTP/3. And a HEAD's app may write on there behind the completion, as no other may.</item>
    /// <item>Over HTTP/1.1 a writer that ended with an error ends the connection behind what was sent, for chunks say by themselves that there should be more. Kestrel resets it.</item>
    /// <item>A 205 has no content and says so, for HEAD too (RFC 9110 15.3.6). A 304 may say how long the 200 would be, or not (8.6); HttpAsm's writers leave it out.</item>
    /// <item>An app that comes with fields when the answer is over is told that there can be none; and a dictionary of its own in the place of the server's is sent, which Kestrel leaves out.</item>
    /// <item>A HEAD's app is told how much it has counted, as a GET's is.</item>
    /// </list>
    /// Not compared is what Kestrel 10 makes of content that was counted in the writer's memory and not flushed: over some versions it is lost, or comes where none may be; and of a flush that was taken back before it came, over HTTP/1.1 and TLS.
    /// </remarks>
    private const string Answers = """
        pieces GET                              | 200 (-) one|two|three | = | = | =
        pieces HEAD                             | 200 (-) | = | = | =
        pieces-and-a-rest GET                   | 200 (-) one|two | = | = | =
        pieces-and-a-rest HEAD                  | 200 (-) | = | = | =
        pieces-before-it-waits GET              | 200 (-) one|two|three | 200 (-) onetwo|three or 200 (-) one|two|three | 200 (-) onetwo|three | 200 (-) onetwo|three
        pieces-before-it-waits HEAD             | 200 (-) | = | = | =
        one-piece-behind-a-wait GET             | 200 (-) one | = | 200 (3) one | 200 (3) one
        one-piece-behind-a-wait HEAD            | 200 (-) | = | 200 (3) | 200 (3)
        pieces-behind-a-wait GET                | 200 (-) one|two|three | 200 (-) onetwo|three or 200 (-) one|two|three | 200 (-) onetwo|three | 200 (-) onetwo|three
        pieces-behind-a-wait HEAD               | 200 (-) | = | = | =
        writer-flushes GET                      | 200 (-) one|two|three [flushed, flushed, flushed] | = | = | =
        writer-flushes HEAD                     | 200 (-) [flushed, flushed, flushed] | * | = | 200 (-) [flushed, flushed, flushed]
        writer-does-not-flush GET               | 200 (-) one|twothree|four | * | = | 200 (-) one|twothree|four
        writer-does-not-flush HEAD              | 200 (-) | = | = | =
        does-not-flush GET                      | 200 (-) one | * | 200 (3) one | 200 (3) one
        does-not-flush HEAD                     | 200 (-) | * | 200 (3) | 200 (3)
        does-not-flush-what-it-announced GET    | * | * | 200 (6) onetwo | 200 (6) one|two
        does-not-flush-what-it-announced HEAD   | 200 (6) | = | = | =
        flushes-the-head GET                    | 202 (-) one | = | = | =
        flushes-the-head HEAD                   | 202 (-) | = | = | =
        flushes-the-head-of-nothing GET         | 200 (-) | = | = | =
        flushes-the-head-of-nothing HEAD        | 200 (-) | = | = | =
        flushes-nothing GET                     | 200 (-) one|two | = | = | =
        flushes-nothing HEAD                    | 200 (-) | = | = | =
        writes-nothing GET                      | 200 (-) one | 200 (-) one [the head never came] | = | 200 (-) one
        writes-nothing HEAD                     | 200 (-) | = | = | =
        starts GET                              | 200 (-) one [started] | = | = | =
        starts HEAD                             | 200 (-) [started] | = | = | =
        starts-behind-a-wait GET                | 200 (-) one | = | = | =
        starts-behind-a-wait HEAD               | 200 (-) | = | = | =
        announces GET                           | 200 (6) onetwo | 200 (6) one|two | = | =
        announces HEAD                          | 200 (6) | = | = | =
        announces-nothing GET                   | 200 (0) | 200 (0) [the end never came] | = | 200 (0)
        announces-nothing HEAD                  | 200 (0) | 200 (0) [the end never came] | = | 200 (0)
        stream-of-old GET                       | 200 (-) one|two | = | = | =
        stream-of-old HEAD                      | 200 (-) | = | = | =
        synchronous GET                         | 200 (-) one|two|three [InvalidOperation, InvalidOperation] | = | = | =
        synchronous HEAD                        | 200 (-) [InvalidOperation, InvalidOperation] | = | = | =
        sends-a-file GET                        | 200 (-) one|234|789 [ArgumentOutOfRange, FileNotFound] | = | = | =
        sends-a-file HEAD                       | 200 (-) [ArgumentOutOfRange, FileNotFound] | = | = | =
        counts-what-is-not-flushed GET          | 200 (-) one|two [True 0, 3, 0, 3, 0] | = | = | =
        counts-what-is-not-flushed HEAD         | 200 (-) [True 0, 3, 0, 0, 0] | * | 200 (-) [True 0, 3, 0, 3, 0] | 200 (-) [True 0, 3, 0, 3, 0]
        announces-and-goes-on GET               | 200 (6) onetwo [InvalidOperation, taken, content] and closes | 200 (6) one|two [the end never came, InvalidOperation, taken, content] | 200 (6) onetwo [InvalidOperation, taken, content] | 200 (6) one|two [InvalidOperation, taken, content]
        announces-and-goes-on HEAD              | 200 (6) [InvalidOperation, taken, content] and closes | 200 (6) [the end never came, InvalidOperation, taken, content] | 200 (6) [InvalidOperation, taken, content] | 200 (6) [InvalidOperation, taken, content]
        announces-in-one-and-goes-on GET        | 200 (3) one [content, taken] | 200 (3) one [the end never came, content, taken] | = | 200 (3) one [content, taken]
        announces-in-one-and-goes-on HEAD       | 200 (3) [content, taken] | 200 (3) [the end never came, content, taken] | = | 200 (3) [content, taken]
        completes-and-goes-on GET               | 200 (-) one [InvalidOperation, InvalidOperation, taken, flushed, taken, con and tent] | 200 (-) one [InvalidOperation, InvalidOperation, InvalidOperation] | = | 200 (-) one [InvalidOperation, InvalidOperation, taken, flushed, taken, con and tent]
        completes-and-goes-on HEAD              | 200 (-) [InvalidOperation, taken, taken, flushed, taken, con and tent] | 200 (-) [InvalidOperation, taken, InvalidOperation] | 200 (-) [InvalidOperation, InvalidOperation, taken, flushed, taken, con and tent] | 200 (-) [InvalidOperation, InvalidOperation, taken, flushed, taken, con and tent]
        completes-at-once-and-goes-on GET       | 200 (-) one [content] | = | 200 (3) one [content] | 200 (3) one [content]
        completes-at-once-and-goes-on HEAD      | 200 (-) [content] | = | 200 (3) [content] | 200 (3) [content]
        completes-nothing-and-goes-on GET       | 200 (0) [started] | = | = | =
        completes-nothing-and-goes-on HEAD      | 200 (-) [started] | = | = | =
        writer-completes-and-goes-on GET        | 200 (-) one [InvalidOperation, InvalidOperation] | * | 200 (3) one [InvalidOperation, InvalidOperation] | 200 (3) one [InvalidOperation, InvalidOperation]
        writer-completes-and-goes-on HEAD       | 200 (-) [InvalidOperation, InvalidOperation] | * | 200 (3) [InvalidOperation, InvalidOperation] | 200 (3) [InvalidOperation, InvalidOperation]
        writer-completes-behind-a-piece GET     | 200 (-) one|two [taken] | * | = | 200 (-) one|two [taken]
        writer-completes-behind-a-piece HEAD    | 200 (-) [taken] | = | = | =
        fails GET                               | 200 (-) one cut | 200 (-) one reset: internal | = | =
        fails HEAD                              | 200 (-) and closes | 200 (-) reset: internal | = | 200 (-)
        fails-before-its-first-word GET         | 500 (0) | = | = | =
        fails-before-its-first-word HEAD        | 500 (0) | = | = | =
        fails-behind-the-head GET               | 200 (-) cut | 200 (-) reset: internal | = | =
        fails-behind-the-head HEAD              | 200 (-) and closes | 200 (-) reset: internal | = | 200 (-)
        fails-with-something-not-flushed GET    | 200 (-) one cut | 200 (-) one reset: internal | = | =
        fails-with-something-not-flushed HEAD   | 200 (-) and closes | 200 (-) reset: internal | = | 200 (-)
        cancelled GET                           | 200 (-) one cut | 200 (-) one reset: internal | = | =
        cancelled HEAD                          | 200 (-) and closes | 200 (-) reset: internal | = | 200 (-)
        fails-behind-all-of-it GET              | 200 (3) one and closes | 200 (3) one reset: internal [the end never came] | 200 (3) one | 200 (3) one
        fails-behind-all-of-it HEAD             | 200 (3) and closes | 200 (3) reset: internal [the end never came] | 200 (3) | 200 (3)
        fails-behind-its-completion GET         | 200 (-) one | = | = | =
        fails-behind-its-completion HEAD        | 200 (-) | = | = | =
        falls-short GET                         | 200 (10) one cut | 200 (10) one reset: internal | = | =
        falls-short HEAD                        | 200 (10) | = | = | =
        completes-short GET                     | 200 (10) one cut [InvalidOperation] | 200 (10) one reset: internal [InvalidOperation] | = | =
        completes-short HEAD                    | 200 (10) [taken] | = | = | =
        says-too-much GET                       | 200 (4) onex [InvalidOperation, InvalidOperation] and closes | 200 (4) one|x [InvalidOperation, InvalidOperation] | 200 (4) onex [InvalidOperation, InvalidOperation] | =
        says-too-much HEAD                      | 200 (4) [InvalidOperation, InvalidOperation] and closes | 200 (4) [InvalidOperation, InvalidOperation] | 200 (4) [InvalidOperation, InvalidOperation] | =
        says-too-much-and-fails GET             | 200 (4) one cut | 200 (4) one reset: internal | = | =
        says-too-much-and-fails HEAD            | 200 (4) and closes | 200 (4) reset: internal | = | 200 (4)
        writer-fails GET                        | 200 (-) one reset [taken, taken] | 200 (-) one reset: internal [taken, taken] | 200 (-) one cut [taken, taken] | =
        writer-fails HEAD                       | 200 (-) [taken, taken] and closes | 200 (-) reset: internal [taken, taken] | = | 200 (-) [taken, taken]
        writer-fails-first GET                  | 500 (0) [500, InvalidOperation] | = | = | =
        writer-fails-first HEAD                 | 500 (0) [500, InvalidOperation] | = | = | =
        writer-completes-with-error GET         | 200 (-) one | = | = | =
        writer-completes-with-error HEAD        | 200 (-) | = | = | =
        changes-what-has-left GET               | 200 (-) one|two [InvalidOperation, InvalidOperation, InvalidOperation, InvalidOperation, taken] | = | = | =
        changes-what-has-left HEAD              | 200 (-) [InvalidOperation, InvalidOperation, InvalidOperation, InvalidOperation, taken] | = | = | =
        204 GET                                 | 204 (-) [InvalidOperation] | = | = | =
        204 HEAD                                | 204 (-) [taken] | = | = | =
        205 GET                                 | 205 (0) [InvalidOperation] | = | = | =
        205 HEAD                                | 205 (-) [taken] | = | 205 (0) [taken] | 205 (0) [taken]
        304 GET                                 | 304 (1234) [InvalidOperation] | = | 304 (-) [InvalidOperation] | 304 (-) [InvalidOperation]
        304 HEAD                                | 304 (1234) [taken] | = | 304 (-) [taken] | 304 (-) [taken]
        starting-waits GET                      | 200 (-) one X-Second: ran | = | = | =
        starting-waits HEAD                     | 200 (-) X-Second: ran | = | = | =
        starting-waits-for-the-stream GET       | 200 (-) one X-Second: ran | = | = | =
        starting-waits-for-the-stream HEAD      | 200 (-) X-Second: ran | = | = | =
        starting-waits-for-a-flush GET          | 200 (-) one X-Second: ran | = | = | =
        starting-waits-for-a-flush HEAD         | 200 (-) X-Second: ran | * | = | 200 (-) X-Second: ran
        starting-waits-for-nothing GET          | 200 (0) X-Second: ran | = | = | =
        starting-waits-for-nothing HEAD         | 200 (-) X-Second: ran | = | = | =
        starting-waits-for-the-start GET        | 200 (-) one X-Second: ran [ran, started] | = | = | =
        starting-waits-for-the-start HEAD       | 200 (-) X-Second: ran [ran, started] | = | = | =
        starting-waits-for-the-end GET          | 200 (-) one X-Second: ran | * | 200 (3) one X-Second: ran | 200 (3) one X-Second: ran
        starting-waits-for-the-end HEAD         | 200 (-) X-Second: ran | * | 200 (3) X-Second: ran | 200 (3) X-Second: ran
        starting-waits-for-the-writers-end GET  | 200 (-) one X-Second: ran | * | 200 (3) one X-Second: ran | 200 (3) one X-Second: ran
        starting-waits-for-the-writers-end HEAD | 200 (-) X-Second: ran | * | 200 (3) X-Second: ran | 200 (3) X-Second: ran
        starting-says-it-all GET                | 200 (-) one | = | = | =
        starting-says-it-all HEAD               | 200 (-) | = | = | =
        starting-goes-on-elsewhere GET          | 200 (-) one | = | = | =
        starting-goes-on-elsewhere HEAD         | 200 (-) | = | = | =
        starting-waits-and-writes GET           | 200 (-) before |one | 200 (-) before one or 200 (-) before |one | 200 (-) before one | 200 (-) before one
        starting-waits-and-writes HEAD          | 200 (-) | = | = | =
        starting-waits-and-fails GET            | 500 (0) [ObjectDisposed] | = | = | =
        starting-waits-and-fails HEAD           | 500 (0) [ObjectDisposed] | = | = | =
        starting-waits-and-fails-alone GET      | 500 (0) | = | = | =
        starting-waits-and-fails-alone HEAD     | 500 (0) | = | = | =
        starting-waits-in-turn GET              | 200 (-) one [the third, the second, the first] | = | = | =
        starting-waits-in-turn HEAD             | 200 (-) [the third, the second, the first] | = | = | =
        trailers GET                            | 200 (-) one [no trailers] | 200 (-) one + x-trailer: t [taken] | = | =
        trailers HEAD                           | 200 (-) [no trailers] | 200 (-) + x-trailer: t [taken] | = | 200 (-) [taken]
        trailers-before-the-content GET         | 200 (-) one|two [no trailers] | 200 (-) one|two + x-trailer: t [taken] | = | =
        trailers-before-the-content HEAD        | 200 (-) [no trailers] | 200 (-) + x-trailer: t [taken] | = | 200 (-) [taken]
        trailers-without-a-content GET          | 200 (0) [no trailers] | 200 (0) + x-trailer: t [taken] | = | =
        trailers-without-a-content HEAD         | 200 (-) [no trailers] | 200 (-) + x-trailer: t [taken] | = | 200 (-) [taken]
        trailers-at-once GET                    | 200 (-) one [no trailers] | 200 (-) one + x-trailer: t [taken] | 200 (3) one [no trailers] | 200 (3) one + x-trailer: t [taken]
        trailers-at-once HEAD                   | 200 (-) [no trailers] | 200 (-) + x-trailer: t [taken] | 200 (3) [no trailers] | 200 (-) [taken]
        trailers-behind-a-wait GET              | 200 (-) one [no trailers] | 200 (-) one + x-trailer: t [taken] | 200 (3) one [no trailers] | 200 (3) one + x-trailer: t [taken]
        trailers-behind-a-wait HEAD             | 200 (-) [no trailers] | 200 (-) + x-trailer: t [taken] | 200 (3) [no trailers] | 200 (-) [taken]
        trailers-behind-a-length GET            | 200 (3) one [no trailers] | 200 (3) one + x-trailer: t [taken] | = | =
        trailers-behind-a-length HEAD           | 200 (3) [no trailers] | 200 (3) + x-trailer: t [taken] | = | 200 (3) [taken]
        trailers-behind-the-end GET             | 200 (-) one [no trailers] | 200 (-) one [taken] or 200 (-) one [no trailers] | = | 200 (-) one [no trailers]
        trailers-behind-the-end HEAD            | 200 (-) [no trailers] | 200 (-) [taken] or 200 (-) [no trailers] | = | 200 (-) [no trailers]
        trailers-that-the-app-made GET          | 200 (-) one | = | = | 200 (-) one + x-trailer: the app's
        trailers-that-the-app-made HEAD         | 200 (-) | = | = | =
        trailers-and-a-failure GET              | 200 (-) one cut [no trailers] | 200 (-) one reset: internal [taken] | = | =
        trailers-and-a-failure HEAD             | 200 (-) [no trailers] and closes | 200 (-) reset: internal [taken] | = | 200 (-) [taken]
        trailers-refused GET                    | 200 (-) one | 200 (-) one [InvalidOperation, InvalidOperation] | = | =
        trailers-refused HEAD                   | 200 (-) | 200 (-) [InvalidOperation, InvalidOperation] | = | =
        cancelled-before GET                    | 200 (-) one|two [OperationCanceled, OperationCanceled, OperationCanceled, OperationCanceled, not started, OperationCanceled, OperationCanceled] | = | = | =
        cancelled-before HEAD                   | 200 (-) [OperationCanceled, OperationCanceled, OperationCanceled, OperationCanceled, not started, OperationCanceled, OperationCanceled] | = | = | =
        takes-a-flush-back GET                  | * | 200 (-) one [cancelled, flushed] | 200 (-) one [cancelled, flushed] | =
        takes-a-flush-back HEAD                 | * | * | 200 (-) [cancelled, flushed] | 200 (-) [cancelled, flushed]
        """;

    // ---- app and client ----------------------------------------------------------------------------------------

    /// <summary>What a client has of an answer.</summary>
    /// <param name="Status">Its status; 0: nothing of it.</param>
    /// <param name="Text">Its content so far.</param>
    /// <param name="End">How it ended.</param>
    private readonly record struct Seen(int Status, string Text, PartsEnd End);

    /// <summary>What the app and the client of one request say to each other while the answer is under way.</summary>
    /// <param name="isHead">Whether that is a HEAD's: then the client gets no content, and has whatever the app waits for once it has the head.</param>
    /// <param name="patience">For how long the app waits for its client, in milliseconds. Less than the client waits for its server: so it is the app that says what did not come, and the answer goes on to its end.</param>
    private sealed class Talk(bool isHead, int patience)
    {
        /// <summary>Held over every change of what follows.</summary>
        private readonly Lock _lock = new();
        /// <summary>What the client has.</summary>
        private Seen _seen = new(0, "", PartsEnd.None);
        /// <summary>What the app waits for.</summary>
        private readonly List<(Func<Seen, bool> So, TaskCompletionSource Done)> _waits = [];
        /// <summary>What the app was told.</summary>
        private readonly List<string> _told = [];
        /// <summary>All that it has written.</summary>
        private string _written = "";

        /// <summary>Whether the app has the request.</summary>
        public bool IsAsked { get; set; }

        /// <summary>Over once the app is.</summary>
        public TaskCompletionSource Ended { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        /// <summary>What the app was told, in its order.</summary>
        public string[] All
        {
            get
            {
                lock (_lock)
                    return [.. _told];
            }
        }

        /// <summary>The app says what it was told.</summary>
        /// <param name="what">That.</param>
        public void Told(string what)
        {
            lock (_lock)
                _told.Add(what);
        }

        /// <summary>The client says what it has.</summary>
        /// <param name="answer">The answer so far.</param>
        public void Sees(PartsAnswer answer)
        {
            var seen = new Seen(answer.Status, answer.Text, answer.End);
            lock (_lock)
            {
                _seen = seen;
                for (int i = _waits.Count - 1; i >= 0; i--)
                    if (_waits[i].So(seen))
                    {
                        _waits[i].Done.TrySetResult();
                        _waits.RemoveAt(i);
                    }
            }
        }

        /// <summary>Waits until the client sees something.</summary>
        /// <param name="so">What.</param>
        /// <param name="what">Its name, for what the app was told should it never come.</param>
        /// <returns>What it has then.</returns>
        private async Task<Seen> Until(Func<Seen, bool> so, string what)
        {
            TaskCompletionSource done = new(TaskCreationOptions.RunContinuationsAsynchronously);
            lock (_lock)
            {
                if (so(_seen))
                    return _seen;
                _waits.Add((so, done));
            }
            try
            {
                await done.Task.WaitAsync(TimeSpan.FromMilliseconds(patience));
            }
            catch (TimeoutException)
            {
                Told($"{what} never came");
            }
            lock (_lock)
                return _seen;
        }

        /// <summary>Waits until the client has what the app has written, and holds that it has nothing else.</summary>
        /// <param name="more">What the app has written since the last time.</param>
        /// <returns>Over once it has.</returns>
        public async Task Has(string more)
        {
            string all = _written += more;
            Seen seen = await Until(seen => isHead ? seen.Status != 0 : seen.Text.Length >= all.Length, $"\"{all}\"");
            if (!isHead && seen.Text.Length >= all.Length && seen.Text != all)
                Told($"the client has \"{seen.Text}\"");
        }

        /// <summary>Writes, and waits until the client has it.</summary>
        /// <param name="response">The answer.</param>
        /// <param name="text">What to write.</param>
        /// <returns>Over once it has.</returns>
        public async Task Say(AppResponse response, string text)
        {
            await response.WriteAsync(text);
            await Has(text);
        }

        /// <summary>Waits until the client has the head, and holds that it has nothing more.</summary>
        /// <returns>Over once it has.</returns>
        public async Task Begun()
        {
            if (await Until(static seen => seen.Status != 0, "the head") is { Text: { Length: > 0 } text })
                Told($"the head came with \"{text}\"");
        }

        /// <summary>Waits until the answer is over for the client.</summary>
        /// <returns>Over once it is.</returns>
        public Task Over() => Until(static seen => seen.End != PartsEnd.None, "the end");

        /// <summary>Waits for a while, and holds that nothing has come meanwhile.</summary>
        /// <returns>Over behind it.</returns>
        public async Task Nothing()
        {
            Seen before;
            lock (_lock)
                before = _seen;
            await Task.Delay(60);
            lock (_lock)
                if (_seen != before)
                    _told.Add("something came");
        }
    }

    /// <summary>Does what may be refused, and says by what.</summary>
    /// <param name="talk">Takes the exception's name, or "taken".</param>
    /// <param name="what">The attempt.</param>
    /// <returns>Over behind it.</returns>
    private static async Task Tried(Talk talk, Func<Task> what)
    {
        try
        {
            await what();
            talk.Told("taken");
        }
        catch (Exception e)
        {
            talk.Told(Name(e));
        }
    }

    /// <summary>An exception's name, as <see cref="Answers"/> has it.</summary>
    /// <param name="e">The exception.</param>
    /// <returns>It. (Of the two that say "cancelled" one is the other's kind, and nobody who catches them can tell.)</returns>
    private static string Name(Exception e) => e is OperationCanceledException ? "OperationCanceled" : e.GetType().Name.Replace("Exception", "", StringComparison.Ordinal);

    /// <summary>The same for what gives no task.</summary>
    /// <param name="talk">Takes the exception's name, or "taken".</param>
    /// <param name="what">The attempt.</param>
    private static void Tried(Talk talk, Action what)
    {
        try
        {
            what();
            talk.Told("taken");
        }
        catch (Exception e)
        {
            talk.Told(Name(e));
        }
    }

    /// <summary>Writes as an encoder does: into the writer's memory, and counts it.</summary>
    /// <param name="response">The answer.</param>
    /// <param name="text">What to write, ASCII.</param>
    private static void Count(AppResponse response, string text) => response.BodyWriter.Advance(Encoding.ASCII.GetBytes(text, response.BodyWriter.GetSpan(text.Length)));

    /// <summary>A file that the app sends: "0123456789".</summary>
    private static readonly string s_file = WriteFile();

    /// <summary>Writes that file.</summary>
    /// <returns>Its path.</returns>
    private static string WriteFile()
    {
        string path = Path.Combine(Directory.CreateTempSubdirectory("httpasm-streaming-").FullName, "file");
        File.WriteAllText(path, "0123456789");
        return path;
    }

    /// <summary>Every way to answer, by the name that its path has.</summary>
    private static readonly Dictionary<string, Func<HttpContext, Talk, Task>> s_ways = new()
    {
        // ---- what leaves, and when.
        ["pieces"] = async (context, talk) =>
        {
            await talk.Say(context.Response, "one");
            await talk.Say(context.Response, "two");
            await talk.Say(context.Response, "three");
        },
        ["pieces-and-a-rest"] = async (context, talk) =>
        {
            await talk.Say(context.Response, "one");
            await context.Response.WriteAsync("two");
        },
        ["pieces-before-it-waits"] = async (context, talk) =>
        {
            await context.Response.WriteAsync("one");
            await context.Response.WriteAsync("two");
            await talk.Has("onetwo");
            await talk.Say(context.Response, "three");
        },
        ["one-piece-behind-a-wait"] = async (context, _) =>
        {
            await Task.Yield();
            await context.Response.WriteAsync("one");
        },
        ["pieces-behind-a-wait"] = async (context, talk) =>
        {
            await Task.Yield();
            await context.Response.WriteAsync("one");
            await context.Response.WriteAsync("two");
            await talk.Has("onetwo");
            await talk.Say(context.Response, "three");
        },
        ["writer-flushes"] = async (context, talk) =>
        {
            Count(context.Response, "o");
            Count(context.Response, "ne");
            FlushResult(talk, await context.Response.BodyWriter.FlushAsync());
            await talk.Has("one");
            Count(context.Response, "two");
            FlushResult(talk, await context.Response.BodyWriter.FlushAsync());
            await talk.Has("two");
            FlushResult(talk, await context.Response.BodyWriter.WriteAsync("three"u8.ToArray()));
            await talk.Has("three");
        },
        ["writer-does-not-flush"] = async (context, talk) =>
        {
            await talk.Say(context.Response, "one");
            Count(context.Response, "two");
            await talk.Nothing();
            Count(context.Response, "three");
            await context.Response.BodyWriter.FlushAsync();
            await talk.Has("twothree");
            Count(context.Response, "four");        // (the end of the app is a flush)
        },
        ["does-not-flush"] = async (context, _) =>
        {
            await Task.Yield();
            Count(context.Response, "one");
        },
        ["does-not-flush-what-it-announced"] = async (context, talk) =>
        {
            context.Response.ContentLength = 6;
            await talk.Say(context.Response, "one");
            Count(context.Response, "two");
        },
        ["flushes-the-head"] = async (context, talk) =>
        {
            context.Response.StatusCode = 202;
            await context.Response.Body.FlushAsync();
            await talk.Begun();
            await talk.Say(context.Response, "one");
        },
        ["flushes-the-head-of-nothing"] = async (context, talk) =>
        {
            await context.Response.Body.FlushAsync();
            await talk.Begun();
        },
        ["flushes-nothing"] = async (context, talk) =>
        {
            await talk.Say(context.Response, "one");
            await context.Response.Body.FlushAsync();
            await context.Response.BodyWriter.FlushAsync();
            await context.Response.Body.WriteAsync(Array.Empty<byte>());
            await context.Response.WriteAsync("");
            await talk.Nothing();
            await talk.Say(context.Response, "two");
        },
        ["writes-nothing"] = async (context, talk) =>
        {
            await context.Response.Body.WriteAsync(Array.Empty<byte>());
            await talk.Begun();
            await talk.Say(context.Response, "one");
        },
        ["starts"] = async (context, talk) =>
        {
            await context.Response.StartAsync();
            talk.Told(context.Response.HasStarted ? "started" : "not started");
            await talk.Nothing();
            await talk.Say(context.Response, "one");
        },
        ["starts-behind-a-wait"] = async (context, talk) =>
        {
            await Task.Yield();
            await context.Response.StartAsync();
            await talk.Nothing();
            await talk.Say(context.Response, "one");
        },
        ["announces"] = async (context, talk) =>
        {
            context.Response.ContentLength = 6;
            await talk.Say(context.Response, "one");
            await talk.Say(context.Response, "two");
        },
        ["announces-nothing"] = async (context, talk) =>
        {
            context.Response.ContentLength = 0;
            await context.Response.Body.FlushAsync();
            await talk.Over();
        },
        ["stream-of-old"] = async (context, talk) =>
        {
            Stream body = context.Response.Body;
            await Task.Factory.FromAsync(body.BeginWrite("one"u8.ToArray(), 0, 3, null, null), body.EndWrite);
            await talk.Has("one");
            await body.WriteAsync("xtwox"u8.ToArray(), 1, 3);
            await talk.Has("two");
        },
        ["synchronous"] = async (context, talk) =>
        {
            Stream body = context.Response.Body;
            await talk.Say(context.Response, "one");
            Tried(talk, () => body.Write("two"u8));
            Tried(talk, body.Flush);
            context.Features.GetRequiredFeature<IHttpBodyControlFeature>().AllowSynchronousIO = true;
            body.Write("two"u8);
            await talk.Has("two");
            body.Write("three"u8.ToArray(), 0, 5);
            body.Flush();
            await talk.Has("three");
        },
        ["sends-a-file"] = async (context, talk) =>
        {
            await talk.Say(context.Response, "one");
            await context.Response.SendFileAsync(s_file, 2, 3);
            await talk.Has("234");
            await context.Response.SendFileAsync(s_file, 7, null);
            await talk.Has("789");
            await Tried(talk, () => context.Response.SendFileAsync(s_file, 11, 1));
            await Tried(talk, () => context.Response.SendFileAsync(s_file + "-that-is-not-there"));
        },
        ["counts-what-is-not-flushed"] = async (context, talk) =>
        {
            System.IO.Pipelines.PipeWriter writer = context.Response.BodyWriter;
            talk.Told($"{writer.CanGetUnflushedBytes} {writer.UnflushedBytes}");
            Count(context.Response, "one");
            talk.Told($"{writer.UnflushedBytes}");
            await writer.FlushAsync();
            talk.Told($"{writer.UnflushedBytes}");
            await talk.Has("one");
            Count(context.Response, "two");
            talk.Told($"{writer.UnflushedBytes}");
            await writer.FlushAsync();
            await talk.Has("two");
            talk.Told($"{writer.UnflushedBytes}");
        },

        // ---- an app that goes on behind its answer.
        ["announces-and-goes-on"] = async (context, talk) =>
        {
            context.Response.ContentLength = 6;
            await talk.Say(context.Response, "one");
            await talk.Say(context.Response, "two");
            await talk.Over();
            await Tried(talk, () => context.Response.WriteAsync("more"));
            await Tried(talk, () => context.Response.CompleteAsync());
            talk.Told(await new StreamReader(context.Request.Body).ReadToEndAsync());
        },
        ["announces-in-one-and-goes-on"] = async (context, talk) =>
        {
            context.Response.ContentLength = 3;
            await context.Response.WriteAsync("one");
            await talk.Over();
            talk.Told(await new StreamReader(context.Request.Body).ReadToEndAsync());
            await Tried(talk, () => context.Response.Body.FlushAsync());
        },
        ["completes-and-goes-on"] = async (context, talk) =>
        {
            await talk.Say(context.Response, "one");
            var first = new byte[3];
            await context.Request.Body.ReadExactlyAsync(first);
            await context.Response.CompleteAsync();
            await talk.Over();
            await Tried(talk, () => context.Response.WriteAsync("more"));
            await Tried(talk, () => context.Response.Body.WriteAsync("more"u8.ToArray()).AsTask());
            await Tried(talk, () => context.Response.Body.FlushAsync());
            FlushResult(talk, await context.Response.BodyWriter.FlushAsync());
            await Tried(talk, () => context.Response.CompleteAsync());
            talk.Told($"{Encoding.ASCII.GetString(first)} and {await new StreamReader(context.Request.Body).ReadToEndAsync()}");
        },
        ["completes-at-once-and-goes-on"] = async (context, talk) =>
        {
            await context.Response.WriteAsync("one");
            await context.Response.CompleteAsync();
            await talk.Over();
            talk.Told(await new StreamReader(context.Request.Body).ReadToEndAsync());
        },
        ["completes-nothing-and-goes-on"] = async (context, talk) =>
        {
            await context.Response.CompleteAsync();
            await talk.Over();
            talk.Told(context.Response.HasStarted ? "started" : "not started");
        },
        ["writer-completes-and-goes-on"] = async (context, talk) =>
        {
            Count(context.Response, "one");
            await context.Response.BodyWriter.CompleteAsync();
            await talk.Over();
            await Tried(talk, () => context.Response.WriteAsync("more"));
            Tried(talk, () => context.Response.BodyWriter.GetMemory());
        },
        ["writer-completes-behind-a-piece"] = async (context, talk) =>
        {
            await talk.Say(context.Response, "one");
            Count(context.Response, "two");
            Tried(talk, () => context.Response.BodyWriter.Complete());
            await talk.Over();
        },

        // ---- what fails.
        ["fails"] = async (context, talk) =>
        {
            await talk.Say(context.Response, "one");
            throw new InvalidOperationException("the app's own failure");
        },
        ["fails-before-its-first-word"] = async (_, _) =>
        {
            await Task.Yield();
            throw new InvalidOperationException("the app's own failure");
        },
        ["fails-behind-the-head"] = async (context, talk) =>
        {
            await context.Response.Body.FlushAsync();
            await talk.Begun();
            throw new InvalidOperationException("the app's own failure");
        },
        ["fails-with-something-not-flushed"] = async (context, talk) =>
        {
            await talk.Say(context.Response, "one");
            Count(context.Response, "two");
            throw new InvalidOperationException("the app's own failure");
        },
        ["cancelled"] = async (context, talk) =>
        {
            await talk.Say(context.Response, "one");
            throw new OperationCanceledException("another server took too long");
        },
        ["fails-behind-all-of-it"] = async (context, talk) =>
        {
            context.Response.ContentLength = 3;
            await context.Response.WriteAsync("one");
            await talk.Over();
            throw new InvalidOperationException("the app's own failure");
        },
        ["fails-behind-its-completion"] = async (context, talk) =>
        {
            await talk.Say(context.Response, "one");
            await context.Response.CompleteAsync();
            await talk.Over();
            throw new InvalidOperationException("the app's own failure");
        },
        ["falls-short"] = async (context, talk) =>
        {
            context.Response.ContentLength = 10;
            await talk.Say(context.Response, "one");
        },
        ["completes-short"] = async (context, talk) =>
        {
            context.Response.ContentLength = 10;
            await talk.Say(context.Response, "one");
            await Tried(talk, () => context.Response.CompleteAsync());
        },
        ["says-too-much"] = async (context, talk) =>
        {
            context.Response.ContentLength = 4;
            await talk.Say(context.Response, "one");
            await Tried(talk, () => context.Response.WriteAsync("two"));
            Tried(talk, () => Count(context.Response, "two"));
            await talk.Say(context.Response, "x");
        },
        ["says-too-much-and-fails"] = async (context, talk) =>
        {
            context.Response.ContentLength = 4;
            await talk.Say(context.Response, "one");
            await context.Response.WriteAsync("two");
        },
        ["writer-fails"] = async (context, talk) =>
        {
            await talk.Say(context.Response, "one");
            context.Response.BodyWriter.Complete(new IOException("the source broke off"));
            await talk.Over();
            await Tried(talk, () => context.Response.WriteAsync("more"));
            await Tried(talk, () => context.Response.BodyWriter.FlushAsync().AsTask());
        },
        ["writer-fails-first"] = async (context, talk) =>
        {
            context.Response.BodyWriter.Complete(new IOException("the source broke off"));
            await talk.Over();
            talk.Told($"{context.Response.StatusCode}");
            await Tried(talk, () => context.Response.WriteAsync("more"));
        },
        ["writer-completes-with-error"] = async (context, talk) =>
        {
            await talk.Say(context.Response, "one");
            await context.Response.BodyWriter.CompleteAsync(new IOException("the source broke off"));
        },
        ["changes-what-has-left"] = async (context, talk) =>
        {
            await talk.Say(context.Response, "one");
            Tried(talk, () => context.Response.StatusCode = 404);
            Tried(talk, () => context.Response.Headers["X-Second"] = "late");
            Tried(talk, () => context.Response.ContentLength = 3);
            Tried(talk, () => context.Response.OnStarting(() => Task.CompletedTask));
            await Tried(talk, () => context.Response.StartAsync());
            await talk.Say(context.Response, "two");
        },

        // ---- answers without a content.
        ["204"] = async (context, talk) =>
        {
            context.Response.StatusCode = 204;
            await context.Response.Body.FlushAsync();
            await talk.Begun();
            await Tried(talk, () => context.Response.WriteAsync("content"));
        },
        ["205"] = async (context, talk) =>
        {
            context.Response.StatusCode = 205;
            await context.Response.Body.FlushAsync();
            await talk.Begun();
            await Tried(talk, () => context.Response.WriteAsync("content"));
        },
        ["304"] = async (context, talk) =>
        {
            context.Response.StatusCode = 304;
            context.Response.ContentLength = 1234;
            await context.Response.Body.FlushAsync();
            await talk.Begun();
            await Tried(talk, () => context.Response.WriteAsync("content"));
        },

        // ---- callbacks that wait for something.
        ["starting-waits"] = async (context, talk) =>
        {
            Waits(context, () => context.Response.Headers["X-Second"] = "ran");
            await talk.Say(context.Response, "one");
        },
        ["starting-waits-for-the-stream"] = async (context, talk) =>
        {
            Waits(context, () => context.Response.Headers["X-Second"] = "ran");
            await context.Response.Body.WriteAsync("one"u8.ToArray());
            await talk.Has("one");
        },
        ["starting-waits-for-a-flush"] = async (context, talk) =>
        {
            Waits(context, () => context.Response.Headers["X-Second"] = "ran");
            Count(context.Response, "one");
            await context.Response.BodyWriter.FlushAsync();
            await talk.Has("one");
        },
        ["starting-waits-for-nothing"] = (context, _) =>
        {
            Waits(context, () => context.Response.Headers["X-Second"] = "ran");
            return Task.CompletedTask;
        },
        ["starting-waits-for-the-start"] = async (context, talk) =>
        {
            Waits(context, () => context.Response.Headers["X-Second"] = "ran");
            await context.Response.StartAsync();
            talk.Told($"{context.Response.Headers["X-Second"]}, {(context.Response.HasStarted ? "started" : "not started")}");
            await talk.Say(context.Response, "one");
        },
        ["starting-waits-for-the-end"] = async (context, talk) =>
        {
            Waits(context, () => context.Response.Headers["X-Second"] = "ran");
            Count(context.Response, "one");
            await context.Response.CompleteAsync();
            await talk.Over();
        },
        ["starting-waits-for-the-writers-end"] = async (context, talk) =>
        {
            Waits(context, () => context.Response.Headers["X-Second"] = "ran");
            Count(context.Response, "one");
            context.Response.BodyWriter.Complete();
            await talk.Over();
        },
        ["starting-says-it-all"] = (context, talk) =>
        {
            // (The app is done, and the callback goes on for it: its client has what it writes while it waits.)
            context.Response.OnStarting(async () =>
            {
                await Task.Delay(5);
                await talk.Say(context.Response, "one");
            });
            return Task.CompletedTask;
        },
        ["starting-goes-on-elsewhere"] = (context, talk) =>
        {
            // (The app is done. The callback has another thread write, and gives the server its task only once that thread waits for the client.)
            context.Response.OnStarting(() =>
            {
                using var waits = new ManualResetEventSlim();
                Task says = Task.Run(async () =>
                {
                    Task said = talk.Say(context.Response, "one");
                    waits.Set();
                    await said;
                });
                waits.Wait();
                Thread.Sleep(5);
                return says;
            });
            return Task.CompletedTask;
        },
        ["starting-waits-and-writes"] = async (context, talk) =>
        {
            context.Response.OnStarting(async () =>
            {
                await Task.Delay(5);
                await context.Response.WriteAsync("before ");
            });
            await context.Response.WriteAsync("one");
            await talk.Has("before one");
        },
        ["starting-waits-and-fails"] = async (context, talk) =>
        {
            Waits(context, () => throw new InvalidOperationException("the callback's own failure"));
            await Tried(talk, () => context.Response.WriteAsync("one"));
        },
        ["starting-waits-and-fails-alone"] = (context, _) =>
        {
            Waits(context, () => throw new InvalidOperationException("the callback's own failure"));
            return Task.CompletedTask;
        },
        ["starting-waits-in-turn"] = async (context, talk) =>
        {
            Waits(context, () => talk.Told("the first"));
            Waits(context, () => talk.Told("the second"));
            Waits(context, () => talk.Told("the third"));
            await talk.Say(context.Response, "one");
        },

        // ---- fields behind the content: over HTTP/2 and HTTP/3.
        ["trailers"] = async (context, talk) =>
        {
            await talk.Say(context.Response, "one");
            Trail(context, talk);
        },
        ["trailers-before-the-content"] = async (context, talk) =>
        {
            Trail(context, talk);
            await talk.Say(context.Response, "one");
            await talk.Say(context.Response, "two");
        },
        ["trailers-without-a-content"] = async (context, talk) =>
        {
            await Task.Yield();
            Trail(context, talk);
        },
        ["trailers-at-once"] = (context, talk) =>
        {
            Trail(context, talk);
            return context.Response.WriteAsync("one");
        },
        ["trailers-behind-a-wait"] = async (context, talk) =>
        {
            await Task.Yield();
            await context.Response.WriteAsync("one");
            Trail(context, talk);
        },
        ["trailers-behind-a-length"] = async (context, talk) =>
        {
            if (context.Response.SupportsTrailers())
                context.Response.DeclareTrailer("X-Trailer");
            context.Response.ContentLength = 3;
            await talk.Say(context.Response, "one");
            Trail(context, talk);
        },
        ["trailers-behind-the-end"] = async (context, talk) =>
        {
            await talk.Say(context.Response, "one");
            await context.Response.CompleteAsync();
            await talk.Over();
            Trail(context, talk);
        },
        ["trailers-that-the-app-made"] = async (context, talk) =>
        {
            if (context.Features.Get<IHttpResponseTrailersFeature>() is { } feature)
                feature.Trailers = new HeaderDictionary { ["X-Trailer"] = "the app's" };
            await talk.Say(context.Response, "one");
        },
        ["trailers-and-a-failure"] = async (context, talk) =>
        {
            await talk.Say(context.Response, "one");
            Trail(context, talk);
            throw new InvalidOperationException("the app's own failure");
        },
        ["trailers-refused"] = async (context, talk) =>
        {
            await talk.Say(context.Response, "one");
            if (!context.Response.SupportsTrailers())
                return;
            Tried(talk, () => context.Response.AppendTrailer("X Trailer", "t"));
            Tried(talk, () => context.Response.AppendTrailer("X-Trailer", "t\r\nX-Injected: t"));
        },

        // ---- tokens, and flushes that the app takes back.
        ["cancelled-before"] = async (context, talk) =>
        {
            var cancelled = new CancellationToken(canceled: true);
            await Tried(talk, () => context.Response.StartAsync(cancelled));
            await Tried(talk, () => context.Response.Body.WriteAsync("x"u8.ToArray(), cancelled).AsTask());
            await Tried(talk, () => context.Response.BodyWriter.WriteAsync("x"u8.ToArray(), cancelled).AsTask());
            await Tried(talk, () => context.Response.Body.FlushAsync(cancelled));
            talk.Told(context.Response.HasStarted ? "started" : "not started");
            await talk.Say(context.Response, "one");
            await Tried(talk, () => context.Response.Body.WriteAsync("x"u8.ToArray(), cancelled).AsTask());
            await Tried(talk, () => context.Response.BodyWriter.FlushAsync(cancelled).AsTask());
            await talk.Say(context.Response, "two");
        },
        ["takes-a-flush-back"] = async (context, talk) =>
        {
            context.Response.BodyWriter.CancelPendingFlush();
            Count(context.Response, "one");
            FlushResult(talk, await context.Response.BodyWriter.FlushAsync());
            FlushResult(talk, await context.Response.BodyWriter.FlushAsync());
            await talk.Has("one");
        },
    };

    /// <summary>Has the answer's start wait for something that takes a moment.</summary>
    /// <param name="context">The request.</param>
    /// <param name="what">What is done behind it.</param>
    private static void Waits(HttpContext context, Action what) => context.Response.OnStarting(async () =>
    {
        await Task.Delay(5);
        what();
    });

    /// <summary>Adds a field behind the content, where the answer may have any, and says whether that was taken.</summary>
    /// <param name="context">The request.</param>
    /// <param name="talk">Takes it.</param>
    private static void Trail(HttpContext context, Talk talk)
    {
        if (context.Response.SupportsTrailers())
            Tried(talk, () => context.Response.AppendTrailer("X-Trailer", "t"));
        else
            talk.Told("no trailers");
    }

    /// <summary>Says what a flush has said.</summary>
    /// <param name="talk">Takes it.</param>
    /// <param name="result">That.</param>
    private static void FlushResult(Talk talk, System.IO.Pipelines.FlushResult result) =>
        talk.Told((result.IsCanceled, result.IsCompleted) switch { (false, false) => "flushed", (true, false) => "cancelled", (false, true) => "completed", _ => "cancelled, completed" });

    // ---- the servers ---------------------------------------------------------------------------------------------

    /// <summary>The app with all the ways, at an endpoint for each version.</summary>
    /// <param name="app">The app.</param>
    /// <param name="ports">The endpoints' ports.</param>
    /// <param name="talks">What is said, by the request's number.</param>
    private sealed class Served(AspNetCoreApp app, Dictionary<LentOver, int> ports, ConcurrentDictionary<string, Talk> talks) : IAsyncDisposable
    {
        /// <summary>The last request's number.</summary>
        private int _asked;

        /// <summary>The app, and what it logs.</summary>
        public AspNetCoreApp App => app;

        /// <summary>Whether it has an endpoint for a version.</summary>
        /// <param name="over">The version.</param>
        /// <returns>False for HTTP/3 on a Kestrel without msquic.</returns>
        public bool Speaks(LentOver over) => ports.ContainsKey(over);

        /// <summary>All the ways over one version, each with GET, which has a content here as POST would, and with HEAD: one behind the other, over one connection for as long as that lasts. So what one answer leaves behind would be the next one's.</summary>
        /// <param name="over">The version.</param>
        /// <param name="said">What is expected, by the same names. Where that is "*" nobody is asked.</param>
        /// <returns>What came for each, by the way's name and the method.</returns>
        /// <exception cref="InvalidOperationException">The server has ended a connection that nobody had asked anything over yet.</exception>
        public Dictionary<string, string> AskAll(LentOver over, Func<string, string> said)
        {
            var got = new Dictionary<string, string>();
            string last = "";
            PartsClient? client = null;
            try
            {
                foreach ((string way, _) in s_ways)
                    foreach (string method in new[] { "GET", "HEAD" })
                    {
                        string expected = said($"{way} {method}");
                        if (expected == "*")
                            continue;
                        // (What is known never to come need not be waited for for long.)
                        int patience = expected.Contains("never came", StringComparison.Ordinal) ? 300 : 10_000;
                        bool isFresh = client is null;
                        string? answer = Ask(ref client, over, way, method, patience);
                        if (answer is null)
                        {
                            // (The server has ended the connection behind the last answer, of which nothing said so: a client asks again then, on another.)
                            Assert.False(isFresh, $"{over}: a new connection was ended before its first request");
                            got[last] += " and closes";
                            client!.Dispose();
                            client = null;
                            answer = Ask(ref client, over, way, method, patience) ?? throw new InvalidOperationException($"{over}: a new connection was ended before its first request");
                        }
                        got[last = $"{way} {method}"] = answer;
                    }
                return got;
            }
            finally
            {
                client?.Dispose();
            }
        }

        /// <summary>One request.</summary>
        /// <param name="client">The connection; null: a new one is made. Null behind this where the answer has ended it.</param>
        /// <param name="over">The version.</param>
        /// <param name="way">What the app shall do.</param>
        /// <param name="method">GET or HEAD.</param>
        /// <param name="patience">For how long the app waits for its client each time, in milliseconds.</param>
        /// <returns>What came, in the words of <see cref="Answers"/>; null: the connection was over before the app had the request.</returns>
        private string? Ask(ref PartsClient? client, LentOver over, string way, string method, int patience)
        {
            client ??= new PartsClient(over, ports[over]);
            string number = $"{Interlocked.Increment(ref _asked)}";
            Talk talk = talks[number] = new Talk(method == "HEAD", patience);
            PartsAnswer answer = new(method);
            try
            {
                answer = client.Ask($"/{way}?request={number}", method, content: "content");
                client.Until(() =>
                {
                    talk.Sees(answer);
                    return answer.End != PartsEnd.None;
                }, $"{way} {method}");
            }
            catch (Exception e) when (e is IOException or System.Net.Sockets.SocketException)
            {
                answer.End = PartsEnd.Cut;
                if (talk.IsAsked)
                    talk.Told($"{e.GetType().Name}: {e.InnerException?.Message}");
            }
            if (answer.Status == 0 && !talk.IsAsked)
                return null;
            if (!talk.Ended.Task.Wait(15_000))
                talk.Told("and has not ended");
            if (answer.End != PartsEnd.Whole && over is LentOver.Http1 or LentOver.Http1Tls)
            {
                client.Dispose();
                client = null;
            }
            return Got(answer, talk.All);
        }

        /// <summary>An answer in the words of <see cref="Answers"/>.</summary>
        /// <param name="answer">The answer.</param>
        /// <param name="told">What the app was told.</param>
        /// <returns>The words.</returns>
        private static string Got(PartsAnswer answer, string[] told)
        {
            var words = new StringBuilder($"{answer.Status} ({answer.Field("Content-Length") ?? "-"})");
            if (answer.Length != 0)
                words.Append(' ').AppendJoin('|', Pieces(answer));
            if (answer.Field("X-Second") is { } second)
                words.Append($" X-Second: {second}");
            words.Append(answer.End switch
            {
                PartsEnd.Cut => " cut",
                PartsEnd.Reset => answer.Code switch { 0 => " reset", 2 or 0x102 => " reset: internal", 8 or 0x10c => " reset: cancelled", _ => $" reset: {answer.Code:x}" },
                _ => "",
            });
            foreach ((string name, string value) in answer.Trailers ?? [])
                words.Append($" + {name}: {value}");
            if (told.Length != 0)
                words.Append(" [").AppendJoin(", ", told).Append(']');
            return words.ToString();
        }

        /// <summary>The pieces that a content came in, without those that had nothing in them.</summary>
        /// <param name="answer">The answer.</param>
        /// <returns>They; all of it where the framing has none.</returns>
        private static List<string> Pieces(PartsAnswer answer)
        {
            string content = answer.Text;
            if (answer.Pieces.Count == 0)
                return [content];
            var pieces = new List<string>();
            int at = 0;
            foreach (int length in answer.Pieces.Where(static length => length != 0))
            {
                pieces.Add(content.Substring(at, Math.Min(length, content.Length - at)));
                at = Math.Min(at + length, content.Length);
            }
            return pieces;
        }

        /// <inheritdoc/>
        public ValueTask DisposeAsync() => app.DisposeAsync();
    }

    /// <summary>Starts that app.</summary>
    /// <param name="server">The server, as <see cref="AspNetCoreApp.Build"/> has it.</param>
    /// <returns>It, started.</returns>
    private async Task<Served> StartAsync(string server)
    {
        var talks = new ConcurrentDictionary<string, Talk>();
        LentOver[] versions = [.. Enum.GetValues<LentOver>().Where(over => over != LentOver.Http3 || AspNetCoreApp.HasHttp3(server))];
        AspNetCoreApp app = await AspNetCoreApp.StartAsync(server, builder =>
        {
            builder.WebHost.ConfigureKestrel(options =>
            {
                foreach (LentOver over in versions)
                    options.Listen(IPAddress.Loopback, 0, listen => AspNetCoreApp.Speaks(listen, over, certificates.All.Own));
            });
            AspNetCoreApp.NobodyLooks(builder);
        }, app => app.Run(Answer));
        return new Served(app, versions.Zip(app.Addresses, static (over, address) => (over, new Uri(address).Port)).ToDictionary(), talks);

        // The way that the path names. Its task is handed on as it is, for how it ends is what is looked at.
        Task Answer(HttpContext context)
        {
            Talk talk = talks[context.Request.Query["request"]!];
            talk.IsAsked = true;
            Task way;
            try
            {
                way = s_ways[context.Request.Path.Value![1..]](context, talk);
            }
            catch
            {
                talk.Ended.TrySetResult();
                throw;
            }
            _ = way.ContinueWith(_ => talk.Ended.TrySetResult(), CancellationToken.None, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);
            return way;
        }
    }

    // ---- the tests -----------------------------------------------------------------------------------------------

    /// <summary>Every answer is what <see cref="Answers"/> says, on Kestrel as on this server, and the same over TLS as in the clear, and over HTTP/3 as over HTTP/2.</summary>
    /// <param name="server">The server, as <see cref="AspNetCoreApp.Build"/> has it.</param>
    /// <returns>The test.</returns>
    [Theory]
    [MemberData(nameof(Servers))]
    public async Task AnswersAsKestrelDoesOrSaysWhy(string server)
    {
        Platform.RequireLinuxX64();
        await using Served served = await StartAsync(server);
        LentOver[] versions = [.. Enum.GetValues<LentOver>().Where(served.Speaks)];
        Dictionary<string, (string Over1, string Over2)> expected = Expected(server == "kestrel");
        Assert.Equal(s_ways.Keys.SelectMany(static way => new[] { $"{way} GET", $"{way} HEAD" }).Order(StringComparer.Ordinal), expected.Keys.Order(StringComparer.Ordinal));
        // (Side by side: most of it is waiting.)
        Dictionary<string, string>[] got = await Task.WhenAll(versions.Select(over => OwnThread.Run(() => served.AskAll(over, way => Said(over, way)))));
        string[] wrong = [.. versions.Zip(got).SelectMany(pair => pair.Second.Where(answer => !Said(pair.First, answer.Key).Split(" or ").Contains(answer.Value))
            .Select(answer => $"{server} {pair.First} | {answer.Key} | got {answer.Value} | expected {Said(pair.First, answer.Key)}"))];
        Assert.True(wrong.Length == 0, "\n" + string.Join("\n", wrong));

        string Said(LentOver over, string way) => over is LentOver.Http1 or LentOver.Http1Tls ? expected[way].Over1 : expected[way].Over2;
    }

    /// <summary>What <see cref="Answers"/> says of a server.</summary>
    /// <param name="ofKestrel">Whether that is Kestrel.</param>
    /// <returns>By the way's name and the method: the answer over HTTP/1.1, and that over the others.</returns>
    private static Dictionary<string, (string Over1, string Over2)> Expected(bool ofKestrel)
    {
        var all = new Dictionary<string, (string, string)>();
        foreach (string line in Answers.ReplaceLineEndings("\n").Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            // (The columns are filled up with spaces, which say nothing.)
            string[] cells = [.. line.Split(" | ").Select(static cell => cell.Trim())];
            string kestrel1 = cells[1], kestrel2 = cells[2] == "=" ? kestrel1 : cells[2];
            all.Add(cells[0], ofKestrel ? (kestrel1, kestrel2) : (cells[3] == "=" ? kestrel1 : cells[3], cells[4] == "=" ? kestrel2 : cells[4]));
        }
        return all;
    }
}
