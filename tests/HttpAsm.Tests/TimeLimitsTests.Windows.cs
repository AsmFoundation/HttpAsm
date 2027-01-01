using System.Globalization;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// Where a server has no rates of its own (<see cref="ServerTimes.BodyRate"/>, <see cref="ServerTimes.AnswerRate"/>) a transfer is judged by windows, as it was before there were any: in each time of the idle timeout's length it has to keep <see cref="ServerOptions.MinDataRate"/>, or it is cut when that one
/// is over.
/// </summary>
public sealed partial class TimeLimitsTests
{
    /// <summary>Who keeps the pace in each window has as many of them as it needs: here a content of 1.7 seconds and more goes through windows of 400 ms.</summary>
    /// <param name="two">Over HTTP/2.</param>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void WhoKeepsThePaceHasAsManyWindowsAsItNeeds(bool two)
    {
        Platform.RequireLinuxX64();
        const int piece = 10_000, pieces = 24;
        using var server = new TestServer(static x => x.Respond(200, x.Body.Length.ToString(CultureInfo.InvariantCulture)), workers: 1, idleMs: 400,
            edit: static (ref ServerOptions options) => options.MinDataRate = 20_000);
        var content = new byte[piece * pieces];
        string answer;
        long began = Environment.TickCount64;
        if (two)
        {
            using var client = new H2Connection(server.Port);
            client.SendRequest(1, endStream: false, method: "POST");
            for (int i = 0; i < pieces; i++)
            {
                client.SendFrame(H2Connection.Data, i == pieces - 1 ? H2Connection.EndStream : 0, 1, content.AsSpan(i * piece, piece));
                Pause.AtLeast(70);                                          // (seven times the pace: a busy machine may pause as well)
            }

            answer = Encoding.ASCII.GetString(client.ReadResponse(1).Body);
        }
        else
        {
            using var client = new RawConnection(server.Port);
            client.Send($"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: {content.Length}\r\n\r\n");
            for (int i = 0; i < pieces; i++)
            {
                client.Send(content.AsSpan(i * piece, piece));
                Pause.AtLeast(70);
            }

            answer = client.ReadResponse().Text;
        }

        Assert.Equal(content.Length.ToString(CultureInfo.InvariantCulture), answer);
        Assert.True(Environment.TickCount64 - began > 4 * 400, "that needed no more windows than one or two");
    }

    /// <summary>
    /// Each window stands for itself: a client that gives, or takes, a hundred times as much in the first one as that needs, and then nothing more, is cut when the second one is over.
    /// </summary>
    /// <param name="what">What it is that stops: a request's content, or an answer that one of the two windows of HTTP/2's flow control holds back.</param>
    [Theory]
    [InlineData("content over HTTP/1.1")]
    [InlineData("content over HTTP/2")]
    [InlineData("answer at its stream's window")]
    [InlineData("answer at its connection's window")]
    public void EachWindowStandsForItself(string what)
    {
        Platform.RequireLinuxX64();
        const int window = 500, much = 50_000;
        using var server = new TestServer(static x => x.Respond(200, new byte[200_000]), workers: 1, idleMs: window, edit: static (ref ServerOptions options) => options.MinDataRate = 1_000);
        TakesJust(2 * window, () =>
        {
            long began = Environment.TickCount64;
            if (what == "content over HTTP/1.1")
            {
                using var client = new RawConnection(server.Port);
                client.Send($"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 1000000\r\n\r\n{new string('x', much)}");
                Assert.Equal(408, client.ReadResponse().Status);
            }
            else if (what == "content over HTTP/2")
            {
                using var client = new H2Connection(server.Port);
                client.SendRequest(1, endStream: false, method: "POST");
                for (int i = 0; i < 5; i++)
                {
                    client.SendFrame(H2Connection.Data, 0, 1, new byte[much / 5]);
                }

                Assert.Equal(H2Connection.NoError, client.ExpectReset(1));
            }
            else
            {
                // It waits, and is let on a moment later; what goes then is the first window's.
                bool its = what == "answer at its stream's window";
                using var client = new H2Connection(server.Port, true, (StreamWindow, its ? 100 : MostWindow));
                began = Environment.TickCount64;
                client.SendRequest(1);
                Pause.AtLeast(window / 5);
                client.SendU32(H2Connection.WindowUpdate, its ? 1 : 0, much);
                Assert.Equal(H2Connection.Cancel, client.ExpectReset(1));
            }

            return Environment.TickCount64 - began;
        });
    }
}
