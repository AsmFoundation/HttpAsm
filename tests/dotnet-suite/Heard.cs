// =============================================================================
// Heard.cs - which exception a test really got. Many of .NET's tests ask for no more than that one came: Assert.ThrowsAsync<HttpRequestException>, Assert.ThrowsAnyAsync<Exception>. A handler that fails such a request for another
// reason passes them, and the program that moves over catches something else.
//
// So the tests' "Assert" is this one: C# finds it in their namespace before xunit's, as it finds the handlers of Shims.cs, and it is xunit's in all but one thing: what an assertion of an exception was given is written to the console, on
// a line of its own between the lines of the test:
//
//     [HEARD] System.Net.Http.HttpRequestException(ConnectionError) < System.Net.Sockets.SocketException(ConnectionRefused)
//
// the exception, in brackets what says which kind of it, and behind each "<" the one inside. The same goes for xunit's Record, by which every test of a cancellation takes its exception. Both handlers' builds have it, and compare.py
// names the tests that pass over both and heard different things.
// What it does not see: exceptions that a test catches by itself or ignores, and the shared helper AssertExtensions, which most tests ask about arguments alone.
// =============================================================================
using System.IO;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;

namespace System.Net.Http.Functional.Tests
{
    /// <summary>xunit's assertions, of which those that wait for an exception tell what came (this file's header).</summary>
    /// <remarks>Each method hides xunit's of the same name and calls it: what passes and what fails is decided there.</remarks>
    public class Assert : Xunit.Assert
    {
        /// <summary>Nobody makes one: xunit's own cannot be made either.</summary>
        protected Assert()
        {
        }

        /// <summary>xunit's: exactly this type comes.</summary>
        /// <typeparam name="T">The type.</typeparam>
        /// <param name="testCode">What throws.</param>
        /// <returns>The exception.</returns>
        /// <exception cref="Xunit.Sdk.XunitException">None came, or another.</exception>
        public static new T Throws<T>(Action testCode) where T : Exception => Tell(Xunit.Assert.Throws<T>(testCode));

        /// <summary>The same for code that has a result.</summary>
        /// <typeparam name="T">The type.</typeparam>
        /// <param name="testCode">What throws.</param>
        /// <returns>The exception.</returns>
        /// <exception cref="Xunit.Sdk.XunitException">None came, or another.</exception>
        public static new T Throws<T>(Func<object> testCode) where T : Exception => Tell(Xunit.Assert.Throws<T>(testCode));

        /// <summary>The same for a type that is known when the test runs.</summary>
        /// <param name="exceptionType">The type.</param>
        /// <param name="testCode">What throws.</param>
        /// <returns>The exception.</returns>
        /// <exception cref="Xunit.Sdk.XunitException">None came, or another.</exception>
        public static new Exception Throws(Type exceptionType, Action testCode) => Tell(Xunit.Assert.Throws(exceptionType, testCode));

        /// <summary>xunit's: this type comes, or one that derives from it.</summary>
        /// <typeparam name="T">The type.</typeparam>
        /// <param name="testCode">What throws.</param>
        /// <returns>The exception.</returns>
        /// <exception cref="Xunit.Sdk.XunitException">None came, or one of another family.</exception>
        public static new T ThrowsAny<T>(Action testCode) where T : Exception => Tell(Xunit.Assert.ThrowsAny<T>(testCode));

        /// <summary>The same for code that has a result.</summary>
        /// <typeparam name="T">The type.</typeparam>
        /// <param name="testCode">What throws.</param>
        /// <returns>The exception.</returns>
        /// <exception cref="Xunit.Sdk.XunitException">None came, or one of another family.</exception>
        public static new T ThrowsAny<T>(Func<object> testCode) where T : Exception => Tell(Xunit.Assert.ThrowsAny<T>(testCode));

        /// <summary><see cref="Throws{T}(Action)"/> for code that is awaited.</summary>
        /// <typeparam name="T">The type.</typeparam>
        /// <param name="testCode">What throws, at once or in its task.</param>
        /// <returns>The exception.</returns>
        /// <exception cref="Xunit.Sdk.XunitException">None came, or another.</exception>
        public static new async Task<T> ThrowsAsync<T>(Func<Task> testCode) where T : Exception => Tell(await Xunit.Assert.ThrowsAsync<T>(testCode));

        /// <summary><see cref="Throws(Type, Action)"/> for code that is awaited.</summary>
        /// <param name="exceptionType">The type.</param>
        /// <param name="testCode">What throws, at once or in its task.</param>
        /// <returns>The exception.</returns>
        /// <exception cref="Xunit.Sdk.XunitException">None came, or another.</exception>
        public static new async Task<Exception> ThrowsAsync(Type exceptionType, Func<Task> testCode) => Tell(await Xunit.Assert.ThrowsAsync(exceptionType, testCode));

        /// <summary><see cref="ThrowsAny{T}(Action)"/> for code that is awaited.</summary>
        /// <typeparam name="T">The type.</typeparam>
        /// <param name="testCode">What throws, at once or in its task.</param>
        /// <returns>The exception.</returns>
        /// <exception cref="Xunit.Sdk.XunitException">None came, or one of another family.</exception>
        public static new async Task<T> ThrowsAnyAsync<T>(Func<Task> testCode) where T : Exception => Tell(await Xunit.Assert.ThrowsAnyAsync<T>(testCode));

        /// <summary>Writes what came, on one line and at once: a test that hangs later has told it.</summary>
        /// <typeparam name="T">Its type, as the test asked for it.</typeparam>
        /// <param name="heard">The exception.</param>
        /// <returns>It.</returns>
        internal static T Tell<T>(T heard) where T : Exception
        {
            var line = new StringBuilder("[HEARD]");
            for (Exception e = heard; e is not null; e = e.InnerException)
            {
                line.Append(e == heard ? " " : " < ").Append(e.GetType().FullName);
                // What a program decides by, beside the type: .NET's own words for the kind of a failure.
                line.Append(e switch
                {
                    HttpProtocolException protocol => $"({protocol.HttpRequestError}, {protocol.ErrorCode})",
                    HttpRequestException { StatusCode: { } status } request => $"({request.HttpRequestError}, {(int)status})",
                    HttpRequestException request => $"({request.HttpRequestError})",
                    HttpIOException broken => $"({broken.HttpRequestError})",
                    SocketException socket => $"({socket.SocketErrorCode})",
                    ArgumentException argument => $"({argument.ParamName})",
                    // (whether it names a token that was cancelled: a program asks whether that is its own)
                    OperationCanceledException canceled => canceled.CancellationToken.IsCancellationRequested ? "(its token)" : "(no token)",
                    _ => "",
                });
            }
            Console.WriteLine(line);
            return heard;
        }
    }

    /// <summary>xunit's recorder in the tests' namespace, as far as they ask it: it tells what it recorded.</summary>
    public static class Record
    {
        /// <summary>xunit's: runs code that is awaited, and catches what it throws.</summary>
        /// <param name="testCode">The code.</param>
        /// <returns>The exception; null where none came.</returns>
        public static async Task<Exception> ExceptionAsync(Func<Task> testCode) => await Xunit.Record.ExceptionAsync(testCode) is { } heard ? Assert.Tell(heard) : null;
    }
}

namespace System.Net.Test.Common
{
    /// <summary>The assertions of .NET's test servers, xunit's own: their files use the tests' namespace and xunit's alike, and would not know which "Assert" is meant if none were nearer.</summary>
    internal class Assert : Xunit.Assert
    {
        /// <summary>Nobody makes one: xunit's own cannot be made either.</summary>
        protected Assert()
        {
        }
    }
}
