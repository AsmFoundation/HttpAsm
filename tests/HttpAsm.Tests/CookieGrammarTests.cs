using System.Globalization;
using System.Text;
using System.Text.Json;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) How a cookie is read (semantics/cookie.asm; RFC 6265 5.1 and 5.2): the dates, the set-cookie-string, and the three questions
/// about domains and paths. Each is held to explicit values, to <see cref="CookieModel"/> - the RFC's algorithms written out in C# - over
/// every octet, every short string and random long ones, and the dates to the examples of the RFC's own author and to .NET's calendar.
/// Every text ends at a guard page.
/// </summary>
public sealed unsafe class CookieGrammarTests
{
    // ---- dates (5.1.1) ----------------------------------------------------------------------------------------

    /// <summary>What <see cref="Date"/> leaves in the caller's variable for it to stay.</summary>
    private const long Untouched = 0x5A5A5A5A5A5A5A5A;

    /// <summary>Reads a date.</summary>
    /// <param name="guard">The guard pages.</param>
    /// <param name="text">The text, Latin-1.</param>
    /// <returns>ms since 1970, or null: no date, and the caller's variable stayed.</returns>
    private static long? Date(GuardedBuffer guard, string text)
    {
        long time = Untouched;
        int answer = Native.CookieDate(guard.AtPageEnd(Encoding.Latin1.GetBytes(text)), (nuint)text.Length, &time);
        Assert.InRange(answer, -1, 0);
        Assert.Equal(answer == -1, time == Untouched);
        return answer == 0 ? time : null;
    }

    /// <summary>Texts and the date each says, or null.</summary>
    public static TheoryData<string, string?> Dates => new()
    {
        // HTTP's three forms (RFC 9110 5.6.7)
        { "Sun, 06 Nov 1994 08:49:37 GMT", "1994-11-06T08:49:37" },
        { "Sunday, 06-Nov-94 08:49:37 GMT", "1994-11-06T08:49:37" },
        { "Sun Nov  6 08:49:37 1994", "1994-11-06T08:49:37" },
        // tokens in any order, the zone and the day of the week unheard, any delimiter between them
        { "1994 nov 6 08:49:37", "1994-11-06T08:49:37" },                   // (four digits are no day)
        { "6 nov 1994 08:49:37", "1994-11-06T08:49:37" },
        { "08:49:37 06 nov 1994", "1994-11-06T08:49:37" },
        { "nov 08:49:37 6 1994 -0500 (EST)", "1994-11-06T08:49:37" },
        { "~6/nov/1994@08:49:37`", "1994-11-06T08:49:37" },
        { "\t6\tnov\t94\t8:49:37\t", "1994-11-06T08:49:37" },
        // each token goes to the first production that is open and takes it
        { "10:20:30 11:22:33 dec 2010", "2010-12-11T10:20:30" },            // the second time's hour is a day
        { "1:2 3:4:5 jan 2010", "2010-01-01T03:04:05" },                    // "1:2" is no time, but a day
        { "1 2 3:4:5 jan 2010", "2010-01-01T03:04:05" },                    // "2" is nothing: a year has two digits
        { "1 02 3:4:5 jan 2010", "2002-01-01T03:04:05" },                   // "02" is the year, and "2010" too late
        { "70 01 jan 0:0:0", null },                                        // "70" is the day
        { "1 70 jan 0:0:0", "1970-01-01T00:00:00" },
        { "001:02:03 4 5:6:7 jan", "2001-01-04T05:06:07" },                 // three digits are no hour, but a year
        // time: one or two digits a field, and no digit behind the last
        { "1 jan 2010 1:2:3", "2010-01-01T01:02:03" },
        { "1 jan 2010 01:02:03:04", "2010-01-01T01:02:03" },
        { "1 jan 2010 01:02:03x", "2010-01-01T01:02:03" },
        { "1 jan 2010 01:02:03\u00ff9", "2010-01-01T01:02:03" },
        { "1 jan 2010 01:02:034", null },
        { "1 jan 2010 01:002:03", null },
        { "1 jan 2010 01:02", null },
        { "1 jan 2010 01:02:", null },
        { "1 jan 2010 01::03", null },
        { "1 jan 2010 :02:03", null },
        { "1 jan 2010 01 :02:03", null },
        { "1 jan 2010 00:00:00", "2010-01-01T00:00:00" },
        { "1 jan 2010 23:59:59", "2010-01-01T23:59:59" },
        { "1 jan 2010 24:00:00", null },
        { "1 jan 2010 23:60:00", null },
        { "1 jan 2010 23:59:60", null },
        { "1 jan 2010 99:99:99", null },
        // day-of-month
        { "01st jan 2010 1:2:3", "2010-01-01T01:02:03" },
        { "001 jan 2010 1:2:3", null },
        { "0 jan 2010 1:2:3", null },
        { "31 jan 2010 1:2:3", "2010-01-31T01:02:03" },
        { "32 jan 2010 1:2:3", null },
        // month: three letters in any case, and whatever follows them
        { "1 JANUARY 2010 1:2:3", "2010-01-01T01:02:03" },
        { "1 decembre 2010 1:2:3", "2010-12-01T01:02:03" },
        { "1 jan2 2010 1:2:3", "2010-01-01T01:02:03" },
        { "1 ja 2010 1:2:3", null },
        { "1 jam 2010 1:2:3", null },
        { "1 j\u00c1n 2010 1:2:3", null },
        { "1 \u00caan 2010 1:2:3", null },
        { "1 jan feb 2010 1:2:3", "2010-01-01T01:02:03" },
        // year: two to four digits; 70 to 99 in the 1900s, 0 to 69 in the 2000s
        { "1 jan 69 1:2:3", "2069-01-01T01:02:03" },
        { "1 jan 70 1:2:3", "1970-01-01T01:02:03" },
        { "1 jan 99 1:2:3", "1999-01-01T01:02:03" },
        { "1 jan 00 1:2:3", "2000-01-01T01:02:03" },
        { "1 jan 0 1:2:3", null },
        { "1 jan 070 1:2:3", "1970-01-01T01:02:03" },
        { "1 jan 0069 1:2:3", "2069-01-01T01:02:03" },
        { "1 jan 100 1:2:3", null },
        { "1 jan 1600 1:2:3", null },
        { "1 jan 1601 0:0:0", "1601-01-01T00:00:00" },
        { "31 dec 9999 23:59:59", "9999-12-31T23:59:59" },
        { "1 jan 10000 1:2:3", null },
        { "1 jan 20101 1:2:3", null },
        { "1 jan 2010ad 1:2:3", "2010-01-01T01:02:03" },
        { "1 jan 2010:1 1:2:3", "2010-01-01T01:02:03" },
        // a date that does not exist
        { "29 feb 2000 0:0:0", "2000-02-29T00:00:00" },
        { "29 feb 1900 0:0:0", null },
        { "29 feb 2100 0:0:0", null },
        { "29 feb 2023 0:0:0", null },
        { "30 feb 2024 0:0:0", null },
        { "31 apr 2024 0:0:0", null },
        { "31 jun 2024 0:0:0", null },
        { "31 sep 2024 0:0:0", null },
        { "31 nov 2024 0:0:0", null },
        // one of the four missing, or everything
        { "jan 2010 1:2:3", null },
        { "1 2010 1:2:3", null },
        { "1 jan 1:2:3", null },
        { "1 jan 2010", null },
        { "", null },
        { " ,;-", null },
        { "x", null },
    };

    /// <summary>A cookie-date is read as 5.1.1 says - tokens in any order, nearly anything between them, bounds on each -, and what is none leaves
    /// the caller's variable alone.</summary>
    /// <param name="text">The text.</param>
    /// <param name="date">What it says, in UTC; null: nothing.</param>
    [Theory]
    [MemberData(nameof(Dates))]
    [Requirement("RFC6265-5.1.1-p1")]
    public void ReadsADate(string text, string? date)
    {
        Platform.RequireLinuxX64();
        using var guard = new GuardedBuffer();
        long? expected = date is null ? null : (long)(DateTime.Parse(date, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal) - DateTime.UnixEpoch).TotalMilliseconds;
        Assert.Equal(expected, Date(guard, text));
        Assert.Equal(expected, CookieModel.Date(text));
    }

    /// <summary>The dates of the RFC author's own test suite (abarth/http-state, "dates": 15 of its own and 55 of Chromium's), each read as it says.</summary>
    [Fact]
    [Requirement("RFC6265-5.1.1-p1")]
    public void ReadsTheAuthorsDates()
    {
        Platform.RequireLinuxX64();
        using var guard = new GuardedBuffer();
        int read = 0;
        foreach (string file in new[] { "examples.json", "bsd-examples.json" })
        {
            using JsonDocument cases = JsonDocument.Parse(HttpState.Text($"dates/{file}"), new JsonDocumentOptions { CommentHandling = JsonCommentHandling.Skip });
            foreach (JsonElement one in cases.RootElement.EnumerateArray())
            {
                string text = one.GetProperty("test").GetString()!;
                string? date = one.GetProperty("expected").GetString();
                long? expected = date is null ? null : (long)(DateTime.ParseExact(date, "R", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal) - DateTime.UnixEpoch).TotalMilliseconds;
                Assert.True(expected == Date(guard, text), $"{file}: \"{text}\" is {Date(guard, text)}, not {date}");
                read++;
            }
        }

        Assert.Equal(70, read);
    }

    /// <summary>Every day from 1601 to 9999 is the ms .NET's calendar says, at a time of day that moves on by a second, and the day after each month's
    /// last is none.</summary>
    [Fact]
    [Requirement("RFC6265-5.1.1-p1")]
    public void CountsEveryDayAsTheCalendarDoes()
    {
        Platform.RequireLinuxX64();
        byte[] text = "00 jan 0000 00:00:00"u8.ToArray();
        string[] months = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
        long days = 0;
        fixed (byte* at = text)
        {
            for (int year = 1601; year <= 9999; year++)
            {
                Digits(at + 7, year, 4);
                for (int month = 1; month <= 12; month++)
                {
                    Encoding.ASCII.GetBytes(months[month - 1], text.AsSpan(3));
                    int last = DateTime.DaysInMonth(year, month);
                    long midnight = (long)(new DateTime(year, month, 1, 0, 0, 0, DateTimeKind.Utc) - DateTime.UnixEpoch).TotalSeconds;
                    for (int day = 1; day <= last + 1; day++, midnight += 86400)
                    {
                        long second = days++ % 86400, time = 0;
                        Digits(at, day, 2);
                        Digits(at + 12, (int)(second / 3600), 2);
                        Digits(at + 15, (int)(second / 60 % 60), 2);
                        Digits(at + 18, (int)(second % 60), 2);
                        int answer = Native.CookieDate(at, (nuint)text.Length, &time);
                        if (day <= last ? answer != 0 || time != (midnight + second) * 1000 : answer != -1)
                        {
                            Assert.Fail($"{Encoding.ASCII.GetString(text)}: {answer}, {time}");
                        }
                    }
                }
            }
        }
    }

    /// <summary>A number's digits written out.</summary>
    /// <param name="at">Where.</param>
    /// <param name="number">The number.</param>
    /// <param name="digits">How many.</param>
    private static void Digits(byte* at, int number, int digits)
    {
        for (; digits > 0; number /= 10)
        {
            at[--digits] = (byte)('0' + (number % 10));
        }
    }

    /// <summary>Every octet, put before, into and behind each token of a date, is the delimiter, the digit or the stranger that the grammar has it be.</summary>
    [Fact]
    [Requirement("RFC6265-5.1.1-p1")]
    public void KnowsEveryOctetOfADate()
    {
        Platform.RequireLinuxX64();
        using var guard = new GuardedBuffer();
        const string date = "6 nov 94 8:49:37 x";
        for (int octet = 0; octet < 256; octet++)
        {
            for (int at = 0; at <= date.Length; at++)
            {
                foreach (string text in new[] { date.Insert(at, $"{(char)octet}"), at < date.Length ? date.Remove(at, 1).Insert(at, $"{(char)octet}") : date })
                {
                    Assert.True(CookieModel.Date(text) == Date(guard, text), $"{octet:X2} at {at}: {Convert.ToHexString(Encoding.Latin1.GetBytes(text))}");
                }
            }
        }
    }

    /// <summary>Two hundred thousand texts made of a date's pieces in disorder are read as the RFC's algorithm reads them.</summary>
    [Fact]
    [Requirement("RFC6265-5.1.1-p1")]
    public void ReadsRandomDatesAsTheRfc()
    {
        Platform.RequireLinuxX64();
        using var guard = new GuardedBuffer();
        var random = new Random(6265);
        string[] pieces = ["1", "06", "31", "30", "29", "00", "70", "69", "94", "099", "1601", "2024", "1900", "2000", "12345", "8:49:37", "08:49:37", "23:59:59", "24:0:0", "1:2", "1:2:3:4", "1:2:3x",
            "jan", "Feb", "FEBRUARY", "apr", "sept", "dec", "de", "GMT", "Sun", "x", ":", "\u00e9"];
        string[] between = [" ", ",", "-", ", ", "  ", "/", "", "\t", ";", "~", "\u007f"];
        int dates = 0;
        for (int i = 0; i < 200_000; i++)
        {
            var text = new StringBuilder();
            for (int n = random.Next(3, 8); n > 0; n--)
            {
                text.Append(pieces[random.Next(pieces.Length)]).Append(between[random.Next(2) == 0 ? 0 : random.Next(between.Length)]);
            }

            string one = text.ToString();
            long? expected = CookieModel.Date(one);
            dates += expected is null ? 0 : 1;
            Assert.True(expected == Date(guard, one), $"\"{one}\": {Date(guard, one)}, not {expected}");
        }

        Assert.True(dates > 1000, $"{dates}");
    }

    // ---- the set-cookie-string (5.2) --------------------------------------------------------------------------

    /// <summary>What <see cref="Read"/> made of a value, in the words of <see cref="CookieModel.Parts"/>.</summary>
    /// <param name="Answer">The answer.</param>
    /// <param name="Name">cookie-name.</param>
    /// <param name="Value">cookie-value.</param>
    /// <param name="Domain">The Domain attribute's value, lower case; empty: none.</param>
    /// <param name="Path">The Path's; empty: the default-path.</param>
    /// <param name="Flags">What the others say.</param>
    /// <param name="Expires">When it is over.</param>
    private sealed record Seen(SetCookieAnswer Answer, string Name = "", string Value = "", string Domain = "", string Path = "", CookieFlags Flags = 0, long Expires = 0);

    /// <summary>Reads a value, and checks what holds for every one: its parts are the value's own octets, and what no value says is 0.</summary>
    /// <param name="guard">The guard pages.</param>
    /// <param name="value">The value, Latin-1.</param>
    /// <param name="now">The time.</param>
    /// <returns>What it said.</returns>
    private static Seen Read(GuardedBuffer guard, string value, long now)
    {
        byte* at = guard.AtPageEnd(Encoding.Latin1.GetBytes(value));
        NativeCookie cookie;
        new Span<byte>(&cookie, sizeof(NativeCookie)).Fill(0xA5);
        var answer = (SetCookieAnswer)Native.CookieRead(&cookie, at, (nuint)value.Length, now);
        if (answer != SetCookieAnswer.Kept)
        {
            Assert.True(answer is SetCookieAnswer.Malformed or SetCookieAnswer.Control, $"{answer}");
            return new Seen(answer);
        }

        Assert.Equal((now, now, 0u), (cookie.Created, cookie.Accessed, cookie.Reserved));
        Assert.Equal(cookie.Path is null, cookie.PathLength == 0);
        return new Seen(answer, Part(value, at, cookie.Name, cookie.NameLength), Part(value, at, cookie.Value, cookie.ValueLength),
            CookieModel.Lower(cookie.Domain is null ? "" : Part(value, at, cookie.Domain, cookie.DomainLength)), cookie.Path is null ? "" : Part(value, at, cookie.Path, cookie.PathLength),
            cookie.Flags, cookie.Expires);
    }

    /// <summary>A part of a value by its place.</summary>
    /// <param name="value">The value.</param>
    /// <param name="at">Where it was read.</param>
    /// <param name="part">The part's first octet, in there.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>The part.</returns>
    private static string Part(string value, byte* at, byte* part, uint length)
    {
        long offset = part - at;
        Assert.InRange(offset, 0, value.Length);
        return value.Substring((int)offset, (int)length);
    }

    /// <summary>What the RFC's algorithm makes of a value.</summary>
    /// <param name="value">The value.</param>
    /// <param name="now">The time.</param>
    /// <returns>What it says.</returns>
    private static Seen Expected(string value, long now)
    {
        SetCookieAnswer answer = CookieModel.Read(value, now, out CookieModel.Parts parts);
        return answer != SetCookieAnswer.Kept ? new Seen(answer)
            : new Seen(answer, parts.Name, parts.Value, (string?)parts.Last("Domain") ?? "", (string?)parts.Last("Path") ?? "", parts.Flags(), parts.Lifetime().Expires);
    }

    /// <summary>The time the values of <see cref="Values"/> come at: 1994-11-06T08:49:37.500Z.</summary>
    private const long Now = 784111777500;

    /// <summary>Values and what each says: the name, the value, Domain, Path, the flags, and its expiry in ms from <see cref="Now"/> (null: never; "past": the
    /// earliest time there is).</summary>
    public static TheoryData<string, string, string, string, string, uint, string?> Values => new()
    {
        // 4.1.1's own form, and 3.1's examples
        { "SID=31d4d96e407aad42", "SID", "31d4d96e407aad42", "", "", 0, null },
        { "SID=31d4d96e407aad42; Path=/; Secure; HttpOnly", "SID", "31d4d96e407aad42", "", "/", 6, null },
        { "lang=en-US; Path=/; Domain=example.com", "lang", "en-US", "example.com", "/", 0, null },
        { "lang=en-US; Expires=Wed, 09 Jun 2021 10:18:14 GMT", "lang", "en-US", "", "", 1, "839122116500" },
        { "lang=; Expires=Sun, 06 Nov 1994 08:49:37 GMT", "lang", "", "", "", 1, "-500" },
        // the pair: at the first "=", its sides trimmed, quotes and everything else as they are
        { " a \t=\t b ", "a", "b", "", "", 0, null },
        { "a==b=", "a", "=b=", "", "", 0, null },
        { "a=\"b;c\"", "a", "\"b", "", "", 0, null },
        { "a b=c d", "a b", "c d", "", "", 0, null },
        { "a=b,c=d", "a", "b,c=d", "", "", 0, null },
        { "a=", "a", "", "", "", 0, null },
        { "a= ", "a", "", "", "", 0, null },
        { "a= ;", "a", "", "", "", 0, null },
        { "\u00e9=\u00ff\u0080", "\u00e9", "\u00ff\u0080", "", "", 0, null },
        // attributes: any case, spaces round them, empty ones and strangers passed over
        { "a=b;SECURE;httponly", "a", "b", "", "", 6, null },
        { "a=b;;; ;\t; secure", "a", "b", "", "", 2, null },
        { "a=b; Secure=no; HttpOnly=0", "a", "b", "", "", 6, null },
        { "a=b; secured; httponl; pat=/x; =/x; expire=x", "a", "b", "", "", 0, null },
        { "a=b; \"secure\"; 'path=/x'", "a", "b", "", "", 0, null },
        { "a=b; path\t=\t/x y\t", "a", "b", "", "/x y", 0, null },
        // Path (5.2.4): what does not begin with "/" is the default-path; the last one counts
        { "a=b; path=/x; path=/y", "a", "b", "", "/y", 0, null },
        { "a=b; path=/x; path=", "a", "b", "", "", 0, null },
        { "a=b; path=/x; path=y", "a", "b", "", "", 0, null },
        { "a=b; path=/x; path", "a", "b", "", "", 0, null },
        { "a=b; path=x; path=/y", "a", "b", "", "/y", 0, null },
        { "a=b; path=\"/x\"", "a", "b", "", "", 0, null },
        // Domain (5.2.3): an empty one is ignored, one "." before it dropped; the last one counts
        { "a=b; domain=.X.Example", "a", "b", "x.example", "", 0, null },
        { "a=b; domain=..x", "a", "b", ".x", "", 0, null },
        { "a=b; domain=x; domain=", "a", "b", "x", "", 0, null },
        { "a=b; domain=x; domain", "a", "b", "x", "", 0, null },
        { "a=b; domain=x; domain=.", "a", "b", "", "", 0, null },
        { "a=b; domain=x; domain=y", "a", "b", "y", "", 0, null },
        // Expires (5.2.1): what is no date is ignored, and an earlier one stands
        { "a=b; expires=soon", "a", "b", "", "", 0, null },
        { "a=b; expires=6 nov 94 8:49:38; expires=x", "a", "b", "", "", 1, "500" },
        { "a=b; expires=6 nov 94 8:49:38; expires=6 nov 94 8:49:39", "a", "b", "", "", 1, "1500" },
        // Max-Age (5.2.2): over Expires, wherever each stands; no digit in it that is none
        { "a=b; max-age=1", "a", "b", "", "", 1, "1000" },
        { "a=b; max-age=007", "a", "b", "", "", 1, "7000" },
        { "a=b; max-age=1; expires=6 nov 94 8:49:39", "a", "b", "", "", 1, "1000" },
        { "a=b; expires=6 nov 94 8:49:39; max-age=1", "a", "b", "", "", 1, "1000" },
        { "a=b; max-age=1; max-age=2", "a", "b", "", "", 1, "2000" },
        { "a=b; max-age=1; max-age=x", "a", "b", "", "", 1, "1000" },
        { "a=b; max-age=0", "a", "b", "", "", 1, "past" },
        { "a=b; max-age=-1", "a", "b", "", "", 1, "past" },
        { "a=b; max-age=-0", "a", "b", "", "", 1, "past" },
        { "a=b; max-age=-99999999999999999999999", "a", "b", "", "", 1, "past" },
        { "a=b; max-age=-", "a", "b", "", "", 0, null },
        { "a=b; max-age=--1", "a", "b", "", "", 0, null },
        { "a=b; max-age=+1", "a", "b", "", "", 0, null },
        { "a=b; max-age=1.5", "a", "b", "", "", 0, null },
        { "a=b; max-age=1 2", "a", "b", "", "", 0, null },
        { "a=b; max-age=\"1\"", "a", "b", "", "", 0, null },
        { "a=b; max-age=", "a", "b", "", "", 0, null },
        { "a=b; max-age", "a", "b", "", "", 0, null },
        { "a=b; max-age=31536000", "a", "b", "", "", 1, "31536000000" },
        { "a=b; max-age=252618189022", "a", "b", "", "", 1, "252618189022000" },
        // no later than the last date there is, however large the number
        { "a=b; max-age=252618189023", "a", "b", "", "", 1, "252618189022499" },
        { "a=b; max-age=9223372036854775807", "a", "b", "", "", 1, "252618189022499" },
        { "a=b; max-age=18446744073709551617", "a", "b", "", "", 1, "252618189022499" },
        { "a=b; max-age=99999999999999999999999999999999", "a", "b", "", "", 1, "252618189022499" },
        // SameSite (the draft): told
        { "a=b; samesite=lax", "a", "b", "", "", 0x10, null },
        { "a=b; SameSite=Strict", "a", "b", "", "", 0x20, null },
        { "a=b; SameSite=NONE", "a", "b", "", "", 0x30, null },
        { "a=b; SameSite=Lax; SameSite=Strict", "a", "b", "", "", 0x20, null },
        { "a=b; SameSite=Strict; SameSite=Lax", "a", "b", "", "", 0x10, null },
        { "a=b; SameSite=None; SameSite=x", "a", "b", "", "", 0, null },
        { "a=b; SameSite=None; SameSite", "a", "b", "", "", 0, null },
        { "a=b; SameSite=Laxx; SameSite2=Lax", "a", "b", "", "", 0, null },
    };

    /// <summary>A set-cookie-string read as 5.2 says, attribute by attribute, and as 5.3 weighs them: the last of a name, Max-Age before Expires.</summary>
    /// <param name="value">The value.</param>
    /// <param name="name">Its cookie-name.</param>
    /// <param name="content">Its cookie-value.</param>
    /// <param name="domain">Its Domain.</param>
    /// <param name="path">Its Path.</param>
    /// <param name="flags">Its flags.</param>
    /// <param name="expires">Its expiry, in ms from now.</param>
    [Theory]
    [MemberData(nameof(Values))]
    [Requirement("RFC6265-1-p6", "RFC6265-5.2-p2", "RFC6265-5.2-p4", "RFC6265-5.2-p14", "RFC6265-5.2.1-p1", "RFC6265-5.2.2-p1", "RFC6265-5.2.3-p1", "RFC6265-5.2.3-p2", "RFC6265-5.2.4-p1", "RFC6265-5.2.5-p1",
        "RFC6265-5.2.6-p1")]
    public void ReadsAValue(string value, string name, string content, string domain, string path, uint flags, string? expires)
    {
        Platform.RequireLinuxX64();
        using var guard = new GuardedBuffer();
        long time = expires switch { null => NativeCookie.Never, "past" => long.MinValue, _ => Now + long.Parse(expires, CultureInfo.InvariantCulture) };
        var expected = new Seen(SetCookieAnswer.Kept, name, content, domain, path, (CookieFlags)flags, time);
        Assert.Equal(expected, Read(guard, value, Now));
        Assert.Equal(expected, Expected(value, Now));
    }

    /// <summary>What is no cookie: no "=" before the first ";", no name before the "=" (5.2's steps 2 and 5) - ignored, not kept without a name as
    /// the RFC's successor has it -, and a control character wherever it stands, which no field may carry back.</summary>
    [Fact]
    [Requirement("RFC6265-5.2-p1", "RFC6265-5.2-p4")]
    public void RefusesWhatIsNoCookie()
    {
        Platform.RequireLinuxX64();
        using var guard = new GuardedBuffer();
        foreach (string value in new[] { "", " ", "a", "=", "=b", " \t=b", ";", ";a=b", "a;b=c", "a ; secure=x", "\t" })
        {
            Assert.Equal(new Seen(SetCookieAnswer.Malformed), Read(guard, value, 0));
        }

        for (int octet = 0; octet < 256; octet++)
        {
            foreach (string value in new[] { "a", "a=b", "a=b; path=/xyz", "a=b; x=0123456789abcdef0123456789abcdef" })
            {
                for (int at = 0; at <= value.Length; at++)
                {
                    string with = value.Insert(at, $"{(char)octet}");
                    Seen seen = Read(guard, with, Now);
                    Assert.True(Expected(with, Now) == seen, $"{octet:X2} at {at} of {value}: {seen}");
                    Assert.Equal((octet < 0x20 && octet != 9) || octet == 0x7F, seen.Answer == SetCookieAnswer.Control);
                }
            }
        }
    }

    /// <summary>An attribute's name, and SameSite's three values, are themselves in any case and nothing else is: each octet of each changed to every
    /// other.</summary>
    [Fact]
    [Requirement("RFC6265-5.2.1-p1", "RFC6265-5.2.2-p1", "RFC6265-5.2.3-p1", "RFC6265-5.2.4-p1", "RFC6265-5.2.5-p1", "RFC6265-5.2.6-p1")]
    public void KnowsItsAttributesLetterByLetter()
    {
        Platform.RequireLinuxX64();
        using var guard = new GuardedBuffer();
        foreach (string attribute in new[] { "Expires=6 nov 2024 8:49:37", "Max-Age=10", "Domain=x.y", "Path=/x", "Secure", "HttpOnly", "SameSite=Lax", "SameSite=Strict", "SameSite=None" })
        {
            int end = attribute.StartsWith("SameSite=", StringComparison.Ordinal) ? attribute.Length : attribute.Split('=')[0].Length, known = 0;
            for (int at = 0; at < end; at++)
            {
                for (int octet = 0x20; octet < 256; octet++)
                {
                    string value = "a=b; " + attribute.Remove(at, 1).Insert(at, $"{(char)octet}");
                    Seen seen = Read(guard, value, Now);
                    Assert.True(Expected(value, Now) == seen, $"{value}: {seen}");
                    known += seen == new Seen(SetCookieAnswer.Kept, "a", "b", Expires: NativeCookie.Never) || seen.Answer != SetCookieAnswer.Kept ? 0 : 1;
                }
            }

            // each letter in either case (and SameSite's "=", Max-Age's "-", once)
            Assert.Equal(end + attribute[..end].Count(char.IsAsciiLetter), known);
        }
    }

    /// <summary>Two hundred thousand values of attributes' pieces in disorder are read as the RFC's algorithm reads them, at random times.</summary>
    [Fact]
    [Requirement("RFC6265-5.2-p4", "RFC6265-5.2-p14")]
    public void ReadsRandomValuesAsTheRfc()
    {
        Platform.RequireLinuxX64();
        using var guard = new GuardedBuffer();
        var random = new Random(52);
        string[] pieces = ["a", "b", "=", "=", ";", ";", ";", " ", "\t", "\"", ",", "expires", "Expires=", "6 nov 94 8:49:37", "1 jan 2030 0:0:0", "max-age", "Max-Age=", "0", "1", "-", "31536000", "999999999999",
            "domain", "Domain=", ".", "x.example", "path", "Path=", "/", "/x", "secure", "Secure", "httponly", "HTTPONLY", "samesite", "SameSite=", "lax", "Strict", "none", "\u00e9", "\u0001"];
        int kept = 0;
        for (int i = 0; i < 200_000; i++)
        {
            var text = new StringBuilder(random.Next(3) == 0 ? "" : "a=b;");
            for (int n = random.Next(1, 16); n > 0; n--)
            {
                text.Append(pieces[random.Next(pieces.Length - (random.Next(8) == 0 ? 0 : 1))]);
            }

            string value = text.ToString();
            long now = random.NextInt64(-1L << 40, NativeCookie.Never);
            Seen expected = Expected(value, now), seen = Read(guard, value, now);
            kept += expected.Answer == SetCookieAnswer.Kept ? 1 : 0;
            Assert.True(expected == seen, $"\"{value}\" at {now}: {seen}, not {expected}");
        }

        Assert.True(kept > 100_000, $"{kept}");
    }

    // ---- domains and paths (5.1.3, 5.1.4) ---------------------------------------------------------------------

    /// <summary>httpasm_cookie_domain_match with each text at its own guard page; an empty domain is a null one, of which no octet may be read.</summary>
    /// <param name="hostPages">The host's pages.</param>
    /// <param name="domainPages">The domain's.</param>
    /// <param name="host">The host.</param>
    /// <param name="domain">The domain.</param>
    /// <returns>Whether it matches.</returns>
    private static bool DomainMatches(GuardedBuffer hostPages, GuardedBuffer domainPages, string host, string domain)
    {
        int answer = Native.CookieDomainMatch(hostPages.AtPageEnd(Encoding.Latin1.GetBytes(host)), (nuint)host.Length,
            domain.Length == 0 ? null : domainPages.AtPageEnd(Encoding.Latin1.GetBytes(domain)), (nuint)domain.Length);
        Assert.InRange(answer, 0, 1);
        return answer == 1;
    }

    /// <summary>domain-match (5.1.3): the same, or a domain above the host, label by label, whatever the letters' case; and nothing is above an
    /// address, in whatever form a resolver takes one.</summary>
    /// <param name="host">The host.</param>
    /// <param name="domain">The domain.</param>
    /// <param name="matches">Whether it does.</param>
    [Theory]
    [InlineData("example.com", "example.com", true)]
    [InlineData("WWW.Example.com", "eXAMPLE.COM", true)]
    [InlineData("a.b.example.com", "example.com", true)]
    [InlineData("a.b.example.com", "b.example.com", true)]
    [InlineData("example.com", "www.example.com", false)]
    [InlineData("badexample.com", "example.com", false)]
    [InlineData("example.com", "xample.com", false)]
    [InlineData("example.com", ".com", false)]
    [InlineData("example.com", "com", true)]
    [InlineData("example.com", "example.com.", false)]
    [InlineData("example.com.", "example.com", false)]
    [InlineData("www.example.com.", "example.com.", true)]
    [InlineData("example.com", "example.org", false)]
    [InlineData("example.com", "", false)]
    [InlineData("a.[.com", "{.com", false)]
    [InlineData("a.@.com", "`.com", false)]
    [InlineData("127.0.0.1", "127.0.0.1", true)]
    [InlineData("127.0.0.1", "0.0.1", false)]
    [InlineData("127.0.0.1", "1", false)]
    [InlineData("127.1", "1", false)]
    [InlineData("127.0.0.1.", "0.0.1.", false)]
    [InlineData("127.0.0.0x1f", "0.0.0x1f", false)]
    [InlineData("127.0.0.0X", "0.0.0X", false)]
    [InlineData("a.0xg", "0xg", true)]
    [InlineData("a.1b", "1b", true)]
    [InlineData("1.2.3.a", "3.a", true)]
    [InlineData("a.0a", "0a", true)]
    [InlineData("[::1.2]", "2]", false)]
    [InlineData("[2001:db8::a]", "[2001:db8::a]", true)]
    [InlineData("[2001:DB8::A]", "[2001:db8::a]", true)]
    public void MatchesADomain(string host, string domain, bool matches)
    {
        Platform.RequireLinuxX64();
        using GuardedBuffer hostPages = new(), domainPages = new();
        Assert.Equal(matches, DomainMatches(hostPages, domainPages, host, domain));
        Assert.Equal(matches, CookieModel.DomainMatch(host, domain));
    }

    /// <summary>What lies before a host in memory is no part of it: a longer domain does not match, though the octets before the host would complete it.</summary>
    [Fact]
    public void MatchesTheHostAlone()
    {
        Platform.RequireLinuxX64();
        using GuardedBuffer pages = new(), domainPages = new();
        byte* text = pages.AtPageEnd(".www.example.com"u8), domain = domainPages.AtPageEnd("www.example.com"u8);
        Assert.Equal(1, Native.CookieDomainMatch(text + 1, 15, domain, 15));
        Assert.Equal(0, Native.CookieDomainMatch(text + 5, 11, domain, 15));
        Assert.Equal(0, Native.CookiePathMatch(text + 5, 11, domain, 15));
    }

    /// <summary>domain-match over every host and every domain of up to five octets of a small alphabet, and every octet beside each letter's other case,
    /// as the RFC's words have it.</summary>
    [Fact]
    public void MatchesEveryShortDomain()
    {
        Platform.RequireLinuxX64();
        using GuardedBuffer hostPages = new(), domainPages = new();
        List<string> hosts = Strings("a.0x", 5), domains = Strings("a.0x", 3);
        foreach (string host in hosts.Where(h => h.Length > 0))
        {
            foreach (string domain in domains)
            {
                if (CookieModel.DomainMatch(host, domain) != DomainMatches(hostPages, domainPages, host, domain))
                {
                    Assert.Fail($"{host}, {domain}");
                }
            }
        }

        for (int one = 0; one < 256; one++)
        {
            for (int other = 0; other < 256; other++)
            {
                (string host, string domain) = ($"b.{(char)one}c", $"{(char)other}c");
                if (CookieModel.DomainMatch(host, domain) != DomainMatches(hostPages, domainPages, host, domain))
                {
                    Assert.Fail($"{one:X2}, {other:X2}");
                }
            }
        }
    }

    /// <summary>Every string of up to so many octets.</summary>
    /// <param name="alphabet">Its octets.</param>
    /// <param name="most">The longest.</param>
    /// <returns>The strings, the empty one first.</returns>
    private static List<string> Strings(string alphabet, int most)
    {
        List<string> all = [""];
        for (int from = 0, length = 1; length <= most; length++)
        {
            int to = all.Count;
            for (int i = from; i < to; i++)
            {
                all.AddRange(alphabet.Select(c => all[i] + c));
            }

            from = to;
        }

        return all;
    }

    /// <summary>path-match (5.1.4): the same, or a prefix that ends where a segment does.</summary>
    /// <param name="path">The request's path.</param>
    /// <param name="cookiePath">The cookie's.</param>
    /// <param name="matches">Whether it does.</param>
    [Theory]
    [InlineData("/", "/", true)]
    [InlineData("/x", "/", true)]
    [InlineData("/x", "/x", true)]
    [InlineData("/x/", "/x", true)]
    [InlineData("/x/y", "/x", true)]
    [InlineData("/x/y", "/x/", true)]
    [InlineData("/xy", "/x", false)]
    [InlineData("/x", "/x/", false)]
    [InlineData("/X", "/x", false)]
    [InlineData("/x%2Fy", "/x", false)]
    [InlineData("", "/", false)]
    [InlineData("/", "", true)]
    [InlineData("x", "", false)]
    [InlineData("", "", true)]
    public void MatchesAPath(string path, string cookiePath, bool matches)
    {
        Platform.RequireLinuxX64();
        using GuardedBuffer pathPages = new(), cookiePages = new();
        Assert.Equal(matches, PathMatches(pathPages, cookiePages, path, cookiePath));
        Assert.Equal(matches, CookieModel.PathMatch(path, cookiePath));
    }

    /// <summary>httpasm_cookie_path_match with each text at its own guard page.</summary>
    /// <param name="pathPages">The path's pages.</param>
    /// <param name="cookiePages">The cookie path's.</param>
    /// <param name="path">The request's path.</param>
    /// <param name="cookiePath">The cookie's.</param>
    /// <returns>Whether it matches.</returns>
    private static bool PathMatches(GuardedBuffer pathPages, GuardedBuffer cookiePages, string path, string cookiePath)
    {
        int answer = Native.CookiePathMatch(pathPages.AtPageEnd(Encoding.Latin1.GetBytes(path)), (nuint)path.Length, cookiePages.AtPageEnd(Encoding.Latin1.GetBytes(cookiePath)), (nuint)cookiePath.Length);
        Assert.InRange(answer, 0, 1);
        return answer == 1;
    }

    /// <summary>path-match and default-path over every short path, as the RFC's words have them; the default-path (5.1.4) is what stands before the path's
    /// last "/", "/" when that is nothing, and never reads past the "?".</summary>
    [Fact]
    [Requirement("RFC6265-5.1.4-p1")]
    public void ReadsEveryShortPath()
    {
        Platform.RequireLinuxX64();
        using GuardedBuffer pathPages = new(), cookiePages = new();
        List<string> paths = Strings("/ab", 5);
        foreach (string path in paths)
        {
            foreach (string cookiePath in Strings("/ab", 3))
            {
                if (CookieModel.PathMatch(path, cookiePath) != PathMatches(pathPages, cookiePages, path, cookiePath))
                {
                    Assert.Fail($"{path}, {cookiePath}");
                }
            }
        }

        foreach (string target in Strings("/a?", 8))
        {
            int length = (int)Native.CookieDefaultPath(pathPages.AtPageEnd(Encoding.Latin1.GetBytes(target)), (nuint)target.Length);
            Assert.InRange(length, 0, target.Length);
            Assert.True(CookieModel.DefaultPath(target) == (length == 0 ? "/" : target[..length]), $"{target}: {length}");
        }

        foreach ((string target, string path) in new[] { ("/a/b/c?d/e", "/a/b"), ("/a/b/", "/a/b"), ("/a", "/"), ("/", "/"), ("/?/a/b", "/"), ("", "/"), ("*", "/"), ("a/b", "/"), ("//", "/"), ("//a", "/"), ("/a//b", "/a/") })
        {
            Assert.Equal(path, CookieModel.DefaultPath(target));
        }
    }
}
