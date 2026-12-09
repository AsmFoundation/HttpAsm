using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M4 step 9) httpasm_h2_response and httpasm_h3_response: the rules a client of either version holds a server's
/// response to (RFC 9113 8.2-8.3.2, RFC 9114 4.2-4.3.2), assembled from one text (semantics/response.inc) into each
/// version's object beside its request rules, whose name and value checks they share. Every case is answered by both
/// versions, which must agree exactly - the result, the error and the response view, the version aside - so a client of
/// one never takes what a client of the other refuses; and each refusal is held to the rule it proves.
/// </summary>
public sealed unsafe class ResponseRulesTests
{
    /// <summary>A response view as the tests compare them: the regular fields as their index in the array, and every
    /// record's id after the call.</summary>
    /// <param name="Result">The function's result.</param>
    /// <param name="Error">head.error.</param>
    /// <param name="Status">head.status.</param>
    /// <param name="Version">20 or 30.</param>
    /// <param name="Flags">HTTPASM_RESPONSE_HEAD_*.</param>
    /// <param name="ContentLength">head.content_length.</param>
    /// <param name="FieldsAt">The regular fields' first index, -1 when none was set.</param>
    /// <param name="FieldCount">How many.</param>
    /// <param name="Ids">Every record's id, in order.</param>
    /// <param name="Untouched">Whether reason, its length and head_length stayed 0 (HTTP/2 and HTTP/3 have neither).</param>
    private sealed record View(int Result, ushort Error, ushort Status, byte Version, uint Flags, ulong ContentLength,
        long FieldsAt, uint FieldCount, string Ids, bool Untouched);

    /// <summary>A 200 with a typed body of a declared length: the corpus's base.</summary>
    private static readonly (string, string)[] Ok = [(":status", "200"), ("content-type", "text/plain"), ("content-length", "5")];

    /// <summary>Calls one version's response function on the fields, laid out afresh, its head first filled with
    /// octets the call must overwrite (so a field it forgot to clear shows).</summary>
    /// <param name="function">httpasm_h2_response or httpasm_h3_response.</param>
    /// <param name="fields">The fields, in order.</param>
    /// <returns>The view.</returns>
    private static View Call(delegate*<HttpField*, uint, ResponseHead*, int> function, (string, string)[] fields)
    {
        using NativeFields native = new(fields);
        ResponseHead head = default;
        new Span<byte>(&head, sizeof(ResponseHead)).Fill(0xA5);
        int result = function(native.Pointer, native.Count, &head);
        string ids = string.Join(",", Enumerable.Range(0, (int)native.Count).Select(i => native.Pointer[i].Id));
        long at = head.Fields == null ? -1 : head.Fields - native.Pointer;
        return new View(result, head.Error, head.Status, head.Version, head.Flags, head.ContentLength, at, head.FieldCount,
            ids, head.Reason == null && head.ReasonLength == 0 && head.HeadLength == 0);
    }

    /// <summary>Both versions' answers, which must be one answer: HTTP/3's is HTTP/2's at version 30.</summary>
    /// <param name="fields">The fields.</param>
    /// <returns>HTTP/3's view.</returns>
    private static View Both((string, string)[] fields)
    {
        View http2 = Call(&Native.H2Response, fields);
        View http3 = Call(&Native.H3Response, fields);
        Assert.Equal(20, http2.Version);
        Assert.Equal(http2 with { Version = 30 }, http3);
        return http3;
    }

    /// <summary>A refusal by both versions, with its error.</summary>
    /// <param name="fields">The fields.</param>
    /// <param name="error">The rule's HTTPASM_ERROR_*.</param>
    private static void Refused((string, string)[] fields, ParseError error)
    {
        View view = Both(fields);
        Assert.Equal(-(int)error, view.Result);
        Assert.Equal((ushort)error, view.Error);
    }

    /// <summary>A well-formed response: :status first, then the regular fields - their place and count, their ids set from
    /// their names, the length declared, the connection kept, no reason and no head length.</summary>
    [Fact]
    [Requirement("RFC9113-8.3.2-1", "RFC9114-4.3.2-1", "RFC9113-8.3-4#1", "RFC9114-4.3-4#1")]
    public void TakesAWellFormedResponse()
    {
        View view = Both(Ok);
        Assert.Equal(0, view.Result);
        Assert.Equal(200, view.Status);
        Assert.Equal(30, view.Version);
        Assert.Equal(Abi.HeadKeepAlive | Abi.HeadContentLength, view.Flags);
        Assert.Equal(5UL, view.ContentLength);
        Assert.Equal(1, view.FieldsAt);
        Assert.Equal(2u, view.FieldCount);
        Assert.True(view.Untouched);
        Assert.StartsWith("5,", view.Ids);                         // :status's id (HA_FIELD_PSEUDO_STATUS)
        Assert.DoesNotContain(",0", view.Ids);                      // both regular names known: content-type, -length
    }

    /// <summary>Every status of 100 to 599 is one, the body flagged away for 1xx, 204 and 304 (RFC 9110 6.4.1); a
    /// response with :status alone has no regular field.</summary>
    /// <param name="status">The :status.</param>
    /// <param name="noBody">Whether NO_BODY is set.</param>
    [Theory]
    [InlineData("100", true)]
    [InlineData("103", true)]
    [InlineData("199", true)]
    [InlineData("200", false)]
    [InlineData("204", true)]
    [InlineData("206", false)]
    [InlineData("304", true)]
    [InlineData("305", false)]
    [InlineData("404", false)]
    [InlineData("599", false)]
    [Requirement("RFC9113-8.3.2-1", "RFC9114-4.3.2-1")]
    public void TakesEveryStatusCode(string status, bool noBody)
    {
        View view = Both([(":status", status)]);
        Assert.Equal(0, view.Result);
        Assert.Equal(ushort.Parse(status, System.Globalization.CultureInfo.InvariantCulture), view.Status);
        Assert.Equal(Abi.HeadKeepAlive | (noBody ? Abi.HeadNoBody : 0), view.Flags);
        Assert.Equal(1, view.FieldsAt);
        Assert.Equal(0u, view.FieldCount);
    }

    /// <summary>A :status that is no status code - not three digits, or outside 100-599 (RFC 9110 15) - is malformed
    /// (STATUS); one with whitespace at either end fails the value rule first (FIELD_VALUE), as any field's.</summary>
    /// <param name="status">The :status.</param>
    /// <param name="error">The refusal.</param>
    [Theory]
    [InlineData("", ParseError.Status)]
    [InlineData("20", ParseError.Status)]
    [InlineData("2000", ParseError.Status)]
    [InlineData("099", ParseError.Status)]
    [InlineData("600", ParseError.Status)]
    [InlineData("999", ParseError.Status)]
    [InlineData("000", ParseError.Status)]
    [InlineData("2a0", ParseError.Status)]
    [InlineData("20a", ParseError.Status)]
    [InlineData("+20", ParseError.Status)]
    [InlineData("2/0", ParseError.Status)]
    [InlineData("2:0", ParseError.Status)]
    [InlineData(" 200", ParseError.FieldValue)]
    [InlineData("200 ", ParseError.FieldValue)]
    [InlineData("200\r", ParseError.FieldValue)]
    [Requirement("RFC9113-8.3-3#4", "RFC9114-4.3-3#4", "RFC9114-4.1.2-5#2")]
    public void RefusesWhatIsNoStatusCode(string status, ParseError error) => Refused([(":status", status), ("x-a", "b")], error);

    /// <summary>:status missing - no pseudo-field, or only regular ones - is malformed (H2_MISSING).</summary>
    [Fact]
    [Requirement("RFC9113-8.3.2-1", "RFC9114-4.3.2-1", "RFC9114-4.1.2-5#2")]
    public void RefusesAResponseWithoutStatus()
    {
        Refused([], ParseError.H2Missing);
        Refused([("content-type", "text/plain")], ParseError.H2Missing);
    }

    /// <summary>Only :status, once, before every regular field: a request's pseudo-fields (RFC 9113 8.3: "MUST NOT appear
    /// in responses"), :protocol, undefined ones, a second :status, and a pseudo-field after a regular field are each
    /// malformed (H2_PSEUDO) - wherever they come.</summary>
    /// <param name="name">The pseudo-field's name.</param>
    [Theory]
    [InlineData(":method")]
    [InlineData(":scheme")]
    [InlineData(":authority")]
    [InlineData(":path")]
    [InlineData(":protocol")]
    [InlineData(":statu")]
    [InlineData(":status2")]
    [InlineData(":")]
    [Requirement("RFC9113-8.3-3#1", "RFC9114-4.3-3#1", "RFC9113-8.3-3#4", "RFC9114-4.3-3#4")]
    public void RefusesEveryPseudoFieldButStatus(string name)
    {
        Refused([(name, "x"), (":status", "200")], ParseError.H2Pseudo);
        Refused([(":status", "200"), (name, "x")], ParseError.H2Pseudo);
    }

    /// <summary>:status twice (even with one value), and a pseudo-field after a regular field, are malformed.</summary>
    [Fact]
    [Requirement("RFC9113-8.3-5#1", "RFC9113-8.3-5#2", "RFC9113-8.3-4#2", "RFC9114-4.3-4#1")]
    public void RefusesStatusTwiceOrLate()
    {
        Refused([(":status", "200"), (":status", "200")], ParseError.H2Pseudo);
        Refused([(":status", "200"), (":status", "404")], ParseError.H2Pseudo);
        Refused([("content-type", "text/plain"), (":status", "200")], ParseError.H2Pseudo);
    }

    /// <summary>The names and values a request's rules hold fields to, the same code: a name empty, with upper case or a
    /// separator (FIELD_NAME); a value with a CTL or whitespace at either end (FIELD_VALUE) - in a regular field and in
    /// :status alike.</summary>
    [Fact]
    [Requirement("RFC9113-8.2.1-3.1", "RFC9114-4.2-2#2", "RFC9113-8.2.1-3.3", "RFC9113-8.2.1-3.4")]
    public void HoldsNamesAndValuesToTheRequestsRules()
    {
        Refused([(":status", "200"), ("", "x")], ParseError.FieldName);
        Refused([(":status", "200"), ("Content-Type", "x")], ParseError.FieldName);
        Refused([(":status", "200"), ("x(y)", "x")], ParseError.FieldName);
        Refused([(":status", "200"), ("x-a", "a\nb")], ParseError.FieldValue);
        Refused([(":status", "200"), ("x-a", "a\0b")], ParseError.FieldValue);
        Refused([(":status", "200"), ("x-a", " a")], ParseError.FieldValue);
        Refused([(":status", "200"), ("x-a", "a\t")], ParseError.FieldValue);
        View view = Both([(":status", "200"), ("x-a", "a\tb c"), ("x-b", "")]);
        Assert.Equal(0, view.Result);
        Assert.Equal(2u, view.FieldCount);
    }

    /// <summary>Every connection-specific field is malformed in a response (H2_CONNECTION_FIELD) - TE too, whose one
    /// exception is a request's "trailers" (RFC 9113 8.2.2), so even TE: trailers is refused here.</summary>
    /// <param name="name">The field.</param>
    /// <param name="value">Its value.</param>
    [Theory]
    [InlineData("connection", "close")]
    [InlineData("keep-alive", "timeout=5")]
    [InlineData("proxy-connection", "keep-alive")]
    [InlineData("transfer-encoding", "chunked")]
    [InlineData("upgrade", "h2c")]
    [InlineData("te", "trailers")]
    [InlineData("te", "gzip")]
    [Requirement("RFC9113-8.2.2-1#2", "RFC9114-4.2-3#2", "RFC9113-8.2.2-2#1", "RFC9114-4.2-4#1")]
    public void RefusesConnectionSpecificFields(string name, string value) =>
        Refused([(":status", "200"), ("content-type", "text/plain"), (name, value)], ParseError.H2ConnectionField);

    /// <summary>Content-Length is 1*DIGIT up to 2^63 - 1, repeated only with the same value (CONTENT_LENGTH otherwise);
    /// with it the head carries the length and its flag.</summary>
    [Fact]
    [Requirement("RFC9110-8.6-2", "RFC9110-8.6-10")]
    public void HoldsContentLengthToItsGrammar()
    {
        Refused([(":status", "200"), ("content-length", "")], ParseError.ContentLength);
        Refused([(":status", "200"), ("content-length", "5a")], ParseError.ContentLength);
        Refused([(":status", "200"), ("content-length", "-1")], ParseError.ContentLength);
        Refused([(":status", "200"), ("content-length", "9223372036854775808")], ParseError.ContentLength);
        // (M4 step 9d) twenty digits: refused before the multiplication could overflow (the value past 2^63 / 10 with a
        // digit still to come), where 2^63 above is refused by its sign after it
        Refused([(":status", "200"), ("content-length", "99999999999999999999")], ParseError.ContentLength);
        Refused([(":status", "200"), ("content-length", "5"), ("content-length", "6")], ParseError.ContentLength);
        View same = Both([(":status", "200"), ("content-length", "5"), ("content-length", "5")]);
        Assert.Equal(0, same.Result);
        Assert.Equal(5UL, same.ContentLength);
        View largest = Both([(":status", "200"), ("content-length", "9223372036854775807")]);
        Assert.Equal(0, largest.Result);
        Assert.Equal(long.MaxValue, (long)largest.ContentLength);
        Assert.Equal(Abi.HeadKeepAlive | Abi.HeadContentLength, largest.Flags);
    }

    /// <summary>A refusal leaves the head cleared but for its version and error - no field of the head the caller gave
    /// keeps its old octets (the head was filled with 0xA5 first), so a client reading a refused head reads nothing
    /// stale.</summary>
    [Fact]
    public void ClearsTheHeadItRefuses()
    {
        View view = Both([(":status", "200"), ("connection", "close")]);
        Assert.Equal(-(int)ParseError.H2ConnectionField, view.Result);
        Assert.Equal(-1, view.FieldsAt);
        Assert.Equal(0u, view.FieldCount);
        Assert.Equal(200, view.Status);                             // set before the refusal: the view as far as it got
        Assert.Equal(Abi.HeadKeepAlive, view.Flags);
        Assert.True(view.Untouched);
    }
}
