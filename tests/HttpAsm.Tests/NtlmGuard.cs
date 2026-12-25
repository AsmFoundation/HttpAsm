using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) The server's side of NTLM version 2, written from [MS-NLMP] with nothing of .NET's or HttpAsm's in it: it makes a challenge and judges what comes back - the proof that the client knows the password, the code over all three
/// messages, and what the client binds its answer to, the service's name and the TLS connection. One object for one conversation.
/// </summary>
/// <param name="user">The user name it knows.</param>
/// <param name="domain">The user's domain, as the client must name it.</param>
/// <param name="password">The password.</param>
/// <remarks>MD4 and RC4 are here because the protocol is made of them; .NET has neither. NTLM is broken as cryptography: this is a judge for tests and nothing else.</remarks>
internal sealed class NtlmServer(string user, string domain, string password)
{
    /// <summary>NTLMSSP's first eight octets, in front of every message.</summary>
    private static ReadOnlySpan<byte> Signature => "NTLMSSP\0"u8;

    /// <summary>[MS-NLMP] 2.2.2.5's flags that matter here: what a client may ask for and the server grants ...</summary>
    private const uint Unicode = 0x1, Sign = 0x10, Seal = 0x20, Ntlm = 0x200, AlwaysSign = 0x8000, ExtendedSecurity = 0x80000, Version = 0x2000000, Key128 = 0x20000000, KeyExchange = 0x40000000, Key56 = 0x80000000;

    /// <summary>... and what the server says of itself: it names its target, which is a server, and tells more of it.</summary>
    private const uint RequestTarget = 0x4, TargetIsServer = 0x20000, TargetInfo = 0x800000;

    /// <summary>The three messages, for the code over them.</summary>
    private byte[] negotiate = [], challenge = [];

    /// <summary>Whether the client proved who it is.</summary>
    public bool IsAuthenticated { get; private set; }

    /// <summary>The service that the client says it speaks to (MsvAvTargetName, "HTTP/host"); null before, or without one.</summary>
    public string? Service { get; private set; }

    /// <summary>What the client says its token is bound to (MsvAvChannelBindings, an MD5 of the binding); null before, or without one.</summary>
    public byte[]? Binding { get; private set; }

    /// <summary>The key that both sides have once the client is who it says: what signs the mechanisms' list of SPNEGO.</summary>
    public byte[] SessionKey { get; private set; } = [];

    /// <summary>What a client's binding must be for a TLS connection: MD5 over the structure of RFC 4121 4.1.1.2, whose addresses are nobody's and whose data names the certificate's hash (RFC 5929 4).</summary>
    /// <param name="certificateHash">The hash of the server's certificate.</param>
    /// <returns>16 octets.</returns>
    public static byte[] BindingOf(byte[] certificateHash)
    {
        byte[] data = [.. "tls-server-end-point:"u8, .. certificateHash];
        byte[] octets = new byte[20 + data.Length];                          // the two addresses, each a type and a length: four zeros
        BinaryPrimitives.WriteInt32LittleEndian(octets.AsSpan(16), data.Length);
        data.CopyTo(octets, 20);
        return MD5.HashData(octets);
    }

    /// <summary>The next message.</summary>
    /// <param name="message">The client's: its first or its last.</param>
    /// <param name="wrong">What is wrong with it; null: nothing.</param>
    /// <returns>The challenge, to the first; none, to the last, after which <see cref="IsAuthenticated"/> tells.</returns>
    public byte[]? Answer(byte[] message, out string? wrong)
    {
        wrong = null;
        if (message.Length < 16 || !message.AsSpan(0, 8).SequenceEqual(Signature))
        {
            wrong = "no NTLM message";
            return null;
        }

        switch (BinaryPrimitives.ReadUInt32LittleEndian(message.AsSpan(8)))
        {
            case 1:
                negotiate = message;
                return challenge = Challenge(BinaryPrimitives.ReadUInt32LittleEndian(message.AsSpan(12)));
            case 3 when challenge.Length > 0:
                wrong = Judge(message);
                IsAuthenticated = wrong is null;
                return null;
            default:
                wrong = "a message out of its turn";
                return null;
        }
    }

    /// <summary>CHALLENGE_MESSAGE (2.2.1.2).</summary>
    /// <param name="asked">The flags the client asked for.</param>
    /// <returns>It.</returns>
    private byte[] Challenge(uint asked)
    {
        byte[] target = Encoding.Unicode.GetBytes("GUARD");
        var info = new List<byte>();
        void Pair(ushort id, byte[] value)
        {
            byte[] head = new byte[4];
            BinaryPrimitives.WriteUInt16LittleEndian(head, id);
            BinaryPrimitives.WriteUInt16LittleEndian(head.AsSpan(2), (ushort)value.Length);
            info.AddRange(head);
            info.AddRange(value);
        }

        Pair(2, Encoding.Unicode.GetBytes("GUARDS"));                         // the NetBIOS domain, the NetBIOS computer, the DNS domain, the DNS computer
        Pair(1, target);
        Pair(4, Encoding.Unicode.GetBytes("guards.example"));
        Pair(3, Encoding.Unicode.GetBytes("guard.guards.example"));
        byte[] now = new byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(now, DateTime.UtcNow.ToFileTimeUtc());
        Pair(7, now);                                                         // with a time here the client owes the code over the three messages
        Pair(0, []);

        byte[] message = new byte[56 + target.Length + info.Count];
        Signature.CopyTo(message);
        BinaryPrimitives.WriteUInt32LittleEndian(message.AsSpan(8), 2);
        Field(message, 12, 56, target.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(message.AsSpan(20),
            (asked & (Unicode | Sign | Seal | Ntlm | AlwaysSign | ExtendedSecurity | Version | Key128 | KeyExchange | Key56)) | RequestTarget | TargetIsServer | TargetInfo);
        RandomNumberGenerator.Fill(message.AsSpan(24, 8));
        Field(message, 40, 56 + target.Length, info.Count);
        new byte[] { 10, 0, 0x7C, 0x4F, 0, 0, 0, 15 }.CopyTo(message, 48);    // a version, for people who read traces
        target.CopyTo(message, 56);
        info.CopyTo(message, 56 + target.Length);
        return message;

        static void Field(byte[] into, int at, int offset, int length)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(into.AsSpan(at), (ushort)length);
            BinaryPrimitives.WriteUInt16LittleEndian(into.AsSpan(at + 2), (ushort)length);
            BinaryPrimitives.WriteInt32LittleEndian(into.AsSpan(at + 4), offset);
        }
    }

    /// <summary>Judges AUTHENTICATE_MESSAGE (2.2.1.3) by 3.3.2's formulas.</summary>
    /// <param name="message">It.</param>
    /// <returns>What is wrong with it, or null.</returns>
    private string? Judge(byte[] message)
    {
        if (message.Length < 88)
        {
            return "too short for its fixed part";
        }

        byte[] Field(int at) => message.AsSpan(BinaryPrimitives.ReadInt32LittleEndian(message.AsSpan(at + 4)), BinaryPrimitives.ReadUInt16LittleEndian(message.AsSpan(at))).ToArray();
        byte[] response = Field(20);
        string saidDomain = Encoding.Unicode.GetString(Field(28)), saidUser = Encoding.Unicode.GetString(Field(36));
        if (saidUser != user || saidDomain != domain)
        {
            return $"it is from {saidDomain}\\{saidUser}";
        }

        if (response.Length < 16 + 28 + 4)
        {
            return "no answer of version 2";
        }

        byte[] key = HMACMD5.HashData(Md4(Encoding.Unicode.GetBytes(password)), Encoding.Unicode.GetBytes(user.ToUpperInvariant() + domain));
        byte[] proof = HMACMD5.HashData(key, (byte[])[.. challenge.AsSpan(24, 8), .. response.AsSpan(16)]);
        if (!proof.AsSpan().SequenceEqual(response.AsSpan(0, 16)))
        {
            return "the proof is wrong";
        }

        uint flags = BinaryPrimitives.ReadUInt32LittleEndian(message.AsSpan(60));
        byte[] baseKey = HMACMD5.HashData(key, proof);
        SessionKey = (flags & KeyExchange) != 0 ? Rc4(baseKey, Field(52)) : baseKey;

        // what the client bound its answer to: pairs of an id, a length and a value, after the answer's own fixed part
        bool coded = false;
        for (int at = 16 + 28; ; )
        {
            ushort id = BinaryPrimitives.ReadUInt16LittleEndian(response.AsSpan(at)), length = BinaryPrimitives.ReadUInt16LittleEndian(response.AsSpan(at + 2));
            byte[] value = response.AsSpan(at + 4, length).ToArray();
            at += 4 + length;
            switch (id)
            {
                case 0:
                    at = -1;
                    break;
                case 6:
                    coded = (BinaryPrimitives.ReadUInt32LittleEndian(value) & 2) != 0;
                    break;
                case 9:
                    Service = Encoding.Unicode.GetString(value);
                    break;
                case 10:
                    Binding = value;
                    break;
            }

            if (at < 0)
            {
                break;
            }
        }

        if (!coded)
        {
            return "no code over the three messages, though the challenge had a time";
        }

        byte[] without = (byte[])message.Clone();
        Array.Clear(without, 72, 16);
        return HMACMD5.HashData(SessionKey, (byte[])[.. negotiate, .. challenge, .. without]).AsSpan().SequenceEqual(message.AsSpan(72, 16)) ? null : "the code over the three messages is wrong";
    }

    /// <summary>A signature over some octets, the first one of its side (3.4.4.2, with extended session security and an exchanged key).</summary>
    /// <param name="octets">What is signed.</param>
    /// <param name="byServer">Whose: the server's, or the client's.</param>
    /// <returns>16 octets.</returns>
    public byte[] Sign16(byte[] octets, bool byServer)
    {
        string way = byServer ? "server-to-client" : "client-to-server";
        byte[] signing = MD5.HashData((byte[])[.. SessionKey, .. Encoding.ASCII.GetBytes($"session key to {way} signing key magic constant\0")]);
        byte[] sealing = MD5.HashData((byte[])[.. SessionKey, .. Encoding.ASCII.GetBytes($"session key to {way} sealing key magic constant\0")]);
        byte[] sum = HMACMD5.HashData(signing, (byte[])[0, 0, 0, 0, .. octets]);
        return [1, 0, 0, 0, .. Rc4(sealing, sum[..8]), 0, 0, 0, 0];
    }

    /// <summary>RC4 from a key's beginning.</summary>
    /// <param name="key">The key.</param>
    /// <param name="data">What to encrypt, or to decrypt.</param>
    /// <returns>As many octets.</returns>
    private static byte[] Rc4(byte[] key, byte[] data)
    {
        byte[] s = [.. Enumerable.Range(0, 256).Select(i => (byte)i)];
        for (int i = 0, j = 0; i < 256; i++)
        {
            j = (j + s[i] + key[i % key.Length]) & 255;
            (s[i], s[j]) = (s[j], s[i]);
        }

        byte[] made = new byte[data.Length];
        for (int n = 0, i = 0, j = 0; n < data.Length; n++)
        {
            i = (i + 1) & 255;
            j = (j + s[i]) & 255;
            (s[i], s[j]) = (s[j], s[i]);
            made[n] = (byte)(data[n] ^ s[(s[i] + s[j]) & 255]);
        }

        return made;
    }

    /// <summary>MD4 (RFC 1320).</summary>
    /// <param name="data">The octets.</param>
    /// <returns>16 octets.</returns>
    internal static byte[] Md4(byte[] data)
    {
        int blocks = (data.Length + 8) / 64 + 1;
        byte[] padded = new byte[blocks * 64];
        data.CopyTo(padded, 0);
        padded[data.Length] = 0x80;
        BinaryPrimitives.WriteInt64LittleEndian(padded.AsSpan(padded.Length - 8), data.Length * 8L);
        uint a = 0x67452301, b = 0xefcdab89, c = 0x98badcfe, d = 0x10325476;
        uint[] x = new uint[16];
        for (int block = 0; block < blocks; block++)
        {
            for (int i = 0; i < 16; i++)
            {
                x[i] = BinaryPrimitives.ReadUInt32LittleEndian(padded.AsSpan(block * 64 + i * 4));
            }

            (uint A, uint B, uint C, uint D) = (a, b, c, d);
            for (int i = 0; i < 48; i++)
            {
                int round = i / 16;
                (uint f, uint add) = round switch
                {
                    0 => ((b & c) | (~b & d), 0u),
                    1 => ((b & c) | (b & d) | (c & d), 0x5a827999u),
                    _ => (b ^ c ^ d, 0x6ed9eba1u),
                };
                int k = round switch
                {
                    0 => i,
                    1 => ((i & 3) << 2) | ((i >> 2) & 3),
                    _ => new[] { 0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15 }[i & 15],
                };
                int by = (round switch { 0 => new[] { 3, 7, 11, 19 }, 1 => [3, 5, 9, 13], _ => [3, 9, 11, 15] })[i & 3];
                (a, b, c, d) = (d, uint.RotateLeft(a + f + x[k] + add, by), b, c);
            }

            (a, b, c, d) = (a + A, b + B, c + C, d + D);
        }

        byte[] sum = new byte[16];
        BinaryPrimitives.WriteUInt32LittleEndian(sum, a);
        BinaryPrimitives.WriteUInt32LittleEndian(sum.AsSpan(4), b);
        BinaryPrimitives.WriteUInt32LittleEndian(sum.AsSpan(8), c);
        BinaryPrimitives.WriteUInt32LittleEndian(sum.AsSpan(12), d);
        return sum;
    }
}

/// <summary>
/// (M5's client, C5) An HTTP server, or a proxy, that lets connections in by NTLM: with its own messages (scheme "NTLM") or wrapped in SPNEGO (scheme "Negotiate", RFC 4178 and 4559). It keeps a conversation for each connection, and writes down whatever a
/// client may never do: a message on a connection that did not see the one before, another request between two messages.
/// </summary>
/// <param name="scheme">"NTLM" or "Negotiate".</param>
internal sealed class NtlmGuard(string scheme)
{
    /// <summary>What a connection has seen.</summary>
    private sealed class Conversation
    {
        /// <summary>The judge, from the first message on; null before.</summary>
        public NtlmServer? Judge { get; set; }

        /// <summary>SPNEGO's list of mechanisms as the client sent it, which both sides sign.</summary>
        public byte[] Mechanisms { get; set; } = [];

        /// <summary>The challenge is out, and the next request must answer it.</summary>
        public bool Waits { get; set; }

        /// <summary>The connection is the user's.</summary>
        public bool IsOpen { get; set; }
    }

    /// <summary>NTLM's and SPNEGO's object identifiers.</summary>
    private const string NtlmId = "1.3.6.1.4.1.311.2.2.10", SpnegoId = "1.3.6.1.5.5.2";

    /// <summary>Each connection's conversation.</summary>
    private readonly ConcurrentDictionary<int, Conversation> conversations = new();

    /// <summary>The user's name, domain and password.</summary>
    public (string Name, string Domain, string Password) User { get; init; } = ("rightusername", "rightdomain", "rightpassword");

    /// <summary>It is a proxy.</summary>
    public bool IsProxy { get; init; }

    /// <summary>More fields for each refusal, "\r\n" behind each: another scheme beside this one.</summary>
    public string Beside { get; init; } = "";

    /// <summary>What a refusal's fields end with that closes the connection: which answers say so, by their number on the connection from 1 on.</summary>
    public int ClosesWith { get; init; }

    /// <summary>What the last answer proves of the server (Negotiate alone): null: it says nothing; true: a right signature; false: a wrong one.</summary>
    public bool? Proof { get; init; } = true;

    /// <summary>What went wrong, a sentence each: a test asserts it empty.</summary>
    public ConcurrentQueue<string> Violations { get; } = new();

    /// <summary>Why a client was not let in, a sentence each.</summary>
    public ConcurrentQueue<string> Refused { get; } = new();

    /// <summary>The conversations that ended well: which service and what connection each client meant.</summary>
    public ConcurrentQueue<(string? Service, byte[]? Binding)> Admitted { get; } = new();

    /// <summary>The answer to a request, for a <see cref="ScriptedUpstream"/>.</summary>
    /// <param name="r">The request.</param>
    /// <returns>It.</returns>
    public UpstreamReply Answer(UpstreamRequest r)
    {
        (string text, bool close) = Text(r.Connection, r.Index, r.Header(IsProxy ? "Proxy-Authorization" : "Authorization"), r.Target);
        return UpstreamReply.Raw(text, close);
    }

    /// <summary>The answer's octets.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="index">The request's number on it.</param>
    /// <param name="authorization">Its credentials, or null.</param>
    /// <param name="target">Its target: "/open" is for everybody, but in the middle of a conversation.</param>
    /// <returns>Them, and whether the connection closes after.</returns>
    public (string Text, bool Close) Text(int connection, int index, string? authorization, string target)
    {
        Conversation at = conversations.GetOrAdd(connection, _ => new Conversation());
        bool close = index == ClosesWith;
        if (authorization is null || !authorization.StartsWith(scheme + " ", StringComparison.Ordinal))
        {
            if (at.Waits)
            {
                Violations.Enqueue($"connection {connection}: a request to {target} in the middle of a conversation");
                at.Waits = false;
            }

            return (at.IsOpen || target == "/open" ? Say("") : Refuse("", close), close);
        }

        byte[] token = Convert.FromBase64String(authorization[(scheme.Length + 1)..]);
        byte[] message = scheme == "NTLM" ? token : Unwrap(at, token);
        bool isFirst = message.Length > 8 && message[8] == 1;
        if (isFirst)
        {
            (at.Judge, at.IsOpen) = (new NtlmServer(User.Name, User.Domain, User.Password), false);
        }

        if (at.Judge is not { } judge || at.Waits == isFirst)
        {
            Violations.Enqueue($"connection {connection}: message {(message.Length > 8 ? message[8] : 0)} on a connection that {(at.Waits ? "waits for the last one" : "asked for none")}");
            at.Waits = false;
            return (Refuse("", close), close);
        }

        byte[]? next = judge.Answer(message, out string? wrong);
        at.Waits = next is not null;
        if (next is not null)
        {
            return (Refuse(" " + Convert.ToBase64String(scheme == "NTLM" ? next : Wrap(1, next, null)), close), close);
        }

        if (wrong is not null)
        {
            Refused.Enqueue(wrong);
            return (Refuse("", close), close);
        }

        at.IsOpen = true;
        Admitted.Enqueue((judge.Service, judge.Binding));
        if (scheme == "NTLM" || Proof is null)
        {
            return (Say(""), close);
        }

        byte[] signature = judge.Sign16(at.Mechanisms, byServer: true);
        signature[5] ^= (byte)(Proof is true ? 0 : 1);
        return (Say($"{(IsProxy ? "Proxy" : "WWW")}-Authenticate: Negotiate {Convert.ToBase64String(Wrap(0, null, signature))}\r\n"), close);
    }

    /// <summary>A 200 that says "in".</summary>
    /// <param name="fields">Its fields, "\r\n" behind each.</param>
    /// <returns>It.</returns>
    private static string Say(string fields) => $"HTTP/1.1 200 OK\r\n{fields}Content-Length: 2\r\n\r\nin";

    /// <summary>A refusal.</summary>
    /// <param name="message">What stands behind the scheme's name, a space in front; "" for none.</param>
    /// <param name="close">Whether it says that the connection closes.</param>
    /// <returns>It.</returns>
    private string Refuse(string message, bool close) =>
        $"HTTP/1.1 {(IsProxy ? "407 Proxy Authentication Required\r\nProxy" : "401 Unauthorized\r\nWWW")}-Authenticate: {scheme}{message}\r\n{(message.Length == 0 ? Beside : "")}{(close ? "Connection: close\r\n" : "")}Content-Length: 2\r\n\r\nno";

    /// <summary>The NTLM message in a client's SPNEGO token (RFC 4178 4.2), and what else it tells: the first one's list of mechanisms, the last one's signature over it, which must be right.</summary>
    /// <param name="at">The connection's conversation.</param>
    /// <param name="token">The token.</param>
    /// <returns>The message; none where the client means another mechanism.</returns>
    private byte[] Unwrap(Conversation at, byte[] token)
    {
        var outer = new AsnReader(token, AsnEncodingRules.BER);
        byte[] message = [], signature = [];
        AsnReader fields;
        if (outer.PeekTag().TagClass == TagClass.Application)                  // the first: GSS-API's frame, SPNEGO's name, NegTokenInit
        {
            AsnReader framed = outer.ReadSequence(new Asn1Tag(TagClass.Application, 0));
            if (framed.ReadObjectIdentifier() != SpnegoId)
            {
                Violations.Enqueue("a token that is not SPNEGO's");
                return [];
            }

            fields = framed.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0)).ReadSequence();
            at.Mechanisms = fields.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 0)).ReadEncodedValue().ToArray();
        }
        else                                                                   // a later one: NegTokenResp
        {
            fields = outer.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 1)).ReadSequence();
        }

        while (fields.HasData)
        {
            Asn1Tag tag = fields.PeekTag();
            AsnReader value = fields.ReadSequence(tag);
            switch (tag.TagValue)
            {
                case 2:
                    message = value.ReadOctetString();
                    break;
                case 3:
                    signature = value.ReadOctetString();
                    break;
            }
        }

        if (message.Length > 8 && message[8] == 3)
        {
            // Judged first, for the key that signs is known only then; the caller judges it again, to the same end.
            var judge = at.Judge!;
            judge.Answer(message, out string? wrong);
            if (wrong is null && !signature.AsSpan().SequenceEqual(judge.Sign16(at.Mechanisms, byServer: false)))
            {
                Violations.Enqueue("the client's signature over its list of mechanisms is wrong");
            }
        }

        return message;
    }

    /// <summary>A NegTokenResp.</summary>
    /// <param name="state">Its state: 0: done, 1: more to come.</param>
    /// <param name="message">NTLM's message in it, or null.</param>
    /// <param name="signature">The signature over the mechanisms' list, or null.</param>
    /// <returns>It.</returns>
    private static byte[] Wrap(int state, byte[]? message, byte[]? signature)
    {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1)))
        using (writer.PushSequence())
        {
            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 0)))
            {
                writer.WriteEncodedValue(new byte[] { 0x0A, 1, (byte)state });  // ENUMERATED
            }

            if (message is not null)
            {
                using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 1)))
                {
                    writer.WriteObjectIdentifier(NtlmId);
                }

                using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 2)))
                {
                    writer.WriteOctetString(message);
                }
            }

            if (signature is not null)
            {
                using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 3)))
                {
                    writer.WriteOctetString(signature);
                }
            }
        }

        return writer.Encode();
    }
}
