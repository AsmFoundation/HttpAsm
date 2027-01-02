using System.Runtime.InteropServices;

namespace HttpAsm.Tests;

/// <summary>httpasm_field (httpasm.h): one field line, 32 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpField
{
    /// <summary>The name, in the caller's buffer.</summary>
    public byte* Name;

    /// <summary>The value, in the caller's buffer.</summary>
    public byte* Value;

    /// <summary>The name's length.</summary>
    public uint NameLength;

    /// <summary>The value's length.</summary>
    public uint ValueLength;

    /// <summary>HTTPASM_FIELD_* id, 0 when not a known field.</summary>
    public ushort Id;

    /// <summary>HTTPASM_FIELD_FLAG_*.</summary>
    public ushort Flags;

    /// <summary>Unused.</summary>
    public uint Reserved;
}

/// <summary>httpasm_request (httpasm.h): one request's head, 96 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpRequest
{
    /// <summary>The method token.</summary>
    public byte* Method;

    /// <summary>The request-target.</summary>
    public byte* Target;

    /// <summary>The authority, or null.</summary>
    public byte* Authority;

    /// <summary>The scheme, or null.</summary>
    public byte* Scheme;

    /// <summary>The caller's field array.</summary>
    public HttpField* Fields;

    /// <summary>The body's length, with <see cref="Abi.RequestContentLength"/>.</summary>
    public ulong ContentLength;

    /// <summary>The method's length.</summary>
    public uint MethodLength;

    /// <summary>The target's length.</summary>
    public uint TargetLength;

    /// <summary>The authority's length.</summary>
    public uint AuthorityLength;

    /// <summary>The scheme's length.</summary>
    public uint SchemeLength;

    /// <summary>Field records written.</summary>
    public uint FieldCount;

    /// <summary>HTTPASM_REQUEST_*.</summary>
    public uint Flags;

    /// <summary>The head's octets (HTTP/1.x).</summary>
    public uint HeadLength;

    /// <summary>HTTPASM_METHOD_*.</summary>
    public ushort MethodId;

    /// <summary>10, 11, 20 or 30.</summary>
    public byte Version;

    /// <summary>HTTPASM_TARGET_*.</summary>
    public byte TargetForm;

    /// <summary>HTTPASM_ERROR_* after a refusal.</summary>
    public ushort Error;

    /// <summary>Unused.</summary>
    public ushort Reserved0;

    /// <summary>Unused.</summary>
    public uint Reserved1;

    /// <summary>(M5's client, C5) The pinned connection a post goes over, as an answer's head named it; 0: any.</summary>
    public ulong Connection;
}

/// <summary>httpasm_h1_limits (httpasm.h): 32 octets since the limits on a part of a request's head (2027-01-01), 16 before; zero fields take the defaults.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct H1Limits
{
    /// <summary>The head's octets.</summary>
    public uint MaxHead;

    /// <summary>The request-target's octets.</summary>
    public uint MaxTarget;

    /// <summary>Field lines.</summary>
    public uint MaxFields;

    /// <summary>A trailer section's: <see cref="Abi.JoinFolds"/>; a request's and a server's: <see cref="Abi.RawTargets"/>; or 0.</summary>
    public uint Flags;

    /// <summary>A request's and a server's: the request-line's octets, its CRLF counted (414 beyond); over HTTP/2 and HTTP/3 those of the method, the scheme, the authority and the path. 0: no such limit.</summary>
    public uint MaxLine;

    /// <summary>Likewise the field lines' octets together, their CRLFs counted (431 beyond); over HTTP/2 and HTTP/3 those of all names and values.</summary>
    public uint MaxSection;

    /// <summary>A server's, over HTTP/2: the octets of one name, or of one value (431 beyond).</summary>
    public uint MaxHttp2Field;

    /// <summary>The same over HTTP/3.</summary>
    public uint MaxHttp3Field;
}

/// <summary>httpasm_response (httpasm.h): what a server answers, 48 octets; Flags is in and out.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpResponse
{
    /// <summary>The handler's fields.</summary>
    public HttpField* Fields;

    /// <summary>A 29-octet IMF-fixdate, or null.</summary>
    public byte* Date;

    /// <summary>The body's length, with <see cref="Abi.ResponseLength"/>.</summary>
    public ulong ContentLength;

    /// <summary>How many fields.</summary>
    public uint FieldCount;

    /// <summary>HTTPASM_RESPONSE_*.</summary>
    public uint Flags;

    /// <summary>100-599.</summary>
    public ushort Status;

    /// <summary>The request's version: 10 or 11.</summary>
    public byte RequestVersion;

    /// <summary>The request's HTTPASM_METHOD_*.</summary>
    public byte RequestMethod;

    /// <summary>(M4 step 7d) <see cref="AltSvc"/>'s octets; 0: none (was reserved).</summary>
    public uint AltSvcLength;

    /// <summary>(M4 step 7d) An Alt-Svc field value the writer adds to a final response whose fields carry none (was
    /// reserved2): checked as any field value, a bad one refused with HTTPASM_ERROR_FIELD_VALUE.</summary>
    public byte* AltSvc;
}

/// <summary>httpasm_response_head (httpasm.h): a response's head as a client reads it, 64 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct ResponseHead
{
    /// <summary>The reason-phrase.</summary>
    public byte* Reason;

    /// <summary>The caller's field array.</summary>
    public HttpField* Fields;

    /// <summary>The body's length, with the CONTENT_LENGTH flag.</summary>
    public ulong ContentLength;

    /// <summary>The reason's length.</summary>
    public uint ReasonLength;

    /// <summary>Field records written.</summary>
    public uint FieldCount;

    /// <summary>HTTPASM_RESPONSE_HEAD_*.</summary>
    public uint Flags;

    /// <summary>The head's octets.</summary>
    public uint HeadLength;

    /// <summary>The status code as received.</summary>
    public ushort Status;

    /// <summary>10 or 11.</summary>
    public byte Version;

    /// <summary>Unused.</summary>
    public byte Reserved0;

    /// <summary>HTTPASM_ERROR_* after a refusal.</summary>
    public ushort Error;

    /// <summary>(M5's client, C5) Keep-Alive's timeout: how many seconds the server keeps this connection idle; 0: it does not say.</summary>
    public ushort IdleSeconds;

    /// <summary>(M5's client, C5) The pinned connection an upstream's answer came over, which waits for the request that names it; 0: none.</summary>
    public ulong Connection;

    /// <summary>(C5) The library's own: what httpasm_upstream_end_point finds the connection by.</summary>
    public ulong Library;
}

/// <summary>httpasm_h1_chunked (httpasm.h): the chunked decoder's state, 32 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct ChunkedState
{
    /// <summary>Data octets left in the current chunk.</summary>
    public ulong Remaining;

    /// <summary>Data octets decoded so far.</summary>
    public ulong Total;

    /// <summary>HTTPASM_CHUNKED_*.</summary>
    public uint State;

    /// <summary>chunk-ext octets on the current line.</summary>
    public uint ExtensionLength;

    /// <summary>HEXDIGs of the current chunk-size.</summary>
    public uint SizeDigits;

    /// <summary>In: HTTPASM_CHUNKED_PADDED, or 0.</summary>
    public uint Flags;
}

/// <summary>
/// httpasm_sha256_ctx (httpasm.h): a running SHA-256 hash, 112 octets. Its octets are the whole
/// state, so copying the struct forks the hash.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Sha256Context
{
    /// <summary>H0-H7 of FIPS 180-4 6.2.</summary>
    public fixed uint State[8];

    /// <summary>Octets fed so far.</summary>
    public ulong Length;

    /// <summary>The next block's first <see cref="Buffered"/> octets.</summary>
    public fixed byte Buffer[64];

    /// <summary>How many octets wait in <see cref="Buffer"/> (0-63).</summary>
    public uint Buffered;

    /// <summary>Unused.</summary>
    public uint Reserved;
}

/// <summary>
/// httpasm_hmac_sha256_ctx (httpasm.h): a running HMAC-SHA256, 224 octets: the inner and outer
/// hashes, each already past its key block.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal struct HmacSha256Context
{
    /// <summary>The inner hash, fed the message.</summary>
    public Sha256Context Inner;

    /// <summary>The outer hash, fed the inner digest at the end.</summary>
    public Sha256Context Outer;
}

/// <summary>
/// httpasm_sha1_ctx (httpasm.h, M3 step 2): a running SHA-1 hash, 112 octets in
/// <see cref="Sha256Context"/>'s layout (the state's last three words zero). Copying the struct
/// forks the hash.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Sha1Context
{
    /// <summary>H0-H4 of FIPS 180-4 6.1, then three zeros.</summary>
    public fixed uint State[8];

    /// <summary>Octets fed so far.</summary>
    public ulong Length;

    /// <summary>The next block's first <see cref="Buffered"/> octets.</summary>
    public fixed byte Buffer[64];

    /// <summary>How many octets wait in <see cref="Buffer"/> (0-63).</summary>
    public uint Buffered;

    /// <summary>Unused.</summary>
    public uint Reserved;
}

/// <summary>
/// httpasm_hmac_sha1_ctx (httpasm.h, M3 step 2): a running HMAC-SHA-1, 224 octets: the inner and
/// outer hashes, each already past its key block.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal struct HmacSha1Context
{
    /// <summary>The inner hash, fed the message.</summary>
    public Sha1Context Inner;

    /// <summary>The outer hash, fed the inner digest at the end.</summary>
    public Sha1Context Outer;
}

/// <summary>
/// httpasm_der (httpasm.h, M3 step 3): DER's writer, 32 octets - the caller's buffer, its
/// capacity, where the encoding starts (it is buffer[start .. capacity), built back to front), and
/// the sticky failure that refuses every write after the first that failed.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DerWriter
{
    /// <summary>The caller's octets.</summary>
    public byte* Buffer;

    /// <summary>Their count; the encoding ends there.</summary>
    public nuint Capacity;

    /// <summary>Where the encoding starts.</summary>
    public nuint Start;

    /// <summary>1 once a write did not fit or was refused.</summary>
    public uint Failed;

    /// <summary>0.</summary>
    public uint Reserved;
}

/// <summary>
/// httpasm_aes_key (httpasm.h): an expanded AES-128 or AES-256 key, 496 octets, both versions'
/// round keys (FIPS 197's and the constant-time version's compressed ones). No alignment needed.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct AesKey
{
    /// <summary>FIPS 197's schedule, 16 octets a round (AES-128 uses 11 rows, AES-256 15).</summary>
    public fixed byte RoundKeys[240];

    /// <summary>The constant-time version's round keys, compressed (two qwords a round).</summary>
    public fixed byte Ct[240];

    /// <summary>10 (AES-128) or 14 (AES-256).</summary>
    public uint Rounds;

    /// <summary>Unused.</summary>
    public fixed uint Reserved[3];
}

/// <summary>
/// httpasm_aes_gcm_key (httpasm.h): an AES-GCM key, 1024 octets: the AES key, H, and GHASH's
/// powers of H as the carry-less versions keep them. Every tier's init writes the same octets.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct AesGcmKey
{
    /// <summary>The block cipher's key.</summary>
    public AesKey Aes;

    /// <summary>H = E_K(0^128).</summary>
    public fixed byte H[16];

    /// <summary>H^16 .. H^1, reflected and twisted.</summary>
    public fixed byte HTable[256];

    /// <summary>Each power's two halves xored.</summary>
    public fixed byte HKara[256];
}

/// <summary>
/// httpasm_rsa_public_key (httpasm_abi.inc; opaque in httpasm.h), 2080 octets: a public key ready
/// for verification. The tests read its fields to hold the init to a BigInteger model (R^2 mod n,
/// n0, the limbs); a caller only passes it. All zeros after a refused init.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct RsaPublicKey
{
    /// <summary>The modulus, 128 little-endian limbs, zero above its own.</summary>
    public fixed ulong N[128];

    /// <summary>R^2 mod n, R = 2^(64 Limbs).</summary>
    public fixed ulong RR[128];

    /// <summary>-n^-1 mod 2^64.</summary>
    public ulong N0;

    /// <summary>The public exponent.</summary>
    public ulong E;

    /// <summary>The limbs the operations run on: n's rounded up to a multiple of 8.</summary>
    public uint Limbs;

    /// <summary>n's bit length (0 for a refused key).</summary>
    public uint Bits;

    /// <summary>Unused.</summary>
    public ulong Reserved;
}

/// <summary>
/// httpasm_ed25519_private_key (httpasm_abi.inc; opaque in httpasm.h), 96 octets: a private key
/// ready to sign, every part derived from the seed by httpasm_ed25519_private_key_init. The tests
/// read its parts to hold the init to the BigInteger model (a mod L, the prefix, A) and plant a
/// mismatched public key in it to show what the prepared key protects against; a caller only
/// passes it.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Ed25519PrivateKey
{
    /// <summary>a mod L, four little-endian limbs (a = the clamped first half of SHA-512(seed)).</summary>
    public fixed ulong Scalar[4];

    /// <summary>The second half of SHA-512(seed): r's secret input.</summary>
    public fixed byte Prefix[32];

    /// <summary>A = a B, encoded (RFC 8032 5.1.2): what k = SHA-512(R || A || M) hashes.</summary>
    public fixed byte Public[32];
}

/// <summary>
/// httpasm_ed448_private_key (httpasm_abi.inc; opaque in httpasm.h), 176 octets: a private key
/// ready to sign, every part derived from the seed by httpasm_ed448_private_key_init. The tests
/// read its parts to hold the init to the BigInteger model (s, the prefix, A) and plant a
/// mismatched public key in it to show what the prepared key protects against; a caller only
/// passes it.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Ed448PrivateKey
{
    /// <summary>
    /// s, seven little-endian limbs: SHAKE256(seed, 114)'s first 56 octets clamped (the two low
    /// bits cleared, bit 447 set), not reduced modulo L (s B = (s mod L) B).
    /// </summary>
    public fixed ulong Scalar[7];

    /// <summary>The hash's last 57 octets: r's secret input.</summary>
    public fixed byte Prefix[57];

    /// <summary>A = s B, encoded (RFC 8032 5.2.2): what k = SHAKE256(dom4 || R || A || M) hashes.</summary>
    public fixed byte Public[57];

    /// <summary>Six octets to a multiple of 8, written as zeros.</summary>
    public fixed byte Pad[6];
}

/// <summary>
/// httpasm_rsa_private_key (httpasm_abi.inc; opaque in httpasm.h), 6720 octets: a private key
/// ready to sign, its public key first. The tests read its fields and plant faults in them (a bit
/// flipped in a CRT exponent after the init); a caller only passes it. All zeros after a refused
/// init. Both primes run on <see cref="Limbs"/> limbs, R = 2^(64 Limbs).
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct RsaPrivateKey
{
    /// <summary>The public key (verifications may run under it).</summary>
    public RsaPublicKey Public;

    /// <summary>The prime p, 64 little-endian limbs.</summary>
    public fixed ulong P[64];

    /// <summary>The prime q.</summary>
    public fixed ulong Q[64];

    /// <summary>d mod (p - 1).</summary>
    public fixed ulong Dp[64];

    /// <summary>d mod (q - 1).</summary>
    public fixed ulong Dq[64];

    /// <summary>R^2 mod p.</summary>
    public fixed ulong RrP[64];

    /// <summary>R^2 mod q.</summary>
    public fixed ulong RrQ[64];

    /// <summary>R^3 mod p.</summary>
    public fixed ulong RrrP[64];

    /// <summary>R^3 mod q.</summary>
    public fixed ulong RrrQ[64];

    /// <summary>q^-1 R mod p.</summary>
    public fixed ulong QinvR[64];

    /// <summary>-p^-1 mod 2^64.</summary>
    public ulong P0;

    /// <summary>-q^-1 mod 2^64.</summary>
    public ulong Q0;

    /// <summary>The primes' limbs: the larger's rounded up to 8.</summary>
    public uint Limbs;

    /// <summary>Unused.</summary>
    public fixed uint Reserved[3];
}

/// <summary>
/// httpasm_rsa_private_numbers (httpasm.h), 112 octets: an RSAPrivateKey's numbers for
/// httpasm_rsa_private_key_init, each a big-endian octet string and its length.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct RsaPrivateNumbers
{
    /// <summary>The modulus.</summary>
    public byte* N;

    /// <summary>Its length.</summary>
    public nuint NLength;

    /// <summary>The public exponent.</summary>
    public byte* E;

    /// <summary>Its length.</summary>
    public nuint ELength;

    /// <summary>The prime p.</summary>
    public byte* P;

    /// <summary>Its length.</summary>
    public nuint PLength;

    /// <summary>The prime q.</summary>
    public byte* Q;

    /// <summary>Its length.</summary>
    public nuint QLength;

    /// <summary>d mod (p - 1).</summary>
    public byte* Dp;

    /// <summary>Its length.</summary>
    public nuint DpLength;

    /// <summary>d mod (q - 1).</summary>
    public byte* Dq;

    /// <summary>Its length.</summary>
    public nuint DqLength;

    /// <summary>q^-1 mod p.</summary>
    public byte* Qinv;

    /// <summary>Its length.</summary>
    public nuint QinvLength;
}

/// <summary>
/// httpasm_hmac_sha384_ctx (httpasm.h): a running HMAC-SHA384, 416 octets: SHA-384's inner and
/// outer hashes past their key blocks. Copying it after init MACs again under the same key.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal struct HmacSha384Context
{
    /// <summary>The inner hash, fed the message.</summary>
    public Sha512Context Inner;

    /// <summary>The outer hash, fed the inner digest at the end.</summary>
    public Sha512Context Outer;
}

/// <summary>
/// httpasm_hmac_sha512_ctx (httpasm.h): a running HMAC-SHA512, 416 octets, the layout of
/// <see cref="HmacSha384Context"/> over SHA-512's hashes. A context must be finished by
/// <see cref="Native.HmacSha512Final"/>: handing it to SHA-384's final would give a wrong MAC of
/// the wrong length, with nothing to tell the two apart.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal struct HmacSha512Context
{
    /// <summary>The inner hash, fed the message.</summary>
    public Sha512Context Inner;

    /// <summary>The outer hash, fed the inner digest at the end.</summary>
    public Sha512Context Outer;
}

/// <summary>
/// httpasm_sha512_ctx (httpasm.h): a running SHA-512 or SHA-384 hash, 208 octets. The two share
/// the layout: only the start (<see cref="Native.Sha512Init"/> or <see cref="Native.Sha384Init"/>)
/// and the final's length differ, so a context must be finished by the final of its own init.
/// Copying the struct forks the hash.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Sha512Context
{
    /// <summary>H0-H7 of FIPS 180-4 6.4.</summary>
    public fixed ulong State[8];

    /// <summary>Octets fed so far.</summary>
    public ulong Length;

    /// <summary>The next block's first <see cref="Buffered"/> octets.</summary>
    public fixed byte Buffer[128];

    /// <summary>How many octets wait in <see cref="Buffer"/> (0-127).</summary>
    public uint Buffered;

    /// <summary>Unused.</summary>
    public uint Reserved;
}

/// <summary>
/// httpasm_sha3_ctx (httpasm.h): a running SHA3-224/256/384/512, SHAKE128 or SHAKE256, 216 octets:
/// the sponge's lanes (a partial block's octets are XORed in at once) and where it stands. Its
/// octets are its whole state, so a copy forks it; a final wipes it.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Sha3Context
{
    /// <summary>The Keccak lanes, lane (x, y) at index x + 5 y.</summary>
    public fixed ulong State[25];

    /// <summary>Octets a block: 144, 136, 104, 72 (SHA3-224 to SHA3-512), 168 (SHAKE128), 136 (SHAKE256).</summary>
    public uint Rate;

    /// <summary>Octets absorbed into the current block, or squeezed from it.</summary>
    public uint Position;

    /// <summary>The domain bits and pad10*1's first 1: 0x06 for SHA-3, 0x1F for SHAKE.</summary>
    public byte Suffix;

    /// <summary>1 once the input is padded (squeezing).</summary>
    public byte Squeezing;

    /// <summary>Unused.</summary>
    public fixed byte Reserved[6];
}

/// <summary>httpasm_client_response (httpasm.h): 96 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct ClientResponse
{
    /// <summary>The head: status, reason, fields, flags.</summary>
    public ResponseHead Head;

    /// <summary>The decoded body.</summary>
    public byte* Body;

    /// <summary>Its length.</summary>
    public nuint BodyLength;

    /// <summary>A chunked body's trailer fields, or null.</summary>
    public HttpField* Trailers;

    /// <summary>How many.</summary>
    public uint TrailerCount;

    /// <summary>(M4 step 9b) This response's answer: 0, or what httpasm_client_send would answer for its request alone
    /// (httpasm_client_send_many's per request).</summary>
    public int Result;
}

/// <summary>httpasm_hpack_output (httpasm.h): 48 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HpackOutput
{
    /// <summary>The records.</summary>
    public HttpField* Fields;

    /// <summary>Where decoded names and values go.</summary>
    public byte* Space;

    /// <summary>Its octets.</summary>
    public nuint SpaceSize;

    /// <summary>Out: octets of space written.</summary>
    public nuint SpaceUsed;

    /// <summary>Out: the header list's size (RFC 9113 6.5.2).</summary>
    public ulong ListSize;

    /// <summary>The records' room.</summary>
    public uint MaxFields;

    /// <summary>Out: records written.</summary>
    public uint Count;
}

/// <summary>
/// The CPU tiers' bits (httpasm.h, HTTPASM_CPU_*), and an independent model of how the library
/// turns found features and a cap into the features it uses: the tests' oracle for
/// httpasm_cpu_features, httpasm_cpu_limit and the HTTPASM_CPU variable.
/// </summary>
/// <remarks>
/// Written from the documented rules (httpasm.h, cpu.inc), not from the assembly, so a slip in
/// either shows as a difference.
/// </remarks>
internal static class Cpu
{
    /// <summary>x86-64-v2.</summary>
    public const ulong V2 = 1 << 0;

    /// <summary>x86-64-v3.</summary>
    public const ulong V3 = 1 << 1;

    /// <summary>x86-64-v4.</summary>
    public const ulong V4 = 1 << 2;

    /// <summary>AES-NI.</summary>
    public const ulong Aesni = 1 << 8;

    /// <summary>PCLMULQDQ.</summary>
    public const ulong Clmul = 1 << 9;

    /// <summary>SHA-1/SHA-256 extensions.</summary>
    public const ulong Sha = 1 << 10;

    /// <summary>GFNI.</summary>
    public const ulong Gfni = 1 << 11;

    /// <summary>BMI2 (counted with v3).</summary>
    public const ulong Bmi2 = 1 << 12;

    /// <summary>ADX (counted with v3).</summary>
    public const ulong Adx = 1 << 13;

    /// <summary>VAES (needs v3).</summary>
    public const ulong Vaes = 1 << 14;

    /// <summary>VPCLMULQDQ (needs v3).</summary>
    public const ulong Vclmul = 1 << 15;

    /// <summary>SHA512 extensions (needs v3).</summary>
    public const ulong Sha512 = 1 << 16;

    /// <summary>AVX512-IFMA (needs v4).</summary>
    public const ulong Ifma = 1 << 17;

    /// <summary>AVX512-VBMI (needs v4).</summary>
    public const ulong Vbmi = 1 << 18;

    /// <summary>AVX512-VBMI2 (needs v4).</summary>
    public const ulong Vbmi2 = 1 << 19;

    /// <summary>Every bit: no cap.</summary>
    public const ulong All = V2 | V3 | V4 | Aesni | Clmul | Sha | Gfni | Bmi2 | Adx | Vaes | Vclmul | Sha512 | Ifma | Vbmi | Vbmi2;

    /// <summary>The cap "v1" sets: the pure baseline.</summary>
    public const ulong CapV1 = 0;

    /// <summary>The cap "v2" sets: the level and the legacy-SSE groups.</summary>
    public const ulong CapV2 = V2 | Aesni | Clmul | Sha | Gfni;

    /// <summary>The cap "v3" sets.</summary>
    public const ulong CapV3 = CapV2 | V3 | Bmi2 | Adx | Vaes | Vclmul | Sha512;

    /// <summary>The cap "v4" sets.</summary>
    public const ulong CapV4 = CapV3 | V4 | Ifma | Vbmi | Vbmi2;

    /// <summary>The words HTTPASM_CPU may hold as its first item, and their caps.</summary>
    public static readonly IReadOnlyDictionary<string, ulong> Levels = new Dictionary<string, ulong>(StringComparer.Ordinal)
    {
        ["native"] = All, ["v1"] = CapV1, ["v2"] = CapV2, ["v3"] = CapV3, ["v4"] = CapV4,
    };

    /// <summary>The groups a "-group" item may drop.</summary>
    public static readonly IReadOnlyDictionary<string, ulong> Groups = new Dictionary<string, ulong>(StringComparer.Ordinal)
    {
        ["aesni"] = Aesni, ["clmul"] = Clmul, ["sha"] = Sha, ["gfni"] = Gfni, ["bmi2"] = Bmi2, ["adx"] = Adx,
        ["vaes"] = Vaes, ["vclmul"] = Vclmul, ["sha512"] = Sha512, ["ifma"] = Ifma, ["vbmi"] = Vbmi, ["vbmi2"] = Vbmi2,
    };

    /// <summary>
    /// What the library uses given what was found and a cap: found AND cap, then every level
    /// without the one below dropped, and every group without the level its encodings need.
    /// </summary>
    /// <param name="found">httpasm_cpu_found().</param>
    /// <param name="cap">The cap.</param>
    /// <returns>The expected httpasm_cpu_features().</returns>
    public static ulong Effective(ulong found, ulong cap)
    {
        ulong bits = found & cap & All;
        if ((bits & V2) == 0)
        {
            bits &= ~(V3 | V4);
        }

        if ((bits & V3) == 0)
        {
            bits &= ~(V4 | Bmi2 | Adx | Vaes | Vclmul | Sha512);
        }

        if ((bits & V4) == 0)
        {
            bits &= ~(Ifma | Vbmi | Vbmi2);
        }

        return bits;
    }

    /// <summary>
    /// The cap HTTPASM_CPU's text asks for: null or empty is no cap; a level word, then
    /// ",-group" items; without a level, the first item is a "-group". Anything else is the
    /// baseline (CapV1), so a typo never leaves faster code running unnoticed.
    /// </summary>
    /// <param name="text">The variable's value, or null when unset.</param>
    /// <returns>The cap.</returns>
    public static ulong CapFromText(string? text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return All;
        }

        string[] items = text.Split(',');
        ulong cap = All;
        int first = 0;
        if (!items[0].StartsWith('-'))
        {
            if (!Levels.TryGetValue(items[0], out cap))
            {
                return CapV1;
            }

            first = 1;
        }

        for (int i = first; i < items.Length; i++)
        {
            string item = items[i];
            if (item.Length < 2 || item[0] != '-' || !Groups.TryGetValue(item[1..], out ulong group))
            {
                return CapV1;
            }

            cap &= ~group;
        }

        return cap;
    }
}

/// <summary>
/// What a server's workers wait and do their I/O with (httpasm.h): the option that asks for
/// io_uring (epoll is the default), and httpasm_server_io's answers.
/// </summary>
internal static class ServerIo
{
    /// <summary>
    /// HTTPASM_SERVER_URING: each worker asks the kernel for its own io_uring, and runs on epoll
    /// if refused (so asking never fails a start; <see cref="TestServer.Io"/> tells what came).
    /// </summary>
    public const ushort AskUring = 0x0001;

    /// <summary>HTTPASM_SERVER_IO_NONE: not running.</summary>
    public const uint None = 0;

    /// <summary>HTTPASM_SERVER_IO_EPOLL: every worker on epoll.</summary>
    public const uint Epoll = 1;

    /// <summary>HTTPASM_SERVER_IO_URING: every worker on its own io_uring.</summary>
    public const uint Uring = 2;

    /// <summary>
    /// HTTPASM_SERVER_IO_MIXED: the kernel gave rings to some workers only (typically the user's
    /// RLIMIT_MEMLOCK running out on a kernel that charges rings to it; see httpasm.h).
    /// </summary>
    public const uint Mixed = 3;

    /// <summary>
    /// (M4 step 6a) HTTPASM_SERVER_IPV4: listen on <see cref="ServerOptions.Address4"/> - also
    /// <see cref="Native.ServerListening"/>'s bit for IPv4. Neither family flag: each family whose
    /// address is set; neither address either: both (IPv6 left out where the kernel has none).
    /// </summary>
    public const ushort Ipv4 = 0x0002;

    /// <summary>
    /// (M4 step 6a) HTTPASM_SERVER_IPV6: listen on <see cref="ServerOptions.Address6"/>
    /// (IPV6_V6ONLY) - also <see cref="Native.ServerListening"/>'s bit for IPv6.
    /// </summary>
    public const ushort Ipv6 = 0x0004;

    /// <summary>
    /// (M4 step 6b) HTTPASM_SERVER_QUIC_RETRY: every new QUIC connection proves its address with a
    /// Retry first (RFC 9000 8.1.2) - a round trip more for every client; needs the QUIC
    /// configuration's token key (create refuses it without one).
    /// </summary>
    public const ushort QuicRetry = 0x0008;

    /// <summary>
    /// HTTPASM_QUIC_RETRY_NEVER, a value of <see cref="ServerOptions.QuicRetryAbove"/> and no flag: no client is ever asked for a Retry.
    /// For a test that fills a worker with handshakes and wants none of them to cost a round trip.
    /// </summary>
    public const uint QuicRetryNever = 0xFFFFFFFF;

    /// <summary>
    /// (M4 step 11b) HTTPASM_SERVER_XDP_COPY: AF_XDP in copy mode where the NIC refuses zero-copy (veth, virtio-net) -
    /// for tests only; create refuses it without <see cref="ServerOptions.XdpIfindex"/>.
    /// </summary>
    public const ushort XdpCopy = 0x0020;

    /// <summary>
    /// (M5's client, C0) HTTPASM_SERVER_NO_LISTEN: a server that opens no listener - its workers carry the requests
    /// posted to them (httpasm_upstream_post) alone; create refuses it beside a handler, ring slots, TLS or QUIC.
    /// </summary>
    public const ushort NoListen = 0x0040;

    /// <summary>HTTPASM_SERVER_HTTP1_ONLY: HTTP/2's preface is answered with a GOAWAY that says HTTP_1_1_REQUIRED. In the clear alone: create refuses it beside a TLS configuration, whose protocols say what is spoken.</summary>
    public const ushort Http1Only = 0x0080;

    /// <summary>HTTPASM_SERVER_HTTP2_ONLY: an HTTP/1.x request is answered with a 400 that says why. In the clear alone, and never together with <see cref="Http1Only"/>: create refuses both.</summary>
    public const ushort Http2Only = 0x0100;

    /// <summary>HTTPASM_SERVER_HTTP3_ONLY: QUIC's sockets alone, and no TCP listener. Create refuses it without a QUIC configuration, and beside what is TCP's: a TLS configuration, <see cref="Http1Only"/>, <see cref="Http2Only"/>, HTTPASM_SERVER_NO_ALT_SVC.</summary>
    public const ushort Http3Only = 0x0200;

    /// <summary>HTTPASM_SERVER_NAGLE: Nagle's algorithm stays on for the connections over TCP. Create refuses it where nothing listens over TCP.</summary>
    public const ushort Nagle = 0x0400;

    /// <summary>HTTPASM_REFUSED_QUIC, and no flag of a server's: what <see cref="ServerOptions.ConnectionRefused"/> is told of a client that came over QUIC.</summary>
    public const uint RefusedQuic = 1;
}

/// <summary>httpasm_h2_limits (httpasm.h): what one HTTP/2 connection of a server may take, 32 octets; zero fields take the defaults.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct H2Limits
{
    /// <summary>Requests that a client may have open at once (0: 100).</summary>
    public uint MaxStreams;

    /// <summary>Octets of content that it may send ahead on one stream (0: 262,144).</summary>
    public uint StreamWindow;

    /// <summary>The same for a connection (0: 16 MiB); 65,535 at the least.</summary>
    public uint ConnectionWindow;

    /// <summary>Octets in a frame (0: 16,384, which is the least).</summary>
    public uint MaxFrame;

    /// <summary>Octets of HPACK's table, for each direction (0: 4,096); <see cref="NoTable"/>: none.</summary>
    public uint Table;

    /// <summary><see cref="PlainFields"/> and <see cref="PingIsActivity"/>, or 0.</summary>
    public uint Flags;

    /// <summary>Behind so many milliseconds without a frame of the client's the server sends a PING; 0: never.</summary>
    public uint PingDelayMs;

    /// <summary>And so long the client has for a frame then (0: 20,000); <see cref="ServerTimes.NoLimit"/>: nothing comes of its silence. Refused without a <see cref="PingDelayMs"/>.</summary>
    public uint PingTimeoutMs;

    /// <summary>HTTPASM_H2_NO_TABLE: <see cref="Table"/>'s word for none, for 0 is the default's.</summary>
    public const uint NoTable = 0xFFFFFFFF;

    /// <summary>HTTPASM_H2_PLAIN_FIELDS: an answer's fields never go into the table.</summary>
    public const uint PlainFields = 1;

    /// <summary>HTTPASM_H2_PING_IS_ACTIVITY: a PING begins an idle connection's time anew, and so does the ACK to one of the server's own.</summary>
    public const uint PingIsActivity = 2;
}

/// <summary>httpasm_server_times (httpasm.h): how long a server's clients are waited for, by what for, over TCP and over QUIC, 32 octets; zero fields go by <see cref="ServerOptions.IdleTimeoutMs"/>.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct ServerTimes
{
    /// <summary>TLS's handshake, and QUIC's with it, all of it.</summary>
    public uint HandshakeMs;

    /// <summary>The next request's first octet; over HTTP/2 and HTTP/3 for as long as no request is open.</summary>
    public uint KeepAliveMs;

    /// <summary>The rest of a head, from its first octet on; over HTTP/2 of a field block that takes more than one frame, and over HTTP/3 the type of a unidirectional stream as well.</summary>
    public uint HeadMs;

    /// <summary>Octets a second that a content has to bring, all of it taken together (0: <see cref="ServerOptions.MinDataRate"/>, in each window of the idle timeout); <see cref="NoLimit"/>: none.</summary>
    public uint BodyRate;

    /// <summary>With a rate: for so long nobody judges a content. Refused without one, and missing with one.</summary>
    public uint BodyGraceMs;

    /// <summary>Octets a second at which a client has to take an answer that waits for it; as <see cref="BodyRate"/>.</summary>
    public uint AnswerRate;

    /// <summary>With a rate: the least time that the next piece of an answer has.</summary>
    public uint AnswerGraceMs;

    /// <summary>0: the library refuses anything else.</summary>
    public uint Reserved;

    /// <summary>HTTPASM_NO_LIMIT: for as long as it takes.</summary>
    public const uint NoLimit = 0xFFFFFFFF;
}

/// <summary>httpasm_server_options (httpasm.h): 272 octets since the limit on connections, 248 since the clients' times, 216 since HTTP/2's own limits and 184 since those on a part of a head (all 2027-01-01); 168 since the judge of clients' certificates and the connection's end
/// (2026-12-31); 136 from phase G's two pointers on, which joined after M4 step 11b's xdp_ifindex and its padding (120
/// then, 112 from 6b's QUIC fields; the merge into M5's branch, 2026-12-12); zero fields take their defaults.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct ServerOptions
{
    /// <summary>void (*)(void *context, httpasm_exchange *exchange): one of <see cref="Handler"/> and
    /// <see cref="RingSlots"/>, exactly.</summary>
    public nint Handler;

    /// <summary>Passed to the handler.</summary>
    public nint Context;

    /// <summary>Request bodies past this get 413.</summary>
    public ulong MaxBody;

    /// <summary>Worker threads.</summary>
    public uint Workers;

    /// <summary>How long a client is waited for where <see cref="Times"/> says nothing.</summary>
    public uint IdleTimeoutMs;

    /// <summary>(M4 step 6a) The IPv4 address to listen on, network byte order (0: 0.0.0.0); whether IPv4
    /// listens is <see cref="ServerIo.Ipv4"/>'s rule.</summary>
    public uint Address4;

    /// <summary>0 for any free port (every family's).</summary>
    public ushort Port;

    /// <summary>HTTPASM_SERVER_* (<see cref="ServerIo.AskUring"/>, <see cref="ServerIo.Ipv4"/>,
    /// <see cref="ServerIo.Ipv6"/>).</summary>
    public ushort Flags;

    /// <summary>The heads' limits.</summary>
    public H1Limits Limits;

    /// <summary>Octets a second a transfer must keep in each window of the idle timeout, where <see cref="Times"/> has no rate for it (0: 240).</summary>
    public uint MinDataRate;

    /// <summary>(M4 step 6a) <see cref="Address6"/>'s interface index, which a link-local address needs;
    /// 0 otherwise.</summary>
    public uint ScopeId;

    /// <summary>HTTPS (M2 step 5): const httpasm_tls13_server_config * - every connection TLS 1.3
    /// under it (initialized, outliving the server); 0 for cleartext.</summary>
    public nint Tls;

    /// <summary>Ring delivery: a power of two from 16 to 65536 - each worker publishes its turn's
    /// deferred requests into a ring of this many slots, taken with httpasm_ring_take by one thread
    /// per worker.</summary>
    public uint RingSlots;

    /// <summary>A full ring's HTTP/1.1 answer: 0 for 503, or 400-599 (429 for Too Many Requests);
    /// HTTP/2 gets REFUSED_STREAM whatever it says.</summary>
    public ushort RefusalStatus;

    /// <summary>The full ring's answer's Retry-After, in seconds; 0 sends none.</summary>
    public ushort RefusalRetryAfter;

    /// <summary>(M4 step 6a) The IPv6 address to listen on, network byte order (all zero: ::); whether
    /// IPv6 listens is <see cref="ServerIo.Ipv6"/>'s rule.</summary>
    public fixed byte Address6[16];

    /// <summary>(M4 step 6b) const httpasm_quic_config *: a QUIC server configuration (initialized,
    /// outliving the server, its steering fields 0) for HTTP over QUIC on UDP beside TCP - the same port
    /// and families; 0: TCP alone.</summary>
    public nint Quic;

    /// <summary>(M4 step 6b) QUIC connections a worker holds at once at most (0: 1024); a client's first
    /// datagram past it is dropped.</summary>
    public uint QuicConnections;

    /// <summary>(M4 step 6b) Handshakes in progress per worker past which a new connection whose first
    /// Initial has no token is sent a Retry first (0: once they hold half of the places that established connections
    /// leave, where the configuration has a token key; <see cref="ServerIo.QuicRetryNever"/>: never; <see cref="ServerIo.QuicRetry"/>
    /// asks every one). A number needs that key.</summary>
    public uint QuicRetryAbove;

    /// <summary>(M4 step 11b) The interface whose NIC's rings carry QUIC's datagrams through AF_XDP (0: none). Needs
    /// <see cref="Quic"/> and root; <see cref="ServerIo.XdpCopy"/> lets a NIC without zero-copy run in copy mode (tests
    /// only). The 4 octets after it are C's padding, before the pointers that follow.</summary>
    public uint XdpIfindex;

    /// <summary>(Phase G) httpasm_tls_select_fn: a connection's TLS configuration by its client's address,
    /// asked as each connection is accepted (its 0: <see cref="Tls"/>); 0 for none. Only with <see cref="Tls"/>.
    /// An IPv6 client (no IPv4 address to give it) is never asked: the server's own configuration serves it.</summary>
    public nint TlsSelect;

    /// <summary>(Phase G) <see cref="TlsSelect"/>'s first argument.</summary>
    public nint TlsSelectContext;

    /// <summary>httpasm_tls_judge_fn: who judges the certificates that clients show, asked once a connection on its worker; 0: nobody is asked.
    /// Only with <see cref="Tls"/>. A question that it leaves open (HTTPASM_TLS_LATER) has to be answered before the server is destroyed.</summary>
    public nint TlsJudge;

    /// <summary><see cref="TlsJudge"/>'s first argument.</summary>
    public nint TlsJudgeContext;

    /// <summary>httpasm_connection_end_fn: gets back what the program kept with a connection, once it is gone; 0: nobody.</summary>
    public nint ConnectionEnd;

    /// <summary><see cref="ConnectionEnd"/>'s first argument.</summary>
    public nint ConnectionEndContext;

    /// <summary>HTTP/2's own limits.</summary>
    public H2Limits Http2;

    /// <summary>How long clients are waited for.</summary>
    public ServerTimes Times;

    /// <summary>Connections at once, all workers' together: of TCP's and of QUIC's each so many (0: no such limit). One more is closed as it comes.</summary>
    public uint MaxConnections;

    /// <summary>Connections over TCP that may wait until a worker accepts them, for each worker and family (0: 4,096); refused where nothing listens over TCP.</summary>
    public uint Backlog;

    /// <summary>httpasm_connection_refused_fn: void (*)(void *context, const httpasm_address *peer, uint32_t flags), on the worker, for each client that is sent away for want of a place; 0: nobody hears of them.</summary>
    public nint ConnectionRefused;

    /// <summary><see cref="ConnectionRefused"/>'s first argument.</summary>
    public nint ConnectionRefusedContext;

    /// <summary>httpasm_event_fn: void (*)(void *context, void *event_context), on the worker as its turn ends, for what httpasm_exchange_watch asked for, where a <see cref="Handler"/> gets the requests; 0: nobody can ask.</summary>
    public nint Event;
}

/// <summary>httpasm_ring_entry: what a ring's taker gets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct RingEntry
{
    /// <summary>A request, deferred; 0: an event.</summary>
    public nint Exchange;

    /// <summary>What an event says: the word that httpasm_exchange_watch was given.</summary>
    public nint Context;
}

/// <summary>httpasm_answer_part: a part of an answer.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct AnswerPart
{
    /// <summary>The first part: it has the head.</summary>
    public const uint Begin = 1;

    /// <summary>The last one.</summary>
    public const uint End = 2;

    /// <summary>Its content is lent, not copied.</summary>
    public const uint Lent = 4;

    /// <summary>HTTPASM_LENGTH_UNKNOWN.</summary>
    public const ulong Unknown = ulong.MaxValue;

    /// <summary><see cref="Begin"/>, <see cref="End"/>, <see cref="Lent"/>.</summary>
    public uint Flags;

    /// <summary>With <see cref="Begin"/>: 200 to 599.</summary>
    public ushort Status;

    /// <summary>0.</summary>
    public ushort Reserved;

    /// <summary>With <see cref="Begin"/>: the fields.</summary>
    public HttpField* Fields;

    /// <summary>How many.</summary>
    public uint FieldCount;

    /// <summary>With <see cref="End"/>: how many fields stand behind the content.</summary>
    public uint TrailerCount;

    /// <summary>And which.</summary>
    public HttpField* Trailers;

    /// <summary>With <see cref="Begin"/>: the content's octets, all parts' together, or <see cref="Unknown"/>.</summary>
    public ulong Length;

    /// <summary>This part's content.</summary>
    public byte* Octets;

    /// <summary>Its octets.</summary>
    public nuint Size;

    /// <summary>With <see cref="Lent"/>: void done(void *context), or null.</summary>
    public delegate* unmanaged[Cdecl]<nint, void> Done;

    /// <summary>Its argument; without it the flag's address, or 0.</summary>
    public nint DoneContext;
}

/// <summary>HTTPASM_EVENT_*: what a program can be told of an exchange (httpasm_exchange_watch).</summary>
internal static class ExchangeEvents
{
    /// <summary>No more octets of its answer wait than the program said.</summary>
    public const uint Room = 1;

    /// <summary>Its client is gone, or wants no more of the answer.</summary>
    public const uint Gone = 2;

    /// <summary>Its client has ended its side of the connection, or is gone.</summary>
    public const uint Left = 4;

    /// <summary>The call's answer alone: nobody waits for anything.</summary>
    public const uint Failed = 0x80000000;
}

/// <summary>The constants of httpasm.h that the tests use.</summary>
internal static class Abi
{
    /// <summary>HTTPASM_HASH_SHA256: the hash id the RSA functions take.</summary>
    public const int HashSha256 = 3;

    /// <summary>HTTPASM_HASH_SHA384: also what a PSS key's parameters may bind (pss_hash).</summary>
    public const int HashSha384 = 4;

    /// <summary>HTTPASM_HASH_SHA512: the largest hash a PSS key may bind.</summary>
    public const int HashSha512 = 5;

    /// <summary>HTTPASM_HASH_SHA1: PKCS #12's legacy MAC and KDF hash (M3 step 5), PKCS#1 v1.5 verification.</summary>
    public const int HashSha1 = 1;

    /// <summary>HTTPASM_HASH_SHA224: one of RFC 7292 B.2's hashes.</summary>
    public const int HashSha224 = 2;

    /// <summary>HTTPASM_HASH_SHA512_224: PKCS #12's MACs and KDF only.</summary>
    public const int HashSha512_224 = 6;

    /// <summary>HTTPASM_HASH_SHA512_256: PKCS #12's MACs and KDF only.</summary>
    public const int HashSha512_256 = 7;

    /// <summary>HTTPASM_TLS_AES_128_GCM_SHA256: RFC 9846 9.1's mandatory suite.</summary>
    public const int TlsAes128GcmSha256 = 0x1301;

    /// <summary>HTTPASM_TLS_AES_256_GCM_SHA384.</summary>
    public const int TlsAes256GcmSha384 = 0x1302;

    /// <summary>HTTPASM_TLS_CHACHA20_POLY1305_SHA256.</summary>
    public const int TlsChaCha20Poly1305Sha256 = 0x1303;

    /// <summary>HTTPASM_TLS_ECDHE_ECDSA_AES_128_GCM_SHA256 (M3 step 9: RFC 5289; an EC or EdDSA certificate's).</summary>
    public const int TlsEcdheEcdsaAes128GcmSha256 = 0xC02B;

    /// <summary>HTTPASM_TLS_ECDHE_RSA_AES_128_GCM_SHA256 (an RSA certificate's).</summary>
    public const int TlsEcdheRsaAes128GcmSha256 = 0xC02F;

    /// <summary>HTTPASM_TLS_ECDHE_ECDSA_AES_256_GCM_SHA384 (PRF SHA-384).</summary>
    public const int TlsEcdheEcdsaAes256GcmSha384 = 0xC02C;

    /// <summary>HTTPASM_TLS_ECDHE_RSA_AES_256_GCM_SHA384 (PRF SHA-384).</summary>
    public const int TlsEcdheRsaAes256GcmSha384 = 0xC030;

    /// <summary>HTTPASM_TLS_ECDHE_ECDSA_CHACHA20_POLY1305_SHA256 (RFC 7905).</summary>
    public const int TlsEcdheEcdsaChaCha20Poly1305Sha256 = 0xCCA9;

    /// <summary>HTTPASM_TLS_ECDHE_RSA_CHACHA20_POLY1305_SHA256.</summary>
    public const int TlsEcdheRsaChaCha20Poly1305Sha256 = 0xCCA8;

    /// <summary>HTTPASM_TLS12_CIPHERTEXT_MAX: 2^14 + 2048, a TLS 1.2 record's fragment at most (RFC 5246 6.2.3).</summary>
    public const int Tls12CiphertextMax = 18432;

    /// <summary>HTTPASM_TLS12_EXPLICIT_NONCE: AES-GCM's nonce_explicit in each TLS 1.2 record (RFC 5288 3).</summary>
    public const int Tls12ExplicitNonce = 8;

    /// <summary>HTTPASM_TLS_PLAINTEXT_MAX: 2^14, a record's content at most (TLS 1.2's plaintext, RFC 5246 6.2.1; TLS
    /// 1.3's content, RFC 9846 5.1).</summary>
    public const int TlsPlaintextMax = 16384;

    /// <summary>HTTPASM_TLS_GCM_RECORDS: floor(2^24.5), AES-GCM's records under one key (RFC 9846 5.5; RFC 9325 4.4 for
    /// TLS 1.2, whose key is the connection's last).</summary>
    public const int TlsGcmRecords = 23726566;

    /// <summary>HTTPASM_TLS_CONTENT_ALERT.</summary>
    public const int TlsAlert = 21;

    /// <summary>HTTPASM_TLS_CONTENT_HANDSHAKE.</summary>
    public const int TlsHandshake = 22;

    /// <summary>HTTPASM_TLS_CONTENT_APPLICATION_DATA: every protected record's outer type.</summary>
    public const int TlsApplicationData = 23;

    /// <summary>HTTPASM_TLS_ALERT_UNEXPECTED_MESSAGE: what the opener answers negated for an
    /// outer type other than application_data or a plaintext of zeros.</summary>
    public const int AlertUnexpectedMessage = 10;

    /// <summary>HTTPASM_TLS_ALERT_BAD_RECORD_MAC.</summary>
    public const int AlertBadRecordMac = 20;

    /// <summary>HTTPASM_TLS_ALERT_RECORD_OVERFLOW.</summary>
    public const int AlertRecordOverflow = 22;

    /// <summary>HTTPASM_TLS_ALERT_DECODE_ERROR.</summary>
    public const int AlertDecodeError = 50;

    /// <summary>HTTPASM_TLS_ALERT_INTERNAL_ERROR: the sequence number would wrap.</summary>
    public const int AlertInternalError = 80;

    /// <summary>HTTPASM_KEY_RSA: an rsaEncryption key (both paddings).</summary>
    public const int KeyRsa = 1;

    /// <summary>HTTPASM_KEY_RSA_PSS: an id-RSASSA-PSS key (PSS only).</summary>
    public const int KeyRsaPss = 2;

    /// <summary>HTTPASM_KEY_P256.</summary>
    public const int KeyP256 = 3;

    /// <summary>HTTPASM_KEY_P384.</summary>
    public const int KeyP384 = 4;

    /// <summary>HTTPASM_KEY_P521.</summary>
    public const int KeyP521 = 5;

    /// <summary>HTTPASM_KEY_ED25519.</summary>
    public const int KeyEd25519 = 6;

    /// <summary>HTTPASM_KEY_ED448.</summary>
    public const int KeyEd448 = 7;

    /// <summary>HTTPASM_RESPONSE_LENGTH.</summary>
    public const uint ResponseLength = 0x0001;

    /// <summary>HTTPASM_RESPONSE_CLOSE.</summary>
    public const uint ResponseClose = 0x0002;

    /// <summary>HTTPASM_RESPONSE_CHUNKED.</summary>
    public const uint ResponseChunked = 0x0004;

    /// <summary>HTTPASM_RESPONSE_NO_BODY.</summary>
    public const uint ResponseNoBody = 0x0008;

    /// <summary>HTTPASM_RESPONSE_HEAD_CONTENT_LENGTH.</summary>
    public const uint HeadContentLength = 0x0001;

    /// <summary>HTTPASM_RESPONSE_HEAD_CHUNKED.</summary>
    public const uint HeadChunked = 0x0002;

    /// <summary>HTTPASM_RESPONSE_HEAD_UNTIL_CLOSE.</summary>
    public const uint HeadUntilClose = 0x0004;

    /// <summary>HTTPASM_RESPONSE_HEAD_NO_BODY.</summary>
    public const uint HeadNoBody = 0x0008;

    /// <summary>HTTPASM_RESPONSE_HEAD_TUNNEL.</summary>
    public const uint HeadTunnel = 0x0010;

    /// <summary>HTTPASM_RESPONSE_HEAD_KEEP_ALIVE.</summary>
    public const uint HeadKeepAlive = 0x0020;

    /// <summary>HTTPASM_CHUNKED_TRAILERS.</summary>
    public const uint ChunkedTrailers = 6;

    /// <summary>HTTPASM_CHUNKED_PADDED: whitespace may end a chunk-size's line.</summary>
    public const uint ChunkedPadded = 1;

    /// <summary>HTTPASM_H1_JOIN_FOLDS: a trailer section is an answer's, whose folded lines are joined.</summary>
    public const uint JoinFolds = 1;

    /// <summary>HTTPASM_H1_RAW_TARGETS: a request's target may hold what no URI may and browsers send.</summary>
    public const uint RawTargets = 2;

    /// <summary>HTTPASM_CHUNKED_ERROR.</summary>
    public const uint ChunkedError = 7;

    /// <summary>HTTPASM_FIELD_FLAG_TRAILER.</summary>
    public const int FieldTrailer = 0x0001;

    /// <summary>HTTPASM_FIELD_FLAG_NEVER_INDEXED.</summary>
    public const int FieldNeverIndexed = 0x0002;

    /// <summary>HTTPASM_FIELD_FLAG_NO_INDEX.</summary>
    public const int FieldNoIndex = 0x0004;

    /// <summary>HTTPASM_HPACK_HUFFMAN.</summary>
    public const uint HpackHuffman = 0x0001;

    /// <summary>HTTPASM_HPACK_INDEX_ALL.</summary>
    public const uint HpackIndexAll = 0x0002;

    /// <summary>HTTPASM_QPACK_MAX_CAPACITY: the largest maximum table capacity a QPACK decoder takes (16 MiB).</summary>
    public const uint QpackMaxCapacity = 0x1000000;

    /// <summary>HTTPASM_QPACK_MAX_BLOCKED: the most blocked streams a QPACK decoder takes.</summary>
    public const uint QpackMaxBlocked = 0x10000;

    /// <summary>HTTPASM_QPACK_BLOCKED: httpasm_qpack_decode's answer for a section that waits for inserts.</summary>
    public const long QpackBlocked = 2;

    /// <summary>HTTPASM_QPACK_DRAIN_MIN: the room httpasm_qpack_decoder_drain needs (its queue and an increment).</summary>
    public const int QpackDrainMin = 266;

    /// <summary>HTTPASM_QPACK_MAX_SECTIONS: the most outstanding field sections an encoder tracks.</summary>
    public const uint QpackMaxSections = 0x10000;

    /// <summary>HTTPASM_QPACK_HUFFMAN: the encoder Huffman-codes a string unless that is longer.</summary>
    public const uint QpackHuffman = 0x0001;

    /// <summary>HTTPASM_QPACK_DYNAMIC: the encoder uses the dynamic table, within the peer's settings.</summary>
    public const uint QpackDynamic = 0x0002;

    /// <summary>HTTPASM_QPACK_INDEX_ALL: the encoder inserts the fields that rarely repeat too.</summary>
    public const uint QpackIndexAll = 0x0004;

    /// <summary>HTTPASM_REQUEST_KEEP_ALIVE.</summary>
    public const uint RequestKeepAlive = 0x0001;

    /// <summary>HTTPASM_REQUEST_CONTENT_LENGTH.</summary>
    public const uint RequestContentLength = 0x0002;

    /// <summary>HTTPASM_REQUEST_CHUNKED.</summary>
    public const uint RequestChunked = 0x0004;

    /// <summary>HTTPASM_REQUEST_EXPECT_CONTINUE.</summary>
    public const uint RequestExpectContinue = 0x0008;

    /// <summary>HTTPASM_REQUEST_HOST.</summary>
    public const uint RequestHost = 0x0010;

    /// <summary>HTTPASM_REQUEST_TE_TRAILERS.</summary>
    public const uint RequestTeTrailers = 0x0020;

    /// <summary>HTTPASM_REQUEST_UPGRADE.</summary>
    public const uint RequestUpgrade = 0x0040;

    /// <summary>HTTPASM_REQUEST_CLOSE.</summary>
    public const uint RequestClose = 0x0080;

    /// <summary>HTTPASM_REQUEST_EARLY_DATA (HTTPS, M2 step 5): the head began in TLS 0-RTT data,
    /// which an attacker may replay - the handler's to refuse (425) or act on.</summary>
    public const uint RequestEarlyData = 0x0100;

    /// <summary>HTTPASM_REQUEST_PIN (M5's client, C5): a post whose answer, when it is a challenge of NTLM's or Negotiate's or has the server's last
    /// word in one, pins its connection.</summary>
    public const uint RequestPin = 0x0400;

    /// <summary>HTTPASM_REQUEST_ABSOLUTE (M5's client, C5): the request writer names the target whole, for an HTTP proxy.</summary>
    public const uint RequestAbsolute = 0x0800;

    /// <summary>HTTPASM_REQUEST_RAW_TARGET: the target holds what no URI may: a parser says so, and a writer sends such a target for this alone.</summary>
    public const uint RequestRawTarget = 0x1000;

    /// <summary>The HTTPASM_METHOD_* ids, by method.</summary>
    public static readonly IReadOnlyDictionary<string, int> Methods = new Dictionary<string, int>
    {
        ["GET"] = 1, ["HEAD"] = 2, ["POST"] = 3, ["PUT"] = 4, ["DELETE"] = 5, ["CONNECT"] = 6,
        ["OPTIONS"] = 7, ["TRACE"] = 8, ["PATCH"] = 9,
    };

    /// <summary>HTTPASM_TARGET_ORIGIN.</summary>
    public const int TargetOrigin = 1;

    /// <summary>HTTPASM_TARGET_ABSOLUTE.</summary>
    public const int TargetAbsolute = 2;

    /// <summary>HTTPASM_TARGET_AUTHORITY.</summary>
    public const int TargetAuthority = 3;

    /// <summary>HTTPASM_TARGET_ASTERISK.</summary>
    public const int TargetAsterisk = 4;
}

/// <summary>
/// How the calls that answer both rules and errno's - httpasm_client_send (the fetches return its answers) and
/// httpasm_exchange_respond - answer a broken HTTP rule (httpasm.h's HTTPASM_ERROR_RULE): -(<see cref="Base"/> + the
/// rule's <see cref="ParseError"/>), apart from every errno. The rules alone (1 to 37) were errno's numbers too until
/// M3 step 7d: -12 meant FieldValue and ENOMEM, -22 TeUnknown and EINVAL. The parsers and writers, which answer rules
/// alone, still answer -rule.
/// </summary>
internal static class ErrorRule
{
    /// <summary>HTTPASM_ERROR_RULE: above every errno (Linux's stay below 4096), apart from the TLS codes (0x1000)
    /// and the fetch's (0x2001).</summary>
    public const int Base = 0x3000;

    /// <summary>The answer for a rule (a theory's constant takes <c>-(ErrorRule.Base + (int)rule)</c> instead).</summary>
    /// <param name="rule">The rule broken.</param>
    /// <returns>-(<see cref="Base"/> + rule).</returns>
    public static int Of(ParseError rule) => -(Base + (int)rule);
}

/// <summary>
/// (M5's client, C5) How an asynchronous upstream tells its requests of a dial that failed (httpasm.h's HTTPASM_ERROR_CONNECT): -(<see cref="Base"/> + the errno), apart from the same errno of
/// a connection that was open.
/// </summary>
internal static class DialError
{
    /// <summary>HTTPASM_ERROR_CONNECT.</summary>
    public const int Base = 0x8000;

    /// <summary>What a request hears of a dial's errno.</summary>
    /// <param name="error">The errno, below 0 as the kernel gives it.</param>
    /// <returns>-(<see cref="Base"/> + the errno).</returns>
    public static int Of(int error) => error - Base;
}

/// <summary>
/// (M5's client, C5) How a request hears an HTTP/2 or HTTP/3 error code that ended it (httpasm.h's HTTPASM_ERROR_STREAM_RESET and its neighbours): -(whose code it was + the code).
/// </summary>
internal static class CodeError
{
    /// <summary>HTTPASM_ERROR_STREAM_RESET: the server broke the request's stream off.</summary>
    public const int StreamReset = 0x100000;

    /// <summary>HTTPASM_ERROR_CONNECTION_ENDED: the server ended the connection, and said why.</summary>
    public const int ConnectionEnded = 0x200000;

    /// <summary>HTTPASM_ERROR_PROTOCOL: the server broke a rule, and the code is what it was told.</summary>
    public const int Protocol = 0x300000;

    /// <summary>HTTPASM_ERROR_CODE_OTHER: what a code of that size and more is told as.</summary>
    public const int Other = 0x7FFF;

    /// <summary>What a request hears of its stream's reset.</summary>
    /// <param name="code">The server's code.</param>
    /// <returns>The error.</returns>
    public static int Reset(ulong code) => -(StreamReset + (int)Math.Min(code, Other));

    /// <summary>What a request hears of the end of its connection.</summary>
    /// <param name="code">The server's code.</param>
    /// <returns>The error.</returns>
    public static int Ended(ulong code) => -(ConnectionEnded + (int)Math.Min(code, Other));

    /// <summary>What a request hears of a rule that the server broke.</summary>
    /// <param name="code">The code that the client gave the server for it.</param>
    /// <returns>The error.</returns>
    public static int Broken(ulong code) => -(Protocol + (int)Math.Min(code, Other));
}

/// <summary>httpasm.h's HTTPASM_ERROR_* values (public: theory tests take them as parameters).</summary>
public enum ParseError
{
    /// <summary>No error.</summary>
    None = 0,

    /// <summary>A line ended in LF without CR.</summary>
    BareLf = 1,

    /// <summary>The method is not a token.</summary>
    Method = 2,

    /// <summary>Not single-SP-separated elements.</summary>
    RequestLine = 3,

    /// <summary>An octet or escape a URI may not hold.</summary>
    Target = 4,

    /// <summary>414.</summary>
    TargetTooLong = 5,

    /// <summary>The target's form does not suit the method.</summary>
    TargetForm = 6,

    /// <summary>Not HTTP-version's grammar.</summary>
    Version = 7,

    /// <summary>505.</summary>
    VersionUnsupported = 8,

    /// <summary>A line starts with whitespace.</summary>
    ObsFold = 9,

    /// <summary>A field name is empty or not a token.</summary>
    FieldName = 10,

    /// <summary>Whitespace between a field name and its colon.</summary>
    WhitespaceBeforeColon = 11,

    /// <summary>A control character in a field value.</summary>
    FieldValue = 12,

    /// <summary>431.</summary>
    HeadTooLarge = 13,

    /// <summary>431.</summary>
    TooManyFields = 14,

    /// <summary>An HTTP/1.1 request without Host.</summary>
    HostMissing = 15,

    /// <summary>Two Host lines.</summary>
    HostDuplicate = 16,

    /// <summary>Host is not uri-host [ ":" port ].</summary>
    HostInvalid = 17,

    /// <summary>Content-Length is not 1*DIGIT, or values differ.</summary>
    ContentLength = 18,

    /// <summary>Both Transfer-Encoding and Content-Length.</summary>
    TeAndCl = 19,

    /// <summary>Transfer-Encoding in HTTP/1.0.</summary>
    TeHttp10 = 20,

    /// <summary>chunked missing, repeated, or not final.</summary>
    TeNotChunked = 21,

    /// <summary>A coding not implemented: 501.</summary>
    TeUnknown = 22,

    /// <summary>An expectation other than 100-continue: 417.</summary>
    Expect = 23,

    /// <summary>A writer was given a field it owns, or a TE but a request's "trailers".</summary>
    FramingField = 24,

    /// <summary>A status outside 100-599, or a bad status-line.</summary>
    Status = 25,

    /// <summary>Malformed chunked framing.</summary>
    Chunk = 26,

    /// <summary>An authority with octets Host may not hold.</summary>
    Authority = 27,

    /// <summary>HPACK: index 0, or past both tables.</summary>
    HpackIndex = 28,

    /// <summary>HPACK: an integer past 2^32-1 or 5 continuation octets.</summary>
    HpackInteger = 29,

    /// <summary>HPACK: the block ends inside a representation.</summary>
    HpackTruncated = 30,

    /// <summary>HPACK: EOS in a string, or bad padding.</summary>
    HpackHuffman = 31,

    /// <summary>HPACK: a size update after a field, or above the limit.</summary>
    HpackSizeUpdate = 32,

    /// <summary>HPACK: a limit too large, or memory too small.</summary>
    HpackLimit = 33,

    /// <summary>HTTP/2: a pseudo-field unknown, repeated, a response's, after a regular field, or in trailers.</summary>
    H2Pseudo = 34,

    /// <summary>HTTP/2: :method, :scheme or :path (CONNECT: :authority) missing or empty.</summary>
    H2Missing = 35,

    /// <summary>HTTP/2: a connection-specific field, or TE other than "trailers".</summary>
    H2ConnectionField = 36,

    /// <summary>HTTP/2: :authority empty or not uri-host [ ":" port ], a CONNECT's without a port of 1-65535, or a Host naming another authority.</summary>
    H2Authority = 37,

    /// <summary>QPACK: a field section that cannot be decoded (QPACK_DECOMPRESSION_FAILED, a connection error).</summary>
    QpackDecompression = 38,

    /// <summary>QPACK: an encoder instruction refused (QPACK_ENCODER_STREAM_ERROR).</summary>
    QpackEncoderStream = 39,

    /// <summary>QPACK: a decoder instruction refused (QPACK_DECODER_STREAM_ERROR).</summary>
    QpackDecoderStream = 40,

    /// <summary>QPACK: a capacity or blocked count past its maximum, memory too small, or an undrained queue.</summary>
    QpackLimit = 41,

    /// <summary>QPACK: an integer past 62 bits, or a section of 2 GiB or more - one stream's error, the table intact.</summary>
    QpackTooLarge = 42,

    /// <summary>(M5's client, C5) A request that was not sent: its fields come to more than its server said that it takes.</summary>
    PeerFieldLimit = 43,

    /// <summary>A request-line longer than <see cref="H1Limits.MaxLine"/>: 414.</summary>
    LineTooLong = 44,
}

/// <summary>
/// httpasm_asn1 (httpasm.h): one element of an ASN.1 encoding as <see cref="Native.Asn1Read"/>
/// found it, 32 octets. <see cref="Content"/> points into the octets it was read from: the
/// element is only meaningful while those stay where they were (pinned, or native memory).
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Asn1Element
{
    /// <summary>The contents octets, inside the input.</summary>
    public byte* Content;

    /// <summary>Their count; for an indefinite length, the octets before its end-of-contents.</summary>
    public nuint ContentLength;

    /// <summary>The whole encoding's octets: identifier, length, contents, end-of-contents.</summary>
    public nuint Length;

    /// <summary>The class (bits 31-30), the constructed form (bit 29) and the number (bits 28-0).</summary>
    public uint Tag;

    /// <summary><see cref="Asn1.Indefinite"/> or 0.</summary>
    public uint Flags;
}

/// <summary>
/// httpasm_pem (httpasm.h): one PEM block as <see cref="Native.PemRead"/> found it, 32 octets.
/// <see cref="Label"/> points into the text, which must stay where it was.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct PemBlock
{
    /// <summary>The label, in the text.</summary>
    public byte* Label;

    /// <summary>Its octets.</summary>
    public nuint LabelLength;

    /// <summary>The octets decoded (on -2: the room they need).</summary>
    public nuint DerLength;

    /// <summary>The text's offset past the END boundary: where the next search starts.</summary>
    public nuint End;
}

/// <summary>
/// httpasm_private_key (httpasm.h): a private key as <see cref="Native.PrivateKeyLoad"/> prepared
/// it, 6888 octets. Its octets are the secret: a test zeroes them when it is done with real keys
/// only where it matters (these are test keys).
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct PrivateKey
{
    /// <summary>HTTPASM_KEY_*.</summary>
    public uint Kind;

    /// <summary>The modulus' or the curve's bits.</summary>
    public uint Bits;

    /// <summary>A PSS key's bound hash (HTTPASM_HASH_*), 0: any.</summary>
    public uint PssHash;

    /// <summary>A PSS key's salt length (0 when absent).</summary>
    public uint PssSalt;

    /// <summary>The public key's octets (0 for RSA).</summary>
    public uint PublicLength;

    /// <summary>Unused.</summary>
    public fixed uint Reserved[3];

    /// <summary>The public key: 04 || x || y, or the Edwards key's.</summary>
    public fixed byte Public[136];

    /// <summary>The prepared key of the kind.</summary>
    public fixed ulong Opaque[840];
}

/// <summary>
/// httpasm_certificate (httpasm.h): a certificate's parts as <see cref="Native.CertificateRead"/>
/// found them, 152 octets; every pointer points into the DER read.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Certificate
{
    /// <summary>tbsCertificate's whole encoding.</summary>
    public byte* Tbs;

    /// <summary>Its octets.</summary>
    public nuint TbsLength;

    /// <summary>serialNumber's contents.</summary>
    public byte* Serial;

    /// <summary>Their octets.</summary>
    public nuint SerialLength;

    /// <summary>The issuer's whole encoding.</summary>
    public byte* Issuer;

    /// <summary>Its octets.</summary>
    public nuint IssuerLength;

    /// <summary>The subject's whole encoding.</summary>
    public byte* Subject;

    /// <summary>Its octets.</summary>
    public nuint SubjectLength;

    /// <summary>subjectPublicKeyInfo's whole encoding.</summary>
    public byte* Spki;

    /// <summary>Its octets.</summary>
    public nuint SpkiLength;

    /// <summary>The Extensions SEQUENCE, whole, or null.</summary>
    public byte* Extensions;

    /// <summary>Its octets.</summary>
    public nuint ExtensionsLength;

    /// <summary>The outer signatureAlgorithm's whole encoding.</summary>
    public byte* SignatureAlgorithm;

    /// <summary>Its octets.</summary>
    public nuint SignatureAlgorithmLength;

    /// <summary>The signature's octets.</summary>
    public byte* Signature;

    /// <summary>Their count.</summary>
    public nuint SignatureLength;

    /// <summary>The validity's start, seconds since 1970-01-01T00:00:00Z.</summary>
    public long NotBefore;

    /// <summary>Its end.</summary>
    public long NotAfter;

    /// <summary>1, 2 or 3.</summary>
    public uint Version;

    /// <summary>HTTPASM_CERTIFICATE_* (M3 step 4b): 1 (UNSIGNED) for an RFC 9925 unsigned
    /// certificate, which a validator must never take in a path.</summary>
    public uint Flags;
}

/// <summary>httpasm_public_key (httpasm.h): a SubjectPublicKeyInfo's key, 2248 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct PublicKey
{
    /// <summary>HTTPASM_KEY_*.</summary>
    public uint Kind;

    /// <summary>The key's bits.</summary>
    public uint Bits;

    /// <summary>A PSS key's bound hash, 0: any.</summary>
    public uint PssHash;

    /// <summary>A PSS key's salt length.</summary>
    public uint PssSalt;

    /// <summary>The point's octets (0 for RSA).</summary>
    public uint PointLength;

    /// <summary>Unused.</summary>
    public fixed uint Reserved[3];

    /// <summary>A curve's 04 || x || y, or an Edwards key.</summary>
    public fixed byte Point[136];

    /// <summary>The RSA key prepared (httpasm_rsa_public_key, 2080 octets).</summary>
    public fixed ulong Rsa[260];
}

/// <summary>httpasm_trust_anchor (httpasm.h, M3 step 6b): one anchor as a store holds it, 2816 octets.
/// Read-only for callers.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct TrustAnchor
{
    /// <summary>XXH64 of its subject's canonical form.</summary>
    public ulong NameHash;

    /// <summary>The next anchor of its bucket, as its index + 1 (0: none).</summary>
    public uint Next;

    /// <summary>Reserved (0).</summary>
    public uint Flags;

    /// <summary>Its DER: the store's copy.</summary>
    public byte* Der;

    /// <summary>Its octets.</summary>
    public nuint DerLength;

    /// <summary>Reserved.</summary>
    public fixed ulong Reserved[4];

    /// <summary>Its parts: pointers into <see cref="Der"/>.</summary>
    public Certificate Certificate;

    /// <summary>Its extensions, read.</summary>
    public X509Extensions Extensions;

    /// <summary>Its key, prepared.</summary>
    public PublicKey Key;

    /// <summary>Reserved.</summary>
    public fixed ulong Reserved2[4];
}

/// <summary>httpasm_trust_store (httpasm.h, M3 step 6b): a store's layout and counts, 64 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct TrustStore
{
    /// <summary>The room init was given.</summary>
    public byte* Room;

    /// <summary>Its octets.</summary>
    public nuint Capacity;

    /// <summary>The buckets, at the room's start.</summary>
    public uint* Index;

    /// <summary>The DER copies' start.</summary>
    public byte* Der;

    /// <summary>The octets they take.</summary>
    public nuint DerUsed;

    /// <summary>The anchors' top: they grow down from it.</summary>
    public byte* Top;

    /// <summary>The anchors held.</summary>
    public uint Count;

    /// <summary>The index's buckets: a power of two.</summary>
    public uint Buckets;

    /// <summary>Certificates add_pem left out (no anchor, TRUSTED CERTIFICATE).</summary>
    public uint Skipped;

    /// <summary>Reserved.</summary>
    public uint Reserved;
}

/// <summary>httpasm_trust_query (httpasm.h, M3 step 6b): a search for one subject's anchors, 32 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct TrustQuery
{
    /// <summary>The Name sought, kept by pointer.</summary>
    public byte* Name;

    /// <summary>Its octets.</summary>
    public nuint NameLength;

    /// <summary>Its canonical form's XXH64.</summary>
    public ulong Hash;

    /// <summary>The next anchor to look at, as index + 1 (0: no more).</summary>
    public uint Next;

    /// <summary>Reserved.</summary>
    public uint Reserved;
}

/// <summary>httpasm_path_options (httpasm.h, M3 step 6c): what a path validation is asked, 48 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct PathOptions
{
    /// <summary>RFC 5280 6.1.1 (b): when, in seconds since 1970-01-01T00:00:00Z.</summary>
    public long Time;

    /// <summary>HTTPASM_PATH_*: initial-explicit-policy, -policy-mapping-inhibit, -any-policy-inhibit, the anchor as given.</summary>
    public uint Flags;

    /// <summary>One HTTPASM_EKU_* bit the end entity must be good for, or 0.</summary>
    public uint Purpose;

    /// <summary>(c) user-initial-policy-set: OBJECT IDENTIFIERs' whole DER, one after another; null: any-policy.</summary>
    public byte* Policies;

    /// <summary>Their octets.</summary>
    public nuint PoliciesLength;

    /// <summary>(6g) With HTTPASM_PATH_DEPTH: the most intermediate certificates a path may hold.</summary>
    public uint Depth;

    /// <summary>Reserved (0).</summary>
    public uint Reserved0;

    /// <summary>(7a) What each certificate's revocation status is judged by, or null: not judged.</summary>
    public Revocation* Revocation;
}

/// <summary>httpasm_path_policy (httpasm.h, M3 step 6c): one policy of a validated path's set, 16 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct PathPolicy
{
    /// <summary>The OBJECT IDENTIFIER's contents (in a certificate, or in the options' set).</summary>
    public byte* Id;

    /// <summary>Their octets.</summary>
    public nuint IdLength;
}

/// <summary>httpasm_path_result (httpasm.h, M3 step 6c): a path validation's answer, 32 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct PathResult
{
    /// <summary>HTTPASM_PATH_ERROR_*: 0 when the path is valid.</summary>
    public int Error;

    /// <summary>The certificate it concerns: 0 the end entity, count the anchor, -1 the path as a whole.</summary>
    public int Index;

    /// <summary>The user-constrained policy set (in the work room), or null when empty.</summary>
    public PathPolicy* Policies;

    /// <summary>Its entries.</summary>
    public uint PolicyCount;

    /// <summary>HTTPASM_PATH_ANY_POLICY: the set is every policy.</summary>
    public uint Flags;

    /// <summary>(7a) HTTPASM_PATH_ERROR_REVOKED: the entry's CRLReason; _REVOCATION_UNKNOWN: an
    /// HTTPASM_REVOCATION_WHY_*; 0 otherwise.</summary>
    public uint Reason;

    /// <summary>(7c) The index in the revocation block's responses of the one whose word the end entity's status took
    /// (an authentic revocation, or the newest current authentic hold or good), -1 when none did - no authentic
    /// current response named it, the newest said unknown, a CRL's listing overruled a good, or the end entity was
    /// not judged. A TLS client's test of a stapled response: it must be the one that answered (RFC 6066 8).</summary>
    public int Ocsp;
}

/// <summary>httpasm_chain_result (httpasm.h, M3 step 6d): a path building's answer, 64 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct ChainResult
{
    /// <summary>The verdict: on 0 the path found's (its policy set in the work room); on -1 why none is valid - its
    /// index a received certificate (0 the end entity), the received count for the anchor, -1 the path.</summary>
    public PathResult Path;

    /// <summary>On 0: the path's anchor (the store's); null otherwise.</summary>
    public TrustAnchor* Anchor;

    /// <summary>On 0: the path as indices into the received certificates, from the end entity up (in the work room);
    /// null otherwise.</summary>
    public uint* Order;

    /// <summary>On 0: the path's certificates (the anchor not counted).</summary>
    public uint Length;

    /// <summary>The paths httpasm_path_validate was asked about.</summary>
    public uint Validations;

    /// <summary>Reserved.</summary>
    public ulong Reserved;
}

/// <summary>httpasm_crl_record (httpasm.h, M3 step 7a): one CRL as a CRL store holds it, 456 octets. Read-only for
/// callers - path validation verifies the CRL's signature over the digest it keeps (a test that writes the digest is
/// the one way to show that).</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct CrlRecord
{
    /// <summary>XXH64 of its issuer's canonical form.</summary>
    public ulong NameHash;

    /// <summary>The next CRL of its bucket, as its index + 1 (0: none).</summary>
    public uint Next;

    /// <summary>HTTPASM_CRL_RECORD_*: 1 a delta CRL, 2 a tolerable MUST of RFC 5280 5 broken.</summary>
    public uint Flags;

    /// <summary>Its DER: the store's copy.</summary>
    public byte* Der;

    /// <summary>Its octets.</summary>
    public nuint DerLength;

    /// <summary>Its entries sorted by serial, in the store's own form.</summary>
    public void* Index;

    /// <summary>The entries: <see cref="Crl"/>'s count.</summary>
    public ulong IndexCount;

    /// <summary>Its parts: pointers into <see cref="Der"/>.</summary>
    public Crl Crl;

    /// <summary>Its extensions, read.</summary>
    public X509CrlExtensions Extensions;

    /// <summary>HTTPASM_HASH_* of its signature's digest, made once when added (3 SHA-256, 4 SHA-384, 5 SHA-512); 0
    /// when it has none - pure EdDSA signs the list itself, and an algorithm the library does not verify signs
    /// nothing it takes.</summary>
    public uint DigestHash;

    /// <summary>The digest's octets: 32, 48, 64.</summary>
    public uint DigestLength;

    /// <summary>The TBSCertList's digest under <see cref="DigestHash"/>: what validations verify the signature
    /// over.</summary>
    public fixed byte Digest[64];

    /// <summary>Reserved.</summary>
    public fixed ulong Reserved[2];
}

/// <summary>httpasm_crl_store (httpasm.h, M3 step 7a): a CRL store's layout and counts, 64 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct CrlStore
{
    /// <summary>The room init was given.</summary>
    public byte* Room;

    /// <summary>Its octets.</summary>
    public nuint Capacity;

    /// <summary>The buckets, at the room's start.</summary>
    public uint* Index;

    /// <summary>The DER copies' and the entry indexes' start.</summary>
    public byte* Data;

    /// <summary>The octets they take.</summary>
    public nuint DataUsed;

    /// <summary>The records' top: they grow down from it.</summary>
    public byte* Top;

    /// <summary>The CRLs held.</summary>
    public uint Count;

    /// <summary>The index's buckets: a power of two.</summary>
    public uint Buckets;

    /// <summary>CRLs add_pem left out (add's -1 and -3).</summary>
    public uint Skipped;

    /// <summary>Reserved.</summary>
    public uint Reserved;
}

/// <summary>httpasm_crl_query (httpasm.h, M3 step 7a): a search for one issuer's CRLs, 32 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct CrlQuery
{
    /// <summary>The Name sought, kept by pointer.</summary>
    public byte* Name;

    /// <summary>Its octets.</summary>
    public nuint NameLength;

    /// <summary>Its canonical form's XXH64.</summary>
    public ulong Hash;

    /// <summary>The next CRL to look at, as index + 1 (0: no more).</summary>
    public uint Next;

    /// <summary>Reserved.</summary>
    public uint Reserved;
}

/// <summary>httpasm_revocation (httpasm.h, M3 step 7a): what a validation judges revocation by, 64 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Revocation
{
    /// <summary>The CRLs consulted, or null: none (every status undetermined).</summary>
    public CrlStore* Crls;

    /// <summary>HTTPASM_REVOCATION_*: 1 the end entity alone, 2 soft.</summary>
    public uint Flags;

    /// <summary>Reserved (0).</summary>
    public uint Reserved0;

    /// <summary>(M3 step 7b) The OCSPResponses' DER, <see cref="OcspCount"/> of them, or null: none. Judged
    /// before the CRLs: an authorized single response of a certificate's CertID decides, a listing in an
    /// authentic CRL still revokes after its good.</summary>
    public byte** Ocsp;

    /// <summary>Their octets.</summary>
    public nuint* OcspLengths;

    /// <summary>Their count: 0 with <see cref="Ocsp"/> null, at most 64 (HTTPASM_REVOCATION_OCSP_MAX) - more,
    /// or a count without its arrays, is an argument the validation refuses (-2).</summary>
    public ulong OcspCount;

    /// <summary>(M3 step 7d) A second store searched with <see cref="Crls"/> as one store whose second half was added
    /// last (the online verification's cache), or null.</summary>
    public CrlStore* MoreCrls;

    /// <summary>Reserved (0).</summary>
    public fixed ulong Reserved[2];
}

/// <summary>
/// httpasm_tls13_record_key (httpasm.h): one direction's record protection under one traffic
/// secret, 1056 octets. Its octets are the secret; the tests make it with
/// <see cref="Native.Tls13RecordKeyInit"/> and read the sequence number and IV, and set
/// <see cref="Limit"/> or <see cref="Sequence"/> to reach the limits without sealing millions of
/// records.
/// </summary>
internal unsafe struct Tls13RecordKey
{
    /// <summary>The cipher suite's code (0x1301, 0x1302, 0x1303).</summary>
    public uint Suite;

    /// <summary>TLSInnerPlaintext's octets at most (2^14 + 1 after init).</summary>
    public uint Limit;

    /// <summary>The next record's sequence number.</summary>
    public ulong Sequence;

    /// <summary>The write IV.</summary>
    public fixed byte Iv[12];

    /// <summary>Unused.</summary>
    public uint Reserved;

    /// <summary>The AES-GCM key, or ChaCha20-Poly1305's 32 octets at its start.</summary>
    public AesGcmKey Aead;
}

/// <summary>
/// httpasm_tls_extensions (httpasm.h): an extension block as httpasm_tls_extensions_read found
/// it, 400 octets: each known extension's data and length by index (<see cref="TlsExtension"/>).
/// The data pointers point into the block given, valid while it is.
/// </summary>
internal unsafe struct TlsExtensions
{
    /// <summary>Bit i: the extension of index i was in the block.</summary>
    public ulong Present;

    /// <summary>The block's extensions, known or not.</summary>
    public uint Count;

    /// <summary>The type of its last one.</summary>
    public uint Last;

    /// <summary>Each present extension's data (a pointer, by index).</summary>
    public fixed ulong Data[38];

    /// <summary>And its octets.</summary>
    public fixed ushort Length[38];

    /// <summary>Unused.</summary>
    public fixed ushort Reserved[2];
}

/// <summary>
/// httpasm_tls13_hello (httpasm.h): a ClientHello or a ServerHello as httpasm_tls13_hello_read
/// found it, 464 octets; the pointers point into the body read.
/// </summary>
internal unsafe struct TlsHello
{
    /// <summary>The 32-octet random.</summary>
    public byte* Random;

    /// <summary>legacy_session_id, or a ServerHello's echo of it.</summary>
    public byte* SessionId;

    /// <summary>A ClientHello's cipher suites (pairs of octets).</summary>
    public byte* CipherSuites;

    /// <summary>A ClientHello's legacy_compression_methods.</summary>
    public byte* Compression;

    /// <summary>The extension block's first octet after its length, or null.</summary>
    public byte* ExtensionsBlock;

    /// <summary>The block's octets.</summary>
    public nuint ExtensionsLength;

    /// <summary>Octets of the cipher suites' list.</summary>
    public uint CipherSuitesLength;

    /// <summary>legacy_version, as read.</summary>
    public ushort LegacyVersion;

    /// <summary>A ServerHello's cipher suite.</summary>
    public ushort CipherSuite;

    /// <summary>legacy_session_id's length.</summary>
    public byte SessionIdLength;

    /// <summary>legacy_compression_methods' length.</summary>
    public byte CompressionLength;

    /// <summary>A ServerHello's legacy_compression_method.</summary>
    public byte CompressionMethod;

    /// <summary>1 for a HelloRetryRequest.</summary>
    public byte Retry;

    /// <summary>Unused.</summary>
    public fixed byte Reserved[4];

    /// <summary>Its extensions.</summary>
    public TlsExtensions Extensions;
}

/// <summary>The indexes of httpasm_tls_extensions (HTTPASM_TLS_EXT_*) and the types they stand
/// for, in index order: the tests' copy of the library's table.</summary>
internal static class TlsExtension
{
    /// <summary>Each index's extension type.</summary>
    public static readonly int[] Types =
        [0, 1, 5, 10, 11, 13, 14, 15, 16, 18, 19, 20, 21, 22, 23, 27, 28, 34, 35, 39, 41, 42, 43, 44, 45, 47, 48, 49, 50, 51, 52, 55, 56, 57, 58, 0xFD00, 0xFE0D, 0xFF01];

    /// <summary>HTTPASM_TLS_EXT_SERVER_NAME.</summary>
    public const int ServerName = 0;

    /// <summary>HTTPASM_TLS_EXT_SUPPORTED_GROUPS.</summary>
    public const int SupportedGroups = 3;

    /// <summary>HTTPASM_TLS_EXT_SIGNATURE_ALGORITHMS.</summary>
    public const int SignatureAlgorithms = 5;

    /// <summary>HTTPASM_TLS_EXT_ALPN.</summary>
    public const int Alpn = 8;

    /// <summary>HTTPASM_TLS_EXT_PRE_SHARED_KEY.</summary>
    public const int PreSharedKey = 20;

    /// <summary>HTTPASM_TLS_EXT_EARLY_DATA.</summary>
    public const int EarlyData = 21;

    /// <summary>HTTPASM_TLS_EXT_SUPPORTED_VERSIONS.</summary>
    public const int SupportedVersions = 22;

    /// <summary>HTTPASM_TLS_EXT_KEY_SHARE.</summary>
    public const int KeyShare = 29;

    /// <summary>The messages each index may appear in (HTTPASM_TLS_IN_* bits): RFC 9846 4.3's
    /// table and the IANA registry's TLS 1.3 column, TLS 1.2's extensions in a ClientHello only.</summary>
    public static readonly int[] Allowed =
    [
        1 | 4 | 16, 1 | 4, 1 | 16 | 8, 1 | 4, 1, 1 | 16, 1 | 4, 1 | 4, 1 | 4, 1 | 16 | 8, 1 | 4, 1 | 4, 1, 1, 1, 1 | 16, 1 | 4,
        1 | 16 | 8, 1, 1 | 4, 1 | 2, 1 | 4 | 32, 1 | 2 | 64, 1 | 64, 1, 1 | 16, 16, 1, 1 | 16, 1 | 2 | 64, 1 | 16 | 8, 1 | 4,
        1 | 4, 1 | 4, 1 | 4, 1, 1 | 64 | 4, 1,
    ];

    /// <summary>The index of a type, or -1 for one the library does not know.</summary>
    /// <param name="type">The extension type.</param>
    /// <returns>Its index.</returns>
    public static int IndexOf(int type) => Array.IndexOf(Types, type);
}

/// <summary>
/// httpasm_tls13_server_config (httpasm.h): a TLS 1.3 server's settings, 552 octets, shared by its
/// connections. The test fills the "in" fields (the key, the random source, the lists, the flags,
/// max_message, and for resumption the clock, the ticket keys or store, the replay filter and the
/// ticket counts) and httpasm_tls13_server_config_init fills the rest; the structure must stay
/// where it was initialized while connections use it (they keep a pointer to it, and read the
/// ticket keys and the replay filter through it on every handshake).
/// </summary>
internal unsafe struct TlsServerConfig
{
    /// <summary>In: the server's private key (a loaded httpasm_private_key), which must outlive
    /// the configuration.</summary>
    public PrivateKey* Key;

    /// <summary>In: the random source, int (*)(void *context, uint8_t *out, size_t length).</summary>
    public delegate* unmanaged<void*, byte*, nuint, int> Random;

    /// <summary>In: its first argument.</summary>
    public void* RandomContext;

    /// <summary>In: NamedGroups in the server's order.</summary>
    public fixed ushort Groups[16];

    /// <summary>In: how many; 0 asks for the library's order.</summary>
    public uint GroupCount;

    /// <summary>In: cipher suites in the server's order.</summary>
    public fixed ushort Suites[4];

    /// <summary>In: how many; 0 asks for the library's order.</summary>
    public uint SuiteCount;

    /// <summary>In: HTTPASM_TLS_CLIENT_AUTH_* and HTTPASM_TLS_SERVER_GROUP_ORDER.</summary>
    public uint Flags;

    /// <summary>In: the largest handshake message a connection gathers (0: 16,384).</summary>
    public uint MaxMessage;

    /// <summary>Out: the Certificate message, header and body, in the buffer given.</summary>
    public byte* Certificate;

    /// <summary>Out: its octets (or, after -3, the octets the buffer must hold).</summary>
    public nuint CertificateLength;

    /// <summary>Out: the HTTPASM_TLS_SCHEME_BIT_* of the schemes the key makes.</summary>
    public ulong Schemes;

    /// <summary>Out: the output span a connection needs at least.</summary>
    public nuint OutputMin;

    /// <summary>Out: a connection's memory: max_message plus output_min (and max_message again
    /// with client authentication or an SNI callback).</summary>
    public nuint Memory;

    /// <summary>In (4f): the SNI callback, int (*)(void *context, const uint8_t *name, size_t
    /// length, const config **config): 0 goes on with *config (another configuration switches
    /// the connection to it), an alert ends the handshake with it; null: every name is served by
    /// this configuration.</summary>
    public delegate* unmanaged<void*, byte*, nuint, TlsServerConfig**, int> Sni;

    /// <summary>In: its first argument.</summary>
    public void* SniContext;

    /// <summary>In (4f3, RFC 9345): a delegated credential's octets (the maker's, for the
    /// chain's leaf, role server), kept by pointer; null: none. Sent in place of the leaf's key to
    /// a client that offers delegated_credential with its schemes and, by the clock, while it has
    /// not expired.</summary>
    public byte* Dc;

    /// <summary>In: its octets (1 to <see cref="TlsEngine.DcMax"/>).</summary>
    public nuint DcLength;

    /// <summary>In (4e): the clock, uint64_t (*)(void *context), wall-clock milliseconds (0
    /// answered: none to read); required with tickets, which are judged by it (their ages, their
    /// lifetimes, the replay filter's windows).</summary>
    public delegate* unmanaged<void*, ulong> Time;

    /// <summary>In: its argument.</summary>
    public void* TimeContext;

    /// <summary>In: the keys that seal the engine's own tickets, or null; read under their
    /// sequence lock on every ticket, so they must outlive the configuration.</summary>
    public TicketKeys* TicketKeys;

    /// <summary>In: the caller's ticket store instead of sealed tickets, int64_t (*)(void
    /// *context, const state *, uint8_t *identity, size_t capacity): the identity's octets, or 0
    /// for no ticket (with <see cref="TicketTake"/>, or both null).</summary>
    public delegate* unmanaged<void*, TicketState*, byte*, nuint, long> TicketStore;

    /// <summary>In: its lookup, int (*)(void *context, const uint8_t *identity, size_t length,
    /// state *): 0 with the state written, or -1 for none.</summary>
    public delegate* unmanaged<void*, byte*, nuint, TicketState*, int> TicketTake;

    /// <summary>In: both callbacks' first argument.</summary>
    public void* TicketContext;

    /// <summary>In: the 0-RTT replay filter (required for 0-RTT unless the store is
    /// single-use).</summary>
    public Replay* Replay;

    /// <summary>In: a ticket's lifetime in seconds (0: 7,200; at most 604,800).</summary>
    public uint TicketLifetime;

    /// <summary>In: the 0-RTT octets a ticket allows (0: no 0-RTT).</summary>
    public uint MaxEarlyData;

    /// <summary>In: tickets after a full handshake (0: 2; at most 8).</summary>
    public byte Tickets;

    /// <summary>In: tickets after a resumed one (0: 1).</summary>
    public byte TicketsResumed;

    /// <summary>Unused.</summary>
    public fixed byte Reserved1[6];

    /// <summary>In (4f): the key log, void (*)(void *context, const char *label, const uint8_t
    /// client_random[32], const uint8_t *secret, size_t length): RFC 9850's labels, each secret as
    /// it is made; null: none. Never in production.</summary>
    public delegate* unmanaged<void*, byte*, byte*, byte*, nuint, void> KeyLog;

    /// <summary>In: its first argument.</summary>
    public void* KeyLogContext;

    /// <summary>In (4f): the protocols (a ProtocolNameList's contents, our order of preference),
    /// kept by pointer; null: none chosen.</summary>
    public byte* Alpn;

    /// <summary>In: their octets.</summary>
    public uint AlpnLength;

    /// <summary>In (4g, RFC 8879): <see cref="TlsEngine.CompressZlib"/> and its siblings - the
    /// Certificate message(s) precompressed in each at init, sent compressed to a client listing
    /// one, and a client's taken compressed; 0: none.</summary>
    public uint Compression;

    /// <summary>In (4f3): the credential's private key, with <see cref="Dc"/> (init checks it
    /// is the credential's key's half and makes its scheme).</summary>
    public PrivateKey* DcKey;

    /// <summary>Out: when the credential expires, seconds since 1970 (the leaf's notBefore +
    /// valid_time); 0 without one.</summary>
    public ulong DcExpiry;

    /// <summary>Out: its dc_cert_verify_algorithm (bits 0-15) and algorithm (16-31).</summary>
    public ulong DcSchemes;

    /// <summary>In (4f5): the ECH keys (httpasm_tls_ech_key[EchKeyCount]), or null.</summary>
    public TlsEchKey* EchKeys;

    /// <summary>In: their count (0 to 16).</summary>
    public ulong EchKeyCount;

    /// <summary>In: the ECHConfigList sent as retry_configs (required with keys).</summary>
    public byte* EchRetry;

    /// <summary>In: its octets.</summary>
    public ulong EchRetryLength;

    /// <summary>Out (4g): the first CompressedCertificate message init made, in the buffer after
    /// the Certificate message(s); the others follow in <see cref="CompressedLengths"/>' order;
    /// null: none.</summary>
    public byte* Compressed;

    /// <summary>Out: each message's octets, [variant * 3 + algorithm - 1] (a variant's bits: 1 the credential's, 4f3; 2
    /// stapled, 7c; 4 with our SCTs, 8c - 0 the plain Certificate message's); 0: not made.</summary>
    public fixed uint CompressedLengths[24];

    /// <summary>Out (7c): the octets the stapled variants add to their twins (each response's status_request: 8 and
    /// its octets); 0: none made. The stapled messages follow the others in the buffer.</summary>
    public ulong Stapled;

    /// <summary>In (6f): the trust store a client's chain must reach (the engine validates it,
    /// clientAuth, at the clock's time), or null: the chain is the caller's to judge. Needs
    /// client authentication's flags and a clock.</summary>
    public TrustStore* Trust;

    /// <summary>In (6f): the most certificates a peer's list may hold to be validated (1 to
    /// HTTPASM_CHAIN_MAX; 0: HTTPASM_TLS_CHAIN_DEFAULT); the validation room grows with it.</summary>
    public uint ChainMax;

    /// <summary>In (6f): the validation's HTTPASM_PATH_* flags.</summary>
    public uint VerifyFlags;

    /// <summary>In (6f): the user-initial-policy-set (OBJECT IDENTIFIERs' DER), or null.</summary>
    public byte* Policies;

    /// <summary>In (6f): its octets.</summary>
    public nuint PoliciesLength;

    /// <summary>In (7a): the CRL store each client chain's certificates are judged by (RFC 5280 6.3), or null: not
    /// judged. Needs <see cref="Trust"/>.</summary>
    public CrlStore* Crls;

    /// <summary>In (7a): HTTPASM_REVOCATION_END_ENTITY, _SOFT; nonzero needs <see cref="Crls"/> or (7c)
    /// HTTPASM_TLS_STATUS_REQUEST.</summary>
    public uint Revocation;

    /// <summary>Zero (init refuses other values).</summary>
    public uint Reserved6;

    /// <summary>In (7c): one OCSPResponse's DER per chain certificate given to init (the leaf's first; null for one
    /// with none), or null: no stapling. Copied into the stapled messages at init: nothing kept by pointer.</summary>
    public byte** Ocsp;

    /// <summary>In (7c): their octets (1 to HTTPASM_TLS_STAPLE_MAX; 0 for a null entry); null with
    /// <see cref="Ocsp"/> null.</summary>
    public nuint* OcspLengths;

    /// <summary>In (7d3): the validation's own search, called in httpasm_chain_verify's place (httpasm_chain_verify_fn:
    /// its arguments with <see cref="VerifyContext"/> first), or null: httpasm_chain_verify. Needs the trust store.</summary>
    public delegate* unmanaged<void*, ChainResult*, TrustStore*, byte**, nuint*, nuint, PathOptions*, void*, nuint, int> Verify;

    /// <summary>In (7d3): the search's first argument (null without <see cref="Verify"/>).</summary>
    public void* VerifyContext;

    /// <summary>In (7d3): the octets the search's work room needs for chain_max certificates (0: httpasm_chain_work's;
    /// at most HTTPASM_TLS_VERIFY_ROOM_MAX, 16 MiB); the connection's memory counts the larger.</summary>
    public nuint VerifyRoom;

    /// <summary>In (8b): the CT logs (each httpasm_ct_log_init made) a client's chain's SCTs are judged against once its path
    /// is valid, or null: CT not judged. Needs the trust store; our CertificateRequests then carry
    /// signed_certificate_timestamp. They must outlive the configuration's connections.</summary>
    public CtLog* CtLogs;

    /// <summary>In (8b): their count (0 with null; init refuses one without the other).</summary>
    public nuint CtLogCount;

    /// <summary>In (8b): the policy httpasm_ct_check applies, or null: its defaults (its reserved field zero).</summary>
    public CtPolicy* CtPolicy;

    /// <summary>In (8c): our SignedCertificateTimestampList (its TLS encoding: a 2-octet length, then each SCT with its
    /// own), sent in our leaf's CertificateEntry to a peer that offers signed_certificate_timestamp, or null; init copies
    /// it into the SCT twins (variants 4-7) and checks its shape (-2 otherwise).</summary>
    public byte* Scts;

    /// <summary>In (8c): its octets (3 to 65,537; 0 with null).</summary>
    public nuint SctsLength;
}

/// <summary>
/// httpasm_tls13_client_config (httpasm.h): a TLS 1.3 client's settings, 552 octets, laid out as
/// <see cref="TlsServerConfig"/> for every field both have (the library asserts the offsets,
/// the clock's included). The caller fills the "in" fields and httpasm_tls13_client_config_init
/// fills the rest; like the server's, it must stay where it was initialized while connections
/// use it.
/// </summary>
internal unsafe struct TlsClientConfig
{
    /// <summary>In: our key for client authentication, or null (a CertificateRequest is then
    /// declined with an empty Certificate); it must outlive the configuration.</summary>
    public PrivateKey* Key;

    /// <summary>In: the random source, int (*)(void *context, uint8_t *out, size_t length).</summary>
    public delegate* unmanaged<void*, byte*, nuint, int> Random;

    /// <summary>In: its first argument.</summary>
    public void* RandomContext;

    /// <summary>In: NamedGroups in our order (supported_groups).</summary>
    public fixed ushort Groups[16];

    /// <summary>In: how many; 0 asks for the library's order.</summary>
    public uint GroupCount;

    /// <summary>In: cipher suites in our order.</summary>
    public fixed ushort Suites[4];

    /// <summary>In: how many; 0 asks for the library's order.</summary>
    public uint SuiteCount;

    /// <summary>In: HTTPASM_TLS_CLIENT_POST_AUTH (<see cref="TlsEngine.ClientPostAuth"/>).</summary>
    public uint Flags;

    /// <summary>In: the largest handshake message a connection gathers (0: 16,384); it must also
    /// hold the shares' private parts, which wait in the peer-chain span for the ServerHello.</summary>
    public uint MaxMessage;

    /// <summary>Out: our Certificate message when a key and a chain were given, else null.</summary>
    public byte* Certificate;

    /// <summary>Out: its octets (or, after -3, the octets the buffer must hold).</summary>
    public nuint CertificateLength;

    /// <summary>Out: the HTTPASM_TLS_SCHEME_BIT_* of the schemes our key makes (0: no key).</summary>
    public ulong Schemes;

    /// <summary>Out: the output span a connection needs at least.</summary>
    public nuint OutputMin;

    /// <summary>Out: a connection's memory: two max_message spans plus output_min.</summary>
    public nuint Memory;

    /// <summary>In: key shares in the first ClientHello, for the first groups (1 to 4; 0: two, or
    /// one with a single group).</summary>
    public uint ShareCount;

    /// <summary>Unused.</summary>
    public uint Reserved0;

    /// <summary>Unused.</summary>
    public ulong Reserved;

    /// <summary>In (4f3): our delegated credential for client authentication (role client, for
    /// our chain's leaf), kept by pointer; null: none. Sent in place of our key when a
    /// CertificateRequest asks for one with its schemes.</summary>
    public byte* Dc;

    /// <summary>In: its octets.</summary>
    public nuint DcLength;

    /// <summary>In (4e): the clock, where the server configuration's is: sessions are saved
    /// and resumed by it (a ticket's age is its reading less the session's); without one, neither
    /// (session_save answers 0, client_init refuses a session with -2).</summary>
    public delegate* unmanaged<void*, ulong> Time;

    /// <summary>In: its argument.</summary>
    public void* TimeContext;

    /// <summary>In: ticket_request's new_session_count (with
    /// <see cref="TlsEngine.ClientTicketRequest"/>).</summary>
    public byte TicketsNew;

    /// <summary>In: its resumption_count.</summary>
    public byte TicketsResumed;

    /// <summary>Unused.</summary>
    public fixed byte Reserved1[6];

    /// <summary>Unused.</summary>
    public fixed ulong Reserved2[6];

    /// <summary>In (4f): the key log, where the server configuration's is; null: none.</summary>
    public delegate* unmanaged<void*, byte*, byte*, byte*, nuint, void> KeyLog;

    /// <summary>In: its first argument.</summary>
    public void* KeyLogContext;

    /// <summary>In (4f): the protocols offered (a ProtocolNameList's contents, our order), kept by
    /// pointer; null: none.</summary>
    public byte* Alpn;

    /// <summary>In: their octets.</summary>
    public uint AlpnLength;

    /// <summary>In (4g): the compression algorithms offered in our ClientHello (the server's
    /// Certificate taken compressed) and, with a key, ours precompressed for a request listing
    /// one; 0: none.</summary>
    public uint Compression;

    /// <summary>In (4f3): our credential's private key, with <see cref="Dc"/>.</summary>
    public PrivateKey* DcKey;

    /// <summary>Out: its expiry (seconds since 1970); 0 without one.</summary>
    public ulong DcExpiry;

    /// <summary>Out: its dc_cert_verify_algorithm and algorithm.</summary>
    public ulong DcSchemes;

    /// <summary>Zero (the server's ECH keys' place; init refuses other values).</summary>
    public fixed ulong Reserved5[4];

    /// <summary>Out (4g): our CompressedCertificate messages, as the server configuration's;
    /// null: none.</summary>
    public byte* Compressed;

    /// <summary>Out: their octets (twenty-four: eight variants, 7c's stapled twins and 8c's SCT twins among them).</summary>
    public fixed uint CompressedLengths[24];

    /// <summary>Out (7c): as the server configuration's.</summary>
    public ulong Stapled;

    /// <summary>In (6f): the trust store a server's chain must reach (the engine validates it,
    /// serverAuth, and holds its end entity to the connection's reference identity), or null.
    /// Needs a clock; every connection then needs a server_name or an identity.</summary>
    public TrustStore* Trust;

    /// <summary>In (6f): as the server configuration's.</summary>
    public uint ChainMax;

    /// <summary>In (6f): as the server configuration's.</summary>
    public uint VerifyFlags;

    /// <summary>In (6f): as the server configuration's.</summary>
    public byte* Policies;

    /// <summary>In (6f): its octets.</summary>
    public nuint PoliciesLength;

    /// <summary>In (7a): the CRL store each server chain's certificates are judged by, as the server
    /// configuration's.</summary>
    public CrlStore* Crls;

    /// <summary>In (7a): as the server configuration's.</summary>
    public uint Revocation;

    /// <summary>Zero (init refuses other values).</summary>
    public uint Reserved6;

    /// <summary>In (7c): our chain's OCSP responses, stapled when a server's CertificateRequest carries
    /// status_request; as the server configuration's (null without a key and chain).</summary>
    public byte** Ocsp;

    /// <summary>In (7c): their octets.</summary>
    public nuint* OcspLengths;

    /// <summary>In (7d3): as the server configuration's.</summary>
    public delegate* unmanaged<void*, ChainResult*, TrustStore*, byte**, nuint*, nuint, PathOptions*, void*, nuint, int> Verify;

    /// <summary>In (7d3): its first argument.</summary>
    public void* VerifyContext;

    /// <summary>In (7d3): as the server configuration's.</summary>
    public nuint VerifyRoom;

    /// <summary>In (8b): the CT logs a server's chain's SCTs are judged against (the certificate's own, the TLS
    /// extension's - our ClientHello offers it - and the staple's), or null; as the server configuration's.</summary>
    public CtLog* CtLogs;

    /// <summary>In (8b): their count.</summary>
    public nuint CtLogCount;

    /// <summary>In (8b): as the server configuration's.</summary>
    public CtPolicy* CtPolicy;

    /// <summary>In (8c): our SCTs, sent when a server's CertificateRequest carries signed_certificate_timestamp; null
    /// without a key and chain (init refuses one).</summary>
    public byte* Scts;

    /// <summary>In (8c): their octets.</summary>
    public nuint SctsLength;
}

/// <summary>
/// httpasm_tls_delegation (httpasm.h, 4f3): what httpasm_tls_delegated_credential_make signs, 96
/// octets. Read by the call alone.
/// </summary>
internal unsafe struct TlsDelegation
{
    /// <summary>The delegating end-entity certificate's DER (DelegationUsage and keyUsage's
    /// digitalSignature required).</summary>
    public byte* Certificate;

    /// <summary>Its octets.</summary>
    public nuint CertificateLength;

    /// <summary>Its private key.</summary>
    public PrivateKey* CertificateKey;

    /// <summary>The credential's SubjectPublicKeyInfo (DER): not rsaEncryption.</summary>
    public byte* PublicKey;

    /// <summary>Its octets.</summary>
    public nuint PublicKeyLength;

    /// <summary>The delegation's SignatureScheme (one the certificate's key makes).</summary>
    public uint Algorithm;

    /// <summary>The credential's own SignatureScheme (one its key makes; no rsa_pss_rsae_*).</summary>
    public uint DcCertVerifyAlgorithm;

    /// <summary>Seconds after the certificate's notBefore when it expires.</summary>
    public uint ValidTime;

    /// <summary><see cref="TlsEngine.DelegationServer"/> or <see cref="TlsEngine.DelegationClient"/>.</summary>
    public uint Role;

    /// <summary>The random source (RSASSA-PSS's salt, ECDSA's hedge).</summary>
    public delegate* unmanaged<void*, byte*, nuint, int> Random;

    /// <summary>Its first argument.</summary>
    public void* RandomContext;

    /// <summary>Seconds since 1970: neither expired nor past now + 7 days (0: not checked).</summary>
    public ulong Now;

    /// <summary>Zero.</summary>
    public fixed ulong Reserved[2];
}

/// <summary>
/// httpasm_hpke_params (httpasm.h, 4f4): an HPKE setup's inputs, 136 octets (struct size 40).
/// Every length goes with its pointer; the setup reads them during the call alone. The sender
/// reads Peer (pkR), Key (skS, auth modes) and Ikm or Random; the recipient Key (skR) and Peer
/// (pkS, auth modes); a field the role or mode does not read must be empty.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HpkeParams
{
    /// <summary>kem_id (HTTPASM_HPKE_KEM_*).</summary>
    public ushort Kem;

    /// <summary>kdf_id (HTTPASM_HPKE_KDF_*).</summary>
    public ushort Kdf;

    /// <summary>aead_id (HTTPASM_HPKE_AEAD_*, 0xFFFF export-only).</summary>
    public ushort Aead;

    /// <summary>The mode: 0 base, 1 psk, 2 auth, 3 auth_psk.</summary>
    public byte Mode;

    /// <summary>Zero.</summary>
    public byte Reserved0;

    /// <summary>info.</summary>
    public byte* Info;

    /// <summary>Its octets.</summary>
    public nuint InfoLength;

    /// <summary>The PSK (psk modes: 32 octets at least).</summary>
    public byte* Psk;

    /// <summary>Its octets.</summary>
    public nuint PskLength;

    /// <summary>psk_id (with the PSK only).</summary>
    public byte* PskId;

    /// <summary>Its octets.</summary>
    public nuint PskIdLength;

    /// <summary>The peer's public key (Npk octets).</summary>
    public byte* Peer;

    /// <summary>Its octets.</summary>
    public nuint PeerLength;

    /// <summary>Our private key (Nsk octets).</summary>
    public byte* Key;

    /// <summary>Its octets.</summary>
    public nuint KeyLength;

    /// <summary>The sender's ephemeral key material (Nsk octets at least), or null to draw.</summary>
    public byte* Ikm;

    /// <summary>Its octets.</summary>
    public nuint IkmLength;

    /// <summary>The random source (0 when filled), for the drawn ephemeral key.</summary>
    public delegate* unmanaged<void*, byte*, nuint, int> Random;

    /// <summary>Its context.</summary>
    public void* RandomContext;

    /// <summary>Zero.</summary>
    public fixed ulong Reserved[2];
}

/// <summary>
/// httpasm_hpke_context (httpasm.h, 4f4): a set-up HPKE context, 1160 octets (struct size 41):
/// the suite, the role, the AEAD's key and base_nonce, the sequence, exporter_secret, AES-GCM's
/// prepared key. The library's to write: tests read it, and write Sequence and Role only to reach
/// the sequence's end and refusals white-box.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HpkeContext
{
    /// <summary>kem_id.</summary>
    public ushort Kem;

    /// <summary>kdf_id.</summary>
    public ushort Kdf;

    /// <summary>aead_id.</summary>
    public ushort Aead;

    /// <summary>The mode.</summary>
    public byte Mode;

    /// <summary>1 sender, 2 recipient, 0 not set up (or wiped).</summary>
    public byte Role;

    /// <summary>Nk (0: export-only).</summary>
    public uint KeyLength;

    /// <summary>The KDF's Nh.</summary>
    public uint HashLength;

    /// <summary>The next message's sequence number.</summary>
    public ulong Sequence;

    /// <summary>base_nonce.</summary>
    public fixed byte BaseNonce[12];

    /// <summary>Zero.</summary>
    public uint Reserved;

    /// <summary>The AEAD's key (Nk octets used).</summary>
    public fixed byte Key[32];

    /// <summary>exporter_secret (Nh octets used).</summary>
    public fixed byte ExporterSecret[64];

    /// <summary>AES-GCM's prepared key.</summary>
    public AesGcmKey AeadKey;
}

/// <summary>
/// httpasm_tls_ech_key (httpasm.h, 4f5): one ECH key of a server's configuration, 32 octets
/// (struct size 42): an ECHConfig and its private key, both read on every hello naming its
/// config_id (native memory: they must not move while the configuration is used).
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct TlsEchKey
{
    /// <summary>The ECHConfig.</summary>
    public byte* Config;

    /// <summary>Its octets.</summary>
    public nuint ConfigLength;

    /// <summary>Its private key (Nsk octets).</summary>
    public byte* Key;

    /// <summary>Its octets.</summary>
    public nuint KeyLength;
}

/// <summary>
/// httpasm_tls_ech_config_params (httpasm.h, 4f5): what httpasm_tls_ech_config_make builds an
/// ECHConfig from, 80 octets (struct size 43). Read during the call alone.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct TlsEchConfigParams
{
    /// <summary>config_id.</summary>
    public byte ConfigId;

    /// <summary>maximum_name_length.</summary>
    public byte MaximumNameLength;

    /// <summary>kem_id.</summary>
    public ushort Kem;

    /// <summary>The suites' count (1 to 16,383).</summary>
    public uint SuiteCount;

    /// <summary>The suites: kdf_id, aead_id pairs (host order).</summary>
    public ushort* Suites;

    /// <summary>The private key (Nsk octets).</summary>
    public byte* Key;

    /// <summary>Its octets.</summary>
    public nuint KeyLength;

    /// <summary>public_name.</summary>
    public byte* PublicName;

    /// <summary>Its octets.</summary>
    public nuint PublicNameLength;

    /// <summary>ECHConfigExtension entries, or null.</summary>
    public byte* Extensions;

    /// <summary>Their octets.</summary>
    public nuint ExtensionsLength;

    /// <summary>Zero.</summary>
    public fixed ulong Reserved[2];
}

/// <summary>
/// httpasm_tls13_client_options (httpasm.h, 4f, 6f): what one client connection offers beyond its
/// configuration, 80 octets, httpasm_tls13_client_init's last argument (null: none of it). init
/// reads it whole and keeps what it needs; only the session must outlive the handshake.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct TlsClientOptions
{
    /// <summary>A session httpasm_tls13_session_save wrote, or null.</summary>
    public byte* Session;

    /// <summary>Its octets.</summary>
    public nuint SessionLength;

    /// <summary>The server's DNS name (not NUL-terminated), or null for no server_name.</summary>
    public byte* ServerName;

    /// <summary>Its octets (1 to 253).</summary>
    public nuint ServerNameLength;

    /// <summary>HTTPASM_TLS_RESUME_EARLY_DATA.</summary>
    public uint Flags;

    /// <summary>Zero.</summary>
    public uint Reserved0;

    /// <summary>Zero (init refuses other values).</summary>
    /// <summary>(4f5) An ECHConfigList to offer the first usable config of, or null.</summary>
    public byte* EchConfigs;

    /// <summary>Its octets.</summary>
    public nuint EchConfigsLength;

    /// <summary>(6f) The reference identity a validating connection holds the server's end entity
    /// to - a host as httpasm_identity_host takes it (a DNS name, an IPv4 address, an IPv6 address
    /// bare or bracketed) - or null: the server_name is the reference.</summary>
    public byte* Identity;

    /// <summary>Its octets (1 to 255).</summary>
    public nuint IdentityLength;

    /// <summary>Zero.</summary>
    public ulong Reserved;
}

/// <summary>
/// httpasm_tls13_ticket_keys (httpasm.h): a server's ticket keys, 112 octets, the caller's memory.
/// Configurations point at it and every connection reads it under its sequence lock, so a key
/// added (httpasm_tls13_ticket_keys_add) while handshakes run never stops them; start it zeroed.
/// </summary>
internal unsafe struct TicketKeys
{
    /// <summary>Odd while a key is being added (readers then try again).</summary>
    public ulong Sequence;

    /// <summary>Keys held: 0, 1 or 2.</summary>
    public uint Count;

    /// <summary>Unused.</summary>
    public uint Reserved;

    /// <summary>[0..16) the current key's name, [16..32) the previous one's.</summary>
    public fixed byte Names[32];

    /// <summary>Their secrets, 32 octets each.</summary>
    public fixed byte Secrets[64];
}

/// <summary>
/// httpasm_tls13_ticket_state (httpasm.h): what a ticket stands for, 192 octets: sealed into the
/// engine's tickets, or handed to and taken back from the caller's store. Its fields before
/// <see cref="Psk"/> are what the engine judges a ticket by; the PSK is a secret.
/// </summary>
internal unsafe struct TicketState
{
    /// <summary>HTTPASM_TLS_TICKET_VERSION (2): another is passed over.</summary>
    public byte Version;

    /// <summary>HTTPASM_TLS_TICKET_* (<see cref="TlsEngine.TicketEarlyData"/>,
    /// <see cref="TlsEngine.TicketClientAuth"/>).</summary>
    public byte Flags;

    /// <summary>The suite of the connection that issued it.</summary>
    public ushort Suite;

    /// <summary>Its ticket_age_add.</summary>
    public uint AgeAdd;

    /// <summary>When it was issued: the server's clock (ms).</summary>
    public ulong Created;

    /// <summary>Its ticket_lifetime (s).</summary>
    public uint Lifetime;

    /// <summary>Its 0-RTT allowance (0: none).</summary>
    public uint MaxEarlyData;

    /// <summary>CLIENT_AUTH: the SHA-256 of the client's leaf certificate.</summary>
    public fixed byte ClientLeaf[32];

    /// <summary>When the full handshake behind it authenticated (the server's clock, ms), carried
    /// through resumptions: nothing resumes seven days past it (RFC 9846 4.7.1-15). Footgun: a
    /// store's state of 0 here is seven days past the epoch - passed over.</summary>
    public ulong Authenticated;

    /// <summary>(4f) SHA-256 of the server_name it was issued under, ASCII letters lowered (zeros:
    /// none): the server takes it back under that name alone.</summary>
    public fixed byte ServerName[32];

    /// <summary>(4f) SHA-256 of the protocol negotiated (zeros: none): 0-RTT under it alone.</summary>
    public fixed byte Alpn[32];

    /// <summary>(M4 step 3) A QUIC ticket's (HTTPASM_TLS_TICKET_QUIC): SHA-256's first 16 octets over the issuing
    /// server's early-data context; zero for a ticket issued over TCP.</summary>
    public fixed byte QuicContext[16];

    /// <summary>The PSK, the suite's hash's length used.</summary>
    public fixed byte Psk[48];
}

/// <summary>
/// httpasm_tls13_replay (httpasm.h): the 0-RTT replay filter's 64-octet header; its slots (8 octets
/// each, a power of two of them) follow it in the caller's memory, so the tests allocate the
/// header and the slots as one block.
/// </summary>
internal unsafe struct Replay
{
    /// <summary>Init's time (ms).</summary>
    public ulong Start;

    /// <summary>The freshness check's bound (ms).</summary>
    public ulong Tolerance;

    /// <summary>A generation's length: twice the tolerance.</summary>
    public ulong Generation;

    /// <summary>The slots' count less one.</summary>
    public ulong Mask;

    /// <summary>Unused.</summary>
    public fixed ulong Reserved[4];
}

/// <summary>httpasm_tls13_event (httpasm.h): what httpasm_tls13_receive reports, 32 octets.</summary>
internal unsafe struct TlsEvent
{
    /// <summary>HTTPASM_TLS_EVENT_* (<see cref="TlsEngine"/>).</summary>
    public uint Kind;

    /// <summary>FAILED: the alert's description.</summary>
    public uint Alert;

    /// <summary>DATA: the plaintext, inside the input given.</summary>
    public byte* Data;

    /// <summary>DATA: its octets.</summary>
    public nuint Length;

    /// <summary>FAILED: HTTPASM_TLS_EVENT_PEER when the peer sent the alert.</summary>
    public uint Flags;

    /// <summary>Unused.</summary>
    public uint Reserved;
}

/// <summary>httpasm_tls13_connection (httpasm.h): one connection's state, 3,992 octets, opaque (M2 step 6: the
/// KeyUpdate epoch, octet 3,856; 6f: the validation room's pointer, 3,864, and its verdict, 3,872; M4 step 3: the QUIC
/// span's pointer, octet 3,984).</summary>
internal unsafe struct TlsConnection
{
    /// <summary>The state (its secrets included: httpasm_tls13_wipe it): 3,992 octets since M4 step 3 (its last
    /// qword the QUIC span's pointer, 0 for a record connection), 3,984 from M3 step 9.</summary>
    public fixed ulong Opaque[499];
}

/// <summary>
/// Offsets of the httpasm_tls13_connection fields the white-box tests of what the engine forgets read (RFC 9846 6;
/// the TLS 1.2 key exchange's private parts). The C header keeps the connection opaque: httpasm_abi.inc's struc is the
/// source, and a layout change there must move these too - a stale offset reads other octets, which those tests then
/// judge wrongly (the connection's size, which <see cref="TlsConnection"/> pins, changes with most such edits).
/// </summary>
internal static class TlsConnectionLayout
{
    /// <summary>.secret: the handshake secret, then the master secret (48 octets; .client_handshake, .client_secret,
    /// .server_secret, .exporter and .resumption follow it, 48 each).</summary>
    public const int Secret = 344;

    /// <summary>.client_handshake: a TLS 1.2 client keeps the server's ECDHE point here (its length octet first) from
    /// the ServerKeyExchange to its ClientKeyExchange - public, not a secret.</summary>
    public const int ClientHandshake = 392;

    /// <summary>.peer: the peer-chain span's pointer, .peer_capacity's 8 octets after it.</summary>
    public const int Peer = 2752;

    /// <summary>.client_random (32 octets).</summary>
    public const int ClientRandom = 3008;

    /// <summary>.psk: a client's session PSK (48 octets) from client_init to the ServerHello's handling - a TLS 1.2
    /// session's master secret moves to .secret when it resumes, and the field is wiped either way.</summary>
    public const int Psk = 3040;

    /// <summary>.server_random (32 octets; M3 step 9).</summary>
    public const int ServerRandom = 3880;

    /// <summary>.kex_private: a TLS 1.2 ECDHE share's private parts (72 octets, the connection's last) - a server's
    /// from its ServerKeyExchange to the client's ClientKeyExchange, a client's while it makes its ClientKeyExchange;
    /// zeros otherwise.</summary>
    public const int KexPrivate = 3912;

    /// <summary>.kex_private's octets.</summary>
    public const int KexPrivateLength = 72;
}

/// <summary>The engine's constants (httpasm.h): NamedGroups, SignatureSchemes, their bits, the
/// configuration's flags and the events.</summary>
internal static class TlsEngine
{
    /// <summary>secp256r1.</summary>
    public const ushort Secp256r1 = 0x0017;

    /// <summary>secp384r1.</summary>
    public const ushort Secp384r1 = 0x0018;

    /// <summary>secp521r1.</summary>
    public const ushort Secp521r1 = 0x0019;

    /// <summary>x25519.</summary>
    public const ushort X25519 = 0x001D;

    /// <summary>x448.</summary>
    public const ushort X448 = 0x001E;

    /// <summary>ffdhe2048 (ffdhe3072 to ffdhe8192 follow it, one apart).</summary>
    public const ushort Ffdhe2048 = 0x0100;

    /// <summary>SecP256r1MLKEM768 (RFC 10024).</summary>
    public const ushort Secp256r1MlKem768 = 0x11EB;

    /// <summary>X25519MLKEM768.</summary>
    public const ushort X25519MlKem768 = 0x11EC;

    /// <summary>SecP384r1MLKEM1024.</summary>
    public const ushort Secp384r1MlKem1024 = 0x11ED;

    /// <summary>The library's group order, as httpasm_tls13_server_config_init fills it.</summary>
    public static readonly ushort[] DefaultGroups =
        [X25519MlKem768, X25519, Secp256r1, X448, Secp384r1, Secp521r1, Secp256r1MlKem768, Secp384r1MlKem1024, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104];

    /// <summary>The library's suite order.</summary>
    public static readonly ushort[] DefaultSuites = [0x1301, 0x1302, 0x1303];

    /// <summary>HTTPASM_TLS_CLIENT_AUTH_REQUEST.</summary>
    public const uint ClientAuthRequest = 1;

    /// <summary>HTTPASM_TLS_CLIENT_AUTH_REQUIRE.</summary>
    public const uint ClientAuthRequire = 2;

    /// <summary>HTTPASM_TLS_CLIENT_AUTH_POST (M2 step 6d): the peer-chain span kept and nothing
    /// asked in the handshake - a certificate asked for only after it, by
    /// httpasm_tls13_request_certificate (RFC 9846 4.7.2 alone).</summary>
    public const uint ClientAuthPost = 512;

    /// <summary>HTTPASM_TLS_SERVER_GROUP_ORDER: the server's first group the client supports,
    /// even at the cost of a HelloRetryRequest.</summary>
    public const uint ServerGroupOrder = 4;

    /// <summary>HTTPASM_TLS_LEGACY_PKCS1 (a server configuration's flag, RFC 9963): the legacy
    /// RSASSA-PKCS1-v1_5 code points listed in every CertificateRequest and taken in a client's
    /// CertificateVerify.</summary>
    public const uint LegacyPkcs1 = 32;

    /// <summary>HTTPASM_TLS_DELEGATED_CREDENTIALS (a server configuration's flag, RFC 9345
    /// 4.1.2): every CertificateRequest carries delegated_credential, and a client's credential
    /// is taken (a clock required).</summary>
    public const uint DelegatedCredentials = 64;

    /// <summary>HTTPASM_TLS_CLIENT_DELEGATED_CREDENTIALS (a client configuration's flag, RFC 9345
    /// 4.1.1): the ClientHello offers delegated_credential, and a server's credential is taken
    /// (a clock required).</summary>
    public const uint ClientDelegatedCredentials = 128;

    /// <summary>HTTPASM_TLS_DC_MAX: a credential's octets at most.</summary>
    public const int DcMax = 65531;

    /// <summary>HTTPASM_TLS_DC_VALIDITY_MAX: seconds a credential may expire ahead at most.</summary>
    public const long DcValidityMax = 604800;

    /// <summary>HTTPASM_TLS_DELEGATION_SERVER: a server's credential.</summary>
    public const uint DelegationServer = 0;

    /// <summary>HTTPASM_TLS_DELEGATION_CLIENT: a client's credential.</summary>
    public const uint DelegationClient = 1;

    /// <summary>HTTPASM_TLS_CLIENT_ECH (4f5): a client configuration whose connections may offer ECH.</summary>
    public const uint ClientEch = 256;

    /// <summary>HTTPASM_TLS_CLIENT_EXACT_CLOCK: the client's clock reads exact milliseconds (a test's simulated
    /// clock), so a ticket's age goes as the readings' difference; without it, 1 ms less (a floored clock's).</summary>
    public const uint ClientExactClock = 1024;

    /// <summary>HTTPASM_TLS_STATUS_REQUEST (M3 7c): both configurations' flag - ask the peer for its certificates' OCSP
    /// status (a client's ClientHello offers status_request, a server's CertificateRequests carry it empty) and judge
    /// what it staples; needs the trust store.</summary>
    public const uint StatusRequest = 2048;

    /// <summary>HTTPASM_TLS_CT_SOFT (M3 8b): both configurations' flag - a peer's chain whose SCTs do not comply with the
    /// CT policy is recorded (httpasm_tls13_peer_ct), not refused; needs ct_logs.</summary>
    public const uint CtSoft = 4096;

    /// <summary>HTTPASM_TLS_TLS13_ONLY (M3 step 9): both configurations' flag - TLS 1.3 alone: a server answers a hello
    /// that offers TLS 1.2 and not 1.3 protocol_version, a client offers 1.3 alone.</summary>
    public const uint Tls13Only = 8192;

    /// <summary>HTTPASM_TLS_TLS12_ONLY (M3 step 9): a server configuration's flag - TLS 1.2 alone: a hello offering 1.2
    /// answered in 1.2 even beside 1.3 (no downgrade sentinel), one offering 1.3 alone protocol_version; refused beside
    /// TLS13_ONLY, beside ECH keys, and on a client's configuration.</summary>
    public const uint Tls12Only = 16384;

    /// <summary>HTTPASM_TLS_STAPLE_MAX (7c): a stapled OCSPResponse's octets at most (its status_request within a
    /// CertificateEntry's extensions&lt;0..2^16-1&gt;).</summary>
    public const int StapleMax = 65527;

    /// <summary>bad_certificate_status_response (RFC 6066 8, 113): a stapled response that is not satisfactory.</summary>
    public const uint BadCertificateStatusResponse = 113;

    /// <summary>HTTPASM_TLS_GREASE_ECH: an options flag - GREASE ECH without configurations.</summary>
    public const uint GreaseEch = 2;

    /// <summary>HTTPASM_TLS_ALERT_ECH_REQUIRED: a client's alert when its ECH was rejected.</summary>
    public const uint AlertEchRequired = 121;

    /// <summary>HTTPASM_TLS_ECH_VERSION: ECHConfig.version and the extension's type.</summary>
    public const ushort EchVersion = 0xFE0D;

    /// <summary>httpasm_tls13_ech's answers: none, accepted, rejected (-1: undecided).</summary>
    public const int EchNone = 0, EchAccepted = 1, EchRejected = 2;

    /// <summary>HTTPASM_TLS_CLIENT_POST_AUTH (a client configuration's flag): post_handshake_auth
    /// offered, and a server's later CertificateRequest answered (or declined without a key).</summary>
    public const uint ClientPostAuth = 8;

    /// <summary>HTTPASM_TLS_CLIENT_TICKET_REQUEST (a client configuration's flag): ticket_request
    /// (RFC 9149) sent with the configuration's TicketsNew and TicketsResumed.</summary>
    public const uint ClientTicketRequest = 16;

    /// <summary>HTTPASM_TLS_RESUME_EARLY_DATA (httpasm_tls13_client_options.flags): with a session
    /// that allows it, 0-RTT is offered.</summary>
    public const uint ResumeEarlyData = 1;

    /// <summary>HTTPASM_TLS_SERVER_NAME_MAX: a client's server_name, octets at most.</summary>
    public const int ServerNameMax = 253;

    /// <summary>HTTPASM_TLS_HOST_NAME_MAX: a host_name a server takes, octets at most.</summary>
    public const int HostNameMax = 255;

    /// <summary>HTTPASM_TLS_TICKET_VERSION: a ticket state's version (2: 4f's, with the server
    /// name and the protocol).</summary>
    public const byte TicketVersion = 2;

    /// <summary>HTTPASM_TLS_TICKET_EARLY_DATA: a ticket state's flag, 0-RTT allowed.</summary>
    public const byte TicketEarlyData = 1;

    /// <summary>HTTPASM_TLS_TICKET_CLIENT_AUTH: a ticket state's flag, the client
    /// authenticated (its leaf's hash is in the state).</summary>
    public const byte TicketClientAuth = 2;

    /// <summary>HTTPASM_TLS_TICKET_VERIFIED (6f): the engine validated the peer's chain - a server's
    /// ticket, the client's (with <see cref="TicketClientAuth"/>); a client's session, the server's
    /// for its identity hash.</summary>
    public const byte TicketVerified = 4;

    /// <summary>HTTPASM_TLS_TICKET_CT (M3 8b): beside <see cref="TicketVerified"/>, the engine judged that chain's SCTs
    /// compliant - here or behind the session or ticket resumed; a configuration with ct_logs resumes only so (a client's
    /// init answers -2 for a session without it; a server passes such a ticket over).</summary>
    public const byte TicketCt = 8;

    /// <summary>HTTPASM_TLS_TICKET_TLS12 (M3 step 9): a TLS 1.2 session's state (RFC 5077's ticket) - its PSK the master
    /// secret (48 octets), its suite TLS 1.2's. Resumed by TLS 1.2 alone: a TLS 1.3 server passes it over as a PSK, and a
    /// TLS 1.2 one passes over a state without it.</summary>
    public const byte TicketTls12 = 16;

    /// <summary>HTTPASM_TLS_CHAIN_DEFAULT (6f): a configuration's chain_max when 0.</summary>
    public const int ChainDefault = 16;

    /// <summary>HTTPASM_TLS_TICKET_LENGTH: a ticket the engine seals (name 16, salt 16, state 192,
    /// tag 16).</summary>
    public const int TicketLength = 240;

    /// <summary>HTTPASM_TLS_SESSION_HEADER: a client session's octets before its ticket (218 since 6f:
    /// the reference identity's hash).</summary>
    public const int SessionHeader = 218;

    /// <summary>HTTPASM_TLS_IDENTITY_MAX: a ticket store's identity, octets at most.</summary>
    public const int IdentityMax = 1024;

    /// <summary>HTTPASM_TLS_TICKETS_MAX: tickets after one handshake, at most.</summary>
    public const int TicketsMax = 8;

    /// <summary>HTTPASM_TLS_REPLAY_MIN: a replay filter's octets at least.</summary>
    public const int ReplayMin = 128;

    /// <summary>HTTPASM_TLS_REPLAY_TOLERANCE_MAX: its tolerance (ms) at most, a day.</summary>
    public const ulong ReplayToleranceMax = 86_400_000;

    /// <summary>HTTPASM_TLS_EVENT_NONE.</summary>
    public const uint EventNone = 0;

    /// <summary>HTTPASM_TLS_EVENT_CONNECTED.</summary>
    public const uint EventConnected = 1;

    /// <summary>HTTPASM_TLS_EVENT_DATA.</summary>
    public const uint EventData = 2;

    /// <summary>HTTPASM_TLS_EVENT_CLOSED.</summary>
    public const uint EventClosed = 3;

    /// <summary>HTTPASM_TLS_EVENT_FAILED.</summary>
    public const uint EventFailed = 4;

    /// <summary>HTTPASM_TLS_EVENT_AUTHENTICATED: the client answered a post-handshake
    /// CertificateRequest (its chain: httpasm_tls13_peer_certificates).</summary>
    public const uint EventAuthenticated = 5;

    /// <summary>HTTPASM_TLS_EVENT_TICKET (a client's): NewSessionTicket(s) came, the event's
    /// length of them, each httpasm_tls13_session_save's until the next receive.</summary>
    public const uint EventTicket = 6;

    /// <summary>HTTPASM_TLS_EVENT_EARLY_DATA (a server's): 0-RTT application data, replayable.</summary>
    public const uint EventEarlyData = 7;

    /// <summary>HTTPASM_TLS_EVENT_PEER: a failure's alert was the peer's.</summary>
    public const uint EventPeer = 1;

    /// <summary>HTTPASM_TLS_EVENT_RESUMED: CONNECTED's flag, a PSK from a ticket was taken.</summary>
    public const uint EventResumed = 2;

    /// <summary>HTTPASM_TLS_EVENT_EARLY_ACCEPTED: CONNECTED's flag, 0-RTT offered and accepted.</summary>
    public const uint EventEarlyAccepted = 4;

    /// <summary>HTTPASM_TLS_EVENT_EARLY_REJECTED: CONNECTED's flag, 0-RTT offered and rejected.</summary>
    public const uint EventEarlyRejected = 8;

    /// <summary>HTTPASM_TLS_QUIC (M4 step 3): either configuration's flag - its connections are QUIC's (started by
    /// httpasm_tls13_quic_*_init, their handshake bytes by level); TLS 1.3 alone, protocols required.</summary>
    public const uint Quic = 32768;

    /// <summary>HTTPASM_TLS_NO_ALT_SVC: a server configuration's flag, over TCP - the name that it serves has no HTTP/3, and its clients are not offered any by a server that has.</summary>
    public const uint NoAltSvc = 65536;

    /// <summary>HTTPASM_TLS_TICKET_QUIC (M4 step 3): a ticket state's flag, issued over QUIC (its quic_context the
    /// server's early-data context's hash; its 0-RTT taken back over QUIC under the same context alone).</summary>
    public const byte TicketQuic = 32;

    /// <summary>HTTPASM_QUIC_INITIAL: the Initial encryption level (RFC 9001 4.1.3), the hellos'.</summary>
    public const int QuicInitial = 0;

    /// <summary>HTTPASM_QUIC_EARLY: 0-RTT's level (a secret alone, no CRYPTO data).</summary>
    public const int QuicEarly = 1;

    /// <summary>HTTPASM_QUIC_HANDSHAKE.</summary>
    public const int QuicHandshake = 2;

    /// <summary>HTTPASM_QUIC_APPLICATION: 1-RTT's level (tickets after the handshake).</summary>
    public const int QuicApplication = 3;

    /// <summary>HTTPASM_QUIC_PROTOCOL_VIOLATION (RFC 9000 20.1): a failed QUIC connection's event.alert.</summary>
    public const uint QuicProtocolViolation = 0x0a;

    /// <summary>HTTPASM_QUIC_TRANSPORT_PARAMETER_ERROR (RFC 9000 20.1): the peer's parameters past our room.</summary>
    public const uint QuicTransportParameterError = 0x08;

    /// <summary>HTTPASM_QUIC_CRYPTO_ERROR (RFC 9001 4.8): 0x0100 plus a TLS alert.</summary>
    public const uint QuicCryptoError = 0x100;

    /// <summary>HTTPASM_TLS_QUIC_PARAMS_MAX: transport parameters, octets at most (ours and the peer's).</summary>
    public const int QuicParamsMax = 2048;

    /// <summary>quic_transport_parameters' extension type (RFC 9001 8.2).</summary>
    public const ushort ExtensionQuicTransportParameters = 0x0039;

    /// <summary>HTTPASM_TLS_EVENT_VERIFIED (6f): CONNECTED's and AUTHENTICATED's flag, the engine
    /// validated the peer's chain (here, or behind the session or ticket resumed).</summary>
    public const uint EventVerified = 16;

    /// <summary>HTTPASM_TLS_EVENT_SESSION (M3 step 9): a TLS 1.2 client's CONNECTED flag - the server's
    /// NewSessionTicket made a session, which httpasm_tls13_session_save's index 0 writes until the next receive
    /// call (the event's length is then 1). TLS 1.3's tickets come as TICKET events instead.</summary>
    public const uint EventSession = 32;

    /// <summary>HTTPASM_TLS_EVENT_RENEGOTIATION (M3 step 9): NONE's flag - the record asked a connected TLS 1.2
    /// connection to renegotiate (a server's ClientHello, a client's HelloRequest) and the engine refused it with its
    /// warning no_renegotiation; the connection goes on unless the protocol over it makes that an error (HTTP/2: RFC
    /// 9113 9.2.1's PROTOCOL_ERROR, which the server's driver raises).</summary>
    public const uint EventRenegotiation = 64;

    /// <summary>HTTPASM_TLS_COMPRESSED_CERTIFICATE (RFC 8879 4): the handshake message a
    /// compressed Certificate travels in.</summary>
    public const byte CompressedCertificate = 25;

    /// <summary>HTTPASM_TLS_COMPRESS_ZLIB (4g): a configuration's compression bit for zlib (1).</summary>
    public const uint CompressZlib = 1 << 1;

    /// <summary>HTTPASM_TLS_COMPRESS_BROTLI: brotli (2).</summary>
    public const uint CompressBrotli = 1 << 2;

    /// <summary>HTTPASM_TLS_COMPRESS_ZSTD: zstd (3).</summary>
    public const uint CompressZstd = 1 << 3;

    /// <summary>HTTPASM_TLS_COMPRESS_ALL: the three.</summary>
    public const uint CompressAll = CompressZlib | CompressBrotli | CompressZstd;

    /// <summary>HTTPASM_TLS_COMPRESSED_HEAD: a CompressedCertificate's octets before its data
    /// (the header, the algorithm, uncompressed_length, the data's length).</summary>
    public const int CompressedHead = 12;

    /// <summary>The SignatureSchemes by their bit in httpasm_tls13_server_config.schemes, in bit
    /// order (rsa_pss_rsae_sha256 .. ed448).</summary>
    public static readonly ushort[] SchemeBits = [0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B, 0x0403, 0x0503, 0x0603, 0x0807, 0x0808];
}

/// <summary>httpasm.h's ASN.1 constants: the rules, the tag's bits, the universal types the reader checks.</summary>
internal static class Asn1
{
    /// <summary>HTTPASM_ASN1_DER: X.690's clauses 8, 10 and 11.</summary>
    public const int Der = 0;

    /// <summary>HTTPASM_ASN1_BER: clause 8 alone.</summary>
    public const int Ber = 1;

    /// <summary>HTTPASM_ASN1_APPLICATION.</summary>
    public const uint Application = 0x40000000;

    /// <summary>HTTPASM_ASN1_CONTEXT.</summary>
    public const uint Context = 0x80000000;

    /// <summary>HTTPASM_ASN1_PRIVATE.</summary>
    public const uint Private = 0xC0000000;

    /// <summary>HTTPASM_ASN1_CONSTRUCTED.</summary>
    public const uint Constructed = 0x20000000;

    /// <summary>HTTPASM_ASN1_BOOLEAN.</summary>
    public const uint Boolean = 1;

    /// <summary>HTTPASM_ASN1_INTEGER.</summary>
    public const uint Integer = 2;

    /// <summary>HTTPASM_ASN1_BIT_STRING.</summary>
    public const uint BitString = 3;

    /// <summary>HTTPASM_ASN1_OCTET_STRING.</summary>
    public const uint OctetString = 4;

    /// <summary>HTTPASM_ASN1_NULL.</summary>
    public const uint Null = 5;

    /// <summary>HTTPASM_ASN1_OID.</summary>
    public const uint Oid = 6;

    /// <summary>HTTPASM_ASN1_ENUMERATED.</summary>
    public const uint Enumerated = 10;

    /// <summary>HTTPASM_ASN1_UTF8_STRING.</summary>
    public const uint Utf8String = 12;

    /// <summary>HTTPASM_ASN1_SEQUENCE (with its constructed bit).</summary>
    public const uint Sequence = 16 | Constructed;

    /// <summary>HTTPASM_ASN1_SET (with its constructed bit).</summary>
    public const uint Set = 17 | Constructed;

    /// <summary>HTTPASM_ASN1_UTC_TIME.</summary>
    public const uint UtcTime = 23;

    /// <summary>HTTPASM_ASN1_GENERALIZED_TIME.</summary>
    public const uint GeneralizedTime = 24;

    /// <summary>HTTPASM_ASN1_INDEFINITE: BER's indefinite length.</summary>
    public const uint Indefinite = 1;
}

/// <summary>
/// httpasm_x509_extensions (httpasm.h, M3 step 4b): what httpasm_certificate_extensions read of a
/// certificate's extensions, 320 octets. Pointers into the certificate's DER, valid while it is;
/// an absent structure null with length 0; the counts -1 when absent.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct X509Extensions
{
    /// <summary>HTTPASM_EXT_* bits: the extensions present.</summary>
    public uint Present;

    /// <summary>Of them, those marked critical.</summary>
    public uint Critical;

    /// <summary>Extensions of other identifiers, counted (64 at most: a 65th refuses the certificate).</summary>
    public uint Unknown;

    /// <summary>Of them, those marked critical (RFC 5280 4.2's reject: the caller's decision).</summary>
    public uint UnknownCritical;

    /// <summary>basicConstraints' cA: 1, or 0 (also without the extension).</summary>
    public uint Ca;

    /// <summary>pathLenConstraint (2^31 - 1 for any larger), -1 absent.</summary>
    public int PathLength;

    /// <summary>keyUsage's bits 0 to 8, bit n as 1 &lt;&lt; n; 0 absent.</summary>
    public uint KeyUsage;

    /// <summary>extKeyUsage's purposes: HTTPASM_EKU_*; 0 absent.</summary>
    public uint ExtKeyUsage;

    /// <summary>policyConstraints' requireExplicitPolicy, -1 absent.</summary>
    public int RequireExplicitPolicy;

    /// <summary>Its inhibitPolicyMapping, -1 absent.</summary>
    public int InhibitPolicyMapping;

    /// <summary>inhibitAnyPolicy's SkipCerts, -1 absent.</summary>
    public int InhibitAnyPolicy;

    /// <summary>Unused (0).</summary>
    public uint Reserved;

    /// <summary>subjectKeyIdentifier's octets.</summary>
    public byte* SubjectKeyId;

    /// <summary>Their count.</summary>
    public nuint SubjectKeyIdLength;

    /// <summary>authorityKeyIdentifier's keyIdentifier.</summary>
    public byte* AuthorityKeyId;

    /// <summary>Its count.</summary>
    public nuint AuthorityKeyIdLength;

    /// <summary>authorityCertIssuer: GeneralNames' contents.</summary>
    public byte* AuthorityCertIssuer;

    /// <summary>Their count.</summary>
    public nuint AuthorityCertIssuerLength;

    /// <summary>authorityCertSerialNumber's contents.</summary>
    public byte* AuthorityCertSerial;

    /// <summary>Their count.</summary>
    public nuint AuthorityCertSerialLength;

    /// <summary>subjectAltName: GeneralNames' contents.</summary>
    public byte* SubjectAltNames;

    /// <summary>Their count.</summary>
    public nuint SubjectAltNamesLength;

    /// <summary>issuerAltName: GeneralNames' contents.</summary>
    public byte* IssuerAltNames;

    /// <summary>Their count.</summary>
    public nuint IssuerAltNamesLength;

    /// <summary>nameConstraints' permittedSubtrees contents.</summary>
    public byte* PermittedSubtrees;

    /// <summary>Their count.</summary>
    public nuint PermittedSubtreesLength;

    /// <summary>Its excludedSubtrees contents.</summary>
    public byte* ExcludedSubtrees;

    /// <summary>Their count.</summary>
    public nuint ExcludedSubtreesLength;

    /// <summary>certificatePolicies' contents (64 policies at most).</summary>
    public byte* Policies;

    /// <summary>Their count.</summary>
    public nuint PoliciesLength;

    /// <summary>policyMappings' contents.</summary>
    public byte* PolicyMappings;

    /// <summary>Their count.</summary>
    public nuint PolicyMappingsLength;

    /// <summary>extKeyUsage's contents (every KeyPurposeId).</summary>
    public byte* ExtKeyUsages;

    /// <summary>Their count.</summary>
    public nuint ExtKeyUsagesLength;

    /// <summary>cRLDistributionPoints' contents.</summary>
    public byte* CrlDistributionPoints;

    /// <summary>Their count.</summary>
    public nuint CrlDistributionPointsLength;

    /// <summary>freshestCRL's contents.</summary>
    public byte* FreshestCrl;

    /// <summary>Their count.</summary>
    public nuint FreshestCrlLength;

    /// <summary>authorityInfoAccess' contents.</summary>
    public byte* AuthorityInfoAccess;

    /// <summary>Their count.</summary>
    public nuint AuthorityInfoAccessLength;

    /// <summary>subjectInfoAccess' contents.</summary>
    public byte* SubjectInfoAccess;

    /// <summary>Their count.</summary>
    public nuint SubjectInfoAccessLength;

    /// <summary>The SCT list's TLS encoding, whole (its 2-octet length first).</summary>
    public byte* SctList;

    /// <summary>Its count.</summary>
    public nuint SctListLength;

    /// <summary>subjectDirectoryAttributes' contents.</summary>
    public byte* SubjectDirectoryAttributes;

    /// <summary>Their count.</summary>
    public nuint SubjectDirectoryAttributesLength;
}

/// <summary>httpasm_general_name (httpasm.h, M3 step 4b): one GeneralName, 40 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct GeneralName
{
    /// <summary>HTTPASM_GN_*: the CHOICE's tag number.</summary>
    public uint Kind;

    /// <summary>Unused (0).</summary>
    public uint Reserved;

    /// <summary>The name's octets (httpasm.h has each form's: an IA5 form's characters, a Name's DER,
    /// an otherName's [0] contents, an address's octets).</summary>
    public byte* Value;

    /// <summary>Their count.</summary>
    public nuint ValueLength;

    /// <summary>otherName's type-id contents, or null.</summary>
    public byte* OtherType;

    /// <summary>Their count.</summary>
    public nuint OtherTypeLength;
}

/// <summary>httpasm_policy_information (httpasm.h, M3 step 4b), 40 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct PolicyInformation
{
    /// <summary>policyIdentifier's contents.</summary>
    public byte* Id;

    /// <summary>Their count.</summary>
    public nuint IdLength;

    /// <summary>policyQualifiers' contents, or null.</summary>
    public byte* Qualifiers;

    /// <summary>Their count.</summary>
    public nuint QualifiersLength;

    /// <summary>Qualifiers other than CPS and user notice.</summary>
    public uint UnknownQualifiers;

    /// <summary>1 for anyPolicy.</summary>
    public uint AnyPolicy;
}

/// <summary>httpasm_policy_mapping (httpasm.h, M3 step 4b), 32 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct PolicyMapping
{
    /// <summary>issuerDomainPolicy's contents.</summary>
    public byte* IssuerDomain;

    /// <summary>Their count.</summary>
    public nuint IssuerDomainLength;

    /// <summary>subjectDomainPolicy's contents.</summary>
    public byte* SubjectDomain;

    /// <summary>Their count.</summary>
    public nuint SubjectDomainLength;
}

/// <summary>httpasm_distribution_point (httpasm.h, M3 step 4b), 48 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DistributionPoint
{
    /// <summary>HTTPASM_DP_*: 0 none, 1 fullName, 2 nameRelativeToCRLIssuer.</summary>
    public uint NameKind;

    /// <summary>ReasonFlags' bits (0x1FF when absent: every reason).</summary>
    public uint Reasons;

    /// <summary>1 when reasons is there.</summary>
    public uint ReasonsPresent;

    /// <summary>cRLIssuer's directoryNames.</summary>
    public uint CrlIssuerNames;

    /// <summary>The name's contents (fullName's GeneralNames, or the RDN's).</summary>
    public byte* Name;

    /// <summary>Their count.</summary>
    public nuint NameLength;

    /// <summary>cRLIssuer's contents, or null.</summary>
    public byte* CrlIssuer;

    /// <summary>Their count.</summary>
    public nuint CrlIssuerLength;
}

/// <summary>httpasm_access_description (httpasm.h, M3 step 4b), 56 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct AccessDescription
{
    /// <summary>accessMethod's contents.</summary>
    public byte* Method;

    /// <summary>Their count.</summary>
    public nuint MethodLength;

    /// <summary>accessLocation.</summary>
    public GeneralName Location;
}

/// <summary>
/// httpasm_crl (httpasm.h, M3 step 4c): a CRL as httpasm_crl_read found it, 144 octets. Pointers
/// into the CRL's DER, valid while it is.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Crl
{
    /// <summary>tbsCertList's whole encoding.</summary>
    public byte* Tbs;

    /// <summary>Its count.</summary>
    public nuint TbsLength;

    /// <summary>The issuer's whole encoding (a Name).</summary>
    public byte* Issuer;

    /// <summary>Its count.</summary>
    public nuint IssuerLength;

    /// <summary>revokedCertificates' contents, or null (nothing revoked).</summary>
    public byte* Revoked;

    /// <summary>Their count.</summary>
    public nuint RevokedLength;

    /// <summary>[0]'s Extensions SEQUENCE, whole, or null.</summary>
    public byte* Extensions;

    /// <summary>Its count.</summary>
    public nuint ExtensionsLength;

    /// <summary>The outer signatureAlgorithm's whole encoding.</summary>
    public byte* SignatureAlgorithm;

    /// <summary>Its count.</summary>
    public nuint SignatureAlgorithmLength;

    /// <summary>signatureValue's octets.</summary>
    public byte* Signature;

    /// <summary>Their count.</summary>
    public nuint SignatureLength;

    /// <summary>thisUpdate, seconds since 1970-01-01T00:00:00Z.</summary>
    public long ThisUpdate;

    /// <summary>nextUpdate, 0 when absent (see <see cref="Flags"/>).</summary>
    public long NextUpdate;

    /// <summary>Revoked certificates listed.</summary>
    public ulong Entries;

    /// <summary>1 or 2.</summary>
    public uint Version;

    /// <summary>HTTPASM_CRL_*: 1 when nextUpdate is present.</summary>
    public uint Flags;

    /// <summary>Entries carrying a certificateIssuer.</summary>
    public uint EntryIssuers;

    /// <summary>Entry extensions of other identifiers, in all entries.</summary>
    public uint EntryUnknown;

    /// <summary>Of them, critical (RFC 5280 5.3: the CRL must then not be used).</summary>
    public uint EntryUnknownCritical;

    /// <summary>Unused (0).</summary>
    public uint Reserved;
}

/// <summary>httpasm_crl_entry (httpasm.h, M3 step 4c): one revoked certificate, 72 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct CrlEntry
{
    /// <summary>userCertificate's contents.</summary>
    public byte* Serial;

    /// <summary>Their count.</summary>
    public nuint SerialLength;

    /// <summary>The certificate issuer (GeneralNames' contents: this entry's or carried), or null: the
    /// CRL's issuer.</summary>
    public byte* CertificateIssuer;

    /// <summary>Their count.</summary>
    public nuint CertificateIssuerLength;

    /// <summary>revocationDate, seconds since 1970-01-01T00:00:00Z.</summary>
    public long RevocationDate;

    /// <summary>invalidityDate, 0 when absent.</summary>
    public long InvalidityDate;

    /// <summary>CRLReason, 0 when absent.</summary>
    public uint Reason;

    /// <summary>HTTPASM_CRL_ENTRY_*: the entry's own extensions.</summary>
    public uint Present;

    /// <summary>Of them, critical.</summary>
    public uint Critical;

    /// <summary>Its extensions of other identifiers.</summary>
    public uint Unknown;

    /// <summary>Of them, critical.</summary>
    public uint UnknownCritical;

    /// <summary>Unused (0).</summary>
    public uint Reserved;
}

/// <summary>httpasm_crl_cursor (httpasm.h, M3 step 4c): a walk over a CRL's entries, 32 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct CrlCursor
{
    /// <summary>The next entry's first octet.</summary>
    public byte* Next;

    /// <summary>The entries' end.</summary>
    public byte* End;

    /// <summary>The certificate issuer carried, or null.</summary>
    public byte* Issuer;

    /// <summary>Its count.</summary>
    public nuint IssuerLength;
}

/// <summary>
/// httpasm_ocsp_response (httpasm.h, M3 step 7b): an OCSPResponse as httpasm_ocsp_response_read found it, 160
/// octets - pointers into the DER read, valid while it is. Read is not authentic: the signature, the signer's
/// authority and the freshness are path validation's to judge.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct OcspResponse
{
    /// <summary>HTTPASM_OCSP_*: 0 successful, 1 malformedRequest, 2 internalError, 3 tryLater, 5 sigRequired, 6
    /// unauthorized - another than 0 leaves every other field zero.</summary>
    public uint Status;

    /// <summary>HTTPASM_OCSP_BY_NAME (1), HTTPASM_OCSP_BY_KEY (2): the ResponderID's choice.</summary>
    public uint ResponderKind;

    /// <summary>tbsResponseData's whole encoding: what the signature covers.</summary>
    public byte* Tbs;

    /// <summary>Its octets.</summary>
    public nuint TbsLength;

    /// <summary>byName: the Name's whole encoding; byKey: the KeyHash's 20 octets.</summary>
    public byte* Responder;

    /// <summary>Its octets.</summary>
    public nuint ResponderLength;

    /// <summary>responses' contents (OcspNext walks them).</summary>
    public byte* Responses;

    /// <summary>Their octets.</summary>
    public nuint ResponsesLength;

    /// <summary>signatureAlgorithm's whole encoding.</summary>
    public byte* SignatureAlgorithm;

    /// <summary>Its octets.</summary>
    public nuint SignatureAlgorithmLength;

    /// <summary>The signature's octets (past the BIT STRING's unused-bits octet).</summary>
    public byte* Signature;

    /// <summary>Their count.</summary>
    public nuint SignatureLength;

    /// <summary>certs' contents (the certificates' DER one after the other), or null when absent.</summary>
    public byte* Certs;

    /// <summary>Their octets.</summary>
    public nuint CertsLength;

    /// <summary>The nonce's octets (RFC 9654: 1 to 128), or null.</summary>
    public byte* Nonce;

    /// <summary>Their count.</summary>
    public nuint NonceLength;

    /// <summary>producedAt, seconds since 1970-01-01T00:00:00Z.</summary>
    public long ProducedAt;

    /// <summary>The SingleResponses in responses.</summary>
    public ulong SingleResponses;

    /// <summary>The certificates in certs.</summary>
    public uint Certificates;

    /// <summary>HTTPASM_OCSP_NONCE (1): responseExtensions carry a nonce.</summary>
    public uint Flags;

    /// <summary>responseExtensions of other identifiers.</summary>
    public uint Unknown;

    /// <summary>Of them, critical: the response is not to be used.</summary>
    public uint UnknownCritical;

    /// <summary>singleExtensions of other identifiers marked critical, in all single responses.</summary>
    public uint SingleUnknownCritical;

    /// <summary>Unused (0).</summary>
    public uint Reserved;
}

/// <summary>httpasm_ocsp_single (httpasm.h, M3 step 7b): one SingleResponse, 112 octets (8a's SCT list included).</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct OcspSingle
{
    /// <summary>CertID's issuerNameHash: the hash of the issuer's Name.</summary>
    public byte* NameHash;

    /// <summary>Its octets.</summary>
    public nuint NameHashLength;

    /// <summary>CertID's issuerKeyHash: the hash of the issuer key's subjectPublicKey bits.</summary>
    public byte* KeyHash;

    /// <summary>Its octets.</summary>
    public nuint KeyHashLength;

    /// <summary>CertID's serialNumber's contents.</summary>
    public byte* Serial;

    /// <summary>Their count.</summary>
    public nuint SerialLength;

    /// <summary>thisUpdate, seconds since 1970-01-01T00:00:00Z.</summary>
    public long ThisUpdate;

    /// <summary>nextUpdate, 0 when absent (Flags without HTTPASM_OCSP_NEXT_UPDATE).</summary>
    public long NextUpdate;

    /// <summary>revoked: RevokedInfo's revocationTime; else 0.</summary>
    public long RevocationTime;

    /// <summary>CertID's hashAlgorithm: HTTPASM_HASH_SHA1 (1), _SHA256 (3), _SHA384 (4), _SHA512 (5); 0
    /// another (SHA-224 among them).</summary>
    public uint Hash;

    /// <summary>HTTPASM_OCSP_GOOD (0), _REVOKED (1), _UNKNOWN (2).</summary>
    public uint Status;

    /// <summary>revoked: revocationReason, 0 when absent.</summary>
    public uint Reason;

    /// <summary>HTTPASM_OCSP_NEXT_UPDATE (1), HTTPASM_OCSP_REASON (2).</summary>
    public uint Flags;

    /// <summary>singleExtensions of other identifiers.</summary>
    public uint Unknown;

    /// <summary>Of them, critical: this single response is not to be used.</summary>
    public uint UnknownCritical;

    /// <summary>(M3 step 8a) RFC 6962 3.3's SCT list extension (1.3.6.1.4.1.11129.2.4.5, not counted in
    /// <see cref="Unknown"/>): its SignedCertificateTimestampList's TLS encoding, or null.</summary>
    public byte* SctList;

    /// <summary>Its octets.</summary>
    public nuint SctListLength;
}

/// <summary>httpasm_ocsp_cursor (httpasm.h, M3 step 7b): a walk over a response's single responses, 16
/// octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct OcspCursor
{
    /// <summary>The next single response's first octet.</summary>
    public byte* Next;

    /// <summary>The responses' end.</summary>
    public byte* End;
}

/// <summary>httpasm_sct (httpasm.h, M3 step 8a): an SCT as httpasm_sct_next read it, 48 octets - pointers into the
/// list read, which must stay pinned while they are used.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Sct
{
    /// <summary>v1: the log's 32-octet id; v2: its LogID (the OID's contents).</summary>
    public byte* LogId;

    /// <summary>Milliseconds since 1970.</summary>
    public ulong Timestamp;

    /// <summary>The extensions' octets (the signed entry carries them again).</summary>
    public byte* Extensions;

    /// <summary>The signature's octets.</summary>
    public byte* Signature;

    /// <summary>The LogID's octets (32 for v1).</summary>
    public ushort LogIdLength;

    /// <summary>The extensions' octets.</summary>
    public ushort ExtensionsLength;

    /// <summary>The signature's octets.</summary>
    public ushort SignatureLength;

    /// <summary>v1: hash &lt;&lt; 8 | signature (0x0403 ECDSA, 0x0401 RSA, SHA-256 both); v2: 0.</summary>
    public ushort Algorithm;

    /// <summary>HTTPASM_SCT_V1 (1), _V2 (2).</summary>
    public byte Version;

    /// <summary>v2: 1 for precert_sct_v2.</summary>
    public byte Precert;

    /// <summary>Reserved (written 0).</summary>
    public fixed byte Reserved[6];
}

/// <summary>httpasm_sct_cursor (httpasm.h, M3 step 8a): a walk over an SCT list, 16 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct SctCursor
{
    /// <summary>The next item's 2-octet length.</summary>
    public byte* Next;

    /// <summary>The list's end.</summary>
    public byte* End;
}

/// <summary>httpasm_ct_log (httpasm.h, M3 step 8a): a log a client trusts, 2,344 octets - the "in" fields its log
/// list gives, the id and the key httpasm_ct_log_init fills. Footgun: <see cref="Oid"/> is kept by pointer (the key is
/// read only at init).</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct CtLog
{
    /// <summary>In: its SubjectPublicKeyInfo DER.</summary>
    public byte* Key;

    /// <summary>In: its octets.</summary>
    public nuint KeyLength;

    /// <summary>In: a v2 log's LogID (the OID's contents), or null for a v1 log.</summary>
    public byte* Oid;

    /// <summary>In: its octets (2 to 127; 0 with null).</summary>
    public nuint OidLength;

    /// <summary>In: its operator (the policy counts distinct ones).</summary>
    public uint Operator;

    /// <summary>In: HTTPASM_CT_LOG_* now.</summary>
    public uint State;

    /// <summary>In: since when, seconds since 1970 - 0 to 9,223,372,036,854,775 (its milliseconds fit a long);
    /// httpasm_ct_log_init refuses others, since a retirement whose milliseconds wrap would let every SCT count.</summary>
    public long StateSince;

    /// <summary>In: the notAfter interval [from, until) its certificates must fall in; 0 and 0: any.</summary>
    public long AcceptsFrom;

    /// <summary>In: the interval's end, exclusive.</summary>
    public long AcceptsUntil;

    /// <summary>Out: SHA-256 of the key - a v1 SCT's log id.</summary>
    public fixed byte Id[32];

    /// <summary>Out: the key read (httpasm_public_key, 2,248 octets).</summary>
    public PublicKey PublicKey;
}

/// <summary>httpasm_ct_input (httpasm.h, M3 step 8a): what httpasm_ct_check judges, 80 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct CtInput
{
    /// <summary>The end entity's DER.</summary>
    public byte* Certificate;

    /// <summary>Its octets.</summary>
    public nuint CertificateLength;

    /// <summary>Its issuer's SubjectPublicKeyInfo DER (a precert entry hashes it), or null.</summary>
    public byte* IssuerKey;

    /// <summary>Its octets.</summary>
    public nuint IssuerKeyLength;

    /// <summary>The TLS extension's SignedCertificateTimestampList, or null.</summary>
    public byte* Tls;

    /// <summary>Its octets.</summary>
    public nuint TlsLength;

    /// <summary>The staple's single response's list, or null.</summary>
    public byte* Ocsp;

    /// <summary>Its octets.</summary>
    public nuint OcspLength;

    /// <summary>Now, seconds since 1970 - 0 to 9,223,372,036,854,775 (its milliseconds fit a long); refused
    /// otherwise, since a time whose milliseconds wrap would put no SCT in the future.</summary>
    public long Time;

    /// <summary>Reserved: zero.</summary>
    public ulong Reserved;
}

/// <summary>httpasm_ct_policy (httpasm.h, M3 step 8a): how many valid SCTs from how many operators, 16 octets; zeros
/// are the defaults (180 days; 2 and 3 of the certificate's own; 2 delivered; 2 operators).</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct CtPolicy
{
    /// <summary>A lifetime of at most this many days is short (0: 180).</summary>
    public uint ShortDays;

    /// <summary>The certificate's own SCTs a short-lived one needs (0: 2).</summary>
    public byte ShortCount;

    /// <summary>A longer-lived one (0: 3).</summary>
    public byte LongCount;

    /// <summary>Delivered SCTs (0: 2).</summary>
    public byte DeliveredCount;

    /// <summary>Distinct operators (0: 2).</summary>
    public byte Operators;

    /// <summary>HTTPASM_CT_ANY_LOG (1): no SCT need come from a log current now.</summary>
    public uint Flags;

    /// <summary>Reserved: zero.</summary>
    public uint Reserved;
}

/// <summary>httpasm_ct_result (httpasm.h, M3 step 8a): httpasm_ct_check's answer, 88 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct CtResult
{
    /// <summary>HTTPASM_CT_*: 0 compliant, 1 no SCTs, 2 too few, 3 operators, 4 not current.</summary>
    public uint Verdict;

    /// <summary>SCTs judged and recorded (32 at most).</summary>
    public uint Count;

    /// <summary>Distinct logs with a valid SCT of the certificate's own.</summary>
    public uint Embedded;

    /// <summary>Distinct logs with a valid TLS or OCSP SCT.</summary>
    public uint Delivered;

    /// <summary>The certificate's own SCTs its lifetime asks.</summary>
    public uint Needed;

    /// <summary>Distinct operators behind the rule the verdict reports.</summary>
    public uint Operators;

    /// <summary>Each recorded SCT's source (1 embedded, 2 TLS, 3 OCSP).</summary>
    public fixed byte Source[32];

    /// <summary>Its verdict (HTTPASM_SCT_*).</summary>
    public fixed byte Why[32];
}

/// <summary>httpasm_url (httpasm.h, M3 step 7d): an http URI as httpasm_url_read found it, 32 octets. The
/// pointers are into the URI read, which must stay pinned while they are used: nothing is copied or
/// decoded.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Url
{
    /// <summary>The reg-name or IPv4address, without the port, as the URI wrote it (a host with a pct-encoding is
    /// not read).</summary>
    public byte* Host;

    /// <summary>The path and the query, the fragment left out; with HTTPASM_URL_SLASH, "/" goes before
    /// it.</summary>
    public byte* Target;

    /// <summary>The host's octets.</summary>
    public uint HostLength;

    /// <summary>The target's octets (0 for a URI with neither path nor query).</summary>
    public uint TargetLength;

    /// <summary>With HTTPASM_URL_IPV4: the address in network byte order (its first octet the lowest).</summary>
    public uint Address;

    /// <summary>The URI's port, or 80.</summary>
    public ushort Port;

    /// <summary>HTTPASM_URL_* bits.</summary>
    public ushort Flags;
}

/// <summary>httpasm_alt_svc (httpasm.h, M5's client C4c): one alternative of an Alt-Svc value, 528 octets. Neither name is
/// NUL-terminated; what lies past their lengths means nothing.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct AltSvc
{
    /// <summary>The seconds it stays fresh, 2^31 at most; 86400 when the value names none.</summary>
    public uint MaxAge;

    /// <summary>1 to 65535.</summary>
    public ushort Port;

    /// <summary>1: it outlives a change of network.</summary>
    public byte Persist;

    /// <summary>The protocol name's octets, 1 to 255.</summary>
    public byte ProtocolLength;

    /// <summary>The host's octets; 0: the origin's own host.</summary>
    public byte HostLength;

    /// <summary>Not written.</summary>
    public fixed byte Reserved[7];

    /// <summary>The ALPN protocol name, its percent-encoding undone.</summary>
    public fixed byte Protocol[256];

    /// <summary>A uri-host.</summary>
    public fixed byte Host[256];
}

/// <summary>httpasm_fetch_options (httpasm.h, M3 step 7d): how a fetch reaches a URI, 32 octets. Zero fields take
/// their defaults (the libc resolver, HTTPASM_FETCH_TIMEOUT_MS, HTTPASM_FETCH_TOTAL_MS, no range opened).</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct FetchOptions
{
    /// <summary>The resolver (an [UnmanagedCallersOnly] method's address), or null: httpasm_resolve.</summary>
    public delegate* unmanaged<void*, byte*, uint*, uint, int> Resolver;

    /// <summary>The resolver's context.</summary>
    public void* Context;

    /// <summary>Each connect and each wait, in milliseconds (0: the default).</summary>
    public uint TimeoutMs;

    /// <summary>The whole fetch, resolution included, in milliseconds (0: the default).</summary>
    public uint TotalMs;

    /// <summary>HTTPASM_FETCH_* bits (others: -EINVAL).</summary>
    public uint Flags;

    /// <summary>0 (else -EINVAL).</summary>
    public uint Reserved;
}

/// <summary>httpasm_fetch_result (httpasm.h, M3 step 7d): what a fetch did, 32 octets, written whole on every
/// answer.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct FetchResult
{
    /// <summary>The body's octets copied out (0 unless the fetch returned them).</summary>
    public ulong Length;

    /// <summary>Cache-Control's max-age less Age, in seconds; -1 without max-age.</summary>
    public long MaxAge;

    /// <summary>The address connected to, or the last tried (network order); 0 when none was.</summary>
    public uint Address;

    /// <summary>The response's status, 0 before one came.</summary>
    public ushort Status;

    /// <summary>The port connected to, or the last tried.</summary>
    public ushort Port;

    /// <summary>HTTPASM_FETCH_RESULT_* bits.</summary>
    public uint Flags;

    /// <summary>Unused.</summary>
    public uint Reserved;
}

/// <summary>httpasm_online_options (httpasm.h, M3 step 7d): an online object's settings, 64 octets (struct id 75).
/// Zero fields take the defaults (64 MiB of bodies, 16 MiB a CRL, 4 fetches a verification).</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct OnlineOptions
{
    /// <summary>Every fetch's options (the resolver, the timeouts, the address policy).</summary>
    public FetchOptions Fetch;

    /// <summary>The cache's bodies' octets, at most (0: 64 MiB).</summary>
    public ulong MaxOctets;

    /// <summary>A fetched CRL's octets, at most (0: 16 MiB; past MaxOctets: -EINVAL).</summary>
    public uint MaxBody;

    /// <summary>One verification's fetches, at most (0: 4).</summary>
    public uint MaxFetches;

    /// <summary>HTTPASM_ONLINE_* bits (others: -EINVAL).</summary>
    public uint Flags;

    /// <summary>0 (else -EINVAL).</summary>
    public fixed uint Reserved[3];
}

/// <summary>httpasm_online_stats (httpasm.h, M3 step 7d): what an online object's cache holds and has done, 56
/// octets (struct id 76).</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct OnlineStats
{
    /// <summary>The entries held (CRLs, OCSP responses, caIssuers bodies).</summary>
    public ulong Entries;

    /// <summary>Their bodies' octets.</summary>
    public ulong Octets;

    /// <summary>The fetches made by every verification so far.</summary>
    public ulong Fetches;

    /// <summary>The entries dropped (deciding nothing, replaced, or past the octets' bound).</summary>
    public ulong Dropped;

    /// <summary>The searches (httpasm_chain_verify calls) every verification made so far: what a verification cost.</summary>
    public ulong Searches;

    /// <summary>The CRLs in the cache's store - one a CRL entry, never one more (a CRL no entry lists would still be
    /// consulted, and would refuse its own DER fetched again).</summary>
    public ulong Crls;

    /// <summary>The store's room in octets, malloc'd when the store was last rebuilt: twice what its CRLs needed then
    /// (httpasm_crl_store_room), 1 MiB at least - later CRLs added in place; 0 with no CRL.</summary>
    public ulong Room;
}

/// <summary>httpasm_pkcs12 (httpasm.h, M3 step 5): httpasm_pkcs12_load's room, arrays, policy and report, 88
/// octets. The room must be 3 x the file's length at least: the certificates' DER, then two work areas the
/// library wipes before it returns.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct Pkcs12
{
    /// <summary>The certificates' DER and the decryption's work space (pinned by the caller).</summary>
    public byte* Room;

    /// <summary>Its octets; on -3 the octets needed.</summary>
    public nuint Capacity;

    /// <summary>Room for <see cref="Count"/> pointers: each certificate's DER, in the room.</summary>
    public byte** Certificates;

    /// <summary>Room for <see cref="Count"/> lengths.</summary>
    public nuint* Lengths;

    /// <summary>The arrays' entries in; the certificates found out.</summary>
    public nuint Count;

    /// <summary>How many of them, from the first, are the key's chain (the leaf, then its issuers).</summary>
    public nuint Chain;

    /// <summary>The KDF work the file may ask for (iterations x output blocks); 0: the library's default.</summary>
    public ulong WorkMax;

    /// <summary>The KDF work done.</summary>
    public ulong Work;

    /// <summary>HTTPASM_PKCS12_ALLOW_NO_MAC, or 0.</summary>
    public uint Flags;

    /// <summary>HTTPASM_PKCS12_MAC_*: none, RFC 7292's HMAC, PBMAC1.</summary>
    public uint Mac;

    /// <summary>The MAC's hash (HTTPASM_HASH_*).</summary>
    public uint MacHash;

    /// <summary>HTTPASM_PKCS12_ENC_* bits: the schemes decrypted.</summary>
    public uint Encryptions;

    /// <summary>Key bags met (the first is the one loaded).</summary>
    public uint Keys;

    /// <summary>Bags passed over: CRLs, secrets, other certificate types, unknown bag types.</summary>
    public uint Skipped;
}

/// <summary>httpasm_x509_crl_extensions (httpasm.h, M3 step 4c): what httpasm_crl_extensions read,
/// 176 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct X509CrlExtensions
{
    /// <summary>HTTPASM_CRL_EXT_* bits present.</summary>
    public uint Present;

    /// <summary>Of them, critical.</summary>
    public uint Critical;

    /// <summary>Extensions of other identifiers.</summary>
    public uint Unknown;

    /// <summary>Of them, critical.</summary>
    public uint UnknownCritical;

    /// <summary>HTTPASM_IDP_*.</summary>
    public uint IdpFlags;

    /// <summary>onlySomeReasons' bits, 0x1FF without it.</summary>
    public uint IdpReasons;

    /// <summary>HTTPASM_DP_*: the issuing distribution point's name.</summary>
    public uint IdpNameKind;

    /// <summary>Unused (0).</summary>
    public uint Reserved;

    /// <summary>authorityKeyIdentifier's keyIdentifier.</summary>
    public byte* AuthorityKeyId;

    /// <summary>Its count.</summary>
    public nuint AuthorityKeyIdLength;

    /// <summary>Its authorityCertIssuer's GeneralNames' contents.</summary>
    public byte* AuthorityCertIssuer;

    /// <summary>Their count.</summary>
    public nuint AuthorityCertIssuerLength;

    /// <summary>Its authorityCertSerialNumber's contents.</summary>
    public byte* AuthorityCertSerial;

    /// <summary>Their count.</summary>
    public nuint AuthorityCertSerialLength;

    /// <summary>issuerAltName's GeneralNames' contents.</summary>
    public byte* IssuerAltNames;

    /// <summary>Their count.</summary>
    public nuint IssuerAltNamesLength;

    /// <summary>cRLNumber's contents.</summary>
    public byte* CrlNumber;

    /// <summary>Their count.</summary>
    public nuint CrlNumberLength;

    /// <summary>deltaCRLIndicator's BaseCRLNumber contents.</summary>
    public byte* BaseCrlNumber;

    /// <summary>Their count.</summary>
    public nuint BaseCrlNumberLength;

    /// <summary>The issuing distribution point's name's contents.</summary>
    public byte* IdpName;

    /// <summary>Their count.</summary>
    public nuint IdpNameLength;

    /// <summary>freshestCRL's contents.</summary>
    public byte* FreshestCrl;

    /// <summary>Their count.</summary>
    public nuint FreshestCrlLength;

    /// <summary>authorityInfoAccess' contents.</summary>
    public byte* AuthorityInfoAccess;

    /// <summary>Their count.</summary>
    public nuint AuthorityInfoAccessLength;
}

/// <summary>httpasm_upstream_member (httpasm.h, phase G): one server an upstream's requests may go
/// to, 32 octets (2026-12-18, one address type everywhere: 16, an IPv4 address and a port, before).</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct UpstreamMember
{
    /// <summary>IPv4 or IPv6, and its port (not 0).</summary>
    public HttpAsmAddress Address;

    /// <summary>httpasm_upstream_member_flags: <see cref="UpstreamAbi.MemberPlain"/> (0), (M5's client, C1)
    /// <see cref="UpstreamAbi.MemberTls"/> (1): HTTP/1.1 over TLS under the options' configuration, or (C3a)
    /// <see cref="UpstreamAbi.MemberH2c"/> (2): HTTP/2 in the clear by prior knowledge.</summary>
    public uint Flags;

    /// <summary>Zero.</summary>
    public uint Reserved;
}

/// <summary>httpasm_upstream_options (httpasm.h, phase G): an upstream's settings, 96 octets since M5's C4a (the HTTP/3
/// members' QUIC configuration); a zero setting takes its default.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct UpstreamOptions
{
    /// <summary>The members (copied by create).</summary>
    public UpstreamMember* Members;

    /// <summary>1 to 64.</summary>
    public uint MemberCount;

    /// <summary>httpasm_upstream_policy: <see cref="UpstreamAbi.First"/> or <see cref="UpstreamAbi.RoundRobin"/>.</summary>
    public uint Policy;

    /// <summary>A dial that takes longer fails, its member resting (default 3000).</summary>
    public uint ConnectTimeoutMs;

    /// <summary>The head must come, and a body move, within this (default 30000).</summary>
    public uint ResponseTimeoutMs;

    /// <summary>An idle connection closes after this (default 5000).</summary>
    public uint KeepaliveMs;

    /// <summary>A member whose dial failed rests this long (default 30000).</summary>
    public uint FailDurationMs;

    /// <summary>While no member can take a request it is tried again for this long (default 5000).</summary>
    public uint TryDurationMs;

    /// <summary>Per member and worker, idle ones included (default 64).</summary>
    public uint MaxConnections;

    /// <summary>The largest answer read whole (default 64 MiB).</summary>
    public ulong MaxResponse;

    /// <summary>(M5's client, C1) The TLS members' configuration (httpasm_tls13_client_config, initialized):
    /// required with a <see cref="UpstreamAbi.MemberTls"/> member, null without one (create refuses either
    /// mismatch); kept by pointer for the upstream's life.</summary>
    public TlsClientConfig* Tls;

    /// <summary>(C1) Every TLS connection's options (the server name, the identity), or null; no session, no
    /// early data (create refuses both); kept by pointer.</summary>
    public TlsClientOptions* TlsOptions;

    /// <summary>(C1) A connection older than this from its dial is not reused (closed once its answer came, its
    /// idle timer ending no later); 0: no limit.</summary>
    public uint LifetimeMs;

    /// <summary>(C1) httpasm_upstream_flags: <see cref="UpstreamAbi.FailFast"/>, (C3a step 3)
    /// <see cref="UpstreamAbi.MultipleHttp2Connections"/>, (C3c) <see cref="UpstreamAbi.PingAlways"/> and
    /// <see cref="UpstreamAbi.OneWorker"/>; any other bit is refused.</summary>
    public uint Flags;

    /// <summary>(C2) How long a post that expects 100 (Continue) holds its body for the server's word (default
    /// 1000).</summary>
    public uint ExpectTimeoutMs;

    /// <summary>(C3c) An HTTP/2 connection silent this long sends a PING - while a stream is open, or always with
    /// <see cref="UpstreamAbi.PingAlways"/>; 0: no pings.</summary>
    public uint PingDelayMs;

    /// <summary>(C3c) The ping's ACK must come within this, or the connection fails -ETIMEDOUT (default 20000).</summary>
    public uint PingTimeoutMs;

    /// <summary>(C4c) How long HTTP/3 that failed on a raced member is not tried again (default 600000).</summary>
    public uint QuicRestMs;

    /// <summary>(C4a) The HTTP/3 members' QUIC configuration (httpasm_quic_config, a client's, initialized): required
    /// with a <see cref="UpstreamAbi.MemberH3"/> member, null without one; kept by pointer.</summary>
    public QuicConfig* Quic;

    /// <summary>(C4c) void (*)(void *context, httpasm_upstream *, uint32_t member, const httpasm_alt_svc *): hears of an HTTP/3
    /// alternative on another host, on a worker; null: such alternatives are passed over.</summary>
    public delegate* unmanaged[Cdecl]<nint, nint, uint, AltSvc*, void> OnAlternative;

    /// <summary>(C4c) Its first argument.</summary>
    public nint AlternativeContext;

    /// <summary>(C5) The members are proxies, and lead to the origin as this says (copied by create); null: they are the
    /// origin.</summary>
    public UpstreamProxy* Proxy;
}

/// <summary>Phase G's constants (httpasm.h, "Upstreams").</summary>
internal static class UpstreamAbi
{
    /// <summary>HTTPASM_UPSTREAM_FIRST: the first member that is not resting.</summary>
    public const uint First = 0;

    /// <summary>HTTPASM_UPSTREAM_ROUND_ROBIN: each request starts one member further.</summary>
    public const uint RoundRobin = 1;

    /// <summary>HTTPASM_UPSTREAM_MEMBER_PLAIN: HTTP/1.1 in the clear.</summary>
    public const uint MemberPlain = 0;

    /// <summary>(M5's client, C1) HTTPASM_UPSTREAM_MEMBER_TLS: HTTP/1.1 over TLS, the handshake in the worker's
    /// loop after the dial, inside the connect timeout.</summary>
    public const uint MemberTls = 1;

    /// <summary>(M5's client, C3a) HTTPASM_UPSTREAM_MEMBER_H2C: HTTP/2 in the clear by prior knowledge - one
    /// connection per worker to the member, every request a stream on it, each answer whole at its stream's end.
    /// Not with <see cref="MemberTls"/> yet (create refuses 3).</summary>
    public const uint MemberH2c = 2;

    /// <summary>(M5's client, C4a) HTTPASM_UPSTREAM_MEMBER_H3: HTTP/3 over QUIC by prior knowledge, under
    /// <see cref="UpstreamOptions.Quic"/>. Beside <see cref="MemberTls"/> it is raced (<see cref="MemberRaced"/>).</summary>
    public const uint MemberH3 = 4;

    /// <summary>(M5's client, C4c) TLS | H3: HTTP/3, or what TLS over TCP chooses, raced on one address.</summary>
    public const uint MemberRaced = MemberTls | MemberH3;

    /// <summary>(C4c) TLS | H2C | H3: HTTP/3 or HTTP/2, never lower.</summary>
    public const uint MemberRacedH2 = MemberTls | MemberH2c | MemberH3;

    /// <summary>(M5's client, C1) HTTPASM_UPSTREAM_FAIL_FAST (httpasm_upstream_options.flags): a failed dial fails
    /// its request at once with its own error, and no member rests.</summary>
    public const uint FailFast = 1;

    /// <summary>(M5's client, C3a step 3) HTTPASM_UPSTREAM_MULTIPLE_HTTP2_CONNECTIONS (httpasm_upstream_options.flags):
    /// .NET's EnableMultipleHttp2Connections - an H2C member's requests past its server's MAX_CONCURRENT_STREAMS open
    /// another connection on the worker, within max_connections; without it they wait for a stream (response_ms at
    /// most).</summary>
    public const uint MultipleHttp2Connections = 2;

    /// <summary>(M5's client, C3c) HTTPASM_UPSTREAM_PING_ALWAYS (httpasm_upstream_options.flags): .NET's
    /// HttpKeepAlivePingPolicy.Always - with ping_delay_ms set, an HTTP/2 connection pings while idle too; without it
    /// only while a stream is open.</summary>
    public const uint PingAlways = 4;

    /// <summary>(M5's client, C3c step 3) HTTPASM_UPSTREAM_ONE_WORKER (httpasm_upstream_options.flags): every post of
    /// the upstream goes to one worker of the posting server - a turn taken at create from a process-wide counter,
    /// modulo the server's worker count.</summary>
    public const uint OneWorker = 8;

    /// <summary>(M5's client, C4a) HTTPASM_UPSTREAM_MULTIPLE_HTTP3_CONNECTIONS (httpasm_upstream_options.flags): an HTTP/3
    /// member's requests past its server's MAX_STREAMS open another connection on the worker, within
    /// max_connections.</summary>
    public const uint MultipleHttp3Connections = 16;

    /// <summary>(M5's client, C4e) HTTPASM_UPSTREAM_NO_RESUMPTION (httpasm_upstream_options.flags): nothing a connection is given for a
    /// later one is kept - every HTTP/3 handshake is a full one.</summary>
    public const uint NoResumption = 32;

    /// <summary>(M5's client, C4e) HTTPASM_UPSTREAM_EARLY_DATA (httpasm_upstream_options.flags): safe requests without content go in a
    /// resumed HTTP/3 connection's early data.</summary>
    public const uint EarlyData = 64;

    /// <summary>httpasm_struct_size's index of httpasm_upstream_member.</summary>
    public const uint MemberStruct = 99;

    /// <summary>httpasm_struct_size's index of httpasm_upstream_options.</summary>
    public const uint OptionsStruct = 100;
}

/// <summary>
/// httpasm_upstream_piece (httpasm.h, M5's client C2: the owner's pick of 2026-12-18, "The rest of C2"): an upload's
/// piece, the caller's memory lent from httpasm_upstream_send until on_sent gives it back - 48 octets.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct UploadPiece
{
    /// <summary>The library's first word while lent (its link on the worker's stack and lists).</summary>
    public nint Library0;

    /// <summary>The library's second word while lent (the upload's record).</summary>
    public nint Library1;

    /// <summary>The library's third word while lent (its mark, where a post's record holds its done()).</summary>
    public nint Library2;

    /// <summary>The piece's octets: null only with a length of 0.</summary>
    public byte* Octets;

    /// <summary>Their count.</summary>
    public nuint Length;

    /// <summary><see cref="UploadAbi.Last"/>, or 0; any other bit is refused.</summary>
    public uint Flags;

    /// <summary>Zero; anything else is refused.</summary>
    public uint Reserved;
}

/// <summary>(M5's client, C2) Streamed uploads' constants (httpasm.h).</summary>
internal static class UploadAbi
{
    /// <summary>HTTPASM_UPSTREAM_PIECE_LAST: the body ends with this piece (any length, 0 too).</summary>
    public const uint Last = 1;

    /// <summary>HTTPASM_UPSTREAM_LENGTH_UNKNOWN: httpasm_upstream_post_upload's length for a chunked body ((size_t)-1;
    /// a field, as nuint's largest value is no compile-time constant).</summary>
    public static readonly nuint LengthUnknown = nuint.MaxValue;

    /// <summary>httpasm_struct_size's index of httpasm_upstream_piece.</summary>
    public const uint PieceStruct = 104;
}

/// <summary>httpasm_proxy_route (httpasm.h, phase G2): one route, 32 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct ProxyRoute
{
    /// <summary>The host (compared without case and without the request's port), or null for the default route.</summary>
    public byte* Host;

    /// <summary>Its octets: 1 to 255, 0 with no host.</summary>
    public uint HostLength;

    /// <summary>Zero.</summary>
    public uint Flags;

    /// <summary>The upstream (the proxy takes a reference of its own).</summary>
    public nint Upstream;

    /// <summary>Zero.</summary>
    public ulong Reserved;
}

/// <summary>httpasm_access_rule (httpasm.h, phase G2): one access rule, 16 octets.</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct AccessRule
{
    /// <summary>IPv4, network byte order, no bit set past the prefix.</summary>
    public uint Network;

    /// <summary>The prefix length, 0 to 32.</summary>
    public uint Prefix;

    /// <summary>httpasm_access: <see cref="ProxyAbi.Allow"/>, <see cref="ProxyAbi.Deny"/> or <see cref="ProxyAbi.Certificate"/>.</summary>
    public uint Access;

    /// <summary>Zero.</summary>
    public uint Reserved;
}

/// <summary>httpasm_proxy_options (httpasm.h, phase G2): a proxy's settings, 56 octets, copied by create and update.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct ProxyOptions
{
    /// <summary>The routes.</summary>
    public ProxyRoute* Routes;

    /// <summary>1 to 1024.</summary>
    public uint RouteCount;

    /// <summary>0 to 256.</summary>
    public uint RuleCount;

    /// <summary>The access rules, in order (the first that holds the client decides).</summary>
    public AccessRule* Rules;

    /// <summary>The SHA-256 of each listed client leaf certificate, 32 octets each.</summary>
    public byte* Fingerprints;

    /// <summary>0 to 65536.</summary>
    public uint FingerprintCount;

    /// <summary>Zero.</summary>
    public uint Flags;

    /// <summary>httpasm_proxy_tls_select's configuration for clients a CERTIFICATE rule covers, or 0.</summary>
    public nint CertificateTls;

    /// <summary>Zero.</summary>
    public ulong Reserved;
}

/// <summary>Phase G2's constants (httpasm.h, "The proxy").</summary>
internal static class ProxyAbi
{
    /// <summary>HTTPASM_ACCESS_ALLOW: served.</summary>
    public const uint Allow = 0;

    /// <summary>HTTPASM_ACCESS_DENY: answered 403.</summary>
    public const uint Deny = 1;

    /// <summary>HTTPASM_ACCESS_CERTIFICATE: served over TLS with a listed client certificate, 403 otherwise.</summary>
    public const uint Certificate = 2;

    /// <summary>httpasm_struct_size's index of httpasm_proxy_route.</summary>
    public const uint RouteStruct = 101;

    /// <summary>httpasm_struct_size's index of httpasm_access_rule.</summary>
    public const uint RuleStruct = 102;

    /// <summary>httpasm_struct_size's index of httpasm_proxy_options.</summary>
    public const uint OptionsStruct = 103;
}

/// <summary>httpasm_decoder_io (httpasm.h, C5): what one call of a content coding's decoder may read and write, 32 octets,
/// moved on by the call.</summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct DecoderIo
{
    /// <summary>The next octet of the body.</summary>
    public byte* In;

    /// <summary>How many are there.</summary>
    public nuint InLeft;

    /// <summary>Where the next octet of the content goes.</summary>
    public byte* Out;

    /// <summary>How many fit.</summary>
    public nuint OutLeft;
}

/// <summary>The content codings' constants (httpasm.h, "Content codings", C5).</summary>
internal static class Coding
{
    /// <summary>HTTPASM_CODING_GZIP.</summary>
    public const uint Gzip = 1;

    /// <summary>HTTPASM_CODING_DEFLATE: the ZLIB format, or raw DEFLATE.</summary>
    public const uint Deflate = 2;

    /// <summary>HTTPASM_CODING_BR.</summary>
    public const uint Br = 3;

    /// <summary>HTTPASM_CODING_ZSTD.</summary>
    public const uint Zstd = 4;

    /// <summary>HTTPASM_DECODER_INPUT: all input used, more wanted; at a body's end it was cut short.</summary>
    public const int Input = 0;

    /// <summary>HTTPASM_DECODER_OUTPUT: the room is full, and there is more.</summary>
    public const int Output = 1;

    /// <summary>HTTPASM_DECODER_DONE: a whole body.</summary>
    public const int Done = 2;

    /// <summary>HTTPASM_DECODER_ROOM: a larger block is needed.</summary>
    public const int Room = 3;

    /// <summary>HTTPASM_ERROR_CODING_HEADER, negated.</summary>
    public const int BadHeader = -0x4001;

    /// <summary>HTTPASM_ERROR_CODING_DATA, negated.</summary>
    public const int BadData = -0x4002;

    /// <summary>HTTPASM_ERROR_CODING_CHECK, negated.</summary>
    public const int BadCheck = -0x4003;

    /// <summary>HTTPASM_ERROR_CODING_WINDOW, negated.</summary>
    public const int BadWindow = -0x4004;

    /// <summary>HTTPASM_ERROR_CODING_DICTIONARY, negated.</summary>
    public const int BadDictionary = -0x4005;

    /// <summary>httpasm_struct_size's index of httpasm_decoder_io.</summary>
    public const uint IoStruct = 106;
}
