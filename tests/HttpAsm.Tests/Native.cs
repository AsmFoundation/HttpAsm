using System.Runtime.InteropServices;

namespace HttpAsm.Tests;

/// <summary>
/// libhttpasm.so's C ABI (src/HttpAsm/include/httpasm.h), and the few C library calls the tests
/// need to build guarded buffers.
/// </summary>
/// <remarks>
/// The bare name "httpasm" makes .NET probe libhttpasm.so, which AsmFoundation.Sdk puts under
/// runtimes/linux-x64/native/ and lists in the test app's deps.json. Every entry point here is
/// a leaf that neither blocks nor calls back, so the GC transition could be suppressed. It is
/// not suppressed: these tests measure nothing, and the default is the safe one.
/// </remarks>
internal static unsafe partial class Native
{
    /// <summary>The library's name, as [LibraryImport] probes it.</summary>
    private const string Library = "httpasm";

    /// <summary>glibc by its soname: plain "libc" would make .NET probe libc.so, a linker script.</summary>
    private const string Libc = "libc.so.6";

    /// <summary>mmap's PROT_NONE: the page cannot be touched.</summary>
    internal const int ProtNone = 0;

    /// <summary>mmap's PROT_READ | PROT_WRITE.</summary>
    internal const int ProtReadWrite = 0x1 | 0x2;

    /// <summary>mmap's MAP_PRIVATE | MAP_ANONYMOUS on Linux x64.</summary>
    internal const int MapPrivateAnonymous = 0x02 | 0x20;

    /// <summary>mmap's PROT_READ: an anonymous mapping read before any write reads the kernel's
    /// shared zero page, so even gigabytes of it cost no memory (ZstdTests.CompressesPast4GiB).</summary>
    internal const int ProtRead = 0x1;

    /// <summary>mmap's MAP_NORESERVE on Linux x64: no swap reserved and no commit charge, so a
    /// mapping larger than the machine's memory is granted under the default overcommit
    /// heuristic (pages are only charged when written).</summary>
    internal const int MapNoReserve = 0x4000;

    /// <summary>uint32_t httpasm_abi_version(void).</summary>
    /// <returns>The loaded library's ABI version; 0 before the first release.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_abi_version")]
    internal static partial uint AbiVersion();

    /// <summary>void httpasm_sha256_init(httpasm_sha256_ctx *h).</summary>
    /// <param name="h">The running hash to start (or start over).</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha256_init")]
    internal static partial void Sha256Init(Sha256Context* h);

    /// <summary>void httpasm_sha256_update(httpasm_sha256_ctx *h, const uint8_t *data, size_t n).</summary>
    /// <param name="h">The running hash.</param>
    /// <param name="data">The octets to feed (anything when n is 0).</param>
    /// <param name="n">How many.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha256_update")]
    internal static partial void Sha256Update(Sha256Context* h, byte* data, nuint n);

    /// <summary>void httpasm_sha256_final(httpasm_sha256_ctx *h, uint8_t digest[32]): wipes h.</summary>
    /// <param name="h">The running hash; all zeros afterwards.</param>
    /// <param name="digest">Receives the 32-octet digest.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha256_final")]
    internal static partial void Sha256Final(Sha256Context* h, byte* digest);

    /// <summary>void httpasm_sha256(const uint8_t *data, size_t n, uint8_t digest[32]).</summary>
    /// <param name="data">The message.</param>
    /// <param name="n">Its length.</param>
    /// <param name="digest">Receives the 32-octet digest.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha256")]
    internal static partial void Sha256(byte* data, nuint n, byte* digest);

    /// <summary>void httpasm_sha512_init(httpasm_sha512_ctx *h): a SHA-512 hash.</summary>
    /// <param name="h">The running hash to start (or start over).</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha512_init")]
    internal static partial void Sha512Init(Sha512Context* h);

    /// <summary>void httpasm_sha384_init(httpasm_sha512_ctx *h): a SHA-384 hash in the same context.</summary>
    /// <param name="h">The running hash to start (or start over).</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha384_init")]
    internal static partial void Sha384Init(Sha512Context* h);

    /// <summary>void httpasm_sha512_update(httpasm_sha512_ctx *h, const uint8_t *data, size_t n): either hash.</summary>
    /// <param name="h">The running hash.</param>
    /// <param name="data">The octets to feed (anything when n is 0).</param>
    /// <param name="n">How many.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha512_update")]
    internal static partial void Sha512Update(Sha512Context* h, byte* data, nuint n);

    /// <summary>void httpasm_sha512_final(httpasm_sha512_ctx *h, uint8_t digest[64]): wipes h.</summary>
    /// <param name="h">The running hash (started by <see cref="Sha512Init"/>); all zeros afterwards.</param>
    /// <param name="digest">Receives the 64-octet digest.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha512_final")]
    internal static partial void Sha512Final(Sha512Context* h, byte* digest);

    /// <summary>void httpasm_sha384_final(httpasm_sha512_ctx *h, uint8_t digest[48]): wipes h.</summary>
    /// <param name="h">The running hash (started by <see cref="Sha384Init"/>); all zeros afterwards.</param>
    /// <param name="digest">Receives the 48-octet digest.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha384_final")]
    internal static partial void Sha384Final(Sha512Context* h, byte* digest);

    /// <summary>void httpasm_sha512(const uint8_t *data, size_t n, uint8_t digest[64]).</summary>
    /// <param name="data">The message.</param>
    /// <param name="n">Its length.</param>
    /// <param name="digest">Receives the 64-octet digest.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha512")]
    internal static partial void Sha512(byte* data, nuint n, byte* digest);

    /// <summary>void httpasm_sha3_224_init(httpasm_sha3_ctx *h): a SHA3-224 hash (rate 144).</summary>
    /// <param name="h">Receives the new context (all 216 octets written).</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha3_224_init")]
    internal static partial void Sha3_224Init(Sha3Context* h);

    /// <summary>void httpasm_sha3_256_init(httpasm_sha3_ctx *h): a SHA3-256 hash (rate 136).</summary>
    /// <param name="h">Receives the new context.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha3_256_init")]
    internal static partial void Sha3_256Init(Sha3Context* h);

    /// <summary>void httpasm_sha3_384_init(httpasm_sha3_ctx *h): a SHA3-384 hash (rate 104).</summary>
    /// <param name="h">Receives the new context.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha3_384_init")]
    internal static partial void Sha3_384Init(Sha3Context* h);

    /// <summary>void httpasm_sha3_512_init(httpasm_sha3_ctx *h): a SHA3-512 hash (rate 72).</summary>
    /// <param name="h">Receives the new context.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha3_512_init")]
    internal static partial void Sha3_512Init(Sha3Context* h);

    /// <summary>void httpasm_shake128_init(httpasm_sha3_ctx *h): a SHAKE128 XOF (rate 168).</summary>
    /// <param name="h">Receives the new context.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_shake128_init")]
    internal static partial void Shake128Init(Sha3Context* h);

    /// <summary>void httpasm_shake256_init(httpasm_sha3_ctx *h): a SHAKE256 XOF (rate 136).</summary>
    /// <param name="h">Receives the new context.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_shake256_init")]
    internal static partial void Shake256Init(Sha3Context* h);

    /// <summary>void httpasm_sha3_update(httpasm_sha3_ctx *h, const uint8_t *data, size_t n): any of the six.</summary>
    /// <param name="h">The running context.</param>
    /// <param name="data">The next octets.</param>
    /// <param name="n">How many (0 allowed).</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha3_update")]
    internal static partial void Sha3Update(Sha3Context* h, byte* data, nuint n);

    /// <summary>void httpasm_sha3_final(httpasm_sha3_ctx *h, uint8_t *digest): (200 - rate) / 2 octets, then wipes h.</summary>
    /// <param name="h">The running context; all zeros afterwards.</param>
    /// <param name="digest">Receives the digest.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha3_final")]
    internal static partial void Sha3Final(Sha3Context* h, byte* digest);

    /// <summary>void httpasm_shake_squeeze(httpasm_sha3_ctx *h, uint8_t *out, size_t n): the stream's next n octets.</summary>
    /// <param name="h">The running context (not wiped).</param>
    /// <param name="output">Receives the octets.</param>
    /// <param name="n">How many (0 allowed).</param>
    [LibraryImport(Library, EntryPoint = "httpasm_shake_squeeze")]
    internal static partial void ShakeSqueeze(Sha3Context* h, byte* output, nuint n);

    /// <summary>void httpasm_sha3_224(data, n, digest[28]).</summary>
    /// <param name="data">The message.</param>
    /// <param name="n">Its length.</param>
    /// <param name="digest">Receives the digest.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha3_224")]
    internal static partial void Sha3_224(byte* data, nuint n, byte* digest);

    /// <summary>void httpasm_sha3_256(data, n, digest[32]).</summary>
    /// <param name="data">The message.</param>
    /// <param name="n">Its length.</param>
    /// <param name="digest">Receives the digest.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha3_256")]
    internal static partial void Sha3_256(byte* data, nuint n, byte* digest);

    /// <summary>void httpasm_sha3_384(data, n, digest[48]).</summary>
    /// <param name="data">The message.</param>
    /// <param name="n">Its length.</param>
    /// <param name="digest">Receives the digest.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha3_384")]
    internal static partial void Sha3_384(byte* data, nuint n, byte* digest);

    /// <summary>void httpasm_sha3_512(data, n, digest[64]).</summary>
    /// <param name="data">The message.</param>
    /// <param name="n">Its length.</param>
    /// <param name="digest">Receives the digest.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha3_512")]
    internal static partial void Sha3_512(byte* data, nuint n, byte* digest);

    /// <summary>void httpasm_shake128(data, n, out, out_n).</summary>
    /// <param name="data">The message.</param>
    /// <param name="n">Its length.</param>
    /// <param name="output">Receives out_n octets.</param>
    /// <param name="outputLength">How many (0 allowed).</param>
    [LibraryImport(Library, EntryPoint = "httpasm_shake128")]
    internal static partial void Shake128(byte* data, nuint n, byte* output, nuint outputLength);

    /// <summary>void httpasm_shake256(data, n, out, out_n).</summary>
    /// <param name="data">The message.</param>
    /// <param name="n">Its length.</param>
    /// <param name="output">Receives out_n octets.</param>
    /// <param name="outputLength">How many (0 allowed).</param>
    [LibraryImport(Library, EntryPoint = "httpasm_shake256")]
    internal static partial void Shake256(byte* data, nuint n, byte* output, nuint outputLength);

    /// <summary>void httpasm_sha384(const uint8_t *data, size_t n, uint8_t digest[48]).</summary>
    /// <param name="data">The message.</param>
    /// <param name="n">Its length.</param>
    /// <param name="digest">Receives the 48-octet digest.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha384")]
    internal static partial void Sha384(byte* data, nuint n, byte* digest);

    /// <summary>void httpasm_hmac_sha256_init(httpasm_hmac_sha256_ctx *h, const uint8_t *key, size_t n).</summary>
    /// <param name="h">The running MAC to start.</param>
    /// <param name="key">The key (anything when n is 0).</param>
    /// <param name="n">Its length.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha256_init")]
    internal static partial void HmacSha256Init(HmacSha256Context* h, byte* key, nuint n);

    /// <summary>void httpasm_hmac_sha256_update(httpasm_hmac_sha256_ctx *h, const uint8_t *data, size_t n).</summary>
    /// <param name="h">The running MAC.</param>
    /// <param name="data">The message's next octets.</param>
    /// <param name="n">How many.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha256_update")]
    internal static partial void HmacSha256Update(HmacSha256Context* h, byte* data, nuint n);

    /// <summary>void httpasm_hmac_sha256_final(httpasm_hmac_sha256_ctx *h, uint8_t mac[32]): wipes h.</summary>
    /// <param name="h">The running MAC; all zeros afterwards.</param>
    /// <param name="mac">Receives the 32-octet MAC.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha256_final")]
    internal static partial void HmacSha256Final(HmacSha256Context* h, byte* mac);

    /// <summary>void httpasm_hmac_sha256(key, key_length, data, n, mac[32]).</summary>
    /// <param name="key">The key.</param>
    /// <param name="keyLength">Its length.</param>
    /// <param name="data">The message.</param>
    /// <param name="n">Its length.</param>
    /// <param name="mac">Receives the 32-octet MAC.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha256")]
    internal static partial void HmacSha256(byte* key, nuint keyLength, byte* data, nuint n, byte* mac);

    /// <summary>void httpasm_hkdf_sha256_extract(salt, salt_length, ikm, ikm_length, prk[32]).</summary>
    /// <param name="salt">The salt (anything when its length is 0).</param>
    /// <param name="saltLength">Its length.</param>
    /// <param name="ikm">The input keying material.</param>
    /// <param name="ikmLength">Its length.</param>
    /// <param name="prk">Receives the 32-octet pseudorandom key.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hkdf_sha256_extract")]
    internal static partial void HkdfSha256Extract(byte* salt, nuint saltLength, byte* ikm, nuint ikmLength, byte* prk);

    /// <summary>int httpasm_hkdf_sha256_expand(prk, prk_length, info, info_length, okm, length).</summary>
    /// <param name="prk">The pseudorandom key.</param>
    /// <param name="prkLength">Its length.</param>
    /// <param name="info">The context (anything when its length is 0).</param>
    /// <param name="infoLength">Its length.</param>
    /// <param name="okm">Receives the output keying material.</param>
    /// <param name="length">How many octets of it.</param>
    /// <returns>0, or -1 when length exceeds 8160 (nothing written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_hkdf_sha256_expand")]
    internal static partial int HkdfSha256Expand(byte* prk, nuint prkLength, byte* info, nuint infoLength, byte* okm, nuint length);

    /// <summary>void httpasm_sha1_init(httpasm_sha1_ctx *h) (M3 step 2).</summary>
    /// <param name="h">The running hash to start (or start over).</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha1_init")]
    internal static partial void Sha1Init(Sha1Context* h);

    /// <summary>void httpasm_sha1_update(httpasm_sha1_ctx *h, const uint8_t *data, size_t n).</summary>
    /// <param name="h">The running hash.</param>
    /// <param name="data">The octets to feed (anything when n is 0).</param>
    /// <param name="n">How many.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha1_update")]
    internal static partial void Sha1Update(Sha1Context* h, byte* data, nuint n);

    /// <summary>void httpasm_sha1_final(httpasm_sha1_ctx *h, uint8_t digest[20]): wipes h.</summary>
    /// <param name="h">The running hash; all zeros afterwards.</param>
    /// <param name="digest">Receives the 20-octet digest.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha1_final")]
    internal static partial void Sha1Final(Sha1Context* h, byte* digest);

    /// <summary>void httpasm_sha1(const uint8_t *data, size_t n, uint8_t digest[20]).</summary>
    /// <param name="data">The message.</param>
    /// <param name="n">Its length.</param>
    /// <param name="digest">Receives the 20-octet digest.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha1")]
    internal static partial void Sha1(byte* data, nuint n, byte* digest);

    /// <summary>void httpasm_hmac_sha1_init(httpasm_hmac_sha1_ctx *h, const uint8_t *key, size_t n).</summary>
    /// <param name="h">The running MAC to start.</param>
    /// <param name="key">The key (anything when n is 0).</param>
    /// <param name="n">Its length.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha1_init")]
    internal static partial void HmacSha1Init(HmacSha1Context* h, byte* key, nuint n);

    /// <summary>void httpasm_hmac_sha1_update(httpasm_hmac_sha1_ctx *h, const uint8_t *data, size_t n).</summary>
    /// <param name="h">The running MAC.</param>
    /// <param name="data">The message's next octets.</param>
    /// <param name="n">How many.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha1_update")]
    internal static partial void HmacSha1Update(HmacSha1Context* h, byte* data, nuint n);

    /// <summary>void httpasm_hmac_sha1_final(httpasm_hmac_sha1_ctx *h, uint8_t mac[20]): wipes h.</summary>
    /// <param name="h">The running MAC; all zeros afterwards.</param>
    /// <param name="mac">Receives the 20-octet MAC.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha1_final")]
    internal static partial void HmacSha1Final(HmacSha1Context* h, byte* mac);

    /// <summary>void httpasm_hmac_sha1(key, key_length, data, n, mac[20]).</summary>
    /// <param name="key">The key.</param>
    /// <param name="keyLength">Its length.</param>
    /// <param name="data">The message.</param>
    /// <param name="n">Its length.</param>
    /// <param name="mac">Receives the 20-octet MAC.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha1")]
    internal static partial void HmacSha1(byte* key, nuint keyLength, byte* data, nuint n, byte* mac);

    /// <summary>void httpasm_hkdf_sha1_extract(salt, salt_length, ikm, ikm_length, prk[20]).</summary>
    /// <param name="salt">The salt (anything when its length is 0).</param>
    /// <param name="saltLength">Its length.</param>
    /// <param name="ikm">The input keying material.</param>
    /// <param name="ikmLength">Its length.</param>
    /// <param name="prk">Receives the 20-octet pseudorandom key.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hkdf_sha1_extract")]
    internal static partial void HkdfSha1Extract(byte* salt, nuint saltLength, byte* ikm, nuint ikmLength, byte* prk);

    /// <summary>int httpasm_hkdf_sha1_expand(prk, prk_length, info, info_length, okm, length).</summary>
    /// <param name="prk">The pseudorandom key.</param>
    /// <param name="prkLength">Its length.</param>
    /// <param name="info">The context (anything when its length is 0).</param>
    /// <param name="infoLength">Its length.</param>
    /// <param name="okm">Receives the output keying material.</param>
    /// <param name="length">How many octets of it.</param>
    /// <returns>0, or -1 when length exceeds 5100 (nothing written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_hkdf_sha1_expand")]
    internal static partial int HkdfSha1Expand(byte* prk, nuint prkLength, byte* info, nuint infoLength, byte* okm, nuint length);

    /// <summary>void httpasm_sha224_init(httpasm_sha256_ctx *h): a SHA-224 hash in SHA-256's
    /// context (M3 step 2; fed by httpasm_sha256_update).</summary>
    /// <param name="h">The running hash to start (or start over).</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha224_init")]
    internal static partial void Sha224Init(Sha256Context* h);

    /// <summary>void httpasm_sha224_final(httpasm_sha256_ctx *h, uint8_t digest[28]): wipes h.</summary>
    /// <param name="h">The running hash; all zeros afterwards.</param>
    /// <param name="digest">Receives the 28-octet digest.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha224_final")]
    internal static partial void Sha224Final(Sha256Context* h, byte* digest);

    /// <summary>void httpasm_sha224(const uint8_t *data, size_t n, uint8_t digest[28]).</summary>
    /// <param name="data">The message.</param>
    /// <param name="n">Its length.</param>
    /// <param name="digest">Receives the 28-octet digest.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha224")]
    internal static partial void Sha224(byte* data, nuint n, byte* digest);

    /// <summary>void httpasm_sha512_224_init(httpasm_sha512_ctx *h): a SHA-512/224 hash in
    /// SHA-512's context (fed by httpasm_sha512_update).</summary>
    /// <param name="h">The running hash to start (or start over).</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha512_224_init")]
    internal static partial void Sha512_224Init(Sha512Context* h);

    /// <summary>void httpasm_sha512_224_final(httpasm_sha512_ctx *h, uint8_t digest[28]): wipes h.</summary>
    /// <param name="h">The running hash; all zeros afterwards.</param>
    /// <param name="digest">Receives the 28-octet digest.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha512_224_final")]
    internal static partial void Sha512_224Final(Sha512Context* h, byte* digest);

    /// <summary>void httpasm_sha512_224(const uint8_t *data, size_t n, uint8_t digest[28]).</summary>
    /// <param name="data">The message.</param>
    /// <param name="n">Its length.</param>
    /// <param name="digest">Receives the 28-octet digest.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha512_224")]
    internal static partial void Sha512_224(byte* data, nuint n, byte* digest);

    /// <summary>void httpasm_sha512_256_init(httpasm_sha512_ctx *h): a SHA-512/256 hash in
    /// SHA-512's context (fed by httpasm_sha512_update).</summary>
    /// <param name="h">The running hash to start (or start over).</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha512_256_init")]
    internal static partial void Sha512_256Init(Sha512Context* h);

    /// <summary>void httpasm_sha512_256_final(httpasm_sha512_ctx *h, uint8_t digest[32]): wipes h.</summary>
    /// <param name="h">The running hash; all zeros afterwards.</param>
    /// <param name="digest">Receives the 32-octet digest.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha512_256_final")]
    internal static partial void Sha512_256Final(Sha512Context* h, byte* digest);

    /// <summary>void httpasm_sha512_256(const uint8_t *data, size_t n, uint8_t digest[32]).</summary>
    /// <param name="data">The message.</param>
    /// <param name="n">Its length.</param>
    /// <param name="digest">Receives the 32-octet digest.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_sha512_256")]
    internal static partial void Sha512_256(byte* data, nuint n, byte* digest);

    /// <summary>void httpasm_hmac_sha224(key, key_length, data, n, mac[28]).</summary>
    /// <param name="key">The key.</param>
    /// <param name="keyLength">Its length.</param>
    /// <param name="data">The message.</param>
    /// <param name="n">Its length.</param>
    /// <param name="mac">Receives the 28-octet MAC.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha224")]
    internal static partial void HmacSha224(byte* key, nuint keyLength, byte* data, nuint n, byte* mac);

    /// <summary>void httpasm_hmac_sha224_init(httpasm_hmac_sha224_ctx *h, key, n): the context is
    /// httpasm_hmac_sha256_ctx's.</summary>
    /// <param name="h">The running MAC to start.</param>
    /// <param name="key">The key (anything when n is 0).</param>
    /// <param name="n">Its length.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha224_init")]
    internal static partial void HmacSha224Init(HmacSha256Context* h, byte* key, nuint n);

    /// <summary>void httpasm_hmac_sha224_update(h, data, n).</summary>
    /// <param name="h">The running MAC.</param>
    /// <param name="data">The message's next octets.</param>
    /// <param name="n">How many.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha224_update")]
    internal static partial void HmacSha224Update(HmacSha256Context* h, byte* data, nuint n);

    /// <summary>void httpasm_hmac_sha224_final(h, mac[28]): wipes h.</summary>
    /// <param name="h">The running MAC; all zeros afterwards.</param>
    /// <param name="mac">Receives the 28-octet MAC.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha224_final")]
    internal static partial void HmacSha224Final(HmacSha256Context* h, byte* mac);

    /// <summary>void httpasm_hmac_sha512_224(key, key_length, data, n, mac[28]).</summary>
    /// <param name="key">The key.</param>
    /// <param name="keyLength">Its length.</param>
    /// <param name="data">The message.</param>
    /// <param name="n">Its length.</param>
    /// <param name="mac">Receives the 28-octet MAC.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha512_224")]
    internal static partial void HmacSha512_224(byte* key, nuint keyLength, byte* data, nuint n, byte* mac);

    /// <summary>void httpasm_hmac_sha512_224_init(httpasm_hmac_sha512_224_ctx *h, key, n): the
    /// context is httpasm_hmac_sha512_ctx's.</summary>
    /// <param name="h">The running MAC to start.</param>
    /// <param name="key">The key (anything when n is 0).</param>
    /// <param name="n">Its length.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha512_224_init")]
    internal static partial void HmacSha512_224Init(HmacSha512Context* h, byte* key, nuint n);

    /// <summary>void httpasm_hmac_sha512_224_update(h, data, n).</summary>
    /// <param name="h">The running MAC.</param>
    /// <param name="data">The message's next octets.</param>
    /// <param name="n">How many.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha512_224_update")]
    internal static partial void HmacSha512_224Update(HmacSha512Context* h, byte* data, nuint n);

    /// <summary>void httpasm_hmac_sha512_224_final(h, mac[28]): wipes h.</summary>
    /// <param name="h">The running MAC; all zeros afterwards.</param>
    /// <param name="mac">Receives the 28-octet MAC.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha512_224_final")]
    internal static partial void HmacSha512_224Final(HmacSha512Context* h, byte* mac);

    /// <summary>void httpasm_hmac_sha512_256(key, key_length, data, n, mac[32]).</summary>
    /// <param name="key">The key.</param>
    /// <param name="keyLength">Its length.</param>
    /// <param name="data">The message.</param>
    /// <param name="n">Its length.</param>
    /// <param name="mac">Receives the 32-octet MAC.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha512_256")]
    internal static partial void HmacSha512_256(byte* key, nuint keyLength, byte* data, nuint n, byte* mac);

    /// <summary>void httpasm_hmac_sha512_256_init(httpasm_hmac_sha512_256_ctx *h, key, n): the
    /// context is httpasm_hmac_sha512_ctx's.</summary>
    /// <param name="h">The running MAC to start.</param>
    /// <param name="key">The key (anything when n is 0).</param>
    /// <param name="n">Its length.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha512_256_init")]
    internal static partial void HmacSha512_256Init(HmacSha512Context* h, byte* key, nuint n);

    /// <summary>void httpasm_hmac_sha512_256_update(h, data, n).</summary>
    /// <param name="h">The running MAC.</param>
    /// <param name="data">The message's next octets.</param>
    /// <param name="n">How many.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha512_256_update")]
    internal static partial void HmacSha512_256Update(HmacSha512Context* h, byte* data, nuint n);

    /// <summary>void httpasm_hmac_sha512_256_final(h, mac[32]): wipes h.</summary>
    /// <param name="h">The running MAC; all zeros afterwards.</param>
    /// <param name="mac">Receives the 32-octet MAC.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha512_256_final")]
    internal static partial void HmacSha512_256Final(HmacSha512Context* h, byte* mac);

    /// <summary>int httpasm_aes_init(httpasm_aes_key *k, const uint8_t *key, size_t length).</summary>
    /// <param name="k">The key to expand into (untouched on a refusal).</param>
    /// <param name="key">The key octets.</param>
    /// <param name="length">16 (AES-128) or 32 (AES-256).</param>
    /// <returns>0, or -1 for any other length.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_aes_init")]
    internal static partial int AesInit(AesKey* k, byte* key, nuint length);

    /// <summary>void httpasm_aes_encrypt_block(const httpasm_aes_key *k, const uint8_t in[16], uint8_t out[16]).</summary>
    /// <param name="k">An expanded key.</param>
    /// <param name="input">The 16-octet block.</param>
    /// <param name="output">Receives its encryption (may be input).</param>
    [LibraryImport(Library, EntryPoint = "httpasm_aes_encrypt_block")]
    internal static partial void AesEncryptBlock(AesKey* k, byte* input, byte* output);

    /// <summary>void httpasm_aes_decrypt_block(const httpasm_aes_key *k, const uint8_t in[16],
    /// uint8_t out[16]) (M3 step 2).</summary>
    /// <param name="k">The key (any size httpasm_aes_init takes).</param>
    /// <param name="input">The ciphertext block.</param>
    /// <param name="output">Receives the plaintext block (may be the input).</param>
    [LibraryImport(Library, EntryPoint = "httpasm_aes_decrypt_block")]
    internal static partial void AesDecryptBlock(AesKey* k, byte* input, byte* output);

    /// <summary>int httpasm_aes_cbc_encrypt(k, iv, in, length, out) (M3 step 2): raw CBC, no
    /// padding.</summary>
    /// <param name="k">The key.</param>
    /// <param name="iv">The 16-octet IV.</param>
    /// <param name="input">The plaintext.</param>
    /// <param name="length">Its octets: a multiple of 16.</param>
    /// <param name="output">Receives as many octets (may be the input).</param>
    /// <returns>0, or -1 for a length that is no multiple of 16 (nothing written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_aes_cbc_encrypt")]
    internal static partial int AesCbcEncrypt(AesKey* k, byte* iv, byte* input, nuint length, byte* output);

    /// <summary>int httpasm_aes_cbc_decrypt(k, iv, in, length, out) (M3 step 2): raw CBC, no
    /// padding.</summary>
    /// <param name="k">The key.</param>
    /// <param name="iv">The 16-octet IV.</param>
    /// <param name="input">The ciphertext.</param>
    /// <param name="length">Its octets: a multiple of 16.</param>
    /// <param name="output">Receives as many octets (may be the input).</param>
    /// <returns>0, or -1 for a length that is no multiple of 16 (nothing written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_aes_cbc_decrypt")]
    internal static partial int AesCbcDecrypt(AesKey* k, byte* iv, byte* input, nuint length, byte* output);

    /// <summary>int64_t httpasm_pkcs7_unpad(const uint8_t *data, size_t length, size_t block)
    /// (M3 step 2): the length of data without its PKCS #7 padding, checked in constant time.</summary>
    /// <param name="data">The decrypted octets.</param>
    /// <param name="length">Their count: a positive multiple of block.</param>
    /// <param name="block">The cipher's block: 8 (DES, RC2) or 16 (AES).</param>
    /// <returns>The content's octets, or -1 (no valid padding, or a length or block refused).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_pkcs7_unpad")]
    internal static partial long Pkcs7Unpad(byte* data, nuint length, nuint block);

    /// <summary>int httpasm_pbkdf2(prf, password, password_length, salt, salt_length, iterations,
    /// out, length) (M3 step 2: RFC 8018 5.2).</summary>
    /// <param name="prf">HTTPASM_PRF_HMAC_* (1 SHA-1 ... 7 SHA-512/256).</param>
    /// <param name="password">The password (anything when its length is 0).</param>
    /// <param name="passwordLength">Its octets.</param>
    /// <param name="salt">The salt (anything when its length is 0).</param>
    /// <param name="saltLength">Its octets.</param>
    /// <param name="iterations">The count, 1 or more.</param>
    /// <param name="output">Receives the derived octets.</param>
    /// <param name="length">How many: 1 to (2^32 - 1) * hLen.</param>
    /// <returns>0, or -1 for an unknown PRF, 0 iterations, or a length refused (nothing written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_pbkdf2")]
    internal static partial int Pbkdf2(int prf, byte* password, nuint passwordLength, byte* salt, nuint saltLength, ulong iterations,
        byte* output, nuint length);

    /// <summary>void httpasm_tls12_prf_sha256(secret, secret_length, label, label_length, seed, seed_length, out, length):
    /// TLS 1.2's PRF over HMAC-SHA256 (RFC 5246 5). Eight arguments: the last two reach the library on the stack, so this
    /// import is what proves the stack-argument reads.</summary>
    /// <param name="secret">The secret (may be null with length 0).</param>
    /// <param name="secretLength">Its octets: any count, longer than a block too.</param>
    /// <param name="label">The label, read before the seed in every HMAC.</param>
    /// <param name="labelLength">Its octets.</param>
    /// <param name="seed">The seed.</param>
    /// <param name="seedLength">Its octets.</param>
    /// <param name="output">Receives the output; must not overlap label or seed.</param>
    /// <param name="length">How many octets (0 writes nothing).</param>
    [LibraryImport(Library, EntryPoint = "httpasm_tls12_prf_sha256")]
    internal static partial void Tls12PrfSha256(byte* secret, nuint secretLength, byte* label, nuint labelLength, byte* seed,
        nuint seedLength, byte* output, nuint length);

    /// <summary>void httpasm_tls12_prf_sha384(...): TLS 1.2's PRF over HMAC-SHA384 (RFC 5289's *_SHA384 suites), the
    /// same contract as <see cref="Tls12PrfSha256"/>.</summary>
    /// <param name="secret">The secret.</param>
    /// <param name="secretLength">Its octets.</param>
    /// <param name="label">The label.</param>
    /// <param name="labelLength">Its octets.</param>
    /// <param name="seed">The seed.</param>
    /// <param name="seedLength">Its octets.</param>
    /// <param name="output">Receives the output; must not overlap label or seed.</param>
    /// <param name="length">How many octets (0 writes nothing).</param>
    [LibraryImport(Library, EntryPoint = "httpasm_tls12_prf_sha384")]
    internal static partial void Tls12PrfSha384(byte* secret, nuint secretLength, byte* label, nuint labelLength, byte* seed,
        nuint seedLength, byte* output, nuint length);

    /// <summary>int httpasm_rc2_cbc_decrypt(key, key_length, effective_bits, iv[8], in, length, out): RC2-CBC decryption
    /// (RFC 2268), raw. Seven arguments: out reaches the library on the stack.</summary>
    /// <param name="key">The key.</param>
    /// <param name="keyLength">Its octets, 1 to 128 (T).</param>
    /// <param name="effectiveBits">The effective key bits, 1 to 1,024 (T1).</param>
    /// <param name="iv">8 octets.</param>
    /// <param name="input">The ciphertext.</param>
    /// <param name="length">Its octets: a multiple of 8.</param>
    /// <param name="output">Receives the plaintext; may be <paramref name="input"/> itself.</param>
    /// <returns>0, or -1 for a key length, effective bits or length out of range (nothing written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_rc2_cbc_decrypt")]
    internal static partial int Rc2CbcDecrypt(byte* key, nuint keyLength, nuint effectiveBits, byte* iv, byte* input, nuint length,
        byte* output);

    /// <summary>int httpasm_des_ede3_cbc_decrypt(key[24], iv[8], in, length, out): 3DES-CBC decryption (D_K1 E_K2 D_K3),
    /// raw, bitsliced 128 blocks a pass.</summary>
    /// <param name="key">K1 || K2 || K3, 24 octets.</param>
    /// <param name="iv">8 octets.</param>
    /// <param name="input">The ciphertext.</param>
    /// <param name="length">Its octets: a multiple of 8.</param>
    /// <param name="output">Receives the plaintext; may be <paramref name="input"/> itself.</param>
    /// <returns>0, or -1 for a partial block (nothing written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_des_ede3_cbc_decrypt")]
    internal static partial int DesEde3CbcDecrypt(byte* key, byte* iv, byte* input, nuint length, byte* output);

    /// <summary>void httpasm_der_init(httpasm_der *w, uint8_t *buffer, size_t capacity): an empty encoding at the
    /// buffer's end.</summary>
    /// <param name="w">The writer.</param>
    /// <param name="buffer">The octets the encoding is built in, back to front.</param>
    /// <param name="capacity">Their count.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_der_init")]
    internal static partial void DerInit(DerWriter* w, byte* buffer, nuint capacity);

    /// <summary>size_t httpasm_der_mark(const httpasm_der *w): where the encoding starts now.</summary>
    /// <param name="w">The writer.</param>
    /// <returns>The mark a later wrap or sort takes.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_der_mark")]
    internal static partial nuint DerMark(DerWriter* w);

    /// <summary>int64_t httpasm_der_result(const httpasm_der *w, const uint8_t **encoding).</summary>
    /// <param name="w">The writer.</param>
    /// <param name="encoding">Receives the encoding's first octet (may be null).</param>
    /// <returns>Its length, or -1 once a write failed.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_der_result")]
    internal static partial long DerResult(DerWriter* w, byte** encoding);

    /// <summary>int httpasm_der_wrap(httpasm_der *w, uint32_t tag, size_t mark).</summary>
    /// <param name="w">The writer.</param>
    /// <param name="tag">The tag in httpasm_asn1's form.</param>
    /// <param name="mark">The mark taken before the contents were written.</param>
    /// <returns>0, or -1 (the writer failed).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_der_wrap")]
    internal static partial int DerWrap(DerWriter* w, uint tag, nuint mark);

    /// <summary>int httpasm_der_raw(httpasm_der *w, const uint8_t *octets, size_t length).</summary>
    /// <param name="w">The writer.</param>
    /// <param name="octets">Octets outside the writer's buffer.</param>
    /// <param name="length">Their count.</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_der_raw")]
    internal static partial int DerRaw(DerWriter* w, byte* octets, nuint length);

    /// <summary>int httpasm_der_boolean(httpasm_der *w, int value).</summary>
    /// <param name="w">The writer.</param>
    /// <param name="value">Nonzero: TRUE.</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_der_boolean")]
    internal static partial int DerBoolean(DerWriter* w, int value);

    /// <summary>int httpasm_der_null(httpasm_der *w).</summary>
    /// <param name="w">The writer.</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_der_null")]
    internal static partial int DerNull(DerWriter* w);

    /// <summary>int httpasm_der_integer(httpasm_der *w, const uint8_t *magnitude, size_t length).</summary>
    /// <param name="w">The writer.</param>
    /// <param name="magnitude">A big-endian non-negative magnitude (null with length 0).</param>
    /// <param name="length">Its octets.</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_der_integer")]
    internal static partial int DerInteger(DerWriter* w, byte* magnitude, nuint length);

    /// <summary>int httpasm_der_int64(httpasm_der *w, int64_t value).</summary>
    /// <param name="w">The writer.</param>
    /// <param name="value">Any signed value.</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_der_int64")]
    internal static partial int DerInt64(DerWriter* w, long value);

    /// <summary>int httpasm_der_octet_string(httpasm_der *w, const uint8_t *octets, size_t length).</summary>
    /// <param name="w">The writer.</param>
    /// <param name="octets">The octets.</param>
    /// <param name="length">Their count.</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_der_octet_string")]
    internal static partial int DerOctetString(DerWriter* w, byte* octets, nuint length);

    /// <summary>int httpasm_der_bit_string(httpasm_der *w, const uint8_t *bits, size_t length, uint32_t unused).</summary>
    /// <param name="w">The writer.</param>
    /// <param name="bits">The octets.</param>
    /// <param name="length">Their count.</param>
    /// <param name="unused">The last octet's unused low bits, 0-7 (zero bits).</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_der_bit_string")]
    internal static partial int DerBitString(DerWriter* w, byte* bits, nuint length, uint unused);

    /// <summary>int httpasm_der_oid(httpasm_der *w, const uint32_t *arcs, size_t count).</summary>
    /// <param name="w">The writer.</param>
    /// <param name="arcs">The arcs.</param>
    /// <param name="count">Their count, 2 at least.</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_der_oid")]
    internal static partial int DerOid(DerWriter* w, uint* arcs, nuint count);

    /// <summary>int httpasm_der_string(httpasm_der *w, uint32_t type, const uint8_t *text, size_t length).</summary>
    /// <param name="w">The writer.</param>
    /// <param name="type">A restricted character string's universal type.</param>
    /// <param name="text">Its octets as the type encodes them.</param>
    /// <param name="length">Their count.</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_der_string")]
    internal static partial int DerString(DerWriter* w, uint type, byte* text, nuint length);

    /// <summary>int httpasm_der_time(httpasm_der *w, int64_t seconds): RFC 5280's choice of UTCTime or
    /// GeneralizedTime.</summary>
    /// <param name="w">The writer.</param>
    /// <param name="seconds">Since 1970-01-01T00:00:00Z, years 0000-9999.</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_der_time")]
    internal static partial int DerTime(DerWriter* w, long seconds);

    /// <summary>int httpasm_der_generalized_time(httpasm_der *w, int64_t seconds).</summary>
    /// <param name="w">The writer.</param>
    /// <param name="seconds">Since 1970-01-01T00:00:00Z, years 0000-9999.</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_der_generalized_time")]
    internal static partial int DerGeneralizedTime(DerWriter* w, long seconds);

    /// <summary>int httpasm_der_sort(httpasm_der *w, size_t mark): the elements since mark in SET OF order.</summary>
    /// <param name="w">The writer.</param>
    /// <param name="mark">The mark taken before the elements were written.</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_der_sort")]
    internal static partial int DerSort(DerWriter* w, nuint mark);

    /// <summary>size_t httpasm_pem_text_length(size_t label_length, size_t der_length).</summary>
    /// <param name="labelLength">The label's octets.</param>
    /// <param name="derLength">The DER's octets.</param>
    /// <returns>The octets httpasm_pem_write writes for them.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_pem_text_length")]
    internal static partial nuint PemTextLength(nuint labelLength, nuint derLength);

    /// <summary>int64_t httpasm_pem_write(uint8_t *text, size_t capacity, const uint8_t *label, size_t label_length,
    /// const uint8_t *der, size_t der_length).</summary>
    /// <param name="text">The output.</param>
    /// <param name="capacity">Its octets.</param>
    /// <param name="label">The label.</param>
    /// <param name="labelLength">Its octets.</param>
    /// <param name="der">The octets to encode.</param>
    /// <param name="derLength">Their count.</param>
    /// <returns>The octets written; -1 for a label refused; -2 when capacity is short (nothing written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_pem_write")]
    internal static partial long PemWrite(byte* text, nuint capacity, byte* label, nuint labelLength, byte* der, nuint derLength);

    /// <summary>int httpasm_aes_gcm_init(httpasm_aes_gcm_key *k, const uint8_t *key, size_t length).</summary>
    /// <param name="k">The key to make (untouched on a refusal).</param>
    /// <param name="key">The key octets.</param>
    /// <param name="length">16 or 32.</param>
    /// <returns>0, or -1 for any other length.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_aes_gcm_init")]
    internal static partial int AesGcmInit(AesGcmKey* k, byte* key, nuint length);

    /// <summary>int httpasm_aes_gcm_seal(k, nonce[12], aad, aad_length, in, length, out, tag[16]).</summary>
    /// <param name="k">The key.</param>
    /// <param name="nonce">12 octets.</param>
    /// <param name="aad">The additional data (anything when its length is 0).</param>
    /// <param name="aadLength">Its length.</param>
    /// <param name="input">The plaintext (anything when length is 0).</param>
    /// <param name="length">Its length.</param>
    /// <param name="output">Receives the ciphertext (may be input).</param>
    /// <param name="tag">Receives the 16-octet tag.</param>
    /// <returns>0, or -1 past SP 800-38D's limits (nothing written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_aes_gcm_seal")]
    internal static partial int AesGcmSeal(AesGcmKey* k, byte* nonce, byte* aad, nuint aadLength, byte* input, nuint length, byte* output, byte* tag);

    /// <summary>int httpasm_aes_gcm_open(k, nonce[12], aad, aad_length, in, length, tag[16], out).</summary>
    /// <param name="k">The key.</param>
    /// <param name="nonce">12 octets.</param>
    /// <param name="aad">The additional data.</param>
    /// <param name="aadLength">Its length.</param>
    /// <param name="input">The ciphertext.</param>
    /// <param name="length">Its length.</param>
    /// <param name="tag">The 16-octet tag to verify.</param>
    /// <param name="output">Receives the plaintext (may be input); all zeros when the tag fails.</param>
    /// <returns>0, or -1 for a wrong tag (output zeroed) or past the limits (nothing written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_aes_gcm_open")]
    internal static partial int AesGcmOpen(AesGcmKey* k, byte* nonce, byte* aad, nuint aadLength, byte* input, nuint length, byte* tag, byte* output);

    /// <summary>void httpasm_chacha20(key[32], uint32_t counter, nonce[12], in, length, out).</summary>
    /// <param name="key">32 octets.</param>
    /// <param name="counter">The first block's counter; it wraps at 2^32 with the nonce unchanged.</param>
    /// <param name="nonce">12 octets.</param>
    /// <param name="input">The octets to xor with the keystream (anything when length is 0).</param>
    /// <param name="length">Their count.</param>
    /// <param name="output">Receives the result (may be input).</param>
    [LibraryImport(Library, EntryPoint = "httpasm_chacha20")]
    internal static partial void ChaCha20(byte* key, uint counter, byte* nonce, byte* input, nuint length, byte* output);

    /// <summary>void httpasm_poly1305(key[32], message, length, tag[16]).</summary>
    /// <param name="key">The one-time key: r (clamped by the function), then s.</param>
    /// <param name="message">The message (anything when length is 0).</param>
    /// <param name="length">Its length.</param>
    /// <param name="tag">Receives the 16-octet tag.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_poly1305")]
    internal static partial void Poly1305(byte* key, byte* message, nuint length, byte* tag);

    /// <summary>int httpasm_chacha20_poly1305_seal(key[32], nonce[12], aad, aad_length, in, length, out, tag[16]).</summary>
    /// <param name="key">32 octets.</param>
    /// <param name="nonce">12 octets.</param>
    /// <param name="aad">The additional data (anything when its length is 0).</param>
    /// <param name="aadLength">Its length.</param>
    /// <param name="input">The plaintext (anything when length is 0).</param>
    /// <param name="length">Its length.</param>
    /// <param name="output">Receives the ciphertext (may be input).</param>
    /// <param name="tag">Receives the 16-octet tag.</param>
    /// <returns>0, or -1 past 2^38 - 64 octets (nothing written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_chacha20_poly1305_seal")]
    internal static partial int ChaCha20Poly1305Seal(byte* key, byte* nonce, byte* aad, nuint aadLength, byte* input, nuint length, byte* output, byte* tag);

    /// <summary>int httpasm_chacha20_poly1305_open(key[32], nonce[12], aad, aad_length, in, length, tag[16], out).</summary>
    /// <param name="key">32 octets.</param>
    /// <param name="nonce">12 octets.</param>
    /// <param name="aad">The additional data.</param>
    /// <param name="aadLength">Its length.</param>
    /// <param name="input">The ciphertext.</param>
    /// <param name="length">Its length.</param>
    /// <param name="tag">The 16-octet tag to verify.</param>
    /// <param name="output">Receives the plaintext (may be input); all zeros when the tag fails.</param>
    /// <returns>0, or -1 for a wrong tag (output zeroed) or past the limit (nothing written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_chacha20_poly1305_open")]
    internal static partial int ChaCha20Poly1305Open(byte* key, byte* nonce, byte* aad, nuint aadLength, byte* input, nuint length, byte* tag, byte* output);

    /// <summary>int httpasm_x25519(out[32], scalar[32], point[32]).</summary>
    /// <param name="output">Receives X25519(scalar, point).</param>
    /// <param name="scalar">The private scalar (clamped by the function).</param>
    /// <param name="point">The peer's u-coordinate (bit 255 ignored).</param>
    /// <returns>0, or -1 when the output is all zeros (a small-order point; zeros written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_x25519")]
    internal static partial int X25519(byte* output, byte* scalar, byte* point);

    /// <summary>void httpasm_x25519_public_key(out[32], scalar[32]).</summary>
    /// <param name="output">Receives X25519(scalar, 9).</param>
    /// <param name="scalar">The private scalar.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_x25519_public_key")]
    internal static partial void X25519PublicKey(byte* output, byte* scalar);

    /// <summary>int httpasm_x448(out[56], scalar[56], point[56]).</summary>
    /// <param name="output">Receives X448(scalar, point); may be the scalar or the point.</param>
    /// <param name="scalar">The private scalar (clamped by the function).</param>
    /// <param name="point">The peer's u-coordinate (from p up taken modulo p).</param>
    /// <returns>0, or -1 when the output is all zeros (a small-order point; zeros written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_x448")]
    internal static partial int X448(byte* output, byte* scalar, byte* point);

    /// <summary>int httpasm_x448_public_key(out[56], scalar[56]).</summary>
    /// <param name="output">Receives X448(scalar, 5).</param>
    /// <param name="scalar">The private scalar (clamped by the function).</param>
    /// <returns>0, or -1 for the one all-zero public key (the clamped scalar 4q; zeros written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_x448_public_key")]
    internal static partial int X448PublicKey(byte* output, byte* scalar);

    /// <summary>int httpasm_p256_public_key(public_key[65], private_key[32]).</summary>
    /// <param name="publicKey">Receives 04 || x || y of d G; all zeros when d is refused.</param>
    /// <param name="privateKey">d, 32 big-endian octets.</param>
    /// <returns>0, or -1 when d is 0 or n or more.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_p256_public_key")]
    internal static partial int P256PublicKey(byte* publicKey, byte* privateKey);

    /// <summary>int httpasm_p256_ecdh(shared[32], private_key[32], peer_key[65]).</summary>
    /// <param name="shared">Receives the x-coordinate of d Q; all zeros when refused.</param>
    /// <param name="privateKey">d, 32 big-endian octets.</param>
    /// <param name="peerKey">Q, 65 octets: 04 || x || y.</param>
    /// <returns>0, or -1 when d is out of range or Q is no uncompressed point of the curve.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_p256_ecdh")]
    internal static partial int P256Ecdh(byte* shared, byte* privateKey, byte* peerKey);

    /// <summary>int httpasm_p256_sign(signature[64], private_key[32], digest, digest_length, entropy).</summary>
    /// <param name="signature">Receives r || s; all zeros when the key is refused.</param>
    /// <param name="privateKey">d, 32 big-endian octets.</param>
    /// <param name="digest">The message's digest (any hash; its leftmost 256 bits count).</param>
    /// <param name="digestLength">Its length (0 allowed).</param>
    /// <param name="entropy">32 octets mixed into RFC 6979's nonce, or null for RFC 6979's own.</param>
    /// <returns>0, or -1 when d is 0 or n or more.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_p256_sign")]
    internal static partial int P256Sign(byte* signature, byte* privateKey, byte* digest, nuint digestLength, byte* entropy);

    /// <summary>int httpasm_p256_verify(public_key[65], digest, digest_length, signature[64]).</summary>
    /// <param name="publicKey">Q, 65 octets: 04 || x || y.</param>
    /// <param name="digest">The message's digest.</param>
    /// <param name="digestLength">Its length.</param>
    /// <param name="signature">r || s, 64 octets.</param>
    /// <returns>0 when the signature is valid, else -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_p256_verify")]
    internal static partial int P256Verify(byte* publicKey, byte* digest, nuint digestLength, byte* signature);

    /// <summary>int httpasm_p384_public_key(public_key[97], private_key[48]).</summary>
    /// <param name="publicKey">Receives 04 || x || y of d G; all zeros when d is refused.</param>
    /// <param name="privateKey">d, 48 big-endian octets.</param>
    /// <returns>0, or -1 when d is 0 or n or more.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_p384_public_key")]
    internal static partial int P384PublicKey(byte* publicKey, byte* privateKey);

    /// <summary>int httpasm_p384_ecdh(shared[48], private_key[48], peer_key[97]).</summary>
    /// <param name="shared">Receives the x-coordinate of d Q; all zeros when refused.</param>
    /// <param name="privateKey">d, 48 big-endian octets.</param>
    /// <param name="peerKey">Q, 97 octets: 04 || x || y.</param>
    /// <returns>0, or -1 when d is out of range or Q is no uncompressed point of the curve.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_p384_ecdh")]
    internal static partial int P384Ecdh(byte* shared, byte* privateKey, byte* peerKey);

    /// <summary>int httpasm_p384_sign(signature[96], private_key[48], digest, digest_length, entropy).</summary>
    /// <param name="signature">Receives r || s; all zeros when the key is refused.</param>
    /// <param name="privateKey">d, 48 big-endian octets.</param>
    /// <param name="digest">The message's digest (any hash; its leftmost 384 bits count).</param>
    /// <param name="digestLength">Its length (0 allowed).</param>
    /// <param name="entropy">48 octets mixed into RFC 6979's nonce, or null for RFC 6979's own.</param>
    /// <returns>0, or -1 when d is 0 or n or more.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_p384_sign")]
    internal static partial int P384Sign(byte* signature, byte* privateKey, byte* digest, nuint digestLength, byte* entropy);

    /// <summary>int httpasm_p384_verify(public_key[97], digest, digest_length, signature[96]).</summary>
    /// <param name="publicKey">Q, 97 octets: 04 || x || y.</param>
    /// <param name="digest">The message's digest.</param>
    /// <param name="digestLength">Its length.</param>
    /// <param name="signature">r || s, 96 octets.</param>
    /// <returns>0 when the signature is valid, else -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_p384_verify")]
    internal static partial int P384Verify(byte* publicKey, byte* digest, nuint digestLength, byte* signature);

    /// <summary>int httpasm_p521_public_key(public_key[133], private_key[66]).</summary>
    /// <param name="publicKey">Receives 04 || x || y of d G; all zeros when d is refused.</param>
    /// <param name="privateKey">d, 66 big-endian octets.</param>
    /// <returns>0, or -1 when d is 0 or n or more.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_p521_public_key")]
    internal static partial int P521PublicKey(byte* publicKey, byte* privateKey);

    /// <summary>int httpasm_p521_ecdh(shared[66], private_key[66], peer_key[133]).</summary>
    /// <param name="shared">Receives the x-coordinate of d Q; all zeros when refused.</param>
    /// <param name="privateKey">d, 66 big-endian octets.</param>
    /// <param name="peerKey">Q, 133 octets: 04 || x || y.</param>
    /// <returns>0, or -1 when d is out of range or Q is no uncompressed point of the curve.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_p521_ecdh")]
    internal static partial int P521Ecdh(byte* shared, byte* privateKey, byte* peerKey);

    /// <summary>int httpasm_p521_sign(signature[132], private_key[66], digest, digest_length, entropy).</summary>
    /// <param name="signature">Receives r || s; all zeros when the key is refused.</param>
    /// <param name="privateKey">d, 66 big-endian octets.</param>
    /// <param name="digest">The message's digest (any hash; its leftmost 521 bits count).</param>
    /// <param name="digestLength">Its length (0 allowed).</param>
    /// <param name="entropy">66 octets mixed into RFC 6979's nonce, or null for RFC 6979's own.</param>
    /// <returns>0, or -1 when d is 0 or n or more.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_p521_sign")]
    internal static partial int P521Sign(byte* signature, byte* privateKey, byte* digest, nuint digestLength, byte* entropy);

    /// <summary>int httpasm_p521_verify(public_key[133], digest, digest_length, signature[132]).</summary>
    /// <param name="publicKey">Q, 133 octets: 04 || x || y.</param>
    /// <param name="digest">The message's digest.</param>
    /// <param name="digestLength">Its length.</param>
    /// <param name="signature">r || s, 132 octets.</param>
    /// <returns>0 when the signature is valid, else -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_p521_verify")]
    internal static partial int P521Verify(byte* publicKey, byte* digest, nuint digestLength, byte* signature);

    /// <summary>void httpasm_ed25519_public_key(public_key[32], private_key[32]).</summary>
    /// <param name="publicKey">Receives A, the encoding of a B (RFC 8032 5.1.5).</param>
    /// <param name="privateKey">The 32-octet seed (any value).</param>
    [LibraryImport(Library, EntryPoint = "httpasm_ed25519_public_key")]
    internal static partial void Ed25519PublicKey(byte* publicKey, byte* privateKey);

    /// <summary>void httpasm_ed25519_private_key_init(key, private_key[32]).</summary>
    /// <param name="key">Receives a mod L, the prefix and A (<see cref="Ed25519PrivateKey"/>).</param>
    /// <param name="privateKey">The 32-octet seed.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_ed25519_private_key_init")]
    internal static partial void Ed25519PrivateKeyInit(Ed25519PrivateKey* key, byte* privateKey);

    /// <summary>void httpasm_ed25519_sign(signature[64], key, message, length).</summary>
    /// <param name="signature">Receives R || S; may overlap the message.</param>
    /// <param name="key">A prepared key.</param>
    /// <param name="message">The message itself (pure Ed25519 hashes it).</param>
    /// <param name="length">Its length (0 allowed, message may then be null).</param>
    [LibraryImport(Library, EntryPoint = "httpasm_ed25519_sign")]
    internal static partial void Ed25519Sign(byte* signature, Ed25519PrivateKey* key, byte* message, nuint length);

    /// <summary>int httpasm_ed25519_verify(public_key[32], message, length, signature[64]).</summary>
    /// <param name="publicKey">A, 32 octets.</param>
    /// <param name="message">The message.</param>
    /// <param name="length">Its length.</param>
    /// <param name="signature">R || S, 64 octets.</param>
    /// <returns>0 when the signature is valid (the cofactorless equation), else -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_ed25519_verify")]
    internal static partial int Ed25519Verify(byte* publicKey, byte* message, nuint length, byte* signature);

    /// <summary>void httpasm_ed448_public_key(public_key[57], private_key[57]).</summary>
    /// <param name="publicKey">Receives A = s B, encoded.</param>
    /// <param name="privateKey">The 57-octet seed.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_ed448_public_key")]
    internal static partial void Ed448PublicKey(byte* publicKey, byte* privateKey);

    /// <summary>void httpasm_ed448_private_key_init(key, private_key[57]).</summary>
    /// <param name="key">Receives s, the prefix and A (<see cref="Ed448PrivateKey"/>).</param>
    /// <param name="privateKey">The 57-octet seed.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_ed448_private_key_init")]
    internal static partial void Ed448PrivateKeyInit(Ed448PrivateKey* key, byte* privateKey);

    /// <summary>int httpasm_ed448_sign(signature[114], key, message, length, context, context_length).</summary>
    /// <param name="signature">Receives R || S (may overlap the message).</param>
    /// <param name="key">A prepared key.</param>
    /// <param name="message">The message itself (pure Ed448 hashes it).</param>
    /// <param name="length">Its length (0 allowed, message may then be null).</param>
    /// <param name="context">The context (null allowed for length 0).</param>
    /// <param name="contextLength">Its length, at most 255.</param>
    /// <returns>0, or -1 for a context over 255 octets (nothing written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_ed448_sign")]
    internal static partial int Ed448Sign(byte* signature, Ed448PrivateKey* key, byte* message, nuint length, byte* context, nuint contextLength);

    /// <summary>int httpasm_ed448_verify(public_key[57], message, length, context, context_length, signature[114]).</summary>
    /// <param name="publicKey">A, 57 octets.</param>
    /// <param name="message">The message.</param>
    /// <param name="length">Its length.</param>
    /// <param name="context">The context.</param>
    /// <param name="contextLength">Its length (over 255: refused).</param>
    /// <param name="signature">R || S, 114 octets.</param>
    /// <returns>0 when the signature is valid (the cofactorless equation), else -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_ed448_verify")]
    internal static partial int Ed448Verify(byte* publicKey, byte* message, nuint length, byte* context, nuint contextLength, byte* signature);

    /// <summary>void httpasm_mlkem512_keypair(ek[800], dk[1632], seed[64]).</summary>
    /// <param name="ek">Receives the encapsulation key.</param>
    /// <param name="dk">Receives the decapsulation key.</param>
    /// <param name="seed">d || z.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_mlkem512_keypair")]
    internal static partial void MlKem512Keypair(byte* ek, byte* dk, byte* seed);

    /// <summary>int httpasm_mlkem512_encaps(c[768], shared[32], ek[800], m[32]).</summary>
    /// <param name="c">Receives the ciphertext; zeros when refused.</param>
    /// <param name="shared">Receives the shared secret; zeros when refused.</param>
    /// <param name="ek">The encapsulation key.</param>
    /// <param name="m">The 32 random octets.</param>
    /// <returns>0, or -1 when ek fails the modulus check.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_mlkem512_encaps")]
    internal static partial int MlKem512Encaps(byte* c, byte* shared, byte* ek, byte* m);

    /// <summary>int httpasm_mlkem512_decaps(shared[32], dk[1632], c[768]).</summary>
    /// <param name="shared">Receives the shared secret (implicit rejection's when c was not ek's); zeros when refused.</param>
    /// <param name="dk">The decapsulation key.</param>
    /// <param name="c">The ciphertext.</param>
    /// <returns>0, or -1 when dk fails the hash check.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_mlkem512_decaps")]
    internal static partial int MlKem512Decaps(byte* shared, byte* dk, byte* c);

    /// <summary>void httpasm_mlkem768_keypair(ek[1184], dk[2400], seed[64]).</summary>
    /// <param name="ek">Receives the encapsulation key.</param>
    /// <param name="dk">Receives the decapsulation key.</param>
    /// <param name="seed">d || z.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_mlkem768_keypair")]
    internal static partial void MlKem768Keypair(byte* ek, byte* dk, byte* seed);

    /// <summary>int httpasm_mlkem768_encaps(c[1088], shared[32], ek[1184], m[32]).</summary>
    /// <param name="c">Receives the ciphertext; zeros when refused.</param>
    /// <param name="shared">Receives the shared secret; zeros when refused.</param>
    /// <param name="ek">The encapsulation key.</param>
    /// <param name="m">The 32 random octets.</param>
    /// <returns>0, or -1 when ek fails the modulus check.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_mlkem768_encaps")]
    internal static partial int MlKem768Encaps(byte* c, byte* shared, byte* ek, byte* m);

    /// <summary>int httpasm_mlkem768_decaps(shared[32], dk[2400], c[1088]).</summary>
    /// <param name="shared">Receives the shared secret; zeros when refused.</param>
    /// <param name="dk">The decapsulation key.</param>
    /// <param name="c">The ciphertext.</param>
    /// <returns>0, or -1 when dk fails the hash check.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_mlkem768_decaps")]
    internal static partial int MlKem768Decaps(byte* shared, byte* dk, byte* c);

    /// <summary>void httpasm_mlkem1024_keypair(ek[1568], dk[3168], seed[64]).</summary>
    /// <param name="ek">Receives the encapsulation key.</param>
    /// <param name="dk">Receives the decapsulation key.</param>
    /// <param name="seed">d || z.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_mlkem1024_keypair")]
    internal static partial void MlKem1024Keypair(byte* ek, byte* dk, byte* seed);

    /// <summary>int httpasm_mlkem1024_encaps(c[1568], shared[32], ek[1568], m[32]).</summary>
    /// <param name="c">Receives the ciphertext; zeros when refused.</param>
    /// <param name="shared">Receives the shared secret; zeros when refused.</param>
    /// <param name="ek">The encapsulation key.</param>
    /// <param name="m">The 32 random octets.</param>
    /// <returns>0, or -1 when ek fails the modulus check.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_mlkem1024_encaps")]
    internal static partial int MlKem1024Encaps(byte* c, byte* shared, byte* ek, byte* m);

    /// <summary>int httpasm_mlkem1024_decaps(shared[32], dk[3168], c[1568]).</summary>
    /// <param name="shared">Receives the shared secret; zeros when refused.</param>
    /// <param name="dk">The decapsulation key.</param>
    /// <param name="c">The ciphertext.</param>
    /// <returns>0, or -1 when dk fails the hash check.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_mlkem1024_decaps")]
    internal static partial int MlKem1024Decaps(byte* shared, byte* dk, byte* c);

    /// <summary>size_t httpasm_ffdhe_size(int group).</summary>
    /// <param name="group">A TLS NamedGroup code (ffdhe2048 = 0x0100 .. ffdhe8192 = 0x0104).</param>
    /// <returns>p's size in octets (a public key's and a shared secret's), 0 for another value.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_ffdhe_size")]
    internal static partial nuint FfdheSize(int group);

    /// <summary>int httpasm_ffdhe_public_key(group, public_key[size], private_key, private_length).</summary>
    /// <param name="group">The group.</param>
    /// <param name="publicKey">Receives 2^x mod p, p's size in octets, big-endian.</param>
    /// <param name="privateKey">The exponent x, big-endian.</param>
    /// <param name="privateLength">x's octets: from the group's advised minimum to p's size.</param>
    /// <returns>0, or -1 for an unknown group or a length outside the range (nothing written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_ffdhe_public_key")]
    internal static partial int FfdhePublicKey(int group, byte* publicKey, byte* privateKey, nuint privateLength);

    /// <summary>int httpasm_ffdhe_shared(group, shared[size], private_key, private_length, peer_key[size]).</summary>
    /// <param name="group">The group.</param>
    /// <param name="shared">Receives Y^x mod p, p's size in octets, big-endian (left-padded).</param>
    /// <param name="privateKey">The exponent x, big-endian.</param>
    /// <param name="privateLength">x's octets: from the group's advised minimum to p's size.</param>
    /// <param name="peerKey">The peer's Y, p's size in octets.</param>
    /// <returns>0, or -1 for an unknown group, a length outside the range, or Y outside (1, p - 1)
    /// (nothing written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_ffdhe_shared")]
    internal static partial int FfdheShared(int group, byte* shared, byte* privateKey, nuint privateLength, byte* peerKey);

    /// <summary>int httpasm_rsa_public_key_init(key, n, n_length, e, e_length).</summary>
    /// <param name="key">Receives the key; all zeros when refused.</param>
    /// <param name="n">The modulus, big-endian (leading zero octets allowed).</param>
    /// <param name="nLength">Its length in octets.</param>
    /// <param name="e">The public exponent, big-endian (leading zero octets allowed).</param>
    /// <param name="eLength">Its length in octets.</param>
    /// <returns>0, or -1 when n is even or outside 1024..8192 bits, or e is even, below 3 or above 2^64 - 1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_rsa_public_key_init")]
    internal static partial int RsaPublicKeyInit(RsaPublicKey* key, byte* n, nuint nLength, byte* e, nuint eLength);

    /// <summary>int httpasm_rsa_verify_pkcs1(key, hash, digest, signature, signature_length).</summary>
    /// <param name="key">A key from <see cref="RsaPublicKeyInit"/>.</param>
    /// <param name="hash">HTTPASM_HASH_*: 1 SHA-1, 2 SHA-224, 3 SHA-256, 4 SHA-384, 5 SHA-512.</param>
    /// <param name="digest">The digest, that hash's length.</param>
    /// <param name="signature">The signature, big-endian.</param>
    /// <param name="signatureLength">Its length (the modulus' octets, or it fails).</param>
    /// <returns>0 when valid (RFC 8017 8.2.2), else -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_rsa_verify_pkcs1")]
    internal static partial int RsaVerifyPkcs1(RsaPublicKey* key, int hash, byte* digest, byte* signature, nuint signatureLength);

    /// <summary>int httpasm_rsa_verify_pss(key, hash, digest, salt_length, signature, signature_length).</summary>
    /// <param name="key">A key from <see cref="RsaPublicKeyInit"/>.</param>
    /// <param name="hash">3 SHA-256, 4 SHA-384 or 5 SHA-512 (MGF1 with the same hash); any other fails.</param>
    /// <param name="digest">The digest, that hash's length.</param>
    /// <param name="saltLength">The salt's length the signer used.</param>
    /// <param name="signature">The signature, big-endian.</param>
    /// <param name="signatureLength">Its length (the modulus' octets, or it fails).</param>
    /// <returns>0 when valid (RFC 8017 8.1.2), else -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_rsa_verify_pss")]
    internal static partial int RsaVerifyPss(RsaPublicKey* key, int hash, byte* digest, nuint saltLength, byte* signature, nuint signatureLength);

    /// <summary>int httpasm_rsa_private_key_init(key, numbers).</summary>
    /// <param name="key">Receives the key; all zeros when refused.</param>
    /// <param name="numbers">An RSAPrivateKey's numbers (n, e, p, q, dp, dq, qinv).</param>
    /// <returns>0, or -1 for a refused public part, a prime even, 1 or over 4096 bits, p q not n, dp, dq or qinv out of range, or a test signature that fails.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_rsa_private_key_init")]
    internal static partial int RsaPrivateKeyInit(RsaPrivateKey* key, RsaPrivateNumbers* numbers);

    /// <summary>int httpasm_rsa_sign_pkcs1(key, hash, digest, signature, signature_length).</summary>
    /// <param name="key">A key from <see cref="RsaPrivateKeyInit"/>.</param>
    /// <param name="hash">HTTPASM_HASH_*: 1 SHA-1 to 5 SHA-512.</param>
    /// <param name="digest">The digest, that hash's length.</param>
    /// <param name="signature">Receives the signature.</param>
    /// <param name="signatureLength">The modulus' octets (any other: -1, nothing written).</param>
    /// <returns>0, or -1 (the signature zeroed when its length was right).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_rsa_sign_pkcs1")]
    internal static partial int RsaSignPkcs1(RsaPrivateKey* key, int hash, byte* digest, byte* signature, nuint signatureLength);

    /// <summary>int httpasm_rsa_sign_pss(key, hash, digest, salt, salt_length, signature, signature_length).</summary>
    /// <param name="key">A key from <see cref="RsaPrivateKeyInit"/>.</param>
    /// <param name="hash">3 SHA-256, 4 SHA-384 or 5 SHA-512 (MGF1 with the same hash).</param>
    /// <param name="digest">The digest.</param>
    /// <param name="salt">The salt (null when saltLength is 0).</param>
    /// <param name="saltLength">Its length.</param>
    /// <param name="signature">Receives the signature.</param>
    /// <param name="signatureLength">The modulus' octets.</param>
    /// <returns>0, or -1 (the signature zeroed when its length was right).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_rsa_sign_pss")]
    internal static partial int RsaSignPss(RsaPrivateKey* key, int hash, byte* digest, byte* salt, nuint saltLength, byte* signature, nuint signatureLength);

    /// <summary>int httpasm_random(void *buffer, size_t length).</summary>
    /// <param name="buffer">Receives the random octets (anything when length is 0).</param>
    /// <param name="length">How many.</param>
    /// <returns>0, or -errno when the kernel refused (the buffer then unusable).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_random")]
    internal static partial int Random(byte* buffer, nuint length);

    /// <summary>void httpasm_hmac_sha384_init(httpasm_hmac_sha384_ctx *h, const uint8_t *key, size_t n).</summary>
    /// <param name="h">The context to start.</param>
    /// <param name="key">The key (anything when n is 0).</param>
    /// <param name="n">Its length (any: past 128 octets it is hashed first).</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha384_init")]
    internal static partial void HmacSha384Init(HmacSha384Context* h, byte* key, nuint n);

    /// <summary>void httpasm_hmac_sha384_update(httpasm_hmac_sha384_ctx *h, const uint8_t *data, size_t n).</summary>
    /// <param name="h">The running MAC.</param>
    /// <param name="data">The message's next octets.</param>
    /// <param name="n">How many.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha384_update")]
    internal static partial void HmacSha384Update(HmacSha384Context* h, byte* data, nuint n);

    /// <summary>void httpasm_hmac_sha384_final(httpasm_hmac_sha384_ctx *h, uint8_t mac[48]): wipes h.</summary>
    /// <param name="h">The running MAC; all zeros afterwards.</param>
    /// <param name="mac">Receives the 48-octet MAC.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha384_final")]
    internal static partial void HmacSha384Final(HmacSha384Context* h, byte* mac);

    /// <summary>void httpasm_hmac_sha384(key, key_length, data, n, mac[48]).</summary>
    /// <param name="key">The key.</param>
    /// <param name="keyLength">Its length.</param>
    /// <param name="data">The message.</param>
    /// <param name="n">Its length.</param>
    /// <param name="mac">Receives the 48-octet MAC.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha384")]
    internal static partial void HmacSha384(byte* key, nuint keyLength, byte* data, nuint n, byte* mac);

    /// <summary>void httpasm_hkdf_sha384_extract(salt, salt_length, ikm, ikm_length, prk[48]).</summary>
    /// <param name="salt">The salt (anything when its length is 0).</param>
    /// <param name="saltLength">Its length.</param>
    /// <param name="ikm">The input keying material.</param>
    /// <param name="ikmLength">Its length.</param>
    /// <param name="prk">Receives the 48-octet pseudorandom key.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hkdf_sha384_extract")]
    internal static partial void HkdfSha384Extract(byte* salt, nuint saltLength, byte* ikm, nuint ikmLength, byte* prk);

    /// <summary>int httpasm_hkdf_sha384_expand(prk, prk_length, info, info_length, okm, length).</summary>
    /// <param name="prk">The pseudorandom key.</param>
    /// <param name="prkLength">Its length.</param>
    /// <param name="info">The context (anything when its length is 0).</param>
    /// <param name="infoLength">Its length.</param>
    /// <param name="okm">Receives the output keying material.</param>
    /// <param name="length">How many octets of it.</param>
    /// <returns>0, or -1 when length exceeds 12240 (nothing written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_hkdf_sha384_expand")]
    internal static partial int HkdfSha384Expand(byte* prk, nuint prkLength, byte* info, nuint infoLength, byte* okm, nuint length);

    /// <summary>void httpasm_hmac_sha512_init(httpasm_hmac_sha512_ctx *h, const uint8_t *key, size_t n).</summary>
    /// <param name="h">The context to start.</param>
    /// <param name="key">The key (anything when n is 0).</param>
    /// <param name="n">Its length (any: past 128 octets it is hashed first).</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha512_init")]
    internal static partial void HmacSha512Init(HmacSha512Context* h, byte* key, nuint n);

    /// <summary>void httpasm_hmac_sha512_update(httpasm_hmac_sha512_ctx *h, const uint8_t *data, size_t n).</summary>
    /// <param name="h">The running MAC.</param>
    /// <param name="data">The message's next octets.</param>
    /// <param name="n">How many.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha512_update")]
    internal static partial void HmacSha512Update(HmacSha512Context* h, byte* data, nuint n);

    /// <summary>void httpasm_hmac_sha512_final(httpasm_hmac_sha512_ctx *h, uint8_t mac[64]): wipes h.</summary>
    /// <param name="h">The running MAC; all zeros afterwards.</param>
    /// <param name="mac">Receives the 64-octet MAC.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha512_final")]
    internal static partial void HmacSha512Final(HmacSha512Context* h, byte* mac);

    /// <summary>void httpasm_hmac_sha512(key, key_length, data, n, mac[64]).</summary>
    /// <param name="key">The key.</param>
    /// <param name="keyLength">Its length.</param>
    /// <param name="data">The message.</param>
    /// <param name="n">Its length.</param>
    /// <param name="mac">Receives the 64-octet MAC.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hmac_sha512")]
    internal static partial void HmacSha512(byte* key, nuint keyLength, byte* data, nuint n, byte* mac);

    /// <summary>void httpasm_hkdf_sha512_extract(salt, salt_length, ikm, ikm_length, prk[64]).</summary>
    /// <param name="salt">The salt (anything when its length is 0).</param>
    /// <param name="saltLength">Its length.</param>
    /// <param name="ikm">The input keying material.</param>
    /// <param name="ikmLength">Its length.</param>
    /// <param name="prk">Receives the 64-octet pseudorandom key.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hkdf_sha512_extract")]
    internal static partial void HkdfSha512Extract(byte* salt, nuint saltLength, byte* ikm, nuint ikmLength, byte* prk);

    /// <summary>int httpasm_hkdf_sha512_expand(prk, prk_length, info, info_length, okm, length).</summary>
    /// <param name="prk">The pseudorandom key.</param>
    /// <param name="prkLength">Its length.</param>
    /// <param name="info">The context (anything when its length is 0).</param>
    /// <param name="infoLength">Its length.</param>
    /// <param name="okm">Receives the output keying material.</param>
    /// <param name="length">How many octets of it.</param>
    /// <returns>0, or -1 when length exceeds 16320 (nothing written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_hkdf_sha512_expand")]
    internal static partial int HkdfSha512Expand(byte* prk, nuint prkLength, byte* info, nuint infoLength, byte* okm, nuint length);

    /// <summary>int httpasm_asn1_read(httpasm_asn1 *element, const uint8_t *in, size_t length, int rules).</summary>
    /// <param name="element">Receives the first element (unspecified on -1).</param>
    /// <param name="input">The encoding: the element, and whatever follows it.</param>
    /// <param name="length">The octets at <paramref name="input"/> (none past them is read).</param>
    /// <param name="rules"><see cref="Asn1.Der"/> or <see cref="Asn1.Ber"/>.</param>
    /// <returns>0, or -1 when the element breaks a rule (or the rules are unknown).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_asn1_read")]
    internal static partial int Asn1Read(Asn1Element* element, byte* input, nuint length, int rules);

    /// <summary>int httpasm_asn1_check(const httpasm_asn1 *element, uint32_t type, int rules).</summary>
    /// <param name="element">An element read under another (implicit) tag.</param>
    /// <param name="type">The universal type whose rules apply (its number; SEQUENCE's and SET's
    /// form bit allowed).</param>
    /// <param name="rules"><see cref="Asn1.Der"/> or <see cref="Asn1.Ber"/>.</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_asn1_check")]
    internal static partial int Asn1Check(Asn1Element* element, uint type, int rules);

    /// <summary>int httpasm_asn1_check_set_of(const httpasm_asn1 *set, int rules).</summary>
    /// <param name="set">A SET OF element (any constructed one).</param>
    /// <param name="rules"><see cref="Asn1.Der"/> (components in ascending order) or <see cref="Asn1.Ber"/>.</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_asn1_check_set_of")]
    internal static partial int Asn1CheckSetOf(Asn1Element* set, int rules);

    /// <summary>int64_t httpasm_asn1_octets(const httpasm_asn1 *element, uint8_t *out, size_t capacity, int rules).</summary>
    /// <param name="element">An OCTET STRING or a restricted character string (or one under an implicit tag).</param>
    /// <param name="output">Receives the value's octets, the segments' joined.</param>
    /// <param name="capacity">The room at <paramref name="output"/>.</param>
    /// <param name="rules"><see cref="Asn1.Der"/> or <see cref="Asn1.Ber"/>.</param>
    /// <returns>The octets written, or -1 (too long, not such a string, unknown rules).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_asn1_octets")]
    internal static partial long Asn1Octets(Asn1Element* element, byte* output, nuint capacity, int rules);

    /// <summary>int64_t httpasm_asn1_bits(const httpasm_asn1 *element, uint8_t *out, size_t capacity, uint32_t *unused, int rules).</summary>
    /// <param name="element">A BIT STRING (or one under an implicit tag).</param>
    /// <param name="output">Receives the bits' octets, the segments' joined.</param>
    /// <param name="capacity">The room at <paramref name="output"/>.</param>
    /// <param name="unused">Receives the final octet's unused bits (unchanged on -1).</param>
    /// <param name="rules"><see cref="Asn1.Der"/> or <see cref="Asn1.Ber"/>.</param>
    /// <returns>The octets written, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_asn1_bits")]
    internal static partial long Asn1Bits(Asn1Element* element, byte* output, nuint capacity, uint* unused, int rules);

    /// <summary>int httpasm_pem_read(httpasm_pem *block, const uint8_t *text, size_t length, uint8_t *der, size_t capacity).</summary>
    /// <param name="block">Receives the block's label, decoded length and end.</param>
    /// <param name="text">The PEM text.</param>
    /// <param name="length">Its octets (none past them is read).</param>
    /// <param name="der">Receives the decoded octets (only once the block was checked).</param>
    /// <param name="capacity">The room at <paramref name="der"/>.</param>
    /// <returns>0; 1 when no BEGIN line is found; -1 for a malformed block; -2 when the octets do
    /// not fit (the room needed in <see cref="PemBlock.DerLength"/>).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_pem_read")]
    internal static partial int PemRead(PemBlock* block, byte* text, nuint length, byte* der, nuint capacity);

    /// <summary>int httpasm_pem_certificates(text, length, der, size_t *capacity, const uint8_t
    /// **certificates, size_t *lengths, size_t *count) (HTTPS, M2 step 5): every CERTIFICATE
    /// block decoded, the rest skipped undecoded.</summary>
    /// <param name="text">The PEM text.</param>
    /// <param name="length">Its octets.</param>
    /// <param name="der">Receives the certificates' DER, one after another (null to measure).</param>
    /// <param name="capacity">In: der's room; out: the octets taken (or needed, on -2).</param>
    /// <param name="certificates">Receives a pointer into der per certificate.</param>
    /// <param name="lengths">Receives each certificate's octets.</param>
    /// <param name="count">In: the entries the arrays hold; out: the certificates found (or needed).</param>
    /// <returns>0; -1 for a malformed block; -2 when der or the arrays are too small.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_pem_certificates")]
    internal static partial int PemCertificates(byte* text, nuint length, byte* der, nuint* capacity, byte** certificates, nuint* lengths, nuint* count);

    /// <summary>int httpasm_private_key_load(httpasm_private_key *key, const uint8_t *data, size_t length).</summary>
    /// <param name="key">Receives the prepared key (all zeros when refused).</param>
    /// <param name="data">The key's file: DER, or PEM text.</param>
    /// <param name="length">Its octets (none past them is read).</param>
    /// <returns>The kind (HTTPASM_KEY_*); -2 when the only key is encrypted; -1 otherwise.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_private_key_load")]
    internal static partial int PrivateKeyLoad(PrivateKey* key, byte* data, nuint length);

    /// <summary>int httpasm_certificate_read(httpasm_certificate *c, const uint8_t *der, size_t length).</summary>
    /// <param name="certificate">Receives the parts (pointers into der).</param>
    /// <param name="der">The certificate's DER.</param>
    /// <param name="length">Its octets (none past them is read).</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_certificate_read")]
    internal static partial int CertificateRead(Certificate* certificate, byte* der, nuint length);

    /// <summary>int httpasm_public_key_read(httpasm_public_key *key, const uint8_t *spki, size_t length).</summary>
    /// <param name="key">Receives the key (all zeros when refused).</param>
    /// <param name="spki">A SubjectPublicKeyInfo's DER.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>The kind (HTTPASM_KEY_*), or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_public_key_read")]
    internal static partial int PublicKeyRead(PublicKey* key, byte* spki, nuint length);

    /// <summary>int httpasm_certificate_extension(certificate, oid, oid_length, &amp;value,
    /// &amp;value_length) (4f3).</summary>
    /// <param name="certificate">A certificate httpasm_certificate_read read.</param>
    /// <param name="oid">The extnID's contents octets.</param>
    /// <param name="oidLength">Their count.</param>
    /// <param name="value">Receives the extnValue's contents (or null).</param>
    /// <param name="valueLength">Receives their count (or null).</param>
    /// <returns>0 none; 1 one, not critical; 2 one, critical; -1 two or more.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_certificate_extension")]
    internal static partial int CertificateExtension(Certificate* certificate, byte* oid, nuint oidLength, byte** value, nuint* valueLength);

    /// <summary>int64_t httpasm_x500_prepare(uint8_t *out, size_t capacity, uint32_t type, const uint8_t *value,
    /// size_t length) (M3 step 4a): RFC 4518's preparation of one value.</summary>
    /// <param name="output">The prepared UTF-8's buffer.</param>
    /// <param name="capacity">Its octets.</param>
    /// <param name="type">The value's universal string type (12, 19, 20, 22, 28, 30).</param>
    /// <param name="value">The value's contents octets.</param>
    /// <param name="length">Their count.</param>
    /// <returns>The prepared string's octets; -1 Undefined (a type it does not take, octets no value of
    /// it, a prohibited code point); -2 when output is too small or a segment overflows.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_x500_prepare")]
    internal static partial long X500Prepare(byte* output, nuint capacity, uint type, byte* value, nuint length);

    /// <summary>int httpasm_name_equal(const uint8_t *a, size_t a_length, const uint8_t *b, size_t b_length)
    /// (M3 step 4a): RFC 5280 7.1's comparison.</summary>
    /// <param name="a">One Name's DER.</param>
    /// <param name="aLength">Its octets.</param>
    /// <param name="b">The other's.</param>
    /// <param name="bLength">Its octets.</param>
    /// <returns>1 when they match, 0 when not, -1 when either is not a Name.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_name_equal")]
    internal static partial int NameEqual(byte* a, nuint aLength, byte* b, nuint bLength);

    /// <summary>int httpasm_uri_equal(const uint8_t *a, size_t a_length, const uint8_t *b, size_t b_length)
    /// (M3 step 10a): RFC 5280 7.4's comparison - the URIs normalized part by part (case, percent-encoding,
    /// dot segments, the default ports of http, https, ftp and ldap), a URI without a scheme octet for octet.</summary>
    /// <param name="a">One URI's octets (NULL with a length of 0: an empty URI).</param>
    /// <param name="aLength">Its octets.</param>
    /// <param name="b">The other's.</param>
    /// <param name="bLength">Its octets.</param>
    /// <returns>1 when they are the same URI, 0 when not.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_uri_equal")]
    internal static partial int UriEqual(byte* a, nuint aLength, byte* b, nuint bLength);

    /// <summary>int64_t httpasm_name_canonical(uint8_t *out, size_t capacity, const uint8_t *name, size_t length)
    /// (M3 step 4a): the Name's canonical form.</summary>
    /// <param name="output">Its buffer.</param>
    /// <param name="capacity">Its octets.</param>
    /// <param name="name">The Name's DER.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>The canonical form's octets; -1 when name is not a Name; -2 when output is too small or the
    /// name has more than 64 RDNs or an RDN more than 64 attributes.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_name_canonical")]
    internal static partial long NameCanonical(byte* output, nuint capacity, byte* name, nuint length);

    /// <summary>int httpasm_certificate_extensions(httpasm_x509_extensions *x, const httpasm_certificate *c)
    /// (M3 step 4b): every extension of a certificate httpasm_certificate_read read. The certificate struct
    /// is taken as untrusted too (a hand-made one is checked like a read one).</summary>
    /// <param name="extensions">Receives what was read (written whole first; its pointers are into the
    /// certificate's DER, valid while that is).</param>
    /// <param name="certificate">The certificate.</param>
    /// <returns>0, or -1 when an extension breaks the profile's rules for its content, the same extension
    /// appears twice, or a bound (64 unknown extensions, 64 policies) is passed.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_certificate_extensions")]
    internal static partial int CertificateExtensions(X509Extensions* extensions, Certificate* certificate);

    /// <summary>int64_t httpasm_general_name_read(httpasm_general_name *name, const uint8_t *in, size_t length,
    /// uint32_t flags) (M3 step 4b).</summary>
    /// <param name="name">Receives the name (all zeros but its kind's attempt on -1).</param>
    /// <param name="input">The GeneralName's DER (what follows it is the caller's).</param>
    /// <param name="length">The octets readable.</param>
    /// <param name="flags">HTTPASM_GENERAL_NAME_SUBTREE (1) for a name constraint's base, or 0; any other bit
    /// is refused.</param>
    /// <returns>The element's length, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_general_name_read")]
    internal static partial long GeneralNameRead(GeneralName* name, byte* input, nuint length, uint flags);

    /// <summary>int64_t httpasm_general_subtree_read(httpasm_general_name *base, const uint8_t *in, size_t length)
    /// (M3 step 4b): a GeneralSubtree's base; minimum and maximum refused.</summary>
    /// <param name="baseName">Receives the subtree's base.</param>
    /// <param name="input">The GeneralSubtree's DER.</param>
    /// <param name="length">The octets readable.</param>
    /// <returns>The element's length, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_general_subtree_read")]
    internal static partial long GeneralSubtreeRead(GeneralName* baseName, byte* input, nuint length);

    /// <summary>int64_t httpasm_policy_read(httpasm_policy_information *policy, const uint8_t *in, size_t length)
    /// (M3 step 4b).</summary>
    /// <param name="policy">Receives the policy.</param>
    /// <param name="input">The PolicyInformation's DER.</param>
    /// <param name="length">The octets readable.</param>
    /// <returns>The element's length, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_policy_read")]
    internal static partial long PolicyRead(PolicyInformation* policy, byte* input, nuint length);

    /// <summary>int64_t httpasm_policy_mapping_read(httpasm_policy_mapping *mapping, const uint8_t *in,
    /// size_t length) (M3 step 4b): neither side anyPolicy.</summary>
    /// <param name="mapping">Receives the mapping.</param>
    /// <param name="input">The PolicyMapping's DER.</param>
    /// <param name="length">The octets readable.</param>
    /// <returns>The element's length, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_policy_mapping_read")]
    internal static partial long PolicyMappingRead(PolicyMapping* mapping, byte* input, nuint length);

    /// <summary>int64_t httpasm_distribution_point_read(httpasm_distribution_point *point, const uint8_t *in,
    /// size_t length) (M3 step 4b).</summary>
    /// <param name="point">Receives the point.</param>
    /// <param name="input">The DistributionPoint's DER.</param>
    /// <param name="length">The octets readable.</param>
    /// <returns>The element's length, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_distribution_point_read")]
    internal static partial long DistributionPointRead(DistributionPoint* point, byte* input, nuint length);

    /// <summary>int64_t httpasm_access_description_read(httpasm_access_description *description,
    /// const uint8_t *in, size_t length) (M3 step 4b).</summary>
    /// <param name="description">Receives the description.</param>
    /// <param name="input">The AccessDescription's DER.</param>
    /// <param name="length">The octets readable.</param>
    /// <returns>The element's length, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_access_description_read")]
    internal static partial long AccessDescriptionRead(AccessDescription* description, byte* input, nuint length);

    /// <summary>int httpasm_crl_read(httpasm_crl *crl, const uint8_t *der, size_t length) (M3 step 4c):
    /// a CRL checked whole - its structure, every entry and entry extension.</summary>
    /// <param name="crl">Receives where everything lies (written whole first; pointers into the DER).</param>
    /// <param name="der">The CRL's DER.</param>
    /// <param name="length">Its octets: one element exactly.</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_crl_read")]
    internal static partial int CrlRead(Crl* crl, byte* der, nuint length);

    /// <summary>void httpasm_crl_cursor_init(httpasm_crl_cursor *cursor, const httpasm_crl *crl) (M3 step 4c).</summary>
    /// <param name="cursor">Receives a cursor at the first entry.</param>
    /// <param name="crl">The CRL read.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_crl_cursor_init")]
    internal static partial void CrlCursorInit(CrlCursor* cursor, Crl* crl);

    /// <summary>int httpasm_crl_next(httpasm_crl_cursor *cursor, httpasm_crl_entry *entry) (M3 step 4c).</summary>
    /// <param name="cursor">The cursor, moved past the entry read.</param>
    /// <param name="entry">Receives the entry (its certificate issuer carried as RFC 5280 5.3.3 has).</param>
    /// <returns>1 for an entry, 0 at the end, -1 when the octets are no entry.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_crl_next")]
    internal static partial int CrlNext(CrlCursor* cursor, CrlEntry* entry);

    /// <summary>int httpasm_ocsp_response_read(httpasm_ocsp_response *response, const uint8_t *der, size_t
    /// length) (M3 step 7b): an OCSPResponse checked whole - its structure, every single response, every
    /// certificate of certs, the extensions.</summary>
    /// <param name="response">Receives where everything lies (written whole first; pointers into the DER).</param>
    /// <param name="der">The response's DER.</param>
    /// <param name="length">Its octets: one element exactly.</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_ocsp_response_read")]
    internal static partial int OcspResponseRead(OcspResponse* response, byte* der, nuint length);

    /// <summary>void httpasm_ocsp_cursor_init(httpasm_ocsp_cursor *cursor, const httpasm_ocsp_response *response)
    /// (M3 step 7b).</summary>
    /// <param name="cursor">Receives a cursor at the first single response.</param>
    /// <param name="response">The response read.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_ocsp_cursor_init")]
    internal static partial void OcspCursorInit(OcspCursor* cursor, OcspResponse* response);

    /// <summary>int httpasm_ocsp_next(httpasm_ocsp_cursor *cursor, httpasm_ocsp_single *single) (M3 step
    /// 7b).</summary>
    /// <param name="cursor">The cursor, moved past the single response read.</param>
    /// <param name="single">Receives the single response (written whole first).</param>
    /// <returns>1 for a single response, 0 at the end, -1 when the octets are none.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_ocsp_next")]
    internal static partial int OcspNext(OcspCursor* cursor, OcspSingle* single);

    /// <summary>int httpasm_url_read(httpasm_url *url, const uint8_t *uri, size_t length) (M3 step 7d): an http
    /// URI read for the library's client to fetch - the host, the port (80 by default), the target without the
    /// fragment; an IPv4address host flagged with its address.</summary>
    /// <param name="url">Receives where the host and the target lie (pointers into <paramref name="uri"/>,
    /// written whole first; all zeros on failure).</param>
    /// <param name="uri">The URI's octets (no NUL needed; a NUL in them is malformed).</param>
    /// <param name="length">Their count; past 4 GiB is malformed.</param>
    /// <returns>0; -1 when it is no http URI; -2 a URI the library does not fetch (another scheme, the rest
    /// unread; or an http URI valid whole whose host is an IP-literal or holds a pct-encoding).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_url_read")]
    internal static partial int UrlRead(Url* url, byte* uri, nuint length);

    /// <summary>int httpasm_alt_svc_next(const uint8_t *value, size_t length, size_t *offset, httpasm_alt_svc *alternative)
    /// (M5's client, C4c): the next alternative of an Alt-Svc field value.</summary>
    /// <param name="value">The value's octets (null for none).</param>
    /// <param name="length">Their count.</param>
    /// <param name="offset">Where to read on: 0 for the first call; moved past what was read, but not past a malformed
    /// member.</param>
    /// <param name="alternative">Receives the alternative; scratch for every answer but 1.</param>
    /// <returns>1: an alternative; 2: "clear"; 0: the value's end; -1: a malformed member, the walk's end.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_alt_svc_next")]
    internal static partial int AltSvcNext(byte* value, nuint length, nuint* offset, AltSvc* alternative);

    /// <summary>int64_t httpasm_ocsp_request_write(out, capacity, certificate, issuer, hash, nonce, nonce_length)
    /// (M3 step 7b): the OCSPRequest RFC 9919 3.1 profiles for the certificate's status.</summary>
    /// <param name="output">Receives the request at its start.</param>
    /// <param name="capacity">Its octets.</param>
    /// <param name="certificate">The certificate asked about (read).</param>
    /// <param name="issuer">Its issuer's certificate (read): its key's bits are the CertID's key hash.</param>
    /// <param name="hash">HTTPASM_HASH_SHA256 (3) or HTTPASM_HASH_SHA1 (1).</param>
    /// <param name="nonce">The nonce's octets, or null.</param>
    /// <param name="nonceLength">Their count: 0 for no nonce, at most 128.</param>
    /// <returns>The request's octets; -1 for a bad argument; -2 when capacity is too small.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_ocsp_request_write")]
    internal static partial long OcspRequestWrite(byte* output, nuint capacity, Certificate* certificate,
        Certificate* issuer, uint hash, byte* nonce, nuint nonceLength);

    /// <summary>int httpasm_crl_extensions(httpasm_x509_crl_extensions *x, const httpasm_crl *crl) (M3 step 4c).</summary>
    /// <param name="extensions">Receives what was read (written whole first).</param>
    /// <param name="crl">The CRL read (taken as untrusted too).</param>
    /// <returns>0, or -1 when an extension breaks RFC 5280 5.2's rules.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_crl_extensions")]
    internal static partial int CrlExtensions(X509CrlExtensions* extensions, Crl* crl);

    /// <summary>int httpasm_signature_verify(key, algorithm, algorithm_length, data, length, signature,
    /// signature_length) (M3 step 6a): a signature under an X.509 AlgorithmIdentifier.</summary>
    /// <param name="key">The signer's public key (httpasm_public_key_read's).</param>
    /// <param name="algorithm">The AlgorithmIdentifier's whole DER.</param>
    /// <param name="algorithmLength">Its octets: one element exactly.</param>
    /// <param name="data">The octets signed.</param>
    /// <param name="length">Their count.</param>
    /// <param name="signature">The BIT STRING's octets after its unused-bits octet.</param>
    /// <param name="signatureLength">Their count.</param>
    /// <returns>0 valid; -1 not (or malformed, or a key of another kind); -4 an algorithm not verified (SHA-1 ...).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_signature_verify")]
    internal static partial int SignatureVerify(PublicKey* key, byte* algorithm, nuint algorithmLength, byte* data, nuint length,
        byte* signature, nuint signatureLength);

    /// <summary>int httpasm_certificate_verify(const httpasm_certificate *c, const httpasm_public_key *issuer) (M3
    /// step 6a): a certificate's signature by its issuer's key.</summary>
    /// <param name="certificate">The certificate read.</param>
    /// <param name="issuer">The issuer's public key.</param>
    /// <returns>0, -1 (an unsigned certificate among them), -4 an algorithm not verified.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_certificate_verify")]
    internal static partial int CertificateVerify(Certificate* certificate, PublicKey* issuer);

    /// <summary>size_t httpasm_trust_store_room(size_t anchors, size_t der_octets) (M3 step 6b): the capacity a
    /// store needs for that many anchors of that much DER.</summary>
    /// <param name="anchors">The certificates.</param>
    /// <param name="derOctets">Their DER's octets in all.</param>
    /// <returns>The capacity; SIZE_MAX when it passes 64 bits.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_trust_store_room")]
    internal static partial nuint TrustStoreRoom(nuint anchors, nuint derOctets);

    /// <summary>int httpasm_trust_store_init(store, room, capacity) (M3 step 6b): an empty store over the room.</summary>
    /// <param name="store">The store.</param>
    /// <param name="room">The room (any alignment).</param>
    /// <param name="capacity">Its octets.</param>
    /// <returns>0; -1 when room is NULL, wraps, or does not hold the index (store then all zeros).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_trust_store_init")]
    internal static partial int TrustStoreInit(TrustStore* store, void* room, nuint capacity);

    /// <summary>int httpasm_trust_store_add(store, der, length) (M3 step 6b): one certificate as an anchor.</summary>
    /// <param name="store">The store.</param>
    /// <param name="der">The certificate's DER.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>1 added; 0 held already; -1 no anchor; -2 the room is full.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_trust_store_add")]
    internal static partial int TrustStoreAdd(TrustStore* store, byte* der, nuint length);

    /// <summary>int64_t httpasm_trust_store_add_pem(store, text, length) (M3 step 6b): every CERTIFICATE block,
    /// all or nothing.</summary>
    /// <param name="store">The store.</param>
    /// <param name="text">The PEM text.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>The anchors added; -1 a malformed block; -2 the room ran out (the store as it was either way).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_trust_store_add_pem")]
    internal static partial long TrustStoreAddPem(TrustStore* store, byte* text, nuint length);

    /// <summary>const httpasm_trust_anchor *httpasm_trust_store_anchor(store, i) (M3 step 6b).</summary>
    /// <param name="store">The store.</param>
    /// <param name="index">Which anchor, in the order added.</param>
    /// <returns>The anchor, or null past the last.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_trust_store_anchor")]
    internal static partial TrustAnchor* TrustStoreAnchor(TrustStore* store, nuint index);

    /// <summary>int httpasm_trust_store_query(store, query, name, length) (M3 step 6b): starts a search for a
    /// subject's anchors.</summary>
    /// <param name="store">The store.</param>
    /// <param name="query">The search.</param>
    /// <param name="name">A Name's DER (kept by pointer).</param>
    /// <param name="length">Its octets.</param>
    /// <returns>0; -1 when name is not a Name.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_trust_store_query")]
    internal static partial int TrustStoreQuery(TrustStore* store, TrustQuery* query, byte* name, nuint length);

    /// <summary>const httpasm_trust_anchor *httpasm_trust_store_next(store, query) (M3 step 6b).</summary>
    /// <param name="store">The store.</param>
    /// <param name="query">The search.</param>
    /// <returns>The next matching anchor, or null.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_trust_store_next")]
    internal static partial TrustAnchor* TrustStoreNext(TrustStore* store, TrustQuery* query);

    /// <summary>size_t httpasm_crl_store_room(size_t crls, size_t entries, size_t der_octets) (M3 step 7a): the
    /// capacity a CRL store needs for that many CRLs listing that many entries in that much DER.</summary>
    /// <param name="crls">The CRLs.</param>
    /// <param name="entries">The revoked certificates they list, in all.</param>
    /// <param name="derOctets">Their DER's octets in all.</param>
    /// <returns>The capacity; SIZE_MAX when it passes 64 bits.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_crl_store_room")]
    internal static partial nuint CrlStoreRoom(nuint crls, nuint entries, nuint derOctets);

    /// <summary>int httpasm_crl_store_init(store, room, capacity) (M3 step 7a): an empty CRL store over the room.</summary>
    /// <param name="store">The store.</param>
    /// <param name="room">The room (any alignment).</param>
    /// <param name="capacity">Its octets.</param>
    /// <returns>0; -1 when room is NULL, wraps, or does not hold the buckets (store then all zeros).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_crl_store_init")]
    internal static partial int CrlStoreInit(CrlStore* store, void* room, nuint capacity);

    /// <summary>int httpasm_crl_store_add(store, der, length) (M3 step 7a): one CRL, read, judged and indexed.</summary>
    /// <param name="store">The store.</param>
    /// <param name="der">The CRL's DER.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>1 added; 0 held already; -1 it does not read; -3 RFC 5280 forbids its use; -2 the room is full.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_crl_store_add")]
    internal static partial int CrlStoreAdd(CrlStore* store, byte* der, nuint length);

    /// <summary>int64_t httpasm_crl_store_add_pem(store, text, length) (M3 step 7a): every X509 CRL block of a PEM
    /// text, all or nothing.</summary>
    /// <param name="store">The store.</param>
    /// <param name="text">The PEM text.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>The CRLs added; -1 a malformed block; -2 the room ran out (the store as it was either way).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_crl_store_add_pem")]
    internal static partial long CrlStoreAddPem(CrlStore* store, byte* text, nuint length);

    /// <summary>httpasm_crl_store *httpasm_crl_store_load(paths, count, error) (M3 step 7d): every CRL of the files
    /// (DER, or PEM "X509 CRL" blocks) and directories named, in one allocation.</summary>
    /// <param name="paths">The NUL-terminated paths.</param>
    /// <param name="count">Their count.</param>
    /// <param name="error">Receives 0, or -1 (malformed), -3 (unreadable), -5 (memory); may be null.</param>
    /// <returns>The store (CrlStoreFree it), or null.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_crl_store_load")]
    internal static partial CrlStore* CrlStoreLoad(byte** paths, nuint count, int* error);

    /// <summary>void httpasm_crl_store_free(store) (M3 step 7d): a loaded store freed; null does nothing.</summary>
    /// <param name="store">The store, or null.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_crl_store_free")]
    internal static partial void CrlStoreFree(CrlStore* store);

    /// <summary>const httpasm_crl_record *httpasm_crl_store_record(store, i) (M3 step 7a).</summary>
    /// <param name="store">The store.</param>
    /// <param name="index">Which CRL, in the order added.</param>
    /// <returns>The record, or null past the last.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_crl_store_record")]
    internal static partial CrlRecord* CrlStoreRecord(CrlStore* store, nuint index);

    /// <summary>int httpasm_crl_store_query(store, query, name, length) (M3 step 7a): starts a search for an
    /// issuer's CRLs.</summary>
    /// <param name="store">The store.</param>
    /// <param name="query">The search.</param>
    /// <param name="name">A Name's DER (kept by pointer).</param>
    /// <param name="length">Its octets.</param>
    /// <returns>0; -1 when name is not a Name.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_crl_store_query")]
    internal static partial int CrlStoreQuery(CrlStore* store, CrlQuery* query, byte* name, nuint length);

    /// <summary>const httpasm_crl_record *httpasm_crl_store_next(store, query) (M3 step 7a).</summary>
    /// <param name="store">The store.</param>
    /// <param name="query">The search.</param>
    /// <returns>The next CRL of that issuer (newest added first), or null.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_crl_store_next")]
    internal static partial CrlRecord* CrlStoreNext(CrlStore* store, CrlQuery* query);

    /// <summary>int httpasm_crl_record_find(record, entry, serial, serial_length, issuer, issuer_length) (M3 step
    /// 7a): the certificate of that serial and issuer on the record's CRL.</summary>
    /// <param name="record">The CRL's record.</param>
    /// <param name="entry">Receives the listing's entry.</param>
    /// <param name="serial">The serial's INTEGER contents.</param>
    /// <param name="serialLength">Their octets.</param>
    /// <param name="issuer">The certificate's issuer Name (whole DER).</param>
    /// <param name="issuerLength">Its octets.</param>
    /// <returns>1 listed (entry filled); 0 not listed.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_crl_record_find")]
    internal static partial int CrlRecordFind(CrlRecord* record, CrlEntry* entry, byte* serial, nuint serialLength,
        byte* issuer, nuint issuerLength);

    /// <summary>httpasm_trust_store *httpasm_trust_store_load(paths, count, error) (M3 step 6b): PEM files and
    /// directories into a store the library allocates.</summary>
    /// <param name="paths">The NUL-terminated paths.</param>
    /// <param name="count">Their count.</param>
    /// <param name="error">Receives 0, or -1 (malformed), -3 (unreadable), -5 (memory).</param>
    /// <returns>The store (TrustStoreFree it), or null.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_trust_store_load")]
    internal static partial TrustStore* TrustStoreLoad(byte** paths, nuint count, int* error);

    /// <summary>httpasm_trust_store *httpasm_trust_store_load_first(files, file_count, dirs, dir_count, error) (M3
    /// step 6b): SSL_CERT_FILE or the first file that reads, then SSL_CERT_DIR's directories or (no file read)
    /// the first directory that opens.</summary>
    /// <param name="files">The bundles, in order (NUL-terminated paths).</param>
    /// <param name="fileCount">Their count.</param>
    /// <param name="dirs">The directories, in order.</param>
    /// <param name="dirCount">Their count.</param>
    /// <param name="error">Receives 0, or -1, -3, -5 (may be null).</param>
    /// <returns>The store (TrustStoreFree it), or null.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_trust_store_load_first")]
    internal static partial TrustStore* TrustStoreLoadFirst(byte** files, nuint fileCount, byte** dirs, nuint dirCount, int* error);

    /// <summary>httpasm_trust_store *httpasm_trust_store_load_system(error) (M3 step 6b): load_first over the
    /// distributions' bundles and directories.</summary>
    /// <param name="error">Receives 0, or -1, -3, -5.</param>
    /// <returns>The store (TrustStoreFree it), or null.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_trust_store_load_system")]
    internal static partial TrustStore* TrustStoreLoadSystem(int* error);

    /// <summary>void httpasm_trust_store_free(store) (M3 step 6b): a loaded store freed.</summary>
    /// <param name="store">The store, or null.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_trust_store_free")]
    internal static partial void TrustStoreFree(TrustStore* store);

    /// <summary>size_t httpasm_path_work(count) (M3 step 6c): the work room a path of count certificates needs.</summary>
    /// <param name="count">The path's certificates.</param>
    /// <returns>Its octets, or SIZE_MAX past HTTPASM_PATH_MAX.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_path_work")]
    internal static partial nuint PathWork(nuint count);

    /// <summary>int httpasm_path_validate(result, anchor, certificates, lengths, count, options, work, work_size) (M3
    /// step 6c): RFC 5280 6.1 over the path (the end entity first) from the anchor.</summary>
    /// <param name="result">Receives the verdict: the error and the index it concerns, the policy set.</param>
    /// <param name="anchor">The trust anchor (a store's).</param>
    /// <param name="certificates">The certificates' DER, the end entity first.</param>
    /// <param name="lengths">Each one's octets.</param>
    /// <param name="count">Their count.</param>
    /// <param name="options">The time, flags, purpose and user-initial-policy-set.</param>
    /// <param name="work">The work room (any alignment).</param>
    /// <param name="workSize">Its octets.</param>
    /// <returns>0 valid, -1 not (result says why), -2 the room or an argument.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_path_validate")]
    internal static partial int PathValidate(PathResult* result, TrustAnchor* anchor, byte** certificates, nuint* lengths,
        nuint count, PathOptions* options, void* work, nuint workSize);

    /// <summary>size_t httpasm_chain_work(count) (M3 step 6d): the work room a search over count received certificates
    /// needs.</summary>
    /// <param name="count">The certificates received.</param>
    /// <returns>Its octets (74,240 and 1,664 a certificate up to 32, then 512 a certificate), or SIZE_MAX past
    /// HTTPASM_CHAIN_MAX (64).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_chain_work")]
    internal static partial nuint ChainWork(nuint count);

    /// <summary>int httpasm_chain_verify(result, store, certificates, lengths, count, options, work, work_size) (M3 step
    /// 6d): a path built from the received certificates (the end entity first, the rest in any order, extraneous ones
    /// among them) to an anchor of the store, each candidate path validated as httpasm_path_validate does.</summary>
    /// <param name="result">Receives the answer: the verdict, and on 0 the anchor, the path's order and length.</param>
    /// <param name="store">The trust store (only read).</param>
    /// <param name="certificates">The received certificates' DER, the end entity first.</param>
    /// <param name="lengths">Each one's octets.</param>
    /// <param name="count">Their count.</param>
    /// <param name="options">The time, flags, purpose and user-initial-policy-set each validation takes.</param>
    /// <param name="work">The work room (any alignment).</param>
    /// <param name="workSize">Its octets.</param>
    /// <returns>0 a path valid, -1 none (result says why), -2 the room or an argument.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_chain_verify")]
    internal static partial int ChainVerify(ChainResult* result, TrustStore* store, byte** certificates, nuint* lengths,
        nuint count, PathOptions* options, void* work, nuint workSize);

    /// <summary>int httpasm_identity_dns(extensions, name, length) (M3 step 6e, RFC 9525): the end entity's subjectAltName
    /// dNSNames against a DNS-ID reference (label by label, ASCII case ignored, the left-most wildcard for one label).</summary>
    /// <param name="extensions">The end entity's extensions (httpasm_certificate_extensions'), or null.</param>
    /// <param name="name">The reference name's octets (A-labels).</param>
    /// <param name="length">Their count.</param>
    /// <returns>1 a dNSName matches, 0 none does, -1 null extensions or a reference that is no name.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_identity_dns")]
    internal static partial int IdentityDns(X509Extensions* extensions, byte* name, nuint length);

    /// <summary>int httpasm_identity_ip(extensions, address, length) (M3 step 6e): the end entity's subjectAltName
    /// iPAddresses against an IP-ID reference, octet for octet.</summary>
    /// <param name="extensions">The end entity's extensions, or null.</param>
    /// <param name="address">The reference address: 4 or 16 octets.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>1 an iPAddress matches, 0 none does, -1 null arguments or another length.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_identity_ip")]
    internal static partial int IdentityIp(X509Extensions* extensions, byte* address, nuint length);

    /// <summary>int httpasm_identity_host(extensions, host, length) (M3 step 6e, RFC 9110 4.3.4): a URI host's reference
    /// identity checked - an IP literal (bare, or IPv6 in brackets) as an IP-ID, any other host as a DNS-ID.</summary>
    /// <param name="extensions">The end entity's extensions, or null.</param>
    /// <param name="host">The host's octets.</param>
    /// <param name="length">Their count.</param>
    /// <returns>1 matched, 0 not, -1 null extensions, no host, or a host that is neither a name nor an address.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_identity_host")]
    internal static partial int IdentityHost(X509Extensions* extensions, byte* host, nuint length);

    /// <summary>int httpasm_ip_parse(address, text, length) (M3 step 6e): an IPv4address or IPv6address (RFC 3986) into
    /// its octets.</summary>
    /// <param name="address">Receives 4 or 16 octets (16 octets of room).</param>
    /// <param name="text">The text (null with a length of 0).</param>
    /// <param name="length">Its octets.</param>
    /// <returns>4 an IPv4 address, 16 an IPv6 address, -1 no address.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_ip_parse")]
    internal static partial int IpParse(byte* address, byte* text, nuint length);

    /// <summary>int httpasm_pkcs12_load(p12, key, pfx, length, password, password_length) (M3 step 5): a PKCS #12
    /// file opened - its MAC verified, its contents decrypted, the first key prepared, the certificates listed with
    /// the key's chain first.</summary>
    /// <param name="p12">The room, arrays and policy in; the report out.</param>
    /// <param name="key">Receives the key (all zeros on a negative answer), or null to leave keys alone.</param>
    /// <param name="pfx">The file.</param>
    /// <param name="length">Its octets: one element exactly.</param>
    /// <param name="password">The password's UTF-8 octets.</param>
    /// <param name="passwordLength">Their count (512 at most).</param>
    /// <returns>The key's kind; 0 without a key; -1 malformed, -2 the wrong password, -3 room or arrays short,
    /// -4 unsupported, -5 refused by policy.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_pkcs12_load")]
    internal static partial int Pkcs12Load(Pkcs12* p12, PrivateKey* key, byte* pfx, nuint length, byte* password, nuint passwordLength);

    /// <summary>int httpasm_private_key_load_encrypted(key, data, length, password, password_length) (M3 step 5):
    /// a key file decrypted when it is an EncryptedPrivateKeyInfo (DER or PEM), loaded either way.</summary>
    /// <param name="key">Receives the key (all zeros on a negative answer).</param>
    /// <param name="data">The file: DER or PEM text.</param>
    /// <param name="length">Its octets.</param>
    /// <param name="password">The password's UTF-8 octets.</param>
    /// <param name="passwordLength">Their count.</param>
    /// <returns>The kind; -1 malformed, -2 the wrong password, -4 unsupported, -5 the work past the default.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_private_key_load_encrypted")]
    internal static partial int PrivateKeyLoadEncrypted(PrivateKey* key, byte* data, nuint length, byte* password, nuint passwordLength);

    /// <summary>int httpasm_pkcs12_kdf(hash, id, password, password_length, salt, salt_length, iterations, out,
    /// length) (M3 step 5): RFC 7292 Appendix B's derivation.</summary>
    /// <param name="hash">Abi.HashSha1 ... Abi.HashSha512_256.</param>
    /// <param name="id">1 a key, 2 an IV, 3 a MAC key.</param>
    /// <param name="password">The BMPString password with its terminator.</param>
    /// <param name="passwordLength">Its octets (1,026 at most).</param>
    /// <param name="salt">The salt.</param>
    /// <param name="saltLength">Its octets (512 at most).</param>
    /// <param name="iterations">r, 1 or more.</param>
    /// <param name="output">Receives length octets.</param>
    /// <param name="length">1 or more.</param>
    /// <returns>0, or -1 for an argument refused (nothing written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_pkcs12_kdf")]
    internal static partial int Pkcs12Kdf(int hash, int id, byte* password, nuint passwordLength, byte* salt, nuint saltLength, ulong iterations,
        byte* output, nuint length);

    /// <summary>int httpasm_pbkdf1_sha1(password, password_length, salt[8], iterations, out[16]) (M3 step 5): RFC
    /// 8018 5.1's PBKDF1 under SHA-1, PBES1's 16 octets.</summary>
    /// <param name="password">The password's octets.</param>
    /// <param name="passwordLength">Their count.</param>
    /// <param name="salt">Eight octets.</param>
    /// <param name="iterations">c, 1 or more.</param>
    /// <param name="output">Receives 16 octets.</param>
    /// <returns>0, or -1 for 0 iterations.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_pbkdf1_sha1")]
    internal static partial int Pbkdf1Sha1(byte* password, nuint passwordLength, byte* salt, ulong iterations, byte* output);

    /// <summary>int64_t httpasm_pkcs12_password(out, capacity, utf8, length) (M3 step 5): RFC 7292 B.1's BMPString
    /// password.</summary>
    /// <param name="output">Receives the UTF-16BE code units and 00 00.</param>
    /// <param name="capacity">Its octets: 2 x length + 2 at least.</param>
    /// <param name="utf8">The text.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>The octets written, or -1 (room short, or not UTF-8: the output wiped).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_pkcs12_password")]
    internal static partial long Pkcs12Password(byte* output, nuint capacity, byte* utf8, nuint length);

    /// <summary>int64_t httpasm_pkcs7_certificates(in, length, certificates, lengths, capacity) (M3 step 7d): a
    /// certs-only CMS message's certificates (a caIssuers' .p7c).</summary>
    /// <param name="input">The message (BER).</param>
    /// <param name="length">Its octets.</param>
    /// <param name="certificates">Receives the first capacity certificates' starts (pointers into the message), or null.</param>
    /// <param name="lengths">Receives their octets, or null.</param>
    /// <param name="capacity">The arrays' room (0 with null arrays: count only).</param>
    /// <returns>How many the message holds (whatever the room), or -1 when it is malformed (nothing written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_pkcs7_certificates")]
    internal static partial long Pkcs7Certificates(byte* input, nuint length, byte** certificates, nuint* lengths, nuint capacity);

    /// <summary>int httpasm_private_key_matches(const httpasm_private_key *key, const httpasm_public_key *pub).</summary>
    /// <param name="key">A loaded private key.</param>
    /// <param name="publicKey">A read public key.</param>
    /// <returns>0 for one key pair, else -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_private_key_matches")]
    internal static partial int PrivateKeyMatches(PrivateKey* key, PublicKey* publicKey);

    /// <summary>int httpasm_tls13_extract(int hash, salt, salt_length, ikm, ikm_length, secret).</summary>
    /// <param name="hash">Abi.HashSha256 or Abi.HashSha384.</param>
    /// <param name="salt">The salt (anything when its length is 0).</param>
    /// <param name="saltLength">Its length; 0: Hash.length zeros.</param>
    /// <param name="ikm">The input keying material (anything when its length is 0).</param>
    /// <param name="ikmLength">Its length; 0: TLS's "0", Hash.length zeros.</param>
    /// <param name="secret">Receives Hash.length octets.</param>
    /// <returns>0, or -1 for an unknown hash.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_extract")]
    internal static partial int Tls13Extract(int hash, byte* salt, nuint saltLength, byte* ikm, nuint ikmLength, byte* secret);

    /// <summary>int httpasm_tls13_expand_label(hash, secret, label, label_length, context, context_length, out, length).</summary>
    /// <param name="hash">Abi.HashSha256 or Abi.HashSha384.</param>
    /// <param name="secret">Hash.length octets.</param>
    /// <param name="label">The label without "tls13 ".</param>
    /// <param name="labelLength">1 to 249.</param>
    /// <param name="context">The context (anything when its length is 0).</param>
    /// <param name="contextLength">0 to 255.</param>
    /// <param name="output">Receives length octets.</param>
    /// <param name="length">Up to 255 * Hash.length.</param>
    /// <returns>0, or -1 for a refused argument (nothing written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_expand_label")]
    internal static partial int Tls13ExpandLabel(int hash, byte* secret, byte* label, nuint labelLength, byte* context, nuint contextLength, byte* output, nuint length);

    /// <summary>int httpasm_tls13_derive_secret(hash, secret, label, label_length, transcript_hash, out).</summary>
    /// <param name="hash">Abi.HashSha256 or Abi.HashSha384.</param>
    /// <param name="secret">Hash.length octets.</param>
    /// <param name="label">The label without "tls13 ".</param>
    /// <param name="labelLength">Its length.</param>
    /// <param name="transcriptHash">Hash.length octets, or null for Hash("").</param>
    /// <param name="output">Receives Hash.length octets.</param>
    /// <returns>0, or -1 for a refused argument.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_derive_secret")]
    internal static partial int Tls13DeriveSecret(int hash, byte* secret, byte* label, nuint labelLength, byte* transcriptHash, byte* output);

    /// <summary>int httpasm_tls13_finished(hash, base_key, transcript_hash, verify_data).</summary>
    /// <param name="hash">Abi.HashSha256 or Abi.HashSha384.</param>
    /// <param name="baseKey">The sender's traffic secret, Hash.length octets.</param>
    /// <param name="transcriptHash">Hash.length octets.</param>
    /// <param name="verifyData">Receives Hash.length octets.</param>
    /// <returns>0, or -1 for an unknown hash.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_finished")]
    internal static partial int Tls13Finished(int hash, byte* baseKey, byte* transcriptHash, byte* verifyData);

    /// <summary>int httpasm_tls13_update_secret(hash, secret, next).</summary>
    /// <param name="hash">Abi.HashSha256 or Abi.HashSha384.</param>
    /// <param name="secret">The current application traffic secret.</param>
    /// <param name="next">Receives the next one (Hash.length octets).</param>
    /// <returns>0, or -1 for an unknown hash.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_update_secret")]
    internal static partial int Tls13UpdateSecret(int hash, byte* secret, byte* next);

    /// <summary>int httpasm_tls13_export(hash, exporter_secret, label, label_length, context, context_length, out, length).</summary>
    /// <param name="hash">Abi.HashSha256 or Abi.HashSha384.</param>
    /// <param name="exporterSecret">The exporter master secret.</param>
    /// <param name="label">The exporter's label (prefixed "tls13 " inside).</param>
    /// <param name="labelLength">Its length.</param>
    /// <param name="context">The context value (anything when its length is 0).</param>
    /// <param name="contextLength">Its length.</param>
    /// <param name="output">Receives length octets.</param>
    /// <param name="length">The key's length.</param>
    /// <returns>0, or -1 for a refused argument.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_export")]
    internal static partial int Tls13Export(int hash, byte* exporterSecret, byte* label, nuint labelLength, byte* context, nuint contextLength, byte* output, nuint length);

    /// <summary>int64_t httpasm_tls_record_length(in, length).</summary>
    /// <param name="input">The octets read.</param>
    /// <param name="length">Their count.</param>
    /// <returns>The first record's length, 0 for more octets, or -22 (record_overflow).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls_record_length")]
    internal static partial long TlsRecordLength(byte* input, nuint length);

    /// <summary>int httpasm_tls13_record_key_init(key, suite, traffic_secret).</summary>
    /// <param name="key">The key to make.</param>
    /// <param name="suite">A cipher suite's code (0x1301, 0x1302, 0x1303).</param>
    /// <param name="trafficSecret">Hash.length octets of the suite's hash.</param>
    /// <returns>0, or -1 for an unknown suite (the key then zeros).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_record_key_init")]
    internal static partial int Tls13RecordKeyInit(Tls13RecordKey* key, int suite, byte* trafficSecret);

    /// <summary>int64_t httpasm_tls13_seal(key, content_type, content, length, padding, out, capacity).</summary>
    /// <param name="key">The writer's key; its sequence number advances.</param>
    /// <param name="contentType">The record's inner content type (1 to 255).</param>
    /// <param name="content">The content (out + 5, or not overlapping out).</param>
    /// <param name="length">Its octets.</param>
    /// <param name="padding">Zero octets to add.</param>
    /// <param name="output">Receives the record.</param>
    /// <param name="capacity">Its room.</param>
    /// <returns>The record's length, -1 for a refused argument, -2 when the key must be updated first.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_seal")]
    internal static partial long Tls13Seal(Tls13RecordKey* key, int contentType, byte* content, nuint length, nuint padding, byte* output, nuint capacity);

    /// <summary>int64_t httpasm_tls13_open(key, record, length, content_type).</summary>
    /// <param name="key">The reader's key; its sequence number advances.</param>
    /// <param name="record">The record, decrypted in place.</param>
    /// <param name="length">Its whole length.</param>
    /// <param name="contentType">Receives the inner content type.</param>
    /// <returns>The content's length, or minus an alert.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_open")]
    internal static partial long Tls13Open(Tls13RecordKey* key, byte* record, nuint length, byte* contentType);

    /// <summary>int64_t httpasm_tls12_record_length(in, length) (M3 step 9a): a TLS 1.2 record's framing, every type
    /// bound by 2^14 + 2048 (RFC 5246 6.2.3).</summary>
    /// <param name="input">The octets read.</param>
    /// <param name="length">Their count.</param>
    /// <returns>The first record's length, 0 for more octets, or -22 (record_overflow).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls12_record_length")]
    internal static partial long Tls12RecordLength(byte* input, nuint length);

    /// <summary>int httpasm_tls12_record_key_init(key, suite, write_key, write_iv): a TLS 1.2 record key from the key
    /// block's parts.</summary>
    /// <param name="key">The key to make (all zeros when refused).</param>
    /// <param name="suite">One of the six TLS 1.2 suites (0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8).</param>
    /// <param name="writeKey">16 octets (AES-128-GCM) or 32.</param>
    /// <param name="writeIv">4 octets of salt (AES-GCM) or 12 (ChaCha20-Poly1305).</param>
    /// <returns>0, or -1 for any other suite.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls12_record_key_init")]
    internal static partial int Tls12RecordKeyInit(Tls13RecordKey* key, int suite, byte* writeKey, byte* writeIv);

    /// <summary>int64_t httpasm_tls12_seal(key, content_type, content, length, out, capacity): one TLS 1.2 record.</summary>
    /// <param name="key">The writer's key; its sequence number advances.</param>
    /// <param name="contentType">The record's type (1 to 255).</param>
    /// <param name="content">The content: where the record carries it (out + 5, + 8 under AES-GCM), or not overlapping
    /// out.</param>
    /// <param name="length">Its octets.</param>
    /// <param name="output">Receives the record.</param>
    /// <param name="capacity">Its room.</param>
    /// <returns>The record's length, -1 for a refused argument, -2 when the key is spent (the connection must end).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls12_seal")]
    internal static partial long Tls12Seal(Tls13RecordKey* key, int contentType, byte* content, nuint length, byte* output, nuint capacity);

    /// <summary>int64_t httpasm_tls12_open(key, record, length, content): one TLS 1.2 record opened in place.</summary>
    /// <param name="key">The reader's key; its sequence number advances.</param>
    /// <param name="record">The record, decrypted in place.</param>
    /// <param name="length">Its whole length.</param>
    /// <param name="content">Receives the plaintext's address (on success only).</param>
    /// <returns>The plaintext's length, or minus an alert.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls12_open")]
    internal static partial long Tls12Open(Tls13RecordKey* key, byte* record, nuint length, byte** content);

    /// <summary>int httpasm_tls12_master_secret(hash, premaster, premaster_length, session_hash, master): RFC 7627's
    /// extended master secret.</summary>
    /// <param name="hash">HTTPASM_HASH_SHA256 or _SHA384.</param>
    /// <param name="premaster">The pre-master secret.</param>
    /// <param name="premasterLength">Its octets.</param>
    /// <param name="sessionHash">The session hash (the hash's length).</param>
    /// <param name="master">Receives 48 octets.</param>
    /// <returns>0, or -1 for any other hash.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls12_master_secret")]
    internal static partial int Tls12MasterSecret(int hash, byte* premaster, nuint premasterLength, byte* sessionHash, byte* master);

    /// <summary>int httpasm_tls12_finished(hash, master, server, transcript_hash, verify_data): RFC 5246 7.4.9.</summary>
    /// <param name="hash">HTTPASM_HASH_SHA256 or _SHA384.</param>
    /// <param name="master">The master secret (48 octets).</param>
    /// <param name="server">Nonzero for "server finished", 0 for "client finished".</param>
    /// <param name="transcriptHash">The handshake's hash before the Finished.</param>
    /// <param name="verifyData">Receives 12 octets.</param>
    /// <returns>0, or -1 for any other hash.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls12_finished")]
    internal static partial int Tls12Finished(int hash, byte* master, int server, byte* transcriptHash, byte* verifyData);

    /// <summary>int httpasm_tls12_record_keys(suite, master, client_random, server_random, client, server): the key block
    /// (RFC 5246 6.3) and both directions' keys.</summary>
    /// <param name="suite">One of the six TLS 1.2 suites.</param>
    /// <param name="master">The master secret (48 octets).</param>
    /// <param name="clientRandom">ClientHello.random (32).</param>
    /// <param name="serverRandom">ServerHello.random (32).</param>
    /// <param name="client">Receives the client's write key.</param>
    /// <param name="server">Receives the server's.</param>
    /// <returns>0, or -1 for any other suite (both keys then zeros).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls12_record_keys")]
    internal static partial int Tls12RecordKeys(int suite, byte* master, byte* clientRandom, byte* serverRandom, Tls13RecordKey* client,
        Tls13RecordKey* server);

    /// <summary>int64_t httpasm_tls_message(in, length, type, body_length).</summary>
    /// <param name="input">Handshake octets.</param>
    /// <param name="length">Their count.</param>
    /// <param name="type">Receives the first message's type.</param>
    /// <param name="bodyLength">Receives its body's length.</param>
    /// <returns>The message's whole length, or 0 for more octets.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls_message")]
    internal static partial long TlsMessage(byte* input, nuint length, uint* type, nuint* bodyLength);

    /// <summary>int httpasm_tls_extensions_read(ext, message, block, length).</summary>
    /// <param name="extensions">Receives the block's extensions.</param>
    /// <param name="message">The message's HTTPASM_TLS_IN_* bit.</param>
    /// <param name="block">The block's octets after its length.</param>
    /// <param name="length">Their count.</param>
    /// <returns>0, or minus an alert.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls_extensions_read")]
    internal static partial int TlsExtensionsRead(TlsExtensions* extensions, int message, byte* block, nuint length);

    /// <summary>int httpasm_tls13_hello_read(hello, type, body, length).</summary>
    /// <param name="hello">Receives the message's fields.</param>
    /// <param name="type">1 (ClientHello) or 2 (ServerHello).</param>
    /// <param name="body">The body after the handshake header.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>0, minus an alert, or -1 for another type.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_hello_read")]
    internal static partial int Tls13HelloRead(TlsHello* hello, int type, byte* body, nuint length);

    /// <summary>int httpasm_tls13_extensions_message_read(ext, message, body, length).</summary>
    /// <param name="extensions">Receives the block's extensions.</param>
    /// <param name="message">The message's HTTPASM_TLS_IN_* bit.</param>
    /// <param name="body">The block with its uint16 length.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>0, or minus an alert.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_extensions_message_read")]
    internal static partial int Tls13ExtensionsMessageRead(TlsExtensions* extensions, int message, byte* body, nuint length);

    /// <summary>int httpasm_tls13_certificate_request_read(ext, context, context_length, body, length).</summary>
    /// <param name="extensions">Receives the request's extensions.</param>
    /// <param name="context">Receives the context's address.</param>
    /// <param name="contextLength">Receives its length.</param>
    /// <param name="body">The body.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>0, or minus an alert.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_certificate_request_read")]
    internal static partial int Tls13CertificateRequestRead(TlsExtensions* extensions, byte** context, nuint* contextLength, byte* body, nuint length);

    /// <summary>int64_t httpasm_tls13_certificate_read(body, length, context, context_length, list, list_length).</summary>
    /// <param name="body">The body.</param>
    /// <param name="length">Its octets.</param>
    /// <param name="context">Receives the context's address.</param>
    /// <param name="contextLength">Receives its length.</param>
    /// <param name="list">Receives the certificate list's address.</param>
    /// <param name="listLength">Receives its length.</param>
    /// <returns>The entries' count, or minus an alert.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_certificate_read")]
    internal static partial long Tls13CertificateRead(byte* body, nuint length, byte** context, nuint* contextLength, byte** list, nuint* listLength);

    /// <summary>int64_t httpasm_tls13_certificate_entry(list, list_length, offset, cert, cert_length, ext).</summary>
    /// <param name="list">A certificate list, one httpasm_tls13_certificate_read accepted (any other is judged entry by entry, not trusted).</param>
    /// <param name="listLength">Its length.</param>
    /// <param name="offset">The entry's offset.</param>
    /// <param name="cert">Receives the cert_data's address.</param>
    /// <param name="certLength">Receives its length.</param>
    /// <param name="extensions">Receives the entry's extensions.</param>
    /// <returns>The next entry's offset, or minus an alert.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_certificate_entry")]
    internal static partial long Tls13CertificateEntry(byte* list, nuint listLength, nuint offset, byte** cert, nuint* certLength, TlsExtensions* extensions);

    /// <summary>int httpasm_tls13_certificate_verify_read(body, length, scheme, signature, signature_length).</summary>
    /// <param name="body">The body.</param>
    /// <param name="length">Its octets.</param>
    /// <param name="scheme">Receives the SignatureScheme.</param>
    /// <param name="signature">Receives the signature's address.</param>
    /// <param name="signatureLength">Receives its length.</param>
    /// <returns>0, or -50 (decode_error).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_certificate_verify_read")]
    internal static partial int Tls13CertificateVerifyRead(byte* body, nuint length, uint* scheme, byte** signature, nuint* signatureLength);

    /// <summary>int httpasm_tls13_new_session_ticket_read(ext, body, length, lifetime_age_add, nonce, ticket).</summary>
    /// <param name="extensions">Receives the ticket's extensions.</param>
    /// <param name="body">The body.</param>
    /// <param name="length">Its octets.</param>
    /// <param name="lifetimeAgeAdd">Receives the lifetime (low half) and the age_add (high).</param>
    /// <param name="nonce">Receives the nonce's length octet's address.</param>
    /// <param name="ticket">Receives the ticket's uint16 length's address.</param>
    /// <returns>0, or minus an alert.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_new_session_ticket_read")]
    internal static partial int Tls13NewSessionTicketRead(TlsExtensions* extensions, byte* body, nuint length, ulong* lifetimeAgeAdd, byte** nonce, byte** ticket);

    /// <summary>int httpasm_tls13_key_update_read(body, length).</summary>
    /// <param name="body">The body.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>0 or 1, or minus an alert.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_key_update_read")]
    internal static partial int Tls13KeyUpdateRead(byte* body, nuint length);

    /// <summary>int httpasm_tls13_server_config_init(config, chain, lengths, count, buffer, capacity).</summary>
    /// <param name="config">The configuration, its "in" fields set.</param>
    /// <param name="chain">The DER certificates, the leaf first.</param>
    /// <param name="lengths">Their octets.</param>
    /// <param name="count">How many.</param>
    /// <param name="buffer">Where the Certificate message is built (it must outlive the configuration).</param>
    /// <param name="capacity">Its octets.</param>
    /// <returns>0; -1 (a setting refused), -2 (the chain or the key's match), -3 (buffer too small).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_server_config_init")]
    internal static partial int Tls13ServerConfigInit(TlsServerConfig* config, byte** chain, nuint* lengths, nuint count, byte* buffer, nuint capacity);

    /// <summary>int httpasm_tls13_server_init(connection, config, memory, length).</summary>
    /// <param name="connection">The connection to start.</param>
    /// <param name="config">An initialized configuration (kept by pointer).</param>
    /// <param name="memory">The connection's spans (kept until it is wiped).</param>
    /// <param name="length">Their octets: config->memory at least.</param>
    /// <returns>0, or -1 when length is too small.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_server_init")]
    internal static partial int Tls13ServerInit(TlsConnection* connection, TlsServerConfig* config, byte* memory, nuint length);

    /// <summary>int httpasm_tls13_client_config_init(config, chain, lengths, count, buffer,
    /// capacity): a client's configuration checked and its "out" fields filled; the key and the
    /// chain go together (both for client authentication, or neither).</summary>
    /// <param name="config">The configuration, its "in" fields set.</param>
    /// <param name="chain">Our DER certificates, the leaf first (null with count 0: no key).</param>
    /// <param name="lengths">Their octets.</param>
    /// <param name="count">How many (0 without a key).</param>
    /// <param name="buffer">Where our Certificate message is built (it must outlive the
    /// configuration); unused without a key.</param>
    /// <param name="capacity">Its octets.</param>
    /// <returns>0; -1 (a setting refused, or the key and chain not given together), -2 (the
    /// chain or the key's match), -3 (buffer too small).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_client_config_init")]
    internal static partial int Tls13ClientConfigInit(TlsClientConfig* config, byte** chain, nuint* lengths, nuint count, byte* buffer, nuint capacity);

    /// <summary>int httpasm_tls13_client_init(connection, config, memory, length, options): a
    /// client connection started, its ClientHello queued in the output (the random source drawn:
    /// the client random, the legacy_session_id, the shares' private parts), naming the options'
    /// server_name (4f), offering their session's PSK when one is given, and 0-RTT with
    /// <see cref="TlsEngine.ResumeEarlyData"/> (change_cipher_spec then follows the hello, and
    /// <see cref="Tls13Send"/> seals early data until the server's Finished).</summary>
    /// <param name="connection">The connection to start.</param>
    /// <param name="config">An initialized client configuration (kept by pointer).</param>
    /// <param name="memory">The connection's spans (kept until it is wiped).</param>
    /// <param name="length">Their octets: config->memory at least.</param>
    /// <param name="options">The connection's options, or null: read during the call (only
    /// their session is kept by pointer until the handshake completes: a second hello names its
    /// ticket again).</param>
    /// <returns>0; -1 when length is too small or the configuration's bounds were edited away
    /// (nothing written), or when the random source failed (the connection failed with
    /// internal_error, nothing queued); -3 for options init cannot take (a reserved field or flag,
    /// a length without its pointer, a server_name that is not a DNS host name: nothing written);
    /// -2 for a session that cannot be offered (malformed, expired by the configuration's clock,
    /// no clock, no configured suite of its hash, got under another server_name: nothing
    /// written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_client_init")]
    internal static partial int Tls13ClientInit(TlsConnection* connection, TlsClientConfig* config, byte* memory, nuint length, TlsClientOptions* options);

    /// <summary>size_t httpasm_tls13_server_name(connection, &amp;name) (4f): the ClientHello's
    /// server_name (a server's: the client's; a client's: its own), not NUL-terminated.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="name">Receives the name (null when none); may be null.</param>
    /// <returns>Its octets (0: none).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_server_name")]
    internal static partial nuint Tls13ServerName(TlsConnection* connection, byte** name);

    /// <summary>size_t httpasm_tls13_alpn(connection, &amp;name) (4f): the protocol the handshake
    /// negotiated, inside the configuration's list.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="name">Receives the name (null when none); may be null.</param>
    /// <returns>Its octets (0: none, or not yet).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_alpn")]
    internal static partial nuint Tls13Alpn(TlsConnection* connection, byte** name);

    /// <summary>int64_t httpasm_tls13_session_save(connection, index, out, capacity): a client's
    /// session from the index-th ticket the last TICKET event reported, its header (suite,
    /// lifetime, age_add, 0-RTT allowance, arrival time, PSK, the server leaf's SHA-256) then the
    /// ticket.</summary>
    /// <param name="connection">A client connection whose last receive reported EVENT_TICKET.</param>
    /// <param name="index">The ticket's index, below the event's length.</param>
    /// <param name="output">Where the session goes (a secret: it holds the PSK).</param>
    /// <param name="capacity">Its octets.</param>
    /// <returns>The session's octets; 0 for no such ticket (or a server connection); minus the
    /// octets it needs when capacity is too small (nothing written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_session_save")]
    internal static partial long Tls13SessionSave(TlsConnection* connection, nuint index, byte* output, nuint capacity);

    /// <summary>int httpasm_tls13_resumed(connection, leaf): whether the handshake resumed, and the
    /// peer leaf certificate's SHA-256 the session carried.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="leaf">Receives the hash with 2 (32 octets; null allowed).</param>
    /// <returns>-1 before the ServerHello or after a failure; 0 full; 1 resumed with no peer
    /// certificate behind the PSK; 2 resumed with one (leaf written).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_resumed")]
    internal static partial int Tls13Resumed(TlsConnection* connection, byte* leaf);

    /// <summary>int httpasm_tls13_ticket_keys_add(keys, name, secret): makes name and secret the
    /// current ticket key, the old current one kept to open its tickets, an older one dropped.</summary>
    /// <param name="keys">The keys (zeroed at first).</param>
    /// <param name="name">16 octets naming it in its tickets.</param>
    /// <param name="secret">32 octets its sealing keys are derived from.</param>
    /// <returns>0, or -1 when name is the current key's.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_ticket_keys_add")]
    internal static partial int Tls13TicketKeysAdd(TicketKeys* keys, byte* name, byte* secret);

    /// <summary>int httpasm_tls13_replay_init(filter, size, tolerance, now): a 0-RTT replay filter
    /// in filter[0..size), all slots free, its windows tolerance ms wide, started at now.</summary>
    /// <param name="filter">The memory (header then slots).</param>
    /// <param name="size">Its octets (HTTPASM_TLS_REPLAY_MIN at least).</param>
    /// <param name="tolerance">The freshness bound (ms; 1 to HTTPASM_TLS_REPLAY_TOLERANCE_MAX).</param>
    /// <param name="now">The clock the checks will be given.</param>
    /// <returns>0, or -1 for a size or tolerance out of range.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_replay_init")]
    internal static partial int Tls13ReplayInit(Replay* filter, nuint size, ulong tolerance, ulong now);

    /// <summary>int httpasm_tls13_replay_check(filter, key, length, expected, now): whether a
    /// hello's 0-RTT may be accepted (and, when it may, recorded).</summary>
    /// <param name="filter">An initialized filter.</param>
    /// <param name="key">The hello's validated octets (14 at least).</param>
    /// <param name="length">Their count.</param>
    /// <param name="expected">The hello's expected arrival (ms).</param>
    /// <param name="now">The clock's time (ms).</param>
    /// <returns>0 when it may, 1 when it may not.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_replay_check")]
    internal static partial int Tls13ReplayCheck(Replay* filter, byte* key, nuint length, ulong expected, ulong now);

    /// <summary>int httpasm_tls13_binder(hash, psk, psk_length, external, transcript_hash,
    /// binder): a PSK binder (RFC 9846 4.3.11.2) over a transcript hash.</summary>
    /// <param name="hash">HTTPASM_HASH_SHA256 (3) or HTTPASM_HASH_SHA384 (4).</param>
    /// <param name="psk">The PSK.</param>
    /// <param name="pskLength">Its octets (nonzero).</param>
    /// <param name="external">Nonzero: "ext binder"; 0: "res binder".</param>
    /// <param name="transcriptHash">The hash of the hello cut before its binders.</param>
    /// <param name="binder">Receives Hash.length octets.</param>
    /// <returns>0, or -1 for an unknown hash or an empty PSK.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_binder")]
    internal static partial int Tls13Binder(int hash, byte* psk, nuint pskLength, int external, byte* transcriptHash, byte* binder);

    /// <summary>uint64_t httpasm_tls_time(context): CLOCK_REALTIME in milliseconds, the library's
    /// own clock for configurations' Time.</summary>
    /// <param name="context">Unused.</param>
    /// <returns>Milliseconds since the Unix epoch.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls_time")]
    internal static partial ulong TlsTime(void* context);

    /// <summary>int64_t httpasm_tls13_receive(connection, in, length, event).</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="input">What arrived (a protected record is opened in place).</param>
    /// <param name="length">Its octets.</param>
    /// <param name="tlsEvent">Receives what the record brought.</param>
    /// <returns>The record's octets, 0 (more needed), or -1 (failed: see the event).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_receive")]
    internal static partial long Tls13Receive(TlsConnection* connection, byte* input, nuint length, TlsEvent* tlsEvent);

    /// <summary>size_t httpasm_tls13_output(connection, out).</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="output">Receives the first queued octet's address.</param>
    /// <returns>The octets queued.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_output")]
    internal static partial nuint Tls13Output(TlsConnection* connection, byte** output);

    /// <summary>void httpasm_tls13_output_done(connection, n).</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="n">The octets taken.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_output_done")]
    internal static partial void Tls13OutputDone(TlsConnection* connection, nuint n);

    /// <summary>int64_t httpasm_tls13_send(connection, data, length).</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="data">Application data.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>The octets taken, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_send")]
    internal static partial long Tls13Send(TlsConnection* connection, byte* data, nuint length);

    /// <summary>int64_t httpasm_tls13_send_to(connection, data, length, out, capacity, written)
    /// (M2 step 6g): send's records sealed into the caller's buffer, behind an empty output.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="data">Application data.</param>
    /// <param name="length">Its octets.</param>
    /// <param name="output">The caller's buffer.</param>
    /// <param name="capacity">Its octets.</param>
    /// <param name="written">Out: the records' octets written into it.</param>
    /// <returns>The plaintext octets taken (0 when the output holds octets, a KeyUpdate went into
    /// it, or nothing fits), or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_send_to")]
    internal static partial long Tls13SendTo(TlsConnection* connection, byte* data, nuint length, byte* output, nuint capacity,
                                             nuint* written);

    /// <summary>int httpasm_tls13_close(connection).</summary>
    /// <param name="connection">The connection.</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_close")]
    internal static partial int Tls13Close(TlsConnection* connection);

    /// <summary>int httpasm_tls13_abort(connection, alert): fails the connection with an alert of the caller's.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="alert">The alert, 1 to 255.</param>
    /// <returns>0, or -1: it had failed already, or the number is no error alert; nothing happened then.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_abort")]
    internal static partial int Tls13Abort(TlsConnection* connection, uint alert);

    /// <summary>void httpasm_tls13_hold_tickets(connection): a client that shows a certificate gets no session ticket until <see cref="Tls13GiveTickets"/>.</summary>
    /// <param name="connection">A server's connection, right behind its init.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_hold_tickets")]
    internal static partial void Tls13HoldTickets(TlsConnection* connection);

    /// <summary>int httpasm_tls13_give_tickets(connection): the tickets that were held back may go.</summary>
    /// <param name="connection">The connection.</param>
    /// <returns>0, also where nothing was held; -1 for a connection that failed.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_give_tickets")]
    internal static partial int Tls13GiveTickets(TlsConnection* connection);

    /// <summary>int httpasm_tls13_key_update(connection, request).</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="request">Nonzero: update_requested.</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_key_update")]
    internal static partial int Tls13KeyUpdate(TlsConnection* connection, int request);

    /// <summary>int httpasm_tls13_negotiated(connection, suite, group, scheme).</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="suite">Receives the suite (or null).</param>
    /// <param name="group">Receives the group (or null).</param>
    /// <param name="scheme">Receives the signature scheme (or null).</param>
    /// <returns>0 (no answer yet), 1 (handshaking), 2 (connected), -1 (failed).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_negotiated")]
    internal static partial int Tls13Negotiated(TlsConnection* connection, uint* suite, uint* group, uint* scheme);

    /// <summary>int httpasm_tls13_version(c) (M3 step 9): the version negotiated.</summary>
    /// <param name="connection">The connection.</param>
    /// <returns>0x0304 (TLS 1.3), 0x0303 (TLS 1.2), or 0 before it is settled.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_version")]
    internal static partial int Tls13Version(TlsConnection* connection);

    /// <summary>int httpasm_tls13_request_certificate(connection): queues a post-handshake
    /// CertificateRequest (RFC 9846 4.7.2) under the current application key; the client's answer
    /// then comes through <see cref="Tls13Receive"/> and ends with EVENT_AUTHENTICATED. One
    /// request at a time: a second call before that event is refused.</summary>
    /// <param name="connection">A connection past its handshake whose client offered
    /// post_handshake_auth, started with client authentication configured.</param>
    /// <returns>0 (queued: drain the output), or -1 with nothing sent or changed (the reasons:
    /// httpasm.h).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_request_certificate")]
    internal static partial int Tls13RequestCertificate(TlsConnection* connection);

    /// <summary>int httpasm_tls13_peer_certificates(connection, &amp;list, &amp;length): the peer's
    /// certificate_list kept by the connection (none on a resumed one).</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="list">Receives the list (or null).</param>
    /// <param name="length">Receives its octets (or null).</param>
    /// <returns>Its entries (0: an empty Certificate), or -1 before the client's Certificate.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_peer_certificates")]
    internal static partial int Tls13PeerCertificates(TlsConnection* connection, byte** list, nuint* length);

    /// <summary>int httpasm_tls13_peer_verified(connection, result) (6f): whether the engine validated
    /// the peer's chain under the configuration's trust store.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="result">Receives the validation's answer when it was made here (zeros
    /// otherwise), or null.</param>
    /// <returns>0 not validated, 1 validated by this connection, 2 resumed from a validated
    /// handshake.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_peer_verified")]
    internal static partial int Tls13PeerVerified(TlsConnection* connection, ChainResult* result);

    /// <summary>int httpasm_tls13_peer_ct(connection, result) (8b): the Certificate Transparency verdict on the peer's
    /// chain - its SCTs judged by the configuration's logs and policy once its path was valid.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="result">Receives httpasm_ct_check's result when this connection judged (zeros otherwise), or
    /// null.</param>
    /// <returns>0 not judged, 1 judged by this connection (compliant or not: a handshake its failure ended answers 1
    /// too), 2 resumed from a session or ticket whose SCTs were judged compliant (HTTPASM_TLS_TICKET_CT), the result
    /// zeroed.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_peer_ct")]
    internal static partial int Tls13PeerCt(TlsConnection* connection, CtResult* result);

    /// <summary>size_t httpasm_tls13_peer_delegated(connection, &amp;dc) (4f3): the delegated
    /// credential the peer authenticated with.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="dc">Receives the credential's octets, inside the peer chain (or null).</param>
    /// <returns>Its octets; 0 when the peer's leaf carried none.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_peer_delegated")]
    internal static partial nuint Tls13PeerDelegated(TlsConnection* connection, byte** dc);

    /// <summary>int64_t httpasm_tls_delegated_credential_make(out, capacity, delegation) (4f3): a
    /// DelegatedCredential signed by the certificate's key.</summary>
    /// <param name="output">Where it goes.</param>
    /// <param name="capacity">Its room.</param>
    /// <param name="delegation">What it signs.</param>
    /// <returns>Its octets; -1 a delegation that fails a check; -2 too little room; -3 the
    /// random source or the signer failed.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls_delegated_credential_make")]
    internal static partial long TlsDelegatedCredentialMake(byte* output, nuint capacity, TlsDelegation* delegation);

    /// <summary>int64_t httpasm_hpke_setup_sender(ctx, params, enc, capacity) (4f4): RFC 9180's
    /// SetupS of the params' mode.</summary>
    /// <param name="context">The context to set up.</param>
    /// <param name="parameters">The setup's inputs.</param>
    /// <param name="enc">Where enc goes.</param>
    /// <param name="capacity">Its room.</param>
    /// <returns>Npk; -1 refused (the context zeroed); -2 too little room; -3 the random source failed.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_hpke_setup_sender")]
    internal static partial long HpkeSetupSender(HpkeContext* context, HpkeParams* parameters, byte* enc, nuint capacity);

    /// <summary>int httpasm_hpke_setup_receiver(ctx, params, enc, enc_length) (4f4): RFC 9180's
    /// SetupR of the params' mode.</summary>
    /// <param name="context">The context to set up.</param>
    /// <param name="parameters">The setup's inputs.</param>
    /// <param name="enc">The encapsulated key.</param>
    /// <param name="encLength">Its octets.</param>
    /// <returns>0; -1 refused (the context zeroed).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_hpke_setup_receiver")]
    internal static partial int HpkeSetupReceiver(HpkeContext* context, HpkeParams* parameters, byte* enc, nuint encLength);

    /// <summary>int64_t httpasm_hpke_seal(ctx, aad, aad_length, plaintext, length, out) (4f4).</summary>
    /// <param name="context">A sender's context.</param>
    /// <param name="aad">The associated data.</param>
    /// <param name="aadLength">Its octets.</param>
    /// <param name="plaintext">The plaintext.</param>
    /// <param name="length">Its octets.</param>
    /// <param name="output">Where the ciphertext and tag go (may be the plaintext).</param>
    /// <returns>length + 16, or -1 (nothing written, the sequence kept).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_hpke_seal")]
    internal static partial long HpkeSeal(HpkeContext* context, byte* aad, nuint aadLength, byte* plaintext, nuint length, byte* output);

    /// <summary>int64_t httpasm_hpke_open(ctx, aad, aad_length, ciphertext, length, out) (4f4).</summary>
    /// <param name="context">A recipient's context.</param>
    /// <param name="aad">The associated data.</param>
    /// <param name="aadLength">Its octets.</param>
    /// <param name="ciphertext">The ciphertext, its tag last.</param>
    /// <param name="length">Its octets.</param>
    /// <param name="output">Where the plaintext goes (may be the ciphertext).</param>
    /// <returns>length - 16, or -1 (a tag that fails: the output zeroed, the sequence kept).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_hpke_open")]
    internal static partial long HpkeOpen(HpkeContext* context, byte* aad, nuint aadLength, byte* ciphertext, nuint length, byte* output);

    /// <summary>int httpasm_hpke_export(ctx, exporter_context, context_length, out, length) (4f4).</summary>
    /// <param name="context">Either role's context.</param>
    /// <param name="exporterContext">exporter_context.</param>
    /// <param name="contextLength">Its octets.</param>
    /// <param name="output">Where the secret goes.</param>
    /// <param name="length">L.</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_hpke_export")]
    internal static partial int HpkeExport(HpkeContext* context, byte* exporterContext, nuint contextLength, byte* output, nuint length);

    /// <summary>int httpasm_hpke_derive_key_pair(kem, ikm, ikm_length, private_key, public_key) (4f4).</summary>
    /// <param name="kem">kem_id.</param>
    /// <param name="ikm">The input keying material.</param>
    /// <param name="ikmLength">Its octets (Nsk at least).</param>
    /// <param name="privateKey">Where the private key goes (Nsk octets).</param>
    /// <param name="publicKey">Where the public key goes (Npk octets).</param>
    /// <returns>0, or -1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_hpke_derive_key_pair")]
    internal static partial int HpkeDeriveKeyPair(uint kem, byte* ikm, nuint ikmLength, byte* privateKey, byte* publicKey);

    /// <summary>void httpasm_hpke_wipe(ctx) (4f4): the context zeroed.</summary>
    /// <param name="context">The context.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hpke_wipe")]
    internal static partial void HpkeWipe(HpkeContext* context);

    /// <summary>int httpasm_hpke_public_key(kem, private_key, public_key) (4f5): pk(sk), serialized.</summary>
    /// <param name="kem">kem_id.</param>
    /// <param name="privateKey">The private key (Nsk octets).</param>
    /// <param name="publicKey">Where the public key goes (Npk octets).</param>
    /// <returns>0, or -1 (an unknown kem, a key out of range).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_hpke_public_key")]
    internal static partial int HpkePublicKey(uint kem, byte* privateKey, byte* publicKey);

    /// <summary>uint32_t httpasm_adler32(adler, p, n) (4g): the Adler-32 of p[0..n) continued from
    /// adler (1 for a new one).</summary>
    /// <param name="adler">The checksum so far.</param>
    /// <param name="p">The octets (NULL with n 0).</param>
    /// <param name="n">Their count.</param>
    /// <returns>The checksum after them.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_adler32")]
    internal static partial uint Adler32(uint adler, byte* p, nuint n);

    /// <summary>int64_t httpasm_zlib_decompress(out, capacity, in, length) (4g): a ZLIB stream
    /// whole into out.</summary>
    /// <param name="output">Where the octets go (NULL with capacity 0).</param>
    /// <param name="capacity">Its octets: the most written.</param>
    /// <param name="input">The stream (NULL with length 0).</param>
    /// <param name="length">Its octets: all of them the stream.</param>
    /// <returns>The octets written; -1 for a stream that does not read (or octets after it), -2 for
    /// output past capacity.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_zlib_decompress")]
    internal static partial long ZlibDecompress(byte* output, nuint capacity, byte* input, nuint length);

    /// <summary>int64_t httpasm_zlib_compress(out, capacity, in, length) (4g): a ZLIB stream of
    /// in.</summary>
    /// <param name="output">Where the stream goes.</param>
    /// <param name="capacity">Its octets.</param>
    /// <param name="input">The octets (NULL with length 0).</param>
    /// <param name="length">Their count.</param>
    /// <returns>The stream's octets, or -2 when capacity cannot hold it.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_zlib_compress")]
    internal static partial long ZlibCompress(byte* output, nuint capacity, byte* input, nuint length);

    /// <summary>int64_t httpasm_brotli_decompress(out, capacity, in, length) (4g): a Brotli stream
    /// (RFC 7932) whole into out.</summary>
    /// <param name="output">Where the octets go (NULL with capacity 0).</param>
    /// <param name="capacity">Its octets: the most written.</param>
    /// <param name="input">The stream (NULL with length 0).</param>
    /// <param name="length">Its octets: all of them the stream.</param>
    /// <returns>The octets written; -1 for a stream that does not read (or octets after it), -2 for
    /// output past capacity, -3 for codes needing more than the decoder's 56 KiB arena.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_brotli_decompress")]
    internal static partial long BrotliDecompress(byte* output, nuint capacity, byte* input, nuint length);

    /// <summary>int64_t httpasm_brotli_compress(out, capacity, in, length) (4g): a Brotli stream of
    /// in.</summary>
    /// <param name="output">Where the stream goes.</param>
    /// <param name="capacity">Its octets.</param>
    /// <param name="input">The octets (NULL with length 0).</param>
    /// <param name="length">Their count.</param>
    /// <returns>The stream's octets, or -2 when capacity cannot hold it.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_brotli_compress")]
    internal static partial long BrotliCompress(byte* output, nuint capacity, byte* input, nuint length);

    /// <summary>uint64_t httpasm_xxh64(p, n, seed) (4g): XXH64, Zstandard's content checksum's
    /// hash.</summary>
    /// <param name="p">The octets (NULL with n 0).</param>
    /// <param name="n">Their count.</param>
    /// <param name="seed">The seed (0 for Zstandard).</param>
    /// <returns>The 64-bit hash.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_xxh64")]
    internal static partial ulong Xxh64(byte* p, nuint n, ulong seed);

    /// <summary>int64_t httpasm_zstd_decompress(out, capacity, in, length) (4g): Zstandard frames
    /// (RFC 8878) whole into out.</summary>
    /// <param name="output">Where the octets go (NULL with capacity 0).</param>
    /// <param name="capacity">Its octets: the most written (the rest may hold scratch).</param>
    /// <param name="input">The frames (NULL with length 0); never overlapping output.</param>
    /// <param name="length">Their octets: all of them frames.</param>
    /// <returns>The octets written; -1 for frames that do not read (or octets after them), -2 for
    /// output past capacity.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_zstd_decompress")]
    internal static partial long ZstdDecompress(byte* output, nuint capacity, byte* input, nuint length);

    /// <summary>int64_t httpasm_zstd_compress(out, capacity, in, length) (4g): one Zstandard frame
    /// of in.</summary>
    /// <param name="output">Where the frame goes.</param>
    /// <param name="capacity">Its octets.</param>
    /// <param name="input">The octets (NULL with length 0).</param>
    /// <param name="length">Their count.</param>
    /// <returns>The frame's octets, or -2 when capacity cannot hold it.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_zstd_compress")]
    internal static partial long ZstdCompress(byte* output, nuint capacity, byte* input, nuint length);

    /// <summary>size_t httpasm_zlib_compress_bound(length) (4g): the most octets
    /// httpasm_zlib_compress writes for length octets of input.</summary>
    /// <param name="length">The input's octets.</param>
    /// <returns>The bound (SIZE_MAX when it would pass it).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_zlib_compress_bound")]
    internal static partial nuint ZlibCompressBound(nuint length);

    /// <summary>size_t httpasm_brotli_compress_bound(length) (4g): the most octets
    /// httpasm_brotli_compress writes.</summary>
    /// <param name="length">The input's octets.</param>
    /// <returns>The bound (SIZE_MAX when it would pass it).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_brotli_compress_bound")]
    internal static partial nuint BrotliCompressBound(nuint length);

    /// <summary>size_t httpasm_zstd_compress_bound(length) (4g): the most octets
    /// httpasm_zstd_compress writes.</summary>
    /// <param name="length">The input's octets.</param>
    /// <returns>The bound (SIZE_MAX when it would pass it).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_zstd_compress_bound")]
    internal static partial nuint ZstdCompressBound(nuint length);

    /// <summary>uint32_t httpasm_coding(name, length) (C5): the content coding a token stands for, in
    /// letters of either case.</summary>
    /// <param name="name">The token (NULL with length 0).</param>
    /// <param name="length">Its octets.</param>
    /// <returns><see cref="Coding"/>'s id, or 0 for a name the library does not undo.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_coding")]
    internal static partial uint CodingId(byte* name, nuint length);

    /// <summary>uint32_t httpasm_crc32(crc, p, n) (C5): the CRC-32 of p[0..n) continued from crc (0 for a
    /// new one).</summary>
    /// <param name="crc">The checksum so far.</param>
    /// <param name="p">The octets (NULL with n 0).</param>
    /// <param name="n">Their count.</param>
    /// <returns>The checksum after them.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_crc32")]
    internal static partial uint Crc32(uint crc, byte* p, nuint n);

    /// <summary>size_t httpasm_decoder_room(coding) (C5): the memory a decoder begins with.</summary>
    /// <param name="coding"><see cref="Coding"/>'s id.</param>
    /// <returns>Its octets; 0 for a coding there is not.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_decoder_room")]
    internal static partial nuint DecoderRoom(uint coding);

    /// <summary>int httpasm_decoder_init(d, room, coding) (C5): a body's decoding begun in the caller's
    /// memory.</summary>
    /// <param name="d">The memory, 16-aligned.</param>
    /// <param name="room">Its octets.</param>
    /// <param name="coding"><see cref="Coding"/>'s id.</param>
    /// <returns>0, or -22 for a coding there is not or too little memory.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_decoder_init")]
    internal static partial int DecoderInit(void* d, nuint room, uint coding);

    /// <summary>int httpasm_decoder_decode(d, io) (C5): as much of a body decoded as the input and the
    /// room allow, both moved on.</summary>
    /// <param name="d">The decoder.</param>
    /// <param name="io">What it may read and write.</param>
    /// <returns><see cref="Coding"/>'s answers, or an error, negated.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_decoder_decode")]
    internal static partial int DecoderDecode(void* d, DecoderIo* io);

    /// <summary>size_t httpasm_decoder_wanted(d) (C5): the memory a decoder needs in all.</summary>
    /// <param name="d">The decoder.</param>
    /// <returns>Its octets.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_decoder_wanted")]
    internal static partial nuint DecoderWanted(void* d);

    /// <summary>int httpasm_decoder_move(to, room, from) (C5): a decoder carried into other memory.</summary>
    /// <param name="to">The memory, 16-aligned, apart from the decoder's.</param>
    /// <param name="room">Its octets.</param>
    /// <param name="from">The decoder, which is one no more afterwards.</param>
    /// <returns>0, or -22 when room is less than it needs (nothing done).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_decoder_move")]
    internal static partial int DecoderMove(void* to, nuint room, void* from);

    /// <summary>uint32_t httpasm_tls13_compression(connection, &amp;sent, &amp;received) (4g, RFC
    /// 8879): the algorithms our last Certificate and the peer's went in.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="sent">Receives ours (0: none, or uncompressed); may be null.</param>
    /// <param name="received">Receives the peer's (0: none, or uncompressed); may be null.</param>
    /// <returns>HTTPASM_TLS_COMPRESS_* of the peer's compress_certificate (0: none).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_compression")]
    internal static partial uint Tls13Compression(TlsConnection* connection, uint* sent, uint* received);

    /// <summary>int64_t httpasm_tls_ech_config_make(out, capacity, params) (4f5): an ECHConfig.</summary>
    /// <param name="output">Where it goes.</param>
    /// <param name="capacity">Its room.</param>
    /// <param name="parameters">What it is made of.</param>
    /// <returns>Its octets; -1 refused; -2 too little room.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls_ech_config_make")]
    internal static partial long TlsEchConfigMake(byte* output, nuint capacity, TlsEchConfigParams* parameters);

    /// <summary>int httpasm_tls13_ech(connection, &amp;retry, &amp;length) (4f5): the connection's ECH.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="retry">Receives a rejected client's retry configs (or null).</param>
    /// <param name="length">Receives their octets (or null).</param>
    /// <returns>-1 undecided, 0 none, 1 accepted, 2 rejected.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_ech")]
    internal static partial int Tls13Ech(TlsConnection* connection, byte** retry, nuint* length);

    /// <summary>void httpasm_tls13_wipe(connection).</summary>
    /// <param name="connection">The connection (its spans zeroed too).</param>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_wipe")]
    internal static partial void Tls13Wipe(TlsConnection* connection);

    /// <summary>int httpasm_tls13_exporter(connection, label, label_length, context, context_length, out, length)
    /// (M2 step 6): TLS-Exporter (RFC 9846 7.5) of the connection's exporter_master_secret.</summary>
    /// <param name="connection">The connection.</param>
    /// <param name="label">The exporter's label.</param>
    /// <param name="labelLength">Its length (1 to 249 octets).</param>
    /// <param name="context">The context value, or null for none.</param>
    /// <param name="contextLength">Its length.</param>
    /// <param name="output">Receives length octets.</param>
    /// <param name="length">How many (255 Hash.length at most).</param>
    /// <returns>0, or -1 before the handshake completed, after a failure, or for a label or
    /// length refused (nothing written then).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls13_exporter")]
    internal static partial int Tls13Exporter(TlsConnection* connection, byte* label, nuint labelLength, byte* context, nuint contextLength,
        byte* output, nuint length);

    /// <summary>size_t httpasm_token_length(const uint8_t *p, size_t n).</summary>
    /// <param name="p">The octets.</param>
    /// <param name="n">How many there are.</param>
    /// <returns>The number of leading octets that are tchar; n when all are.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_token_length")]
    internal static partial nuint TokenLength(byte* p, nuint n);

    /// <summary>size_t httpasm_field_value_scan(const uint8_t *p, size_t n).</summary>
    /// <param name="p">The octets.</param>
    /// <param name="n">How many there are.</param>
    /// <returns>The index of the first octet a field value may not hold; n when none.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_field_value_scan")]
    internal static partial nuint FieldValueScan(byte* p, nuint n);

    /// <summary>uint32_t httpasm_struct_size(uint32_t which).</summary>
    /// <param name="which">1 httpasm_field, 2 httpasm_request, 3 httpasm_h1_limits.</param>
    /// <returns>The library's size of that structure, 0 for another value.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_struct_size")]
    internal static partial uint StructSize(uint which);

    /// <summary>uint32_t httpasm_field_id(const uint8_t *name, size_t n).</summary>
    /// <param name="name">The name.</param>
    /// <param name="n">Its length.</param>
    /// <returns>The known-field id, 0 when not known or not a token.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_field_id")]
    internal static partial uint FieldId(byte* name, nuint n);

    /// <summary>const uint8_t *httpasm_field_name(uint32_t id, size_t *length).</summary>
    /// <param name="id">A known-field id.</param>
    /// <param name="length">Receives the name's length; may be null.</param>
    /// <returns>The lower-case name, or null.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_field_name")]
    internal static partial byte* FieldName(uint id, nuint* length);

    /// <summary>int64_t httpasm_h1_parse_request(buf, len, scan_from, limits, request, fields).</summary>
    /// <param name="buffer">The received octets.</param>
    /// <param name="length">How many.</param>
    /// <param name="scanFrom">The resume point of the search for the head's end.</param>
    /// <param name="limits">The limits, or null for the defaults.</param>
    /// <param name="request">Receives the head.</param>
    /// <param name="fields">Receives the field lines.</param>
    /// <returns>The head's length, 0 when incomplete, or -status.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_h1_parse_request")]
    internal static partial long H1ParseRequest(byte* buffer, nuint length, nuint* scanFrom, H1Limits* limits, HttpRequest* request, HttpField* fields);

    /// <summary>int64_t httpasm_h1_parse_response(buf, len, scan_from, limits, request_method, head, fields).</summary>
    /// <param name="buffer">The received octets (writable: obs-fold is joined in place).</param>
    /// <param name="length">How many.</param>
    /// <param name="scanFrom">The resume point.</param>
    /// <param name="limits">The limits, or null.</param>
    /// <param name="requestMethod">The request's HTTPASM_METHOD_*.</param>
    /// <param name="head">Receives the head.</param>
    /// <param name="fields">Receives the fields.</param>
    /// <returns>The head's length, 0 when incomplete, or -status.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_h1_parse_response")]
    internal static partial long H1ParseResponse(byte* buffer, nuint length, nuint* scanFrom, H1Limits* limits, uint requestMethod, ResponseHead* head, HttpField* fields);

    /// <summary>int64_t httpasm_h1_chunked_decode(state, in, len, produced).</summary>
    /// <param name="state">The decoder's state.</param>
    /// <param name="input">The body octets, decoded in place.</param>
    /// <param name="length">How many.</param>
    /// <param name="produced">Receives the data octets now at the input's start.</param>
    /// <returns>The octets consumed, or -400.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_h1_chunked_decode")]
    internal static partial long H1ChunkedDecode(ChunkedState* state, byte* input, nuint length, nuint* produced);

    /// <summary>int64_t httpasm_h1_parse_trailers(buf, len, scan_from, limits, fields, count).</summary>
    /// <param name="buffer">The octets after the last chunk's line.</param>
    /// <param name="length">How many.</param>
    /// <param name="scanFrom">The resume point.</param>
    /// <param name="limits">The limits, or null.</param>
    /// <param name="fields">Receives the trailer fields.</param>
    /// <param name="count">Receives how many.</param>
    /// <returns>The section's length, 0 when incomplete, or -status.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_h1_parse_trailers")]
    internal static partial long H1ParseTrailers(byte* buffer, nuint length, nuint* scanFrom, H1Limits* limits, HttpField* fields, uint* count);

    /// <summary>int64_t httpasm_h1_write_response(out, cap, response).</summary>
    /// <param name="output">The output buffer.</param>
    /// <param name="capacity">Its size.</param>
    /// <param name="response">The response; its flags come back updated.</param>
    /// <returns>The head's length, 0 if too small, or -error.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_h1_write_response")]
    internal static partial long H1WriteResponse(byte* output, nuint capacity, HttpResponse* response);

    /// <summary>int64_t httpasm_h1_write_request(out, cap, request).</summary>
    /// <param name="output">The output buffer.</param>
    /// <param name="capacity">Its size.</param>
    /// <param name="request">The request's description.</param>
    /// <returns>The head's length, 0 if too small, or -error.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_h1_write_request")]
    internal static partial long H1WriteRequest(byte* output, nuint capacity, HttpRequest* request);

    /// <summary>int64_t httpasm_h1_write_chunk(out, cap, data, len).</summary>
    /// <param name="output">The output buffer.</param>
    /// <param name="capacity">Its size.</param>
    /// <param name="data">The chunk's data.</param>
    /// <param name="length">At least 1.</param>
    /// <returns>The chunk's length, 0 if too small, or -error.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_h1_write_chunk")]
    internal static partial long H1WriteChunk(byte* output, nuint capacity, byte* data, nuint length);

    /// <summary>int64_t httpasm_h1_write_last_chunk(out, cap, trailers, count).</summary>
    /// <param name="output">The output buffer.</param>
    /// <param name="capacity">Its size.</param>
    /// <param name="trailers">The trailer fields, or null.</param>
    /// <param name="count">How many.</param>
    /// <returns>The length, 0 if too small, or -error.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_h1_write_last_chunk")]
    internal static partial long H1WriteLastChunk(byte* output, nuint capacity, HttpField* trailers, uint count);

    /// <summary>size_t httpasm_hpack_size(uint32_t limit).</summary>
    /// <param name="limit">The table's limit.</param>
    /// <returns>The octets its memory needs; 0 past HTTPASM_HPACK_MAX_LIMIT.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_hpack_size")]
    internal static partial nuint HpackSize(uint limit);

    /// <summary>int httpasm_hpack_init(void *memory, size_t size, uint32_t limit, uint32_t flags).</summary>
    /// <param name="memory">The table's memory.</param>
    /// <param name="size">Its octets.</param>
    /// <param name="limit">The limit.</param>
    /// <param name="flags">HTTPASM_HPACK_*.</param>
    /// <returns>0, or -HTTPASM_ERROR_HPACK_LIMIT.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_hpack_init")]
    internal static partial int HpackInit(byte* memory, nuint size, uint limit, uint flags);

    /// <summary>int httpasm_h2_request(fields, count, request, flags): HTTP/2's rules for a decoded request head.</summary>
    /// <param name="fields">The decoded fields, pseudo-fields first; ids are set by the call.</param>
    /// <param name="count">How many.</param>
    /// <param name="request">Filled: method, target, authority, scheme, flags, regular fields.</param>
    /// <param name="flags">HTTPASM_H1_RAW_TARGETS, or 0.</param>
    /// <returns>0, or -HTTPASM_ERROR_* (malformed: a stream error PROTOCOL_ERROR).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_h2_request")]
    internal static partial int H2Request(HttpField* fields, uint count, HttpRequest* request, uint flags);

    /// <summary>int httpasm_h2_trailers(fields, count): HTTP/2's rules for a request's trailer section (M4 step 7b's
    /// tests hold HTTP/3's copy to it).</summary>
    /// <param name="fields">The decoded trailer fields; ids and the TRAILER flag are set by the call.</param>
    /// <param name="count">How many.</param>
    /// <returns>0, or -HTTPASM_ERROR_H2_PSEUDO, -FIELD_NAME, -FIELD_VALUE.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_h2_trailers")]
    internal static partial int H2Trailers(HttpField* fields, uint count);

    /// <summary>int64_t httpasm_hpack_decode(table, block, length, output).</summary>
    /// <param name="table">The decoder's table.</param>
    /// <param name="block">The header block.</param>
    /// <param name="length">Its octets.</param>
    /// <param name="output">Where the fields go.</param>
    /// <returns>0, 1 when the output ran out, or -HTTPASM_ERROR_HPACK_*.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_hpack_decode")]
    internal static partial long HpackDecode(byte* table, byte* block, nuint length, HpackOutput* output);

    /// <summary>size_t httpasm_hpack_encode_bound(fields, count).</summary>
    /// <param name="fields">The fields.</param>
    /// <param name="count">How many.</param>
    /// <returns>The most octets the encoding can take.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_hpack_encode_bound")]
    internal static partial nuint HpackEncodeBound(HttpField* fields, uint count);

    /// <summary>int64_t httpasm_hpack_encode(table, fields, count, out, cap).</summary>
    /// <param name="table">The encoder's table.</param>
    /// <param name="fields">The fields.</param>
    /// <param name="count">How many.</param>
    /// <param name="output">Where the block goes.</param>
    /// <param name="cap">Its room.</param>
    /// <returns>The block's length, or 0 when cap is below the bound.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_hpack_encode")]
    internal static partial long HpackEncode(byte* table, HttpField* fields, uint count, byte* output, nuint cap);

    /// <summary>void httpasm_hpack_decoder_limit(table, limit): the peer has acknowledged a smaller table.</summary>
    /// <param name="table">The decoder's table.</param>
    /// <param name="limit">The octets that it may have from here on.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hpack_decoder_limit")]
    internal static partial void HpackDecoderLimit(byte* table, uint limit);

    /// <summary>void httpasm_hpack_encoder_limit(table, limit).</summary>
    /// <param name="table">The encoder's table.</param>
    /// <param name="limit">The peer's SETTINGS_HEADER_TABLE_SIZE.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_hpack_encoder_limit")]
    internal static partial void HpackEncoderLimit(byte* table, uint limit);

    /// <summary>uint32_t httpasm_hpack_table_size(table, uint32_t *max_size).</summary>
    /// <param name="table">The table.</param>
    /// <param name="maxSize">Receives the maximum, or null.</param>
    /// <returns>The dynamic table's size.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_hpack_table_size")]
    internal static partial uint HpackTableSize(byte* table, uint* maxSize);

    /// <summary>int httpasm_hpack_entry(table, index, field).</summary>
    /// <param name="table">The table.</param>
    /// <param name="index">An HPACK index.</param>
    /// <param name="field">Receives the entry.</param>
    /// <returns>0, or -HTTPASM_ERROR_HPACK_INDEX.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_hpack_entry")]
    internal static partial int HpackEntry(byte* table, uint index, HttpField* field);

    /// <summary>size_t httpasm_qpack_decoder_size(uint32_t capacity, uint32_t blocked) (M4 step 7a).</summary>
    /// <param name="capacity">The SETTINGS_QPACK_MAX_TABLE_CAPACITY this side advertises.</param>
    /// <param name="blocked">The SETTINGS_QPACK_BLOCKED_STREAMS it advertises.</param>
    /// <returns>The octets the decoder's memory needs; 0 past either maximum.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_qpack_decoder_size")]
    internal static partial nuint QpackDecoderSize(uint capacity, uint blocked);

    /// <summary>int httpasm_qpack_decoder_init(void *memory, size_t size, uint32_t capacity, uint32_t blocked).</summary>
    /// <param name="memory">The decoder's memory.</param>
    /// <param name="size">Its octets.</param>
    /// <param name="capacity">The maximum table capacity (the encoder sets the capacity itself, up to this).</param>
    /// <param name="blocked">The most streams that may wait at once.</param>
    /// <returns>0, or -HTTPASM_ERROR_QPACK_LIMIT (memory untouched).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_qpack_decoder_init")]
    internal static partial int QpackDecoderInit(byte* memory, nuint size, uint capacity, uint blocked);

    /// <summary>int64_t httpasm_qpack_decoder_feed(decoder, in, length): the peer's encoder stream.</summary>
    /// <param name="decoder">The decoder.</param>
    /// <param name="input">The encoder stream's octets.</param>
    /// <param name="length">Their count.</param>
    /// <returns>The octets taken (whole instructions; the rest is given again with more), or
    /// -HTTPASM_ERROR_QPACK_ENCODER_STREAM.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_qpack_decoder_feed")]
    internal static partial long QpackDecoderFeed(byte* decoder, byte* input, nuint length);

    /// <summary>int64_t httpasm_qpack_decode(decoder, stream, section, length, output).</summary>
    /// <param name="decoder">The decoder.</param>
    /// <param name="stream">The stream the section came on (acknowledgments and blocking name it).</param>
    /// <param name="section">The field section (a HEADERS frame's payload).</param>
    /// <param name="length">Its octets.</param>
    /// <param name="output">Where the fields go (HPACK's output record).</param>
    /// <returns>0; 1 when the output ran out; HTTPASM_QPACK_BLOCKED; -HTTPASM_ERROR_QPACK_DECOMPRESSION,
    /// -HTTPASM_ERROR_QPACK_TOO_LARGE or -HTTPASM_ERROR_QPACK_LIMIT.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_qpack_decode")]
    internal static partial long QpackDecode(byte* decoder, ulong stream, byte* section, nuint length, HpackOutput* output);

    /// <summary>int httpasm_qpack_decoder_cancel(decoder, stream): a stream reset or abandoned.</summary>
    /// <param name="decoder">The decoder.</param>
    /// <param name="stream">The stream.</param>
    /// <returns>0, or -HTTPASM_ERROR_QPACK_LIMIT (the queue full).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_qpack_decoder_cancel")]
    internal static partial int QpackDecoderCancel(byte* decoder, ulong stream);

    /// <summary>size_t httpasm_qpack_decoder_drain(decoder, out, cap): the decoder stream's octets.</summary>
    /// <param name="decoder">The decoder.</param>
    /// <param name="output">Where they go.</param>
    /// <param name="cap">Its room (HTTPASM_QPACK_DRAIN_MIN at least, or nothing moves).</param>
    /// <returns>The octets written.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_qpack_decoder_drain")]
    internal static partial nuint QpackDecoderDrain(byte* decoder, byte* output, nuint cap);

    /// <summary>uint32_t httpasm_qpack_decoder_table(decoder, capacity, inserted, first): the table now.</summary>
    /// <param name="decoder">The decoder.</param>
    /// <param name="capacity">Receives the capacity, or null.</param>
    /// <param name="inserted">Receives the Insert Count, or null.</param>
    /// <param name="first">Receives the oldest live entry's absolute index, or null.</param>
    /// <returns>The table's size (RFC 9204 3.2.1).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_qpack_decoder_table")]
    internal static partial uint QpackDecoderTable(byte* decoder, uint* capacity, ulong* inserted, ulong* first);

    /// <summary>int httpasm_qpack_decoder_entry(decoder, index, field): a live entry by absolute index.</summary>
    /// <param name="decoder">The decoder.</param>
    /// <param name="index">The absolute index.</param>
    /// <param name="field">Receives the entry (pointing into the decoder's memory).</param>
    /// <returns>0, or -HTTPASM_ERROR_QPACK_DECOMPRESSION when no live entry has the index.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_qpack_decoder_entry")]
    internal static partial int QpackDecoderEntry(byte* decoder, ulong index, HttpField* field);

    /// <summary>size_t httpasm_qpack_encoder_size(uint32_t capacity, uint32_t sections) (M4 step 7a).</summary>
    /// <param name="capacity">The most dynamic table this side will use (0: static only).</param>
    /// <param name="sections">The outstanding field sections it can track.</param>
    /// <returns>The octets the encoder's memory needs; 0 past either maximum.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_qpack_encoder_size")]
    internal static partial nuint QpackEncoderSize(uint capacity, uint sections);

    /// <summary>int httpasm_qpack_encoder_init(memory, size, capacity, sections, flags).</summary>
    /// <param name="memory">The encoder's memory.</param>
    /// <param name="size">Its octets.</param>
    /// <param name="capacity">The most dynamic table it will use.</param>
    /// <param name="sections">The outstanding sections it can track.</param>
    /// <param name="flags">HTTPASM_QPACK_HUFFMAN, _DYNAMIC, _INDEX_ALL.</param>
    /// <returns>0, or -HTTPASM_ERROR_QPACK_LIMIT (memory untouched).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_qpack_encoder_init")]
    internal static partial int QpackEncoderInit(byte* memory, nuint size, uint capacity, uint sections, uint flags);

    /// <summary>int httpasm_qpack_encoder_settings(encoder, max_capacity, blocked): the peer's settings, once.</summary>
    /// <param name="encoder">The encoder.</param>
    /// <param name="maxCapacity">The peer's SETTINGS_QPACK_MAX_TABLE_CAPACITY.</param>
    /// <param name="blocked">The peer's SETTINGS_QPACK_BLOCKED_STREAMS.</param>
    /// <returns>0, or -HTTPASM_ERROR_QPACK_LIMIT for a second call.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_qpack_encoder_settings")]
    internal static partial int QpackEncoderSettings(byte* encoder, ulong maxCapacity, ulong blocked);

    /// <summary>size_t httpasm_qpack_encode_bound(fields, count).</summary>
    /// <param name="fields">The fields.</param>
    /// <param name="count">How many.</param>
    /// <returns>The most octets the section can take.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_qpack_encode_bound")]
    internal static partial nuint QpackEncodeBound(HttpField* fields, uint count);

    /// <summary>int64_t httpasm_qpack_encode(encoder, stream, fields, count, out, cap).</summary>
    /// <param name="encoder">The encoder.</param>
    /// <param name="stream">The stream the section goes on.</param>
    /// <param name="fields">The fields.</param>
    /// <param name="count">How many.</param>
    /// <param name="output">Where the section goes.</param>
    /// <param name="cap">Its room.</param>
    /// <returns>The section's length; 0 when cap is below the bound; -HTTPASM_ERROR_QPACK_DECODER_STREAM once
    /// broken.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_qpack_encode")]
    internal static partial long QpackEncode(byte* encoder, ulong stream, HttpField* fields, uint count, byte* output, nuint cap);

    /// <summary>int64_t httpasm_qpack_encoder_feed(encoder, in, length): the peer's decoder stream.</summary>
    /// <param name="encoder">The encoder.</param>
    /// <param name="input">The decoder stream's octets.</param>
    /// <param name="length">Their count.</param>
    /// <returns>The octets taken, or -HTTPASM_ERROR_QPACK_DECODER_STREAM.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_qpack_encoder_feed")]
    internal static partial long QpackEncoderFeed(byte* encoder, byte* input, nuint length);

    /// <summary>size_t httpasm_qpack_encoder_drain(encoder, out, cap): whole encoder-stream instructions.</summary>
    /// <param name="encoder">The encoder.</param>
    /// <param name="output">Where they go.</param>
    /// <param name="cap">Its room.</param>
    /// <returns>The octets written.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_qpack_encoder_drain")]
    internal static partial nuint QpackEncoderDrain(byte* encoder, byte* output, nuint cap);

    /// <summary>uint32_t httpasm_qpack_encoder_table(encoder, capacity, inserted, first, known): the table now.</summary>
    /// <param name="encoder">The encoder.</param>
    /// <param name="capacity">Receives the capacity, or null.</param>
    /// <param name="inserted">Receives the Insert Count, or null.</param>
    /// <param name="first">Receives the oldest live entry's absolute index, or null.</param>
    /// <param name="known">Receives the Known Received Count, or null.</param>
    /// <returns>The table's size.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_qpack_encoder_table")]
    internal static partial uint QpackEncoderTable(byte* encoder, uint* capacity, ulong* inserted, ulong* first, ulong* known);

    /// <summary>int httpasm_qpack_encoder_entry(encoder, index, field): a live entry by absolute index.</summary>
    /// <param name="encoder">The encoder.</param>
    /// <param name="index">The absolute index.</param>
    /// <param name="field">Receives the entry.</param>
    /// <returns>0, or -HTTPASM_ERROR_QPACK_DECOMPRESSION when no live entry has the index.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_qpack_encoder_entry")]
    internal static partial int QpackEncoderEntry(byte* encoder, ulong index, HttpField* field);

    /// <summary>httpasm_client *httpasm_client_connect(const httpasm_address *address, timeout_ms, int *error) (an IPv4
    /// address and a port until 2026-12-18).</summary>
    /// <param name="address">IPv4 or IPv6 and its port (null: refused, -EINVAL).</param>
    /// <param name="timeoutMs">The connect and I/O timeout (0: none).</param>
    /// <param name="error">Receives -errno on failure.</param>
    /// <returns>The client, or null.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_client_connect")]
    internal static partial nint ClientConnect(HttpAsmAddress* address, uint timeoutMs, int* error);

    /// <summary>httpasm_client *httpasm_client_create(void) (M5's client, C5): a client without a connection.</summary>
    /// <returns>The client, or null.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_client_create")]
    internal static partial nint ClientCreate();

    /// <summary>int httpasm_client_open(client, address, timeout_ms, config, options) (M5's client, C5): its one
    /// connection, over TLS with a config.</summary>
    /// <param name="client">The client, not opened before.</param>
    /// <param name="address">IPv4 or IPv6 and its port.</param>
    /// <param name="timeoutMs">The connect and I/O timeout (0: none).</param>
    /// <param name="config">An initialized configuration (kept by pointer), or null: in the clear.</param>
    /// <param name="options">The connection's options, or null.</param>
    /// <returns>0; what the connects give as *error; -EISCONN; -ECANCELED.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_client_open")]
    internal static partial int ClientOpen(nint client, HttpAsmAddress* address, uint timeoutMs, TlsClientConfig* config, TlsClientOptions* options);

    /// <summary>int httpasm_client_cancel(client) (M5's client, C5): the calls of the client's own thread end with
    /// -ECANCELED. Never beside or after <see cref="ClientClose"/>.</summary>
    /// <param name="client">The client.</param>
    /// <returns>0, or -EOPNOTSUPP for a QUIC client.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_client_cancel")]
    internal static partial int ClientCancel(nint client);

    /// <summary>int httpasm_client_send(client, request, body, length, response).</summary>
    /// <param name="client">The client.</param>
    /// <param name="request">The request.</param>
    /// <param name="body">The body.</param>
    /// <param name="length">Its length.</param>
    /// <param name="response">Receives the response.</param>
    /// <returns>0, -(HTTPASM_ERROR_RULE + HTTPASM_ERROR_*) (<see cref="ErrorRule"/>), a TLS code, or -errno.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_client_send")]
    internal static partial int ClientSend(nint client, HttpRequest* request, byte* body, nuint length, ClientResponse* response);

    /// <summary>void httpasm_client_close(client).</summary>
    /// <param name="client">The client.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_client_close")]
    internal static partial void ClientClose(nint client);

    /// <summary>void httpasm_client_limit(client, max_response, total_ms) (M3 step 7d): each later send bounded in
    /// the input's octets (-EMSGSIZE past them) and in time as a whole (-ETIMEDOUT past it).</summary>
    /// <param name="client">The client.</param>
    /// <param name="maxResponse">The response's head and body as they arrive, at most (0: no bound).</param>
    /// <param name="totalMs">Each send's milliseconds, writing and reading together (0: none).</param>
    [LibraryImport(Library, EntryPoint = "httpasm_client_limit")]
    internal static partial void ClientLimit(nint client, nuint maxResponse, uint totalMs);

    /// <summary>int httpasm_client_timeout(client, timeout_ms) (M5's client, C5): each later wait's bound, in the place of
    /// the connect's.</summary>
    /// <param name="client">The client.</param>
    /// <param name="timeoutMs">The milliseconds (0: none).</param>
    /// <returns>0; -EINVAL (no client); -ENOTCONN.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_client_timeout")]
    internal static partial int ClientTimeout(nint client, uint timeoutMs);

    /// <summary>int httpasm_resolve(context, host, addresses, capacity) (M3 step 7d): getaddrinfo's IPv4 addresses
    /// of a name, each once.</summary>
    /// <param name="context">Unused.</param>
    /// <param name="host">The NUL-terminated name.</param>
    /// <param name="addresses">Receives the addresses (network order).</param>
    /// <param name="capacity">Their room.</param>
    /// <returns>Their count, or getaddrinfo's negative EAI_* code.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_resolve")]
    internal static partial int Resolve(void* context, byte* host, uint* addresses, uint capacity);

    /// <summary>int httpasm_fetch_address_allowed(address, flags) (M3 step 7d): the fetch's address policy.</summary>
    /// <param name="address">The address, network order (its first octet the lowest).</param>
    /// <param name="flags">HTTPASM_FETCH_ALLOW_* bits.</param>
    /// <returns>1 when a fetch may connect to it, else 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_fetch_address_allowed")]
    internal static partial int FetchAddressAllowed(uint address, uint flags);

    /// <summary>int64_t httpasm_fetch(options, uri, length, out, capacity, result) (M3 step 7d): GET of an http URI,
    /// a 200's body copied out.</summary>
    /// <param name="options">The options, or null for the defaults.</param>
    /// <param name="uri">The URI's octets.</param>
    /// <param name="length">Their count.</param>
    /// <param name="output">Receives the body.</param>
    /// <param name="capacity">Its room.</param>
    /// <param name="result">Receives what happened, or null.</param>
    /// <returns>The body's octets, or a negated errno, rule code (<see cref="ErrorRule"/>) or HTTPASM_ERROR_FETCH_* code.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_fetch")]
    internal static partial long Fetch(FetchOptions* options, byte* uri, nuint length, byte* output, nuint capacity, FetchResult* result);

    /// <summary>int64_t httpasm_ocsp_fetch(options, uri, length, request, request_length, out, capacity, result) (M3
    /// step 7d): an OCSPRequest sent as RFC 9919 6 says (GET to 255 octets of URL, POST past them).</summary>
    /// <param name="options">The options, or null for the defaults.</param>
    /// <param name="uri">The responder URI's octets.</param>
    /// <param name="length">Their count.</param>
    /// <param name="request">The request's DER.</param>
    /// <param name="requestLength">Its octets.</param>
    /// <param name="output">Receives the response.</param>
    /// <param name="capacity">Its room.</param>
    /// <param name="result">Receives what happened, or null.</param>
    /// <returns>The response's octets, or what <see cref="Fetch"/> answers; -EINVAL for a null or empty request.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_ocsp_fetch")]
    internal static partial long OcspFetch(FetchOptions* options, byte* uri, nuint length, byte* request, nuint requestLength, byte* output,
        nuint capacity, FetchResult* result);

    /// <summary>httpasm_online *httpasm_online_create(options, int *error) (M3 step 7d): an online object, its cache
    /// empty (malloc'd: <see cref="OnlineDestroy"/> frees it).</summary>
    /// <param name="options">The settings, or null for the defaults.</param>
    /// <param name="error">Receives -EINVAL (a reserved field, an unknown flag, max_body past max_octets) or -ENOMEM
    /// when the answer is null; may be null.</param>
    /// <returns>The object, or 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_online_create")]
    internal static partial nint OnlineCreate(OnlineOptions* options, int* error);

    /// <summary>void httpasm_online_destroy(online): frees the object and its cache. Footgun: no verification may be
    /// running on it.</summary>
    /// <param name="online">The object, or 0 (nothing done).</param>
    [LibraryImport(Library, EntryPoint = "httpasm_online_destroy")]
    internal static partial void OnlineDestroy(nint online);

    /// <summary>void httpasm_online_stats_get(online, stats): the cache's entries, octets, fetches and drops now.</summary>
    /// <param name="online">The object.</param>
    /// <param name="stats">Receives the numbers.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_online_stats_get")]
    internal static partial void OnlineStatsGet(nint online, OnlineStats* stats);

    /// <summary>size_t httpasm_online_work(count): the work room a verification over count certificates needs.</summary>
    /// <param name="count">The certificates received.</param>
    /// <returns>Its octets, or SIZE_MAX for 0 or past HTTPASM_CHAIN_MAX.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_online_work")]
    internal static partial nuint OnlineWork(nuint count);

    /// <summary>int httpasm_chain_verify_online(result, online, store, certificates, lengths, count, options, work,
    /// work_size): httpasm_chain_verify with the online object's cache consulted and, while the verdict is one a fetch
    /// could change, fetching (blocking).</summary>
    /// <param name="result">Receives the last search's verdict and path.</param>
    /// <param name="online">The online object.</param>
    /// <param name="store">The trust store.</param>
    /// <param name="certificates">The received certificates' DER, the end entity first.</param>
    /// <param name="lengths">Their octets.</param>
    /// <param name="count">How many.</param>
    /// <param name="options">The path options (revocation's more_crls must be null).</param>
    /// <param name="work">The work room (any alignment).</param>
    /// <param name="workSize">Its octets: <see cref="OnlineWork"/>(count) at least.</param>
    /// <returns>0 valid, -1 not (result says why), -2 refused.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_chain_verify_online")]
    internal static partial int ChainVerifyOnline(ChainResult* result, nint online, TrustStore* store, byte** certificates, nuint* lengths,
        nuint count, PathOptions* options, byte* work, nuint workSize);

    /// <summary>int httpasm_sct_list_init(cursor, list, length) (M3 step 8a): a walk over a SignedCertificateTimestampList
    /// or a TransItemList.</summary>
    /// <param name="cursor">Receives the walk.</param>
    /// <param name="list">The list's TLS encoding, its 2-octet length first.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>0, or -1 when the length is not the octets' after it, or none follow.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_sct_list_init")]
    internal static partial int SctListInit(SctCursor* cursor, byte* list, nuint length);

    /// <summary>int httpasm_sct_next(cursor, sct): the list's next item.</summary>
    /// <param name="cursor">The walk.</param>
    /// <param name="sct">Receives the SCT (written only for a 1).</param>
    /// <returns>1 an SCT, 0 the end, 2 an item of another kind (passed over), -1 malformed (the walk stops).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_sct_next")]
    internal static partial int SctNext(SctCursor* cursor, Sct* sct);

    /// <summary>int httpasm_ct_log_init(log): the key read and hashed into the id.</summary>
    /// <param name="log">The log, its "in" fields set.</param>
    /// <returns>0, or -1 (a key that does not read or is no log's, a bad oid length, state, state_since or
    /// interval).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_ct_log_init")]
    internal static partial int CtLogInit(CtLog* log);

    /// <summary>int httpasm_sct_verify(sct, source, input, logs, count, log): one SCT judged.</summary>
    /// <param name="sct">The SCT.</param>
    /// <param name="source">HTTPASM_SCT_EMBEDDED (1), _TLS (2), _OCSP (3).</param>
    /// <param name="input">The certificate, its issuer's key, the time.</param>
    /// <param name="logs">The logs.</param>
    /// <param name="count">Their count.</param>
    /// <param name="log">Receives the log found (null: none), or null.</param>
    /// <returns>HTTPASM_SCT_*, or -1 refused (a missing argument, a bad source, logs null with a count, a time out of
    /// [0, 9,223,372,036,854,775], a certificate that does not read).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_sct_verify")]
    internal static partial int SctVerify(Sct* sct, int source, CtInput* input, CtLog* logs, nuint count, CtLog** log);

    /// <summary>int httpasm_ct_check(result, input, logs, count, policy): every source's SCTs judged, then the policy.</summary>
    /// <param name="result">Receives the verdict and the records.</param>
    /// <param name="input">The certificate and the delivered lists.</param>
    /// <param name="logs">The logs.</param>
    /// <param name="count">Their count.</param>
    /// <param name="policy">The policy, or null for the defaults.</param>
    /// <returns>0 compliant, -1 not, -2 refused (the result then untouched).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_ct_check")]
    internal static partial int CtCheck(CtResult* result, CtInput* input, CtLog* logs, nuint count, CtPolicy* policy);

    /// <summary>int64_t httpasm_online_staple(online, result, store, certificates, lengths, count, time, out, capacity,
    /// expires, work, work_size) (M3 step 7d3b): a server's staple - its chain judged through the online object, the end
    /// entity's status alone and hard, and the OCSP response that decided it copied into out under the cache's lock
    /// (blocking while it fetches).</summary>
    /// <param name="online">The online object.</param>
    /// <param name="result">Receives the verification's verdict and path (null: refused).</param>
    /// <param name="store">The trust store: the server's root, or its issuer alone.</param>
    /// <param name="certificates">The server's chain's DER, the end entity first.</param>
    /// <param name="lengths">Their octets.</param>
    /// <param name="count">How many.</param>
    /// <param name="time">The staple's time (seconds since 1970).</param>
    /// <param name="output">Receives the response (null only with a capacity of 0).</param>
    /// <param name="capacity">Its room.</param>
    /// <param name="expires">Receives the response's entry's last fresh second, or null.</param>
    /// <param name="work">The work room (any alignment).</param>
    /// <param name="workSize">Its octets: <see cref="OnlineWork"/>(count) at least.</param>
    /// <returns>The response's octets; -1 nothing to staple (result says why, or path.error 0: no response decided);
    /// -2 refused; -EMSGSIZE (-90) past capacity.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_online_staple")]
    internal static partial long OnlineStaple(nint online, ChainResult* result, TrustStore* store, byte** certificates, nuint* lengths,
        nuint count, long time, byte* output, nuint capacity, long* expires, byte* work, nuint workSize);

    /// <summary>httpasm_client *httpasm_client_connect_tls(const httpasm_address *address, timeout_ms, config,
    /// options, int *error) (HTTPS, M2 step 5): the connect, then the whole TLS 1.3 handshake.</summary>
    /// <param name="address">IPv4 or IPv6 and its port.</param>
    /// <param name="timeoutMs">The connect's and every I/O's timeout (0: none).</param>
    /// <param name="config">An initialized client configuration (kept by pointer: it outlives the client).</param>
    /// <param name="options">The connection's options (server_name, a session), or null.</param>
    /// <param name="error">Receives -errno or -(HTTPASM_ERROR_TLS_ALERT + alert [+ _PEER]) on failure.</param>
    /// <returns>The client, or null.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_client_connect_tls")]
    internal static partial nint ClientConnectTls(HttpAsmAddress* address, uint timeoutMs, TlsClientConfig* config, TlsClientOptions* options, int* error);

    /// <summary>const httpasm_tls13_connection *httpasm_client_tls(client): the TLS state, or
    /// null (cleartext, or a null client). Read only.</summary>
    /// <param name="client">The client (0 allowed).</param>
    /// <returns>The engine's connection, or null.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_client_tls")]
    internal static partial TlsConnection* ClientTls(nint client);

    /// <summary>int64_t httpasm_client_session(client, session, capacity): the newest session the
    /// server's tickets gave the connection.</summary>
    /// <param name="client">The client (0 allowed).</param>
    /// <param name="session">Where it goes (null with capacity 0 asks for its length).</param>
    /// <param name="capacity">The room.</param>
    /// <returns>The octets copied, 0 for none, or minus the octets needed.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_client_session")]
    internal static partial long ClientSession(nint client, byte* session, nuint capacity);

    /// <summary>(M4 step 9) httpasm_client *httpasm_client_connect_quic(address, timeout_ms, tls, server_name, session,
    /// session_length, int *error): HTTP/3 over QUIC - the handshake complete and the control stream written before it
    /// returns (client_quic.asm).</summary>
    /// <param name="address">The server's address (family, host-order port, scope, octets), or null.</param>
    /// <param name="timeoutMs">The handshake's bound and each later wait's for the server (0: QUIC's idle timeout).</param>
    /// <param name="tls">A client configuration with HTTPASM_TLS_QUIC offering "h3" (kept by pointer: it outlives the
    /// client), or null.</param>
    /// <param name="serverName">The server's DNS name, NUL-terminated, or null.</param>
    /// <param name="session">A session an earlier QUIC client saved (httpasm_client_session), or null.</param>
    /// <param name="sessionLength">Its octets.</param>
    /// <param name="error">Receives -errno or -(HTTPASM_ERROR_TLS_ALERT + alert [+ _PEER]) on failure (null allowed).</param>
    /// <returns>The client, or 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_client_connect_quic")]
    internal static partial nint ClientConnectQuic(HttpAsmAddress* address, uint timeoutMs, TlsClientConfig* tls, byte* serverName,
        byte* session, nuint sessionLength, int* error);

    /// <summary>(M4 step 9b) int httpasm_client_send_many(client, requests, count, responses): HTTP/3's requests at once,
    /// one stream each, every one settled before it returns.</summary>
    /// <param name="client">A QUIC client (0: -EINVAL; an HTTP/1.1 client: -EOPNOTSUPP).</param>
    /// <param name="requests">The requests (no bodies).</param>
    /// <param name="count">How many.</param>
    /// <param name="responses">One each: its result the request's answer.</param>
    /// <returns>0 when every request was answered, else the first failure's answer in order.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_client_send_many")]
    internal static partial int ClientSendMany(nint client, HttpRequest* requests, nuint count, ClientResponse* responses);

    /// <summary>(M4 step 12c) int httpasm_client_update_keys(client): a QUIC client's key update, its next packets under
    /// the next generation (the call waits, running the connection, while the core refuses one: the handshake not
    /// confirmed, an earlier update settling).</summary>
    /// <param name="client">A QUIC client (0: -EINVAL; a client over TCP: -EOPNOTSUPP).</param>
    /// <returns>0, or -ENOTCONN, the connection's end, -ETIMEDOUT, poll's -errno.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_client_update_keys")]
    internal static partial int ClientUpdateKeys(nint client);

    /// <summary>httpasm_server *httpasm_server_create(options, int *error).</summary>
    /// <param name="options">The options.</param>
    /// <param name="error">Receives -errno on failure.</param>
    /// <returns>The server, or null.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_server_create")]
    internal static partial nint ServerCreate(ServerOptions* options, int* error);

    /// <summary>int httpasm_server_start(server).</summary>
    /// <param name="server">The server.</param>
    /// <returns>0 or -errno.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_server_start")]
    internal static partial int ServerStart(nint server);

    /// <summary>uint16_t httpasm_server_port(server).</summary>
    /// <param name="server">The server.</param>
    /// <returns>The port it listens on.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_server_port")]
    internal static partial ushort ServerPort(nint server);

    /// <summary>uint32_t httpasm_server_io(server).</summary>
    /// <param name="server">The server.</param>
    /// <returns>What its workers use: <see cref="ServerIo.Uring"/>, <see cref="ServerIo.Epoll"/>,
    /// or <see cref="ServerIo.None"/> when it is not running.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_server_io")]
    internal static partial uint ServerIoUsed(nint server);

    /// <summary>uint32_t httpasm_server_listening(server) (M4 step 6a).</summary>
    /// <param name="server">The server.</param>
    /// <returns>The families its listeners serve: <see cref="ServerIo.Ipv4"/> and <see cref="ServerIo.Ipv6"/>
    /// bits; 0 when it is not running.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_server_listening")]
    internal static partial uint ServerListening(nint server);

    /// <summary>void httpasm_server_stop(server).</summary>
    /// <param name="server">The server.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_server_stop")]
    internal static partial void ServerStop(nint server);

    /// <summary>void httpasm_server_destroy(server).</summary>
    /// <param name="server">The server.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_server_destroy")]
    internal static partial void ServerDestroy(nint server);

    /// <summary>uint32_t httpasm_server_workers(server): how many workers (each with its ring under
    /// ring delivery), fixed at create.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The count, at least 1.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_server_workers")]
    internal static partial uint ServerWorkers(nint server);

    /// <summary>uint64_t httpasm_server_connections_refused(server): how many clients it has sent away since it was made because every place was taken.</summary>
    /// <param name="server">The server.</param>
    /// <returns>The count, TCP's and QUIC's together.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_server_connections_refused")]
    internal static partial ulong ServerConnectionsRefused(nint server);

    /// <summary>int httpasm_ring_take(server, worker, out, max, timeout_ms) (the ASP.NET Core server's
    /// P0 rivals): up to <paramref name="max"/> entries from a worker's ring, deferred exchanges and events, waiting while
    /// it is empty. A blocking call: a normal P/Invoke, so a GC never waits for it.</summary>
    /// <param name="server">The server (ring delivery).</param>
    /// <param name="worker">The ring's worker, from 0.</param>
    /// <param name="entries">Receives them.</param>
    /// <param name="max">The room in <paramref name="entries"/>.</param>
    /// <param name="timeoutMs">How long to wait: 0 not at all, below 0 until one comes.</param>
    /// <returns>How many it took; 0 when the time ran out; -125 (ECANCELED) once the server stopped
    /// and the ring is empty; -22 (EINVAL) for arguments it refuses.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_ring_take")]
    internal static partial int RingTake(nint server, uint worker, RingEntry* entries, uint max, int timeoutMs);

    /// <summary>int64_t httpasm_exchange_part(exchange, part): one part of an answer.</summary>
    /// <param name="exchange">The exchange, deferred.</param>
    /// <param name="part">The part.</param>
    /// <returns>The octets of the answer that wait, or a negative error.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_part")]
    internal static partial long ExchangePart(nint exchange, AnswerPart* part);

    /// <summary>uint32_t httpasm_exchange_watch(exchange, events, room, context): asks to be told of something, once.</summary>
    /// <param name="exchange">The exchange, deferred.</param>
    /// <param name="events"><see cref="ExchangeEvents"/>.</param>
    /// <param name="room">How many octets may wait at the most for <see cref="ExchangeEvents.Room"/>.</param>
    /// <param name="context">What the event says.</param>
    /// <returns>Those that are so already, or <see cref="ExchangeEvents.Failed"/>.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_watch")]
    internal static partial uint ExchangeWatch(nint exchange, uint events, nuint room, nint context);

    /// <summary>int httpasm_exchange_abort(exchange, error): the exchange ends here, its answer whole or not.</summary>
    /// <param name="exchange">The exchange, deferred.</param>
    /// <param name="error">HTTP/2's or HTTP/3's code; over HTTP/1.1 0 closes the connection behind what went before, and any other at once.</param>
    /// <returns>0 or a negative error.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_abort")]
    internal static partial int ExchangeAbort(nint exchange, ulong error);

    /// <summary>const httpasm_request *httpasm_exchange_request(exchange).</summary>
    /// <param name="exchange">The exchange.</param>
    /// <returns>The request.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_request")]
    internal static partial HttpRequest* ExchangeRequest(nint exchange);

    /// <summary>const uint8_t *httpasm_exchange_body(exchange, size_t *length).</summary>
    /// <param name="exchange">The exchange.</param>
    /// <param name="length">Receives the body's length.</param>
    /// <returns>The body.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_body")]
    internal static partial byte* ExchangeBody(nint exchange, nuint* length);

    /// <summary>const httpasm_field *httpasm_exchange_trailers(exchange, uint32_t *count).</summary>
    /// <param name="exchange">The exchange.</param>
    /// <param name="count">Receives how many.</param>
    /// <returns>The trailer fields.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_trailers")]
    internal static partial HttpField* ExchangeTrailers(nint exchange, uint* count);

    /// <summary>int httpasm_exchange_defer(exchange).</summary>
    /// <param name="exchange">The exchange.</param>
    /// <returns>0 or -EINVAL.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_defer")]
    internal static partial int ExchangeDefer(nint exchange);

    /// <summary>int httpasm_exchange_respond(exchange, status, fields, count, body, length).</summary>
    /// <param name="exchange">The exchange.</param>
    /// <param name="status">The status.</param>
    /// <param name="fields">The fields.</param>
    /// <param name="count">How many.</param>
    /// <param name="body">The body.</param>
    /// <param name="length">Its length.</param>
    /// <returns>0 or a negative error.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_respond")]
    internal static partial int ExchangeRespond(nint exchange, ushort status, HttpField* fields, uint count, byte* body, nuint length);

    /// <summary>int httpasm_exchange_respond_borrowed(exchange, status, fields, count, body, length, done, context): the body is lent until done(context) was called, or,
    /// without a function, until the uint32_t at context is 1.</summary>
    /// <param name="exchange">The exchange.</param>
    /// <param name="status">The status.</param>
    /// <param name="fields">The fields.</param>
    /// <param name="count">How many.</param>
    /// <param name="body">The body.</param>
    /// <param name="length">Its length.</param>
    /// <param name="done">void done(void *context), or null.</param>
    /// <param name="context">Its argument; without it the flag's address, or 0.</param>
    /// <returns>0 or a negative error, and then done() never comes.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_respond_borrowed")]
    internal static partial int ExchangeRespondBorrowed(nint exchange, ushort status, HttpField* fields, uint count, byte* body, nuint length,
        delegate* unmanaged[Cdecl]<nint, void> done, nint context);

    /// <summary>int httpasm_exchange_refuse(exchange, status, retry_after): HTTP/1.1 answers the status
    /// with no content (and Retry-After when not 0), HTTP/2 resets the stream with REFUSED_STREAM.</summary>
    /// <param name="exchange">The exchange.</param>
    /// <param name="status">400-599.</param>
    /// <param name="retryAfter">Retry-After in seconds; 0: none.</param>
    /// <returns>0; -EINVAL for a status outside 400-599 or an exchange not answerable; -ENOMEM.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_refuse")]
    internal static partial int ExchangeRefuse(nint exchange, ushort status, uint retryAfter);

    /// <summary>(M4 step 8) httpasm_exchange *httpasm_exchange_push(exchange, promised): server push - a promise on the
    /// exchange's stream, the promised exchange back to be answered (httpasm.h).</summary>
    /// <param name="exchange">The exchange pushed on.</param>
    /// <param name="promised">The promised request (method, target, authority, scheme, fields; the rest unread), or
    /// null.</param>
    /// <returns>The promised exchange, or 0 when nothing was promised.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_push")]
    internal static partial nint ExchangePush(nint exchange, HttpRequest* promised);

    /// <summary>httpasm_upstream *httpasm_upstream_create(options, int *error) (phase G): an upstream
    /// shared by every worker of every server that uses it.</summary>
    /// <param name="options">The members and settings (a zero setting takes its default).</param>
    /// <param name="error">Receives -EINVAL or -ENOMEM on failure (may be null).</param>
    /// <returns>The upstream, or 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_create")]
    internal static partial nint UpstreamCreate(UpstreamOptions* options, int* error);

    /// <summary>void httpasm_upstream_destroy(upstream) (phase G, references since G2): releases the
    /// caller's reference; the upstream goes once no proxy and no worker holds it. 0 does nothing.</summary>
    /// <param name="upstream">The upstream.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_destroy")]
    internal static partial void UpstreamDestroy(nint upstream);

    /// <summary>int httpasm_upstream_alternative(upstream, member, const httpasm_alt_svc *, const httpasm_address *) (M5's client, C4c):
    /// a raced member's HTTP/3 is at this address; both null: at its own again. From any thread.</summary>
    /// <param name="upstream">The upstream.</param>
    /// <param name="member">The member's index.</param>
    /// <param name="alternative">The alternative, its protocol "h3".</param>
    /// <param name="address">Where its host is, with the port.</param>
    /// <returns>0 or -EINVAL.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_alternative")]
    internal static partial int UpstreamAlternative(nint upstream, uint member, AltSvc* alternative, HttpAsmAddress* address);

    /// <summary>void httpasm_upstream_network_changed(upstream) (C4c): alternatives that do not persist, and every failure,
    /// forgotten. From any thread; 0 does nothing.</summary>
    /// <param name="upstream">The upstream.</param>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_network_changed")]
    internal static partial void UpstreamNetworkChanged(nint upstream);

    /// <summary>httpasm_proxy *httpasm_proxy_create(options, int *error) (phase G2).</summary>
    /// <param name="options">The routes, rules and fingerprints (copied).</param>
    /// <param name="error">Receives -EINVAL or -ENOMEM on failure (may be null).</param>
    /// <returns>The proxy, or 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_proxy_create")]
    internal static partial nint ProxyCreate(ProxyOptions* options, int* error);

    /// <summary>int httpasm_proxy_update(proxy, options) (phase G2): a live swap of the routes, rules,
    /// fingerprints and certificate_tls.</summary>
    /// <param name="proxy">The proxy.</param>
    /// <param name="options">The new set (copied).</param>
    /// <returns>0, -EINVAL (the proxy unchanged) or -ENOMEM.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_proxy_update")]
    internal static partial int ProxyUpdate(nint proxy, ProxyOptions* options);

    /// <summary>void httpasm_proxy_destroy(proxy) (phase G2): only after every server that runs it stopped.</summary>
    /// <param name="proxy">The proxy (0 does nothing).</param>
    [LibraryImport(Library, EntryPoint = "httpasm_proxy_destroy")]
    internal static partial void ProxyDestroy(nint proxy);

    /// <summary>const httpasm_tls13_server_config *httpasm_proxy_tls_select(context, const httpasm_address *peer)
    /// (phase G2), called directly: the configuration a client of that address would start under.</summary>
    /// <param name="proxy">The proxy.</param>
    /// <param name="peer">The client's address, either family (its port unused by the proxy).</param>
    /// <returns>The options' certificate_tls, or 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_proxy_tls_select")]
    internal static partial nint ProxyTlsSelect(nint proxy, HttpAsmAddress* peer);

    /// <summary>The address of httpasm_proxy_handler, for httpasm_server_options.handler.</summary>
    internal static nint ProxyHandlerFunction => Export("httpasm_proxy_handler");

    /// <summary>The address of httpasm_proxy_tls_select, for httpasm_server_options.tls_select.</summary>
    internal static nint ProxyTlsSelectFunction => Export("httpasm_proxy_tls_select");

    /// <summary>An exported function's address in the loaded library.</summary>
    /// <param name="name">Its name.</param>
    /// <returns>Its address.</returns>
    /// <exception cref="EntryPointNotFoundException">The library does not export it.</exception>
    private static nint Export(string name) =>
        NativeLibrary.GetExport(NativeLibrary.Load(Library, typeof(Native).Assembly, null), name);

    /// <summary>int httpasm_exchange_send(exchange, upstream, request, body, length, done, context)
    /// (phase G): sends the request for this exchange to the upstream and returns at once; done
    /// runs later on the exchange's own worker.</summary>
    /// <param name="exchange">The exchange (in its handler, or in a done of its own).</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="request">The request (copied: it may live on the caller's stack).</param>
    /// <param name="body">The body (copied).</param>
    /// <param name="length">Its length.</param>
    /// <param name="done">void (*)(void *context, httpasm_exchange *, const httpasm_client_response *, int error).</param>
    /// <param name="context">done's first argument.</param>
    /// <returns>0, -EINVAL, -ECANCELED, -(HTTPASM_ERROR_RULE + a rule) or -ENOMEM.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_send")]
    internal static partial int ExchangeSend(nint exchange, nint upstream, HttpRequest* request, byte* body, nuint length, nint done, nint context);

    /// <summary>int httpasm_upstream_post(server, upstream, request, body, length, done, context) (M5's client, C0): posts
    /// a request to one of the server's workers from any thread; done runs later on that worker, its exchange NULL.</summary>
    /// <param name="server">A started server (a no-listen one, usually).</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="request">The request (copied).</param>
    /// <param name="body">The body (copied).</param>
    /// <param name="length">Its length.</param>
    /// <param name="done">void (*)(void *context, httpasm_exchange *, const httpasm_client_response *, int error).</param>
    /// <param name="context">done's first argument.</param>
    /// <returns>0, -EINVAL, -ECANCELED, -(HTTPASM_ERROR_RULE + a rule) or -ENOMEM.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_post")]
    internal static partial int UpstreamPost(nint server, nint upstream, HttpRequest* request, byte* body, nuint length, nint done, nint context);

    /// <summary>int httpasm_upstream_post_borrowed(server, upstream, request, body, length, done, context) (C1's write
    /// side): httpasm_upstream_post with the body lent - sent from this memory, which stays unchanged until done().</summary>
    /// <param name="server">A started server (a no-listen one, usually).</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="request">The request (its head serialized here: it may go on return).</param>
    /// <param name="body">The body (lent until done()).</param>
    /// <param name="length">Its length.</param>
    /// <param name="done">void (*)(void *context, httpasm_exchange *, const httpasm_client_response *, int error).</param>
    /// <param name="context">done's first argument.</param>
    /// <returns>0, -EINVAL, -ECANCELED, -(HTTPASM_ERROR_RULE + a rule) or -ENOMEM.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_post_borrowed")]
    internal static partial int UpstreamPostBorrowed(nint server, nint upstream, HttpRequest* request, byte* body, nuint length, nint done, nint context);

    /// <summary>int httpasm_upstream_cancel(server, context) (C1): ends the posted request whose done() would get this
    /// context - dropped from its wait or its connection closed - done() hearing -ECANCELED.</summary>
    /// <param name="server">The server it was posted to.</param>
    /// <param name="context">Its done() context.</param>
    /// <returns>0, -EINVAL, -ECANCELED (the server is not running) or -ENOMEM.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_cancel")]
    internal static partial int UpstreamCancel(nint server, nint context);

    /// <summary>int httpasm_upstream_post_streamed(server, upstream, request, body, length, flags, head, on_body,
    /// context) (M5's client, C2): httpasm_upstream_post whose answer streams - head() as soon as the head is whole
    /// (the stream, or NULL when the answer came whole or failed), then the body pushed to on_body or pulled by
    /// <see cref="UpstreamRead"/>.</summary>
    /// <param name="server">A started server (a no-listen one, usually).</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="request">The request (copied).</param>
    /// <param name="body">The body (copied, or lent until the head with <see cref="StreamAbi.Lent"/>).</param>
    /// <param name="length">Its length.</param>
    /// <param name="flags"><see cref="StreamAbi.Pull"/>, <see cref="StreamAbi.Lent"/>; any other bit is refused.</param>
    /// <param name="head">void (*)(void *context, httpasm_upstream_stream *, const httpasm_client_response *, int error).</param>
    /// <param name="onBody">int (*)(void *context, const uint8_t *octets, size_t length, int status).</param>
    /// <param name="context">Both callbacks' first argument, and httpasm_upstream_cancel's key.</param>
    /// <returns>0, -EINVAL, -ECANCELED, -(HTTPASM_ERROR_RULE + a rule) or -ENOMEM.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_post_streamed")]
    internal static partial int UpstreamPostStreamed(nint server, nint upstream, HttpRequest* request, byte* body, nuint length,
        uint flags, nint head, nint onBody, nint context);

    /// <summary>int httpasm_upstream_resume(server, stream) (C2): a pushed body paused by on_body reads on.</summary>
    /// <param name="server">The server it was posted to.</param>
    /// <param name="stream">The stream head() gave.</param>
    /// <returns>0, -EINVAL (a NULL argument, a pulled stream), -EBUSY (one already on its way) or -ECANCELED.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_resume")]
    internal static partial int UpstreamResume(nint server, nint stream);

    /// <summary>int httpasm_upstream_read(server, stream, buffer, capacity, flags) (C2): lends a buffer for a pulled
    /// body's next octets, which on_body then gets on the worker (octets: this buffer) - with
    /// <see cref="StreamAbi.Fill"/>, only once the buffer is full, the body ended or it failed.</summary>
    /// <param name="server">The server it was posted to.</param>
    /// <param name="stream">The stream head() gave.</param>
    /// <param name="buffer">The buffer (kept until on_body returns).</param>
    /// <param name="capacity">Its room (0 is refused).</param>
    /// <param name="flags"><see cref="StreamAbi.Fill"/>, or 0; any other bit is refused.</param>
    /// <returns>0, -EINVAL (a NULL argument, capacity 0, a flag not known, a pushed stream), -EBUSY (a read already on
    /// its way) or -ECANCELED.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_read")]
    internal static partial int UpstreamRead(nint server, nint stream, byte* buffer, nuint capacity, uint flags);

    /// <summary>int httpasm_upstream_drain(server, stream, max, timeout_ms) (C2: the owner's pick of 2026-12-18,
    /// "Drain, then reuse"): the body given up - its worker drops the rest, no more than max of its octets within
    /// timeout_ms, and keeps the connection; on_body's final status is 1 then, else the failure that closed it.</summary>
    /// <param name="server">The server it was posted to.</param>
    /// <param name="stream">The stream head() gave.</param>
    /// <param name="max">The most of the body's octets it drops.</param>
    /// <param name="timeoutMs">Its window, ms.</param>
    /// <returns>0, -EINVAL (a NULL argument), -EBUSY (a resume or read posted and not taken) or -ECANCELED.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_drain")]
    internal static partial int UpstreamDrain(nint server, nint stream, nuint max, uint timeoutMs);

    /// <summary>const httpasm_field *httpasm_upstream_trailers(stream, uint32_t *count) (C5): the trailer fields behind a streamed body, inside on_body's
    /// call with status 1; nowhere else is the stream still there to ask.</summary>
    /// <param name="stream">The stream head() gave; 0: none.</param>
    /// <param name="count">How many come back, or null.</param>
    /// <returns>The records, valid until on_body returns; null: none.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_trailers")]
    internal static partial HttpField* UpstreamTrailers(nint stream, uint* count);

    /// <summary>int httpasm_upstream_post_upload(server, upstream, request, length, flags, head, on_body, on_sent, context,
    /// stream) (C2: the owner's pick of 2026-12-18, "The rest of C2"): a post whose body follows it in pieces
    /// (<see cref="UpstreamSend"/>), framed by its length or chunked (<see cref="UploadAbi.LengthUnknown"/>); *stream
    /// is the upload's handle at once.</summary>
    /// <param name="server">A started server.</param>
    /// <param name="upstream">The upstream.</param>
    /// <param name="request">The request (its framing the library's).</param>
    /// <param name="length">The body's length, or <see cref="UploadAbi.LengthUnknown"/>.</param>
    /// <param name="flags"><see cref="StreamAbi.Pull"/> for the answer, or 0.</param>
    /// <param name="head">head().</param>
    /// <param name="onBody">on_body.</param>
    /// <param name="onSent">on_sent: void (*)(void *context, httpasm_upstream_piece *, int status).</param>
    /// <param name="context">The callbacks' context and the cancel's key.</param>
    /// <param name="stream">Where the upload's handle goes (NULL unless 0 is returned).</param>
    /// <returns>0; -EINVAL; -ECANCELED (not running); -(HTTPASM_ERROR_RULE + a rule); -ENOMEM.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_post_upload")]
    internal static partial int UpstreamPostUpload(nint server, nint upstream, HttpRequest* request, nuint length, uint flags,
        nint head, nint onBody, nint onSent, nint context, nint* stream);

    /// <summary>int httpasm_upstream_send(server, stream, piece) (C2): an upload's next piece, lent until on_sent.</summary>
    /// <param name="server">The server it was posted to.</param>
    /// <param name="stream">The upload's handle.</param>
    /// <param name="piece">The piece (its memory and octets kept until on_sent).</param>
    /// <returns>0; -EINVAL; -ECANCELED (the worker ended).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_upstream_send")]
    internal static partial int UpstreamSend(nint server, nint stream, UploadPiece* piece);

    /// <summary>const httpasm_tls13_connection *httpasm_exchange_tls(const httpasm_exchange
    /// *exchange): HTTPS's state of the exchange's connection, or NULL on cleartext.</summary>
    /// <param name="exchange">The exchange.</param>
    /// <returns>The engine's connection (read only), or 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_tls")]
    internal static partial nint ExchangeTls(nint exchange);

    /// <summary>int httpasm_tls_answer(httpasm_tls_question *question, uint32_t alert, uint32_t flags, void *state): what the program thinks of a client's
    /// certificate, from any thread, once.</summary>
    /// <param name="question">The question, as <see cref="ServerOptions.TlsJudge"/> got it.</param>
    /// <param name="alert">0: the client may go on; 1 to 255: it is refused with this alert.</param>
    /// <param name="flags"><see cref="TlsForget"/>, <see cref="TlsTicketsToo"/>, or 0.</param>
    /// <param name="state">What the program keeps with the connection, or 0.</param>
    /// <returns>0; -EINVAL for an alert above 255 or an unknown flag: the question is open still.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_tls_answer")]
    internal static partial int TlsAnswer(nint question, uint alert, uint flags, nint state);

    /// <summary>HTTPASM_TLS_LATER: a judge's answer comes by <see cref="TlsAnswer"/>.</summary>
    internal const int TlsLater = -1;

    /// <summary>HTTPASM_TLS_FORGET: the certificates are needed no more, and a TLS 1.3 connection gives their memory back.</summary>
    internal const uint TlsForget = 1;

    /// <summary>HTTPASM_TLS_TICKETS: the client gets session tickets, with which it comes back unasked.</summary>
    internal const uint TlsTicketsToo = 2;

    /// <summary>void *httpasm_exchange_connection_state(httpasm_exchange *exchange, void *state): what the program keeps with the exchange's connection.</summary>
    /// <param name="exchange">The exchange, not answered yet.</param>
    /// <param name="state">What to keep if nothing is kept yet; 0: only tell.</param>
    /// <returns>What is kept now, or 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_connection_state")]
    internal static partial nint ExchangeConnectionState(nint exchange, nint state);

    /// <summary>int httpasm_exchange_peer(const httpasm_exchange *exchange, httpasm_address *peer) (phase G; an IPv4
    /// address and port, -EAFNOSUPPORT for an IPv6 client, until 2026-12-18): the client the exchange's connection came
    /// from, as accept saw it, either family.</summary>
    /// <param name="exchange">The exchange (0 is refused).</param>
    /// <param name="peer">Receives the address (null is refused).</param>
    /// <returns>0; -EINVAL for a null exchange or peer.</returns>
    /// <remarks>Over QUIC it is the address that the client had as this request came whole: a connection may move.</remarks>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_peer")]
    internal static partial int ExchangePeer(nint exchange, HttpAsmAddress* peer);

    /// <summary>int httpasm_exchange_local(const httpasm_exchange *exchange, httpasm_address *local): the address of the server's that the exchange's client speaks to. From any thread.</summary>
    /// <param name="exchange">The exchange (0 is refused).</param>
    /// <param name="local">Receives the address (null is refused).</param>
    /// <returns>0; -ENOTCONN over TCP where the connection is closed already; -EINVAL for a null exchange or local. Nothing is written then.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_exchange_local")]
    internal static partial int ExchangeLocal(nint exchange, HttpAsmAddress* local);

    /// <summary>void *mmap(void *addr, size_t length, int prot, int flags, int fd, off_t offset).</summary>
    /// <param name="addr">A placement hint; zero lets the kernel choose.</param>
    /// <param name="length">The mapping's size in bytes.</param>
    /// <param name="prot">PROT_* bits.</param>
    /// <param name="flags">MAP_* bits.</param>
    /// <param name="fd">-1 for an anonymous mapping.</param>
    /// <param name="offset">0 for an anonymous mapping.</param>
    /// <returns>The mapping's address, or -1 (MAP_FAILED) with errno set.</returns>
    [LibraryImport(Libc, EntryPoint = "mmap", SetLastError = true)]
    internal static partial nint Mmap(nint addr, nuint length, int prot, int flags, int fd, nint offset);

    /// <summary>int mprotect(void *addr, size_t len, int prot).</summary>
    /// <param name="addr">A page-aligned address.</param>
    /// <param name="length">The range's size in bytes.</param>
    /// <param name="prot">PROT_* bits.</param>
    /// <returns>0, or -1 with errno set.</returns>
    [LibraryImport(Libc, EntryPoint = "mprotect", SetLastError = true)]
    internal static partial int Mprotect(nint addr, nuint length, int prot);

    /// <summary>int munmap(void *addr, size_t length).</summary>
    /// <param name="addr">The mapping's address.</param>
    /// <param name="length">Its size in bytes.</param>
    /// <returns>0, or -1 with errno set.</returns>
    [LibraryImport(Libc, EntryPoint = "munmap", SetLastError = true)]
    internal static partial int Munmap(nint addr, nuint length);

    /// <summary>uint64_t httpasm_cpu_found(void).</summary>
    /// <returns>The HTTPASM_CPU_* bits the CPU and the OS offer.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_cpu_found")]
    internal static partial ulong CpuFound();

    /// <summary>uint64_t httpasm_cpu_features(void).</summary>
    /// <returns>The HTTPASM_CPU_* bits the library uses.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_cpu_features")]
    internal static partial ulong CpuFeatures();

    /// <summary>uint64_t httpasm_cpu_limit(uint64_t cap).</summary>
    /// <param name="cap">The new cap (it replaces HTTPASM_CPU's).</param>
    /// <returns>The bits the library uses from now on.</returns>
    /// <remarks>
    /// Process-wide. Every tier computes the same results, so other tests are unaffected, but a
    /// test that reads the features back must not run beside another that changes them: such
    /// tests live in <see cref="SerialCollection"/> and restore the cap they found.
    /// </remarks>
    [LibraryImport(Library, EntryPoint = "httpasm_cpu_limit")]
    internal static partial ulong CpuLimit(ulong cap);

    /// <summary>int setenv(const char *name, const char *value, int overwrite).</summary>
    /// <param name="name">The variable.</param>
    /// <param name="value">Its value.</param>
    /// <param name="overwrite">Nonzero to replace an existing value.</param>
    /// <returns>0, or -1 with errno set.</returns>
    /// <remarks>
    /// The C library's own environment, which a native library's getenv reads: .NET's
    /// Environment.SetEnvironmentVariable changes only the managed copy on Linux. Not safe while
    /// another thread calls getenv: callers run in <see cref="SerialCollection"/>.
    /// </remarks>
    [LibraryImport(Libc, EntryPoint = "setenv", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int SetEnv(string name, string value, int overwrite);

    /// <summary>int unsetenv(const char *name).</summary>
    /// <param name="name">The variable.</param>
    /// <returns>0, or -1 with errno set.</returns>
    /// <remarks>Same caveat as <see cref="SetEnv"/>.</remarks>
    [LibraryImport(Libc, EntryPoint = "unsetenv", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int UnsetEnv(string name);

    /// <summary>int mkfifo(const char *pathname, mode_t mode): a pipe with a name, whose open waits until its other side is opened too.</summary>
    /// <param name="path">Its path.</param>
    /// <param name="mode">Its permissions, less the umask's.</param>
    /// <returns>0, or -1 with errno set.</returns>
    [LibraryImport(Libc, EntryPoint = "mkfifo", SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    internal static partial int MakeFifo(string path, uint mode);

    /// <summary>The io_uring_setup system call's number on x86-64.</summary>
    internal const long SysIoUringSetup = 425;

    /// <summary>long syscall(long number, ...), called with io_uring_setup's two arguments.</summary>
    /// <param name="number"><see cref="SysIoUringSetup"/>.</param>
    /// <param name="entries">The SQ ring's size to ask for.</param>
    /// <param name="parameters">struct io_uring_params (120 octets, zeroed): the kernel fills it.</param>
    /// <returns>The ring's descriptor, or -1 with errno set (ENOMEM past RLIMIT_MEMLOCK on a
    /// kernel that charges rings to it; EPERM or ENOSYS where io_uring is refused).</returns>
    /// <remarks>
    /// glibc's syscall is variadic, but on x86-64 it is assembly that only moves its integer
    /// arguments into place and ignores the vector-register count a variadic call passes in al,
    /// so this fixed-argument import calls it correctly. The caller closes a descriptor it gets.
    /// </remarks>
    [LibraryImport(Libc, EntryPoint = "syscall", SetLastError = true)]
    internal static partial long SyscallIoUringSetup(long number, long entries, byte* parameters);

    /// <summary>int close(int fd).</summary>
    /// <param name="fd">The descriptor.</param>
    /// <returns>0, or -1 with errno set.</returns>
    [LibraryImport(Libc, EntryPoint = "close", SetLastError = true)]
    internal static partial int Close(int fd);

    /// <summary>getrlimit's and setrlimit's RLIMIT_MEMLOCK on Linux x64.</summary>
    internal const int RlimitMemlock = 8;

    /// <summary>int getrlimit(int resource, struct rlimit *rlim).</summary>
    /// <param name="resource">RLIMIT_* (<see cref="RlimitMemlock"/>).</param>
    /// <param name="limit">Receives the soft and the hard limit.</param>
    /// <returns>0, or -1 with errno set.</returns>
    [LibraryImport(Libc, EntryPoint = "getrlimit", SetLastError = true)]
    internal static partial int GetRlimit(int resource, out Rlimit limit);

    /// <summary>int setrlimit(int resource, const struct rlimit *rlim).</summary>
    /// <param name="resource">RLIMIT_* (<see cref="RlimitMemlock"/>).</param>
    /// <param name="limit">The new soft and hard limit.</param>
    /// <returns>0, or -1 with errno set (EPERM: raising a hard limit without the privilege).</returns>
    /// <remarks>
    /// Process-wide: every thread of the test process sees the new limit at once, so a test that
    /// lowers one must not run beside others that depend on it (see
    /// <see cref="SerialCollection"/>), and must put the old one back.
    /// </remarks>
    [LibraryImport(Libc, EntryPoint = "setrlimit", SetLastError = true)]
    internal static partial int SetRlimit(int resource, in Rlimit limit);

    /// <summary>ssize_t sendmsg(int fd, const struct msghdr *msg, int flags) - (M4 step 6b) what .NET's Socket cannot
    /// send: a UDP_SEGMENT train (GSO), several datagrams in one send that the kernel cuts, which reaches a socket with
    /// UDP_GRO whole, its first datagram deciding the SO_REUSEPORT group's choice for all of them (the server's hand-over
    /// tests).</summary>
    /// <param name="fd">The socket's descriptor (Socket.Handle).</param>
    /// <param name="message">struct msghdr (56 octets on x86-64): the name, the iovecs, the control.</param>
    /// <param name="flags">MSG_* (0).</param>
    /// <returns>The octets sent, or -1 with errno set (EINVAL: segments the kernel refuses - more than 64, or one but the
    /// last shorter than the segment size).</returns>
    [LibraryImport(Libc, EntryPoint = "sendmsg", SetLastError = true)]
    internal static partial nint SendMessage(int fd, byte* message, int flags);

    /// <summary>int socket(int domain, int type, int protocol) - (M5's client, C4g) a socket with the kernel's own defaults: .NET's Socket sets
    /// options of its own.</summary>
    /// <param name="domain">AF_*.</param>
    /// <param name="type">SOCK_*.</param>
    /// <param name="protocol">0: the type's own.</param>
    /// <returns>Its descriptor, which the caller closes, or -1 with errno set.</returns>
    [LibraryImport(Libc, EntryPoint = "socket", SetLastError = true)]
    internal static partial int Socket(int domain, int type, int protocol);

    /// <summary>int getsockopt(int fd, int level, int optname, void *optval, socklen_t *optlen) - (M5's client, C4g) of any descriptor of this
    /// process: the library's sockets are not .NET's.</summary>
    /// <param name="fd">The descriptor.</param>
    /// <param name="level">SOL_*.</param>
    /// <param name="name">SO_*.</param>
    /// <param name="value">Receives an int option's value.</param>
    /// <param name="length">4 in; the octets written out.</param>
    /// <returns>0, or -1 with errno set (ENOTSOCK, EBADF: no socket).</returns>
    [LibraryImport(Libc, EntryPoint = "getsockopt", SetLastError = true)]
    internal static partial int GetSocketOption(int fd, int level, int name, out int value, ref int length);

    /// <summary>The same, of an option that is a structure (TCP_INFO).</summary>
    /// <param name="fd">The descriptor.</param>
    /// <param name="level">SOL_*.</param>
    /// <param name="name">SO_*.</param>
    /// <param name="value">Room for it.</param>
    /// <param name="length">How much of that; then the octets written, as many of the structure as there was room for.</param>
    /// <returns>0, or -1 with errno set (ENOTSOCK, EBADF: no socket).</returns>
    [LibraryImport(Libc, EntryPoint = "getsockopt", SetLastError = true)]
    internal static unsafe partial int GetSocketOption(int fd, int level, int name, void* value, ref int length);

    /// <summary>int setsockopt(int fd, int level, int optname, const void *optval, socklen_t optlen).</summary>
    /// <param name="fd">The socket.</param>
    /// <param name="level">SOL_*.</param>
    /// <param name="name">SO_*.</param>
    /// <param name="value">An int option's value.</param>
    /// <param name="length">4.</param>
    /// <returns>0, or -1 with errno set.</returns>
    [LibraryImport(Libc, EntryPoint = "setsockopt", SetLastError = true)]
    internal static partial int SetSocketOption(int fd, int level, int name, in int value, int length);

    /// <summary>int ioctl(int fd, unsigned long request, int *octets) - (M5's client, C5) what one of a TCP socket's queues holds.</summary>
    /// <param name="fd">The socket.</param>
    /// <param name="request">SIOC*Q*.</param>
    /// <param name="octets">Receives the octets.</param>
    /// <returns>0, or -1 with errno set.</returns>
    [LibraryImport(Libc, EntryPoint = "ioctl", SetLastError = true)]
    internal static partial int SocketQueue(int fd, nuint request, out int octets);

    /// <summary>int getsockname(int fd, struct sockaddr *addr, socklen_t *addrlen): what a socket is bound to.</summary>
    /// <param name="fd">The socket.</param>
    /// <param name="address">Receives the address (a sockaddr_storage's 128 octets hold any).</param>
    /// <param name="length">The room in; the address's length out.</param>
    /// <returns>0, or -1 with errno set.</returns>
    [LibraryImport(Libc, EntryPoint = "getsockname", SetLastError = true)]
    internal static partial int SocketName(int fd, byte* address, ref int length);

    /// <summary>int getpeername(int fd, struct sockaddr *addr, socklen_t *addrlen): what a socket is connected to.</summary>
    /// <param name="fd">The socket.</param>
    /// <param name="address">Receives the address (a sockaddr_storage's 128 octets hold any).</param>
    /// <param name="length">The room in; the address's length out.</param>
    /// <returns>0, or -1 with errno set (ENOTCONN: to nothing).</returns>
    [LibraryImport(Libc, EntryPoint = "getpeername", SetLastError = true)]
    internal static partial int PeerName(int fd, byte* address, ref int length);

    /// <summary>int connect(int fd, const struct sockaddr *addr, socklen_t addrlen): a UDP socket that is connected already is connected anew.</summary>
    /// <param name="fd">The socket.</param>
    /// <param name="address">The address.</param>
    /// <param name="length">Its octets.</param>
    /// <returns>0, or -1 with errno set.</returns>
    [LibraryImport(Libc, EntryPoint = "connect", SetLastError = true)]
    internal static partial int ConnectSocket(int fd, byte* address, int length);

    /// <summary>ssize_t send(int fd, const void *buf, size_t len, int flags).</summary>
    /// <param name="fd">The socket, connected.</param>
    /// <param name="octets">The octets.</param>
    /// <param name="length">How many.</param>
    /// <param name="flags">MSG_*.</param>
    /// <returns>How many went, or -1 with errno set: a refusal that came before is told here too, and nothing goes then.</returns>
    [LibraryImport(Libc, EntryPoint = "send", SetLastError = true)]
    internal static partial nint SendSocket(int fd, byte* octets, nuint length, int flags);

    /// <summary>int poll(struct pollfd *fds, nfds_t nfds, int timeout), of one descriptor.</summary>
    /// <param name="record">A struct pollfd: the descriptor's 4 octets, the events waited for in the next 2, and room for those there are.</param>
    /// <param name="count">1.</param>
    /// <param name="milliseconds">The longest wait; 0: a look.</param>
    /// <returns>1 where it has something, 0 at the wait's end, or -1 with errno set.</returns>
    [LibraryImport(Libc, EntryPoint = "poll", SetLastError = true)]
    internal static partial int PollOne(ref long record, nuint count, int milliseconds);

    /// <summary>int clock_gettime(clockid_t clock, struct timespec *time) - (M5's client, C5) of CLOCK_THREAD_CPUTIME_ID, 3: the processor time that the calling thread has had, which a machine that gives its processors to others too
    /// does not stretch, as it does the clock on the wall.</summary>
    /// <param name="clock">CLOCK_*.</param>
    /// <param name="time">Receives the seconds, then the nanoseconds.</param>
    /// <returns>0, or -1 with errno set.</returns>
    [LibraryImport(Libc, EntryPoint = "clock_gettime", SetLastError = true)]
    internal static partial int ClockTime(int clock, long* time);

    /// <summary>pid_t gettid(void) (glibc 2.30) - (M4 step 6b) the calling thread's kernel ID, its /proc/self/task entry:
    /// a test that names its thread for a moment (its comm, which threads it creates inherit) finds the server's workers
    /// by that name, and itself by this.</summary>
    /// <returns>The thread's ID.</returns>
    [LibraryImport(Libc, EntryPoint = "gettid")]
    internal static partial int Gettid();
}

/// <summary>struct rlimit on Linux x64: the soft limit, then the hard one (RLIM_INFINITY = ~0).</summary>
[StructLayout(LayoutKind.Sequential)]
internal struct Rlimit
{
    /// <summary>rlim_cur: what the kernel enforces now; any process may lower or raise it up to <see cref="Max"/>.</summary>
    public ulong Current;

    /// <summary>rlim_max: the ceiling for <see cref="Current"/>; only privilege raises it.</summary>
    public ulong Max;
}
