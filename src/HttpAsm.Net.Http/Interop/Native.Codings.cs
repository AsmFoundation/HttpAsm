using System.Runtime.InteropServices;

namespace HttpAsm.Net.Http.Interop;

// (M5's client, C5) The content codings' decoder of libhttpasm.so, as the handler's stage "content codings" calls it (httpasm.h, "Content
// codings"): Internal/ContentDecoder.cs holds one and its memory.

/// <summary>
/// What one call of the decoder may read and write (httpasm.h's httpasm_decoder_io, 32 octets). The call moves both pointers on and lessens both
/// counts by what it used.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct HttpAsmDecoderIo
{
    /// <summary>The coded body's next octet.</summary>
    public byte* In;
    /// <summary>How many are there; 0 is allowed at any time.</summary>
    public nuint InLeft;
    /// <summary>Where the content's next octet goes.</summary>
    public byte* Out;
    /// <summary>How many fit; 0 is allowed at any time.</summary>
    public nuint OutLeft;
}

internal static unsafe partial class Native
{
    /// <summary>(C5) httpasm_struct_size's id of <see cref="HttpAsmDecoderIo"/>.</summary>
    internal const uint StructDecoderIo = 106;

    /// <summary>(C5) HTTPASM_FIELD_CONTENT_ENCODING (httpasm_fields.h).</summary>
    internal const ushort FieldContentEncoding = 17;

    /// <summary>(C5) HTTPASM_CODING_*: what <see cref="Coding"/> answers and a decoder is begun with. 0 is none of them.</summary>
    internal const uint CodingGzip = 1, CodingDeflate = 2, CodingBr = 3, CodingZstd = 4;

    /// <summary>(C5) HTTPASM_DECODER_*: why the decoder stopped. Input: all it was given is used, and the body goes on - at the body's end that
    /// means it was cut short. Output: the room is full, and there is more. Done: what came is a whole body, though after a gzip member or a
    /// zstd frame another may follow. Room: it needs a larger block of memory to go on.</summary>
    internal const int DecoderInput = 0, DecoderOutput = 1, DecoderDone = 2, DecoderRoom = 3;

    /// <summary>(C5) HTTPASM_ERROR_CODING_*: how a body is broken; the decoder answers them negated, and only after every octet before the
    /// fault was given out.</summary>
    internal const int ErrorCodingHeader = 0x4001, ErrorCodingData = 0x4002, ErrorCodingCheck = 0x4003, ErrorCodingWindow = 0x4004,
                       ErrorCodingDictionary = 0x4005;

    /// <summary>(C5) The coding a name stands for, in letters of either case: "x-gzip" is gzip (RFC 9110 8.4.1.3); "identity", "compress" and
    /// every other name are none.</summary>
    /// <param name="name">One content-coding token.</param>
    /// <param name="length">Its octets.</param>
    /// <returns><see cref="CodingGzip"/>, <see cref="CodingDeflate"/>, <see cref="CodingBr"/>, <see cref="CodingZstd"/>, or 0.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_coding")]
    [SuppressGCTransition]
    internal static partial uint Coding(byte* name, nuint length);

    /// <summary>(C5) The octets of memory a decoder of a coding begins with; br and zstd may ask for more on the way.</summary>
    /// <param name="coding">The coding.</param>
    /// <returns>The octets, or 0 for a coding there is not.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_decoder_room")]
    [SuppressGCTransition]
    internal static partial nuint DecoderLeastRoom(uint coding);

    /// <summary>(C5) Begins the decoding of one body in a block, whatever the block held: a block that an earlier body grew is used whole, which
    /// spares the next one like it the asking.</summary>
    /// <param name="decoder">The block, aligned as malloc aligns.</param>
    /// <param name="room">Its octets.</param>
    /// <param name="coding">The coding.</param>
    /// <returns>0; -EINVAL for a coding there is not, or a block smaller than <see cref="DecoderLeastRoom"/> says.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_decoder_init")]
    internal static partial int DecoderInit(byte* decoder, nuint room, uint coding);

    /// <summary>(C5) Decodes as far as the input and the room go. Not [SuppressGCTransition]: a megabyte takes milliseconds, and a collection
    /// would wait for all of them.</summary>
    /// <param name="decoder">The block.</param>
    /// <param name="io">What there is, moved on by what was used.</param>
    /// <returns><see cref="DecoderInput"/>, <see cref="DecoderOutput"/>, <see cref="DecoderDone"/>, <see cref="DecoderRoom"/>, or an error,
    /// negated.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_decoder_decode")]
    internal static partial int DecoderDecode(byte* decoder, HttpAsmDecoderIo* io);

    /// <summary>(C5) The octets of memory the decoder needs in all: after <see cref="DecoderRoom"/> more than it has.</summary>
    /// <param name="decoder">The block.</param>
    /// <returns>The octets.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_decoder_wanted")]
    [SuppressGCTransition]
    internal static partial nuint DecoderWanted(byte* decoder);

    /// <summary>(C5) Carries a decoder into another block; the old one is then the caller's to free. Footgun: it may not be copied by hand, for it
    /// holds addresses of its own tables.</summary>
    /// <param name="to">The other block, which must not overlap the old one.</param>
    /// <param name="room">Its octets.</param>
    /// <param name="from">The decoder.</param>
    /// <returns>0; -EINVAL when the room is less than <see cref="DecoderWanted"/> says: nothing is changed then.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_decoder_move")]
    internal static partial int DecoderMove(byte* to, nuint room, byte* from);
}
