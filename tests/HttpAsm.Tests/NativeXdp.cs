using System.Runtime.InteropServices;

namespace HttpAsm.Tests;

/// <summary>
/// libhttpasm.so's AF_XDP calls (httpasm.h, "The QUIC connection" section's M4 step 11 part): the frame codec the
/// server's AF_XDP datapath reads and writes its frames with. Kept apart from NativeQuic.cs so step 11's imports read
/// as one block.
/// </summary>
internal static unsafe partial class Native
{
    /// <summary>int httpasm_xdp_frame_parse(frame, length, view) (M4 step 11): an Ethernet frame carrying a UDP
    /// datagram over IPv4 or IPv6 read, every length, address and checksum checked.</summary>
    /// <param name="frame">The frame, from its Ethernet header.</param>
    /// <param name="length">Its octets: nothing past them is read.</param>
    /// <param name="view">Receives what was read; all zero after a refusal.</param>
    /// <returns>0, or -1 when the frame is not one the datapath takes (httpasm.h lists what is refused).</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_xdp_frame_parse")]
    internal static partial int XdpFrameParse(byte* frame, nuint length, XdpFrameView* view);

    /// <summary>int64_t httpasm_xdp_frame_build(frame, path, local_mac, remote_mac, payload_length, ecn, flow_label) (M4
    /// step 11): the Ethernet, IP and UDP headers written before a payload already in place, both checksums
    /// computed.</summary>
    /// <param name="frame">The frame: its first h octets are written, the payload must already be at frame + h.</param>
    /// <param name="path">The datagram's addresses: from path.Local to path.Remote.</param>
    /// <param name="localMac">The source MAC (6 octets).</param>
    /// <param name="remoteMac">The destination MAC (6 octets).</param>
    /// <param name="payloadLength">The payload's octets.</param>
    /// <param name="ecn">The IP header's ECN field (its low two bits are used).</param>
    /// <param name="flowLabel">IPv6's flow label (its low 20 bits are used; IPv4 ignores it). The seventh argument: on
    /// the stack under System V, which the marshaller handles.</param>
    /// <returns>h - 42 over IPv4, 62 over IPv6 - or -1 (nothing written) for a path's families that differ or are
    /// neither 2 nor 10, or a payload longer than the IP header can say.</returns>
    [LibraryImport(Library, EntryPoint = "httpasm_xdp_frame_build")]
    internal static partial long XdpFrameBuild(byte* frame, QuicPath* path, byte* localMac, byte* remoteMac, uint payloadLength,
        uint ecn, uint flowLabel);
}

/// <summary>
/// httpasm_xdp_frame_view (httpasm.h, M4 step 11; struct id 97), 72 octets: what httpasm_xdp_frame_parse read - the
/// path (local = the frame's destination, remote = its source; ports in host order), both MACs, the ECN field, and
/// where the UDP payload lies in the frame.
/// </summary>
[StructLayout(LayoutKind.Sequential)]
internal unsafe struct XdpFrameView
{
    /// <summary>The path: local is the destination's address and port, remote the source's.</summary>
    public QuicPath Path;

    /// <summary>The destination MAC: ours.</summary>
    public fixed byte LocalMac[6];

    /// <summary>The source MAC: the peer's, or the last router's - where answers go.</summary>
    public fixed byte RemoteMac[6];

    /// <summary>The IP header's ECN field, 0-3.</summary>
    public byte Ecn;

    /// <summary>Zero.</summary>
    public fixed byte Reserved[3];

    /// <summary>The UDP payload's offset in the frame.</summary>
    public uint Payload;

    /// <summary>Its octets: UDP's length less its header's 8.</summary>
    public uint PayloadLength;
}
