using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace HttpAsm.Tests;

/// <summary>The kernel's tables of sockets (/proc/net/udp, /proc/net/tcp and their IPv6 kin), read so that each socket is told once. Not for a socket of this process's own, which its descriptor tells of at once (<see cref="OwnSocket"/>).</summary>
internal static class SocketTable
{
    /// <summary>How often a table is read for one answer.</summary>
    private const int Looks = 3;

    /// <summary>The sockets that one table has at a port, each of them once.</summary>
    /// <param name="table">The table; one that this kernel does not have (IPv6's, without it) has no socket.</param>
    /// <param name="port">The port they are bound to.</param>
    /// <returns>The fields of each one's line, as the last look that met it found them (proc(5): 1 is its address, 2 its peer's, 3 its state, 4 what lies in its queues, 9 its inode), in no order. A socket that was closed between two looks is among them still.</returns>
    /// <exception cref="IOException">The table cannot be read.</exception>
    /// <remarks>
    /// The kernel writes a table a page at a time, and at each read it finds its place again by counting sockets from the first one on. Where another test or another program opened or closed one meanwhile, all behind that one have moved, and one
    /// of them is told twice or not at all. Of 201 sockets that stood still while two threads opened and closed others, a look at /proc/net/udp told four in a hundred twice and left out three (Linux 6.12, 2026-12-28), and a test that
    /// expected its own socket alone was red for it that day. So a socket goes by its inode, and is missing only where every look left it out.
    /// </remarks>
    public static IReadOnlyCollection<string[]> At(string table, int port) => With(table, 1, port);

    /// <summary>The sockets that one table has with a port at their far end, each of them once: the clients' side of what a listener there took, or had taken.</summary>
    /// <param name="table">The table, as for <see cref="At"/>.</param>
    /// <param name="port">The far end's port.</param>
    /// <returns>The fields of each one's line, as <see cref="At"/> has them.</returns>
    /// <exception cref="IOException">The table cannot be read.</exception>
    /// <remarks>Of the whole machine, and of the past too: a client that has not closed its connection to a listener long gone is among them, and the kernel gives that listener's number out again. Whoever wants the clients of one listener goes by their own ports as well.</remarks>
    public static IReadOnlyCollection<string[]> To(string table, int port) => With(table, 2, port);

    /// <summary>The sockets with a port in one of the two addresses, each of them once.</summary>
    /// <param name="table">The table.</param>
    /// <param name="field">Which address: 1 the socket's own, 2 its far end's.</param>
    /// <param name="port">The port.</param>
    /// <returns>The fields of each one's line.</returns>
    /// <exception cref="IOException">The table cannot be read.</exception>
    private static IReadOnlyCollection<string[]> With(string table, int field, int port)
    {
        var found = new Dictionary<string, string[]>(StringComparer.Ordinal);
        for (int look = 0; look < Looks && File.Exists(table); look++)
        {
            foreach (string line in File.ReadLines(table).Skip(1))
            {
                string[] fields = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                if (fields.Length > 9 && Port(fields[field]) == port)
                {
                    found[fields[9] == "0" ? $"{fields[1]} {fields[2]}" : fields[9]] = fields;         // (0: a TCP connection that is over, which has no inode any more)
                }
            }
        }

        return found.Values;
    }

    /// <summary>The port in an address of a table's line.</summary>
    /// <param name="address">The address and the port as the kernel writes them, in hexadecimal with a colon between.</param>
    /// <returns>The port.</returns>
    /// <exception cref="FormatException">It is no such address.</exception>
    public static int Port(string address) => int.Parse(address[(address.LastIndexOf(':') + 1)..], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
}

/// <summary>
/// (M5's client, C5) Who holds a UDP port on this machine, as the kernel lists it: part of the message of a handshake that nobody answered (<see cref="QuicUdpClient.Pump"/>). In CI run 51887351117 a server that had just started again
/// answered none of six datagrams, and in 9,858 runs of that test since it answered every time (2026-12-26). The message could not say whether they lay unread in the server's socket, had been dropped there, or had gone to another
/// socket at its port. (They had gone to nobody: the server had come back at another port, <see cref="HeldPort"/>. This line would have said so at once.)
/// </summary>
internal static class UdpHolders
{
    /// <summary>The sockets bound to a port, over IPv4 and IPv6.</summary>
    /// <param name="port">The port.</param>
    /// <returns>For each one its address as the kernel writes it, the octets that lie unread in it (with the kernel's own around them), the datagrams it dropped, whether this process has it open, and its name there ("socket:[inode]"); "nobody" where there is none.</returns>
    /// <exception cref="IOException">A table cannot be read.</exception>
    /// <remarks>What is so at this moment: a socket that a test closed since is not in it.</remarks>
    public static string Of(int port)
    {
        HashSet<string> ours = [.. Directory.EnumerateFiles("/proc/self/fd").Select(Target).OfType<string>()];
        var found = new List<string>();
        foreach (string table in new[] { "/proc/net/udp", "/proc/net/udp6" })
        {
            // sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode ref pointer drops (proc(5))
            foreach (string[] socket in SocketTable.At(table, port).Where(socket => socket.Length >= 13))
            {
                long unread = long.Parse(socket[4][(socket[4].IndexOf(':') + 1)..], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                string name = $"socket:[{socket[9]}]";                         // (as the link of its descriptor has it)
                found.Add($"{socket[1]} with {unread} octets unread and {socket[12]} datagrams dropped, {(ours.Contains(name) ? "ours" : "not ours")}, {name}");
            }
        }

        return found.Count == 0 ? "nobody" : string.Join("; ", found);
    }

    /// <summary>What a descriptor's link names, or null: it was closed meanwhile.</summary>
    /// <param name="descriptor">The link.</param>
    /// <returns>Its target.</returns>
    private static string? Target(string descriptor)
    {
        try
        {
            return new FileInfo(descriptor).LinkTarget;
        }
        catch (IOException)
        {
            return null;
        }
    }
}

/// <summary>(M5's client, C5) That <see cref="UdpHolders"/> says what is: a message that is read once in a year has to be right then.</summary>
public sealed class UdpHoldersTests
{
    /// <summary>A socket of this process with three datagrams unread, and then no such socket. The test asks for its own by name: another one may have the same number, at another address or as soon as this one is closed.</summary>
    [Fact]
    public void SaysWhoHoldsAPortAndWhatLiesThereUnread()
    {
        Platform.RequireLinuxX64();
        int port;
        string name;
        using (var holder = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
        using (var sender = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
        {
            holder.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            port = ((IPEndPoint)holder.LocalEndPoint!).Port;
            name = new FileInfo($"/proc/self/fd/{holder.Handle}").LinkTarget!;
            Assert.Equal($"0100007F:{port:X4} with 0 octets unread and 0 datagrams dropped, ours, {name}", Told(port, name));
            for (int i = 0; i < 3; i++)
            {
                sender.SendTo(new byte[1200], new IPEndPoint(IPAddress.Loopback, port));
            }

            Assert.Matches($"^0100007F:{port:X4} with [1-9][0-9]{{3,}} octets unread and 0 datagrams dropped, ours, {Regex.Escape(name)}$", Told(port, name));
        }

        Assert.Equal("", Told(port, name));
    }

    /// <summary>What <see cref="UdpHolders"/> says of one socket.</summary>
    /// <param name="port">The port.</param>
    /// <param name="name">The socket's name, as the link of its descriptor has it.</param>
    /// <returns>Its part of the answer; empty where there is none.</returns>
    private static string Told(int port, string name) => string.Join("; ", UdpHolders.Of(port).Split("; ").Where(socket => socket.EndsWith(name, StringComparison.Ordinal)));
}
