using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace HttpAsm.Tests;

/// <summary>
/// (M5's client, C5) Who holds a UDP port on this machine, as the kernel lists it: part of the message of a handshake that nobody answered (<see cref="QuicUdpClient.Pump"/>). In CI run 51887351117 a server that had just started again
/// answered none of six datagrams, and in 9,858 runs of that test since it answered every time (2026-12-26). The message could not say whether they lay unread in the server's socket, had been dropped there, or had gone to another
/// socket at its port. (They had gone to nobody: the server had come back at another port, <see cref="HeldPort"/>. This line would have said so at once.)
/// </summary>
internal static class UdpHolders
{
    /// <summary>The sockets bound to a port, over IPv4 and IPv6.</summary>
    /// <param name="port">The port.</param>
    /// <returns>For each one its address as the kernel writes it, the octets that lie unread in it (with the kernel's own around them), the datagrams it dropped, and whether this process has it open; "nobody" where there is none.</returns>
    /// <remarks>A look at one moment: a socket that a test closed since is not in it.</remarks>
    public static string Of(int port)
    {
        HashSet<string> ours = [.. Directory.EnumerateFiles("/proc/self/fd").Select(Target).OfType<string>()];
        var found = new List<string>();
        foreach (string table in new[] { "/proc/net/udp", "/proc/net/udp6" })
        {
            // sl local_address rem_address st tx_queue:rx_queue tr:tm->when retrnsmt uid timeout inode ref pointer drops (proc(5))
            foreach (string[] socket in File.ReadLines(table).Skip(1).Select(line => line.Split(' ', StringSplitOptions.RemoveEmptyEntries)))
            {
                if (socket.Length >= 13 && int.Parse(socket[1][(socket[1].LastIndexOf(':') + 1)..], NumberStyles.HexNumber, CultureInfo.InvariantCulture) == port)
                {
                    long unread = long.Parse(socket[4][(socket[4].IndexOf(':') + 1)..], NumberStyles.HexNumber, CultureInfo.InvariantCulture);
                    found.Add($"{socket[1]} with {unread} octets unread and {socket[12]} datagrams dropped, {(ours.Contains($"socket:[{socket[9]}]") ? "ours" : "not ours")}");
                }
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
    /// <summary>A socket of this process with three datagrams unread, and then nobody.</summary>
    [Fact]
    public void SaysWhoHoldsAPortAndWhatLiesThereUnread()
    {
        Platform.RequireLinuxX64();
        int port;
        using (var holder = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
        using (var sender = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp))
        {
            holder.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            port = ((IPEndPoint)holder.LocalEndPoint!).Port;
            Assert.Equal($"0100007F:{port:X4} with 0 octets unread and 0 datagrams dropped, ours", UdpHolders.Of(port));
            for (int i = 0; i < 3; i++)
            {
                sender.SendTo(new byte[1200], new IPEndPoint(IPAddress.Loopback, port));
            }

            Assert.Matches($"^0100007F:{port:X4} with [1-9][0-9]{{3,}} octets unread and 0 datagrams dropped, ours$", UdpHolders.Of(port));
        }

        Assert.DoesNotContain(", ours", UdpHolders.Of(port));               // (another program may have it by now)
    }
}
