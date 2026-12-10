namespace HttpAsm.Tests;

/// <summary>
/// (M4 step 9d) What the C client over QUIC gives back, measured as the process's malloc'd memory (glibc's mallinfo2:
/// <see cref="Native.MallocInUse"/>). In the serial collection, as that measure is the whole process's: run beside the
/// parallel tests, the test once saw malloc's memory grow by 91 MB of their allocations over its sixteen requests.
/// </summary>
[Collection(nameof(SerialCollection))]
public sealed class H3ClientMemoryTests
{
    /// <summary>
    /// (Mutation testing's E4 and A1) A request's octets are the client's to keep only until the server acknowledged them
    /// all: its block - head and body as written to the stream - is freed at its FIN's acknowledgment (qc_acked), not
    /// kept to the client's end. Sixteen POSTs of 2 MiB on one connection, after a first that made every room the client
    /// keeps, leave the process's malloc'd memory within 16 MiB of where it began (the last requests' blocks still waiting
    /// for their acknowledgment, the runtime's own allocations); kept, the blocks would hold 32 MiB. (M4 step 12a) The bound
    /// was 8 MiB until CI run 48611554259 and a local run of the whole suite each saw 8.2-8.7 MB - four blocks' worth -
    /// while every run alone stayed under it: half of what keeping them would hold still tells the two apart.
    /// </summary>
    [Fact]
    public void FreesEachRequestOnceAcknowledged()
    {
        Platform.RequireLinuxX64();
        using var server = new H3ScriptServer((s, r) => s.Write(r.Stream, s.Head(r.Stream, (":status", "200"), ("content-length", "0"))),
            settings: []);
        using HttpsClientConfig config = H3ClientTests.ClientConfig();
        (AsmClient? connected, int error) = AsmClient.ConnectQuic(server.Port, config);
        Assert.True(connected is not null, $"httpasm_client_connect_quic: {error}");
        using AsmClient client = connected;
        byte[] body = new byte[2 << 20];
        // (the HTTP/3 upload stall: CI run 48320160478 saw the first POST end -ETIMEDOUT) A failed POST says what the
        // server's side held then (H3ScriptServer.Describe): which side went quiet, and why.
        int first = client.Send("POST", "/first", body).Result;
        Assert.True(first == 0, $"the first POST: {first}; {server.Describe()}; client: {ClientCore(client)}");
        long before = Native.MallocInUse();
        for (int i = 0; i < 16; i++)
        {
            int next = client.Send("POST", "/next", body).Result;
            Assert.True(next == 0, $"POST {i + 2}: {next}; {server.Describe()}; client: {ClientCore(client)}");
        }

        long grown = Native.MallocInUse() - before;
        Assert.True(grown < 16 << 20, $"malloc'd memory grew by {grown} octets over sixteen 2 MiB requests");
    }

    /// <summary>(The HTTP/3 upload stall) The C client's QUIC connection, read white-box for a failure message: driver.inc's
    /// struc client keeps its QUIC block's address at .quic (0x90, libhttpasm.so's absolute symbol client.quic), and the
    /// block begins with the connection (client_quic.asm's struc qclient, .conn at 0). Read after the client's call
    /// returned, so nothing runs in the client meanwhile.</summary>
    /// <param name="client">The client.</param>
    /// <returns>The connection's line (<see cref="QuicLoss.Describe"/>), or why there is none.</returns>
    private static unsafe string ClientCore(AsmClient client)
    {
        byte* block = *(byte**)((byte*)client.Handle + 0x90);
        return block is null ? "no QUIC block" : $"{QuicLoss.Describe(block, QuicUdpClient.Now)}; {QuicLoss.Sends(block)}";
    }
}
