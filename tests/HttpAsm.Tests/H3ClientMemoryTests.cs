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
    /// keeps, leave the process's malloc'd memory within 8 MiB of where it began (a block or two still waiting for their
    /// acknowledgment, the runtime's own allocations); kept, the blocks would hold 32 MiB.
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
        Assert.Equal(0, client.Send("POST", "/first", body).Result);
        long before = Native.MallocInUse();
        for (int i = 0; i < 16; i++)
        {
            Assert.Equal(0, client.Send("POST", "/next", body).Result);
        }

        long grown = Native.MallocInUse() - before;
        Assert.True(grown < 8 << 20, $"malloc'd memory grew by {grown} octets over sixteen 2 MiB requests");
    }
}
