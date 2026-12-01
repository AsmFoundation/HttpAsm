// =============================================================================
// des.cs - the code of crypto/des.asm's bitsliced DES (M3 step 2: 3DES decryption for older
// PKCS #12 files), generated from FIPS 46-3's tables and the S-box circuits of
// specs/circuits/des_sboxes.txt, and proven before anything is written.
//
// Writes src/HttpAsm.Core/include/generated/des.inc:
//   HA_DES_SPILLS                       the 16-octet spill slots HA_DES_ROUND_SSE2 uses
//   HA_DES_ROUND_SSE2 r, l, k, spill    one DES round on 128 blocks bitsliced: plane i at
//                                       [reg + 16 i] holds bit i of the half for all 128 lanes.
//                                       r: the 32 planes of R; l: the 32 planes of L, into which
//                                       f(R, K) is XORed (the caller swaps the two names after
//                                       the round); k: the round's 48 key planes (a key bit
//                                       broadcast to 16 octets each, in E's order); spill: the
//                                       slots' offset from rsp (16-byte aligned). Uses xmm0-xmm15
//                                       and ha_des_ones (16 octets of 0xFF).
//   HA_DES_IN_BYTE x, k, base           the input transposition's stores for octet k of 16 blocks
//                                       (x holds octet k of each: pmovmskb takes their bits from
//                                       the top), each bit to its plane after the initial
//                                       permutation IP; base = the state + 2 g for group g.
//   HA_DES_OUT_GATHER q, state, buf     the 16 planes of output octets 2q and 2q + 1, in the order
//                                       the output transposition's pmovmskb wants them, the final
//                                       permutation folded in, copied to buf.
//   HA_DES_KEY_PLANES bits, dst         the 16 rounds' 768 key planes from a key's 64 bit planes.
//
// The proofs, before writing: (1) the tables against .NET's DES (random keys and blocks, both
// ways), the key schedule's bit sources against the schedule computed, and each S-box circuit on
// all 64 inputs against its table; (2) the emitted round program run by a model of the 16
// registers, the planes and the slots - 64 random blocks a run as bit lanes - through whole DES
// encryptions and decryptions and 3DES's decrypt-encrypt-decrypt with the caller's conventions
// (the half names swapped each round and between stages, the planes laid out by IP, read out by
// the final permutation), against the reference DES.
//
// Usage (a .NET 10 file-based app; run from the repository root):
//   dotnet run specs/des.cs            write the file
//   dotnet run specs/des.cs -- --check fail when the committed file differs (CI)
// Exit status: 0 success; 1 a proof or a check failed; 2 wrong usage.
// =============================================================================
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

bool check = args.Contains("--check");
if (args.Any(a => a != "--check"))
{
    Console.Error.WriteLine("usage: dotnet run specs/des.cs [-- --check]");
    return 2;
}

string root = Directory.GetCurrentDirectory();
string circuitPath = Path.Combine(root, "specs", "circuits", "des_sboxes.txt");
if (!File.Exists(circuitPath))
{
    Console.Error.WriteLine("des: run this from the repository root (specs/circuits/des_sboxes.txt was not found)");
    return 2;
}

try
{
    Fips46.Prove();
    List<SboxCircuit> sboxes = SboxCircuit.Parse(File.ReadAllLines(circuitPath));
    foreach (SboxCircuit s in sboxes)
    {
        s.Prove();
    }

    List<Instruction> round = RoundProgram.Generate(sboxes, out int spills);
    BitslicedModel.Prove(round);
    string text = Emitter.Write(sboxes, round, spills);
    string target = Path.Combine(root, "src", "HttpAsm.Core", "include", "generated", "des.inc");
    if (check)
    {
        string committed = File.Exists(target) ? File.ReadAllText(target).ReplaceLineEndings("\n") : "";
        if (committed != text)
        {
            Console.Error.WriteLine($"des: {Path.GetRelativePath(root, target)} differs from what specs/des.cs writes: run it and commit the result");
            return 1;
        }

        Console.WriteLine($"des: des.inc is current ({round.Count} instructions a round, {spills} spill slots)");
        return 0;
    }

    File.WriteAllText(target, text);
    Console.WriteLine($"des: wrote {Path.GetRelativePath(root, target)}: {sboxes.Sum(s => s.Gates.Count)} gates as {round.Count} instructions a round, {spills} spill slots");
    return 0;
}
catch (ProofException e)
{
    Console.Error.WriteLine("des: " + e.Message);
    return 1;
}

/// <summary>A failed proof: a table, a circuit or the generated code does not compute DES.</summary>
/// <param name="message">What failed, for the console.</param>
sealed class ProofException(string message) : Exception(message);

/// <summary>
/// FIPS 46-3's tables, as the standard prints them (1-based bit numbers, bit 1 the most significant
/// of the block), and a reference DES built from them - which <see cref="Prove"/> holds to .NET's
/// DES, so a typing error in any table fails before the tables are used for anything else.
/// </summary>
static class Fips46
{
    /// <summary>IP: output bit i is input bit IP[i - 1].</summary>
    public static readonly int[] IP =
    [
        58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4,
        62, 54, 46, 38, 30, 22, 14, 6, 64, 56, 48, 40, 32, 24, 16, 8,
        57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
        61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
    ];

    /// <summary>E: the 48 expanded bits, each an R bit (1-32).</summary>
    public static readonly int[] E =
    [
        32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
        16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
    ];

    /// <summary>P: f's output bit i is the S-boxes' output bit P[i - 1].</summary>
    public static readonly int[] P =
    [
        16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10,
        2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6, 22, 11, 4, 25,
    ];

    /// <summary>PC-1: C and D (56 bits) from the key's bits (the parity bits 8, 16, ... left out).</summary>
    public static readonly int[] PC1 =
    [
        57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
        63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4,
    ];

    /// <summary>PC-2: a round key's 48 bits from C and D (1-56).</summary>
    public static readonly int[] PC2 =
    [
        14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
        41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
    ];

    /// <summary>The left rotations of C and D before each round.</summary>
    public static readonly int[] Shifts = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];

    /// <summary>S1-S8, each four rows of sixteen (row = the input's outer bits, column the inner four).</summary>
    public static readonly int[][] S =
    [
        [14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
         4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13],
        [15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
         0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9],
        [10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
         13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12],
        [7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
         10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14],
        [2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
         4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3],
        [12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
         9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13],
        [4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
         1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12],
        [13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
         7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11],
    ];

    /// <summary>
    /// The key bit (1-64) that becomes bit j (1-48) of round r's key (1-16): PC-1's position of
    /// the C or D bit that the round's accumulated rotation brings under PC-2's position j. The
    /// bitsliced key schedule is nothing but these sources (<see cref="Prove"/> checks them
    /// against the schedule computed the standard's way).
    /// </summary>
    /// <param name="r">The round, 1-16.</param>
    /// <param name="j">The round key's bit, 1-48.</param>
    /// <returns>The key bit, 1-64.</returns>
    public static int KeySource(int r, int j)
    {
        int shift = Shifts.Take(r).Sum();
        int p = PC2[j - 1];
        int cd = p <= 28 ? ((p - 1 + shift) % 28) + 1 : ((p - 29 + shift) % 28) + 29;
        return PC1[cd - 1];
    }

    /// <summary>The 16 round keys, 48 bits each (bit 1 the most significant), computed as FIPS 46-3
    /// describes: PC-1, then each round's rotation of C and D and PC-2.</summary>
    /// <param name="key">The 64-bit key, bit 1 the most significant.</param>
    /// <returns>K1 .. K16.</returns>
    public static ulong[] RoundKeys(ulong key)
    {
        ulong cd = Permute(key, PC1, 64);
        uint c = (uint)(cd >> 28) & 0x0FFFFFFF, d = (uint)cd & 0x0FFFFFFF;
        var keys = new ulong[16];
        for (int r = 0; r < 16; r++)
        {
            for (int s = 0; s < Shifts[r]; s++)
            {
                c = ((c << 1) | (c >> 27)) & 0x0FFFFFFF;
                d = ((d << 1) | (d >> 27)) & 0x0FFFFFFF;
            }

            keys[r] = Permute(((ulong)c << 28) | d, PC2, 56);
        }

        return keys;
    }

    /// <summary>One DES block (FIPS 46-3's algorithm): IP, sixteen rounds, the halves swapped, IP^-1.</summary>
    /// <param name="block">The 64-bit block, bit 1 the most significant.</param>
    /// <param name="keys">The round keys.</param>
    /// <param name="decrypt">Use the round keys in reverse.</param>
    /// <returns>The output block.</returns>
    public static ulong Block(ulong block, ulong[] keys, bool decrypt)
    {
        ulong ip = Permute(block, IP, 64);
        uint l = (uint)(ip >> 32), r = (uint)ip;
        for (int i = 0; i < 16; i++)
        {
            (l, r) = (r, l ^ F(r, keys[decrypt ? 15 - i : i]));
        }

        return Permute(((ulong)r << 32) | l, InverseIP(), 64);
    }

    /// <summary>f(R, K): E, the key, the S-boxes, P.</summary>
    /// <param name="r">R.</param>
    /// <param name="k">The round key, 48 bits.</param>
    /// <returns>f's 32 bits.</returns>
    public static uint F(uint r, ulong k)
    {
        ulong e = Permute(r, E, 32) ^ k;
        uint s = 0;
        for (int i = 0; i < 8; i++)
        {
            s = (s << 4) | (uint)Sbox(i, (int)(e >> (42 - (6 * i))) & 63);
        }

        return (uint)Permute(s, P, 32);
    }

    /// <summary>S-box i (0-7) of a 6-bit input (b1 the most significant): row b1 b6, column b2-b5.</summary>
    /// <param name="i">The S-box, 0-7.</param>
    /// <param name="b">The input.</param>
    /// <returns>The 4-bit output.</returns>
    public static int Sbox(int i, int b) => S[i][(((b >> 4) & 2) | (b & 1)) * 16 + ((b >> 1) & 15)];

    /// <summary>IP's inverse: output bit i is input bit IP^-1[i - 1].</summary>
    /// <returns>The table.</returns>
    public static int[] InverseIP()
    {
        int[] inv = new int[64];
        for (int i = 0; i < 64; i++)
        {
            inv[IP[i] - 1] = i + 1;
        }

        return inv;
    }

    /// <summary>A permutation or selection of bits: output bit i (from the top) is input bit table[i].</summary>
    /// <param name="input">The input, its bit 1 at bit inBits - 1.</param>
    /// <param name="table">1-based input bit numbers.</param>
    /// <param name="inBits">The input's width.</param>
    /// <returns>The output, table.Length bits.</returns>
    public static ulong Permute(ulong input, int[] table, int inBits)
    {
        ulong output = 0;
        foreach (int t in table)
        {
            output = (output << 1) | ((input >> (inBits - t)) & 1);
        }

        return output;
    }

    /// <summary>
    /// The tables proven: 2,000 random keys and blocks encrypted and decrypted by the reference
    /// DES and by .NET's DES (ECB, no padding) agree, and every round key built from the bit
    /// sources (<see cref="KeySource"/>) equals the one the standard's schedule computes.
    /// </summary>
    /// <exception cref="ProofException">A difference.</exception>
    public static void Prove()
    {
        var random = new Random(463);
        using DES dotnet = DES.Create();
        for (int n = 0; n < 2000; n++)
        {
            byte[] key = new byte[8], block = new byte[8];
            random.NextBytes(key);
            random.NextBytes(block);
            if (DES.IsWeakKey(key) || DES.IsSemiWeakKey(key))
            {
                continue;
            }

            dotnet.Key = key;
            ulong k = System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(key);
            ulong b = System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(block);
            ulong[] keys = RoundKeys(k);
            byte[] encrypted = dotnet.EncryptEcb(block, PaddingMode.None), decrypted = dotnet.DecryptEcb(block, PaddingMode.None);
            if (Block(b, keys, false) != System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(encrypted)
                || Block(b, keys, true) != System.Buffers.Binary.BinaryPrimitives.ReadUInt64BigEndian(decrypted))
            {
                throw new ProofException($"the reference DES differs from .NET's for the key {Convert.ToHexString(key)}: a table is wrong");
            }

            for (int r = 1; r <= 16; r++)
            {
                ulong fromSources = 0;
                for (int j = 1; j <= 48; j++)
                {
                    fromSources = (fromSources << 1) | ((k >> (64 - KeySource(r, j))) & 1);
                }

                if (fromSources != keys[r - 1])
                {
                    throw new ProofException($"round {r}'s key from its bit sources differs from the schedule's");
                }
            }
        }
    }
}

/// <summary>One gate of an S-box circuit: dst = a op b ("and", "or", "xor", "andn": a and not b),
/// or dst = not a (B empty).</summary>
/// <param name="Dst">The value it assigns.</param>
/// <param name="Op">The operation.</param>
/// <param name="A">The first operand.</param>
/// <param name="B">The second operand ("" for not).</param>
sealed record Gate(string Dst, string Op, string A, string B);

/// <summary>One S-box's circuit: its gates in order and the values of its four output bits.</summary>
sealed partial class SboxCircuit
{
    /// <summary>The S-box's number, 1-8.</summary>
    public int Number { get; init; }

    /// <summary>The gates, in the file's order.</summary>
    public List<Gate> Gates { get; } = [];

    /// <summary>Outputs[m] is the value of output bit m + 1 (out 1 the most significant).</summary>
    public string[] Outputs { get; } = new string[4];

    /// <summary>
    /// Reads des_sboxes.txt: "sbox N" starts a circuit; comments (#) and blank lines are skipped;
    /// every name is assigned once within its S-box and read only after; every S-box names its
    /// four outputs once. All eight must be there, in order.
    /// </summary>
    /// <param name="lines">The file's lines.</param>
    /// <returns>S1 .. S8.</returns>
    /// <exception cref="ProofException">A line does not parse, or a circuit is not well formed.</exception>
    public static List<SboxCircuit> Parse(IEnumerable<string> lines)
    {
        var circuits = new List<SboxCircuit>();
        SboxCircuit? c = null;
        HashSet<string> assigned = [];
        int number = 0;
        foreach (string raw in lines)
        {
            number++;
            string line = raw.Trim();
            if (line.Length == 0 || line.StartsWith('#'))
            {
                continue;
            }

            Match m;
            if ((m = SboxLine().Match(line)).Success)
            {
                c = new SboxCircuit { Number = int.Parse(m.Groups[1].Value) };
                if (c.Number != circuits.Count + 1)
                {
                    throw new ProofException($"des_sboxes.txt:{number}: S-box {c.Number} out of order");
                }

                circuits.Add(c);
                assigned = ["a1", "a2", "a3", "a4", "a5", "a6"];
            }
            else if (c is null)
            {
                throw new ProofException($"des_sboxes.txt:{number}: a line before the first \"sbox\"");
            }
            else if ((m = OutLine().Match(line)).Success)
            {
                int bit = int.Parse(m.Groups[1].Value);
                if (c.Outputs[bit - 1] is not null || !assigned.Contains(m.Groups[2].Value))
                {
                    throw new ProofException($"des_sboxes.txt:{number}: output {bit} given twice, or {m.Groups[2].Value} not assigned yet");
                }

                c.Outputs[bit - 1] = m.Groups[2].Value;
            }
            else if ((m = NotLine().Match(line)).Success)
            {
                Add(new Gate(m.Groups[1].Value, "not", m.Groups[2].Value, ""), number);
            }
            else if ((m = GateLine().Match(line)).Success)
            {
                Add(new Gate(m.Groups[1].Value, m.Groups[3].Value, m.Groups[2].Value, m.Groups[4].Value), number);
            }
            else
            {
                throw new ProofException($"des_sboxes.txt:{number}: cannot read \"{line}\"");
            }
        }

        if (circuits.Count != 8 || circuits.Any(x => x.Outputs.Any(o => o is null)))
        {
            throw new ProofException("des_sboxes.txt: eight S-boxes, each with its four outputs, are needed");
        }

        return circuits;

        void Add(Gate g, int at)
        {
            if (!assigned.Contains(g.A) || (g.B.Length > 0 && !assigned.Contains(g.B)) || !assigned.Add(g.Dst))
            {
                throw new ProofException($"des_sboxes.txt:{at}: an operand is not assigned yet, or {g.Dst} is assigned twice");
            }

            c!.Gates.Add(g);
        }
    }

    /// <summary>Runs the circuit on all 64 inputs and compares each with FIPS 46-3's table.</summary>
    /// <exception cref="ProofException">An input's output differs.</exception>
    public void Prove()
    {
        for (int x = 0; x < 64; x++)
        {
            var v = new Dictionary<string, int>(StringComparer.Ordinal);
            for (int k = 1; k <= 6; k++)
            {
                v[$"a{k}"] = (x >> (6 - k)) & 1;        // a1 the input's most significant bit
            }

            foreach (Gate g in Gates)
            {
                v[g.Dst] = Eval(g, v[g.A], g.B.Length > 0 ? v[g.B] : 0);
            }

            int y = 0;
            for (int m = 0; m < 4; m++)
            {
                y = (y << 1) | v[Outputs[m]];
            }

            if (y != Fips46.Sbox(Number - 1, x))
            {
                throw new ProofException($"des_sboxes.txt: S{Number} maps {x} to {y}, FIPS 46-3's table to {Fips46.Sbox(Number - 1, x)}");
            }
        }
    }

    /// <summary>A gate on bits (or on bit planes: the operations are bitwise).</summary>
    /// <param name="g">The gate.</param>
    /// <param name="a">Its first operand.</param>
    /// <param name="b">Its second (unused for not).</param>
    /// <returns>The result.</returns>
    public static int Eval(Gate g, int a, int b) => g.Op switch
    {
        "and" => a & b,
        "or" => a | b,
        "xor" => a ^ b,
        "andn" => a & ~b & 1,
        _ => ~a & 1,
    };

    [GeneratedRegex(@"^sbox ([1-8])$")]
    private static partial Regex SboxLine();

    [GeneratedRegex(@"^out ([1-4]) = (\w+)$")]
    private static partial Regex OutLine();

    [GeneratedRegex(@"^(\w+) = not (\w+)$")]
    private static partial Regex NotLine();

    [GeneratedRegex(@"^(\w+) = (\w+) (and|or|xor|andn) (\w+)$")]
    private static partial Regex GateLine();
}

/// <summary>
/// One generated instruction. Operands are locations: a register "xmm3", a spill slot "slot 4",
/// a plane of R "r 7", of L "l 20", a key plane "k 13" (all 16 octets, 16-byte aligned), or
/// "ones" (16 octets of 0xFF).
/// </summary>
/// <param name="Op">movdqa, pxor, pand, por or pandn (dst = ~dst and src).</param>
/// <param name="Dst">Where it writes (and, but for movdqa, what it reads first).</param>
/// <param name="Src">What it reads besides.</param>
/// <param name="Note">The gate or move it carries out.</param>
sealed record Instruction(string Op, string Dst, string Src, string Note);

/// <summary>
/// The round: the eight S-boxes one after another, each allocated to the 16 XMM registers and
/// spill slots on its own (Belady's choice when a register is needed: the value used farthest
/// ahead is evicted, written to a slot unless one already holds it - a value never changes).
/// An S-box's six inputs are loaded when first used (R's plane E chooses, XORed with the key's
/// plane), its outputs XORed into L's planes as P places them the moment they are made.
/// </summary>
static class RoundProgram
{
    /// <summary>The round's program for all eight S-boxes.</summary>
    /// <param name="sboxes">The proven circuits.</param>
    /// <param name="spills">The spill slots used (the most of any S-box).</param>
    /// <returns>The instructions.</returns>
    public static List<Instruction> Generate(List<SboxCircuit> sboxes, out int spills)
    {
        var program = new List<Instruction>();
        spills = 0;
        foreach (SboxCircuit s in sboxes)
        {
            program.AddRange(Allocate(s, out int used));
            spills = Math.Max(spills, used);
        }

        return program;
    }

    /// <summary>One S-box's instructions.</summary>
    /// <param name="c">The circuit.</param>
    /// <param name="slots">The slots it used.</param>
    /// <returns>The instructions.</returns>
    /// <exception cref="ProofException">An output value is also read by a gate (the allocator
    /// XORs each output into L the moment it is made, which would leave the gate the XOR).</exception>
    private static List<Instruction> Allocate(SboxCircuit c, out int slots)
    {
        int s = c.Number - 1;
        // where each output value goes: L's plane i - 1 for the f position i that P maps there
        var outputPlane = new Dictionary<string, int>(StringComparer.Ordinal);
        for (int m = 0; m < 4; m++)
        {
            int sbit = (4 * s) + m + 1;                 // the S-boxes' output bit, 1-32
            outputPlane[c.Outputs[m]] = Array.IndexOf(Fips46.P, sbit);
        }

        var uses = new Dictionary<string, List<int>>(StringComparer.Ordinal);
        for (int i = 0; i < c.Gates.Count; i++)
        {
            foreach (string v in c.Gates[i].B.Length > 0 ? new[] { c.Gates[i].A, c.Gates[i].B } : [c.Gates[i].A])
            {
                if (!uses.TryGetValue(v, out List<int>? list))
                {
                    uses[v] = list = [];
                }

                list.Add(i);
            }
        }

        foreach (string o in c.Outputs)
        {
            if (uses.ContainsKey(o))
            {
                throw new ProofException($"S{c.Number}: the output {o} is read by a gate too (the allocator XORs an output into L as it is made)");
            }
        }

        int NextUse(string v, int after)
        {
            if (uses.TryGetValue(v, out List<int>? list))
            {
                foreach (int at in list)
                {
                    if (at > after)
                    {
                        return at;
                    }
                }
            }

            return int.MaxValue;
        }

        var program = new List<Instruction>();
        var registers = new string?[16];
        var slotOf = new Dictionary<string, int>(StringComparer.Ordinal);
        var freeSlots = new SortedSet<int>();
        int used = 0;
        int RegisterOf(string v) => Array.IndexOf(registers, v);

        int Take(int at, params int[] keep)
        {
            for (int r = 0; r < 16; r++)
            {
                if (registers[r] is null && !keep.Contains(r))
                {
                    return r;
                }
            }

            int victim = -1, farthest = -1;
            for (int r = 0; r < 16; r++)
            {
                if (!keep.Contains(r) && NextUse(registers[r]!, at - 1) is int next && next > farthest)
                {
                    farthest = next;
                    victim = r;
                }
            }

            string value = registers[victim]!;
            if (!slotOf.ContainsKey(value))
            {
                int slot;
                if (freeSlots.Count > 0)
                {
                    slot = freeSlots.Min;
                    freeSlots.Remove(slot);
                }
                else
                {
                    slot = used++;
                }

                slotOf[value] = slot;
                program.Add(new Instruction("movdqa", $"slot {slot}", $"xmm{victim}", $"spill {value}"));
            }

            registers[victim] = null;
            return victim;
        }

        // A value into a register (keeping `keep`): an input never loaded is R's plane XOR the key's;
        // a spilled value comes back from its slot.
        int Load(string v, int at, params int[] keep)
        {
            if (RegisterOf(v) is int had and >= 0)
            {
                return had;
            }

            int r = Take(at, keep);
            if (slotOf.TryGetValue(v, out int slot))
            {
                program.Add(new Instruction("movdqa", $"xmm{r}", $"slot {slot}", $"reload {v}"));
            }
            else
            {
                int k = int.Parse(v[1..]);              // a1 .. a6
                int bit = (6 * s) + k;                  // E's bit, 1-48
                program.Add(new Instruction("movdqa", $"xmm{r}", $"r {Fips46.E[bit - 1] - 1}", $"{v}: R bit {Fips46.E[bit - 1]}"));
                program.Add(new Instruction("pxor", $"xmm{r}", $"k {bit - 1}", $"{v}: ^ the key's bit {bit}"));
            }

            registers[r] = v;
            return r;
        }

        // Where a second operand is read from: its register, else its slot (a memory operand);
        // an input never loaded is loaded first.
        string Source(string v, int at, params int[] keep)
        {
            if (RegisterOf(v) is int r and >= 0)
            {
                return $"xmm{r}";
            }

            return slotOf.TryGetValue(v, out int slot) ? $"slot {slot}" : $"xmm{Load(v, at, keep)}";
        }

        void Release(int at)
        {
            for (int r = 0; r < 16; r++)
            {
                if (registers[r] is string v && NextUse(v, at) == int.MaxValue)
                {
                    registers[r] = null;
                }
            }

            foreach (string v in slotOf.Keys.ToList())
            {
                if (NextUse(v, at) == int.MaxValue)
                {
                    freeSlots.Add(slotOf[v]);
                    slotOf.Remove(v);
                }
            }
        }

        for (int i = 0; i < c.Gates.Count; i++)
        {
            Gate g = c.Gates[i];
            string note = g.Op == "not" ? $"{g.Dst} = not {g.A}" : $"{g.Dst} = {g.A} {g.Op} {g.B}";
            int rd;
            if (g.Op == "not")
            {
                if (NextUse(g.A, i) == int.MaxValue)
                {
                    rd = Load(g.A, i);
                }
                else
                {
                    rd = Take(i, RegisterOf(g.A) is int ra and >= 0 ? [ra] : []);
                    program.Add(new Instruction("movdqa", $"xmm{rd}", Source(g.A, i, rd), $"copy {g.A}"));
                }

                program.Add(new Instruction("pxor", $"xmm{rd}", "ones", note));
            }
            else if (g.Op == "andn")
            {
                // pandn dst, src: dst = ~dst & src - so dst holds B, and A is the source
                if (NextUse(g.B, i) == int.MaxValue)
                {
                    rd = Load(g.B, i, RegisterOf(g.A) is int ra and >= 0 ? [ra] : []);
                }
                else
                {
                    int[] keep = [.. new[] { RegisterOf(g.A), RegisterOf(g.B) }.Where(x => x >= 0)];
                    rd = Take(i, keep);
                    program.Add(new Instruction("movdqa", $"xmm{rd}", Source(g.B, i, [.. keep, rd]), $"copy {g.B}"));
                }

                program.Add(new Instruction("pandn", $"xmm{rd}", Source(g.A, i, rd), note));
            }
            else
            {
                string a = g.A, b = g.B;
                bool aDies = NextUse(a, i) == int.MaxValue, bDies = NextUse(b, i) == int.MaxValue;
                // commutative: compute into the operand that dies, when one does
                if ((!aDies && bDies) || (aDies && bDies && RegisterOf(a) < 0 && RegisterOf(b) >= 0))
                {
                    (a, b) = (b, a);
                    (aDies, bDies) = (bDies, aDies);
                }

                string op = g.Op == "and" ? "pand" : g.Op == "or" ? "por" : "pxor";
                if (aDies)
                {
                    rd = Load(a, i, RegisterOf(b) is int rb and >= 0 ? [rb] : []);
                }
                else
                {
                    int[] keep = [.. new[] { RegisterOf(a), RegisterOf(b) }.Where(x => x >= 0)];
                    rd = Take(i, keep);
                    program.Add(new Instruction("movdqa", $"xmm{rd}", Source(a, i, [.. keep, rd]), $"copy {a}"));
                }

                program.Add(new Instruction(op, $"xmm{rd}", Source(b, i, rd), note));
            }

            if (outputPlane.TryGetValue(g.Dst, out int plane))
            {
                // an output: XORed into L's plane at once; its register is free after
                program.Add(new Instruction("pxor", $"xmm{rd}", $"l {plane}", $"S{c.Number}'s output {Array.IndexOf(c.Outputs, g.Dst) + 1} into L bit {plane + 1}"));
                program.Add(new Instruction("movdqa", $"l {plane}", $"xmm{rd}", ""));
                registers[rd] = null;
            }
            else
            {
                registers[rd] = g.Dst;
            }

            Release(i);
        }

        slots = used;
        return program;
    }
}

/// <summary>
/// Runs the round program as the assembly drives it, on 64 blocks at once (each register, slot and
/// plane a 64-bit lane mask), and holds whole DES and 3DES operations to the reference DES.
/// </summary>
static class BitslicedModel
{
    /// <summary>
    /// The proof: for 8 random key triples and 64 random blocks each, the program's DES encryption
    /// and decryption under K1, and its 3DES decryption D(K1, E(K2, D(K3, C))), every block equal
    /// to the reference's. The planes are laid out by IP (plane i is bit IP[i] of the block: L's
    /// 32 then R's), the halves' names swap after every round and the two halves trade roles
    /// between 3DES's stages (IP and the final permutation cancel there: the next stage's L0 is
    /// this one's R16), and the output is read through the final permutation - all as
    /// crypto/des.asm does.
    /// </summary>
    /// <param name="round">The round's instructions.</param>
    /// <exception cref="ProofException">A block differs.</exception>
    public static void Prove(List<Instruction> round)
    {
        var random = new Random(4634);
        for (int trial = 0; trial < 8; trial++)
        {
            ulong[] keys = [Next(random), Next(random), Next(random)];
            ulong[] blocks = [.. Enumerable.Range(0, 64).Select(_ => Next(random))];
            Check("DES encryption", round, blocks, [(keys[0], false)], b => Fips46.Block(b, Fips46.RoundKeys(keys[0]), false));
            Check("DES decryption", round, blocks, [(keys[0], true)], b => Fips46.Block(b, Fips46.RoundKeys(keys[0]), true));
            Check("3DES decryption", round, blocks, [(keys[2], true), (keys[1], false), (keys[0], true)],
                b => Fips46.Block(Fips46.Block(Fips46.Block(b, Fips46.RoundKeys(keys[2]), true), Fips46.RoundKeys(keys[1]), false), Fips46.RoundKeys(keys[0]), true));
        }
    }

    /// <summary>A random 64-bit value.</summary>
    /// <param name="random">The source.</param>
    /// <returns>The value.</returns>
    private static ulong Next(Random random) => (ulong)random.NextInt64() ^ ((ulong)random.Next() << 63);

    /// <summary>Runs the stages and compares every lane with the reference.</summary>
    /// <param name="what">The operation, for the failure.</param>
    /// <param name="round">The round program.</param>
    /// <param name="blocks">64 input blocks.</param>
    /// <param name="stages">Each stage's key and direction.</param>
    /// <param name="reference">The reference operation on one block.</param>
    /// <exception cref="ProofException">A lane differs.</exception>
    private static void Check(string what, List<Instruction> round, ulong[] blocks, (ulong Key, bool Decrypt)[] stages, Func<ulong, ulong> reference)
    {
        // the state: planes 0-31 (A: L0 at the start), 32-63 (B: R0); plane i = block bit IP[i]
        var state = new ulong[64];
        for (int i = 0; i < 64; i++)
        {
            for (int lane = 0; lane < 64; lane++)
            {
                state[i] |= ((blocks[lane] >> (64 - Fips46.IP[i])) & 1) << lane;
            }
        }

        int lBase = 0, rBase = 32;
        foreach ((ulong key, bool decrypt) in stages)
        {
            // the 16 rounds' key planes: round r's bit j is the key's bit KeySource(r, j) broadcast
            var keyPlanes = new ulong[16 * 48];
            for (int r = 1; r <= 16; r++)
            {
                for (int j = 1; j <= 48; j++)
                {
                    keyPlanes[(48 * (r - 1)) + j - 1] = ((key >> (64 - Fips46.KeySource(r, j))) & 1) != 0 ? ulong.MaxValue : 0;
                }
            }

            for (int i = 0; i < 16; i++)
            {
                int r = decrypt ? 15 - i : i;
                Run(round, state, rBase, lBase, keyPlanes, 48 * r);
                (lBase, rBase) = (rBase, lBase);
            }

            // the next stage: L0 is this stage's R16 (IP and the final permutation cancel)
            (lBase, rBase) = (rBase, lBase);
        }

        // undo the last trade: the preoutput is R16 || L16, R16 in rBase's planes before it
        (lBase, rBase) = (rBase, lBase);
        int[] fp = Fips46.InverseIP();
        for (int lane = 0; lane < 64; lane++)
        {
            ulong output = 0;
            for (int i = 0; i < 64; i++)
            {
                int p = fp[i];                          // preoutput bit, 1-64
                int plane = p <= 32 ? rBase + p - 1 : lBase + p - 33;
                output = (output << 1) | ((state[plane] >> lane) & 1);
            }

            if (output != reference(blocks[lane]))
            {
                throw new ProofException($"the generated round's {what} of block {blocks[lane]:x16} gives {output:x16}, the reference {reference(blocks[lane]):x16}");
            }
        }

        // the stage loop leaves the halves where crypto/des.asm's output gather reads them:
        // R16 at plane 32, L16 at plane 0 - the planes Emitter's output order assumes
        if (rBase != 32 || lBase != 0)
        {
            throw new ProofException($"{what}: the final halves are not where the output gather reads them");
        }
    }

    /// <summary>Runs one round's program.</summary>
    /// <param name="round">The instructions.</param>
    /// <param name="state">The 64 planes.</param>
    /// <param name="rBase">R's first plane.</param>
    /// <param name="lBase">L's first plane.</param>
    /// <param name="keys">All the key planes.</param>
    /// <param name="keyBase">This round's first key plane.</param>
    /// <exception cref="ProofException">The program reads a register before writing it, names a
    /// location the model does not know, writes outside L, registers and slots, or has an
    /// instruction the model does not know.</exception>
    private static void Run(List<Instruction> round, ulong[] state, int rBase, int lBase, ulong[] keys, int keyBase)
    {
        var registers = new ulong?[16];
        var slots = new Dictionary<int, ulong>();
        ulong Read(string loc) => loc switch
        {
            "ones" => ulong.MaxValue,
            _ when loc.StartsWith("xmm", StringComparison.Ordinal) => registers[int.Parse(loc[3..])]
                ?? throw new ProofException($"the round reads {loc} before writing it"),
            _ when loc.StartsWith("slot ", StringComparison.Ordinal) => slots[int.Parse(loc[5..])],
            _ when loc.StartsWith("r ", StringComparison.Ordinal) => state[rBase + int.Parse(loc[2..])],
            _ when loc.StartsWith("l ", StringComparison.Ordinal) => state[lBase + int.Parse(loc[2..])],
            _ when loc.StartsWith("k ", StringComparison.Ordinal) => keys[keyBase + int.Parse(loc[2..])],
            _ => throw new ProofException($"the round reads an unknown location {loc}"),
        };
        void Write(string loc, ulong value)
        {
            if (loc.StartsWith("xmm", StringComparison.Ordinal))
            {
                registers[int.Parse(loc[3..])] = value;
            }
            else if (loc.StartsWith("slot ", StringComparison.Ordinal))
            {
                slots[int.Parse(loc[5..])] = value;
            }
            else if (loc.StartsWith("l ", StringComparison.Ordinal))
            {
                state[lBase + int.Parse(loc[2..])] = value;
            }
            else
            {
                throw new ProofException($"the round writes {loc}, which only L's planes, registers and slots may be");
            }
        }

        foreach (Instruction ins in round)
        {
            ulong src = Read(ins.Src);
            Write(ins.Dst, ins.Op switch
            {
                "movdqa" => src,
                "pxor" => Read(ins.Dst) ^ src,
                "pand" => Read(ins.Dst) & src,
                "por" => Read(ins.Dst) | src,
                "pandn" => ~Read(ins.Dst) & src,
                _ => throw new ProofException($"the round has an unknown instruction {ins.Op}"),
            });
        }
    }
}

/// <summary>Writes des.inc: a header, the spill count, the round macro, and the permutation and
/// key-schedule macros the hand-written parts of crypto/des.asm use.</summary>
static class Emitter
{
    /// <summary>The file's text, "\n" line ends.</summary>
    /// <param name="sboxes">The circuits (for the header's counts).</param>
    /// <param name="round">The proven round program.</param>
    /// <param name="spills">Its spill slots.</param>
    /// <returns>The text.</returns>
    public static string Write(List<SboxCircuit> sboxes, List<Instruction> round, int spills)
    {
        var s = new StringBuilder();
        s.Append("; =============================================================================\n");
        s.Append("; des.inc - DES's round, permutations and key schedule for crypto/des.asm's bitsliced 3DES (code).\n");
        s.Append("; GENERATED by specs/des.cs from FIPS 46-3's tables and specs/circuits/des_sboxes.txt: do not\n");
        s.Append("; edit; regenerate. The tables are proven against .NET's DES, the S-box circuits on all 64 inputs\n");
        s.Append($"; ({sboxes.Sum(x => x.Gates.Count)} gates, Roman Rusakov's for John the Ripper), and the round below as whole DES\n");
        s.Append("; and 3DES operations run by a model of the registers and planes, against the reference DES.\n");
        s.Append("; =============================================================================\n");
        s.Append($"HA_DES_SPILLS equ {spills}\n\n");

        s.Append("; HA_DES_ROUND_SSE2 r, l, k, spill: one round on 128 bitsliced blocks - f(R, K) XORed into L.\n");
        s.Append("; r, l, k: base registers of R's 32 planes, L's 32 planes and the round's 48 key planes (16\n");
        s.Append("; octets each, 16-byte aligned); spill: the HA_DES_SPILLS slots' offset from rsp. Uses\n");
        s.Append($"; xmm0-xmm15 and ha_des_ones. {round.Count} instructions; no branch, and no address depends on\n");
        s.Append("; the data or the key.\n");
        s.Append("%macro HA_DES_ROUND_SSE2 4\n");
        foreach (Instruction ins in round)
        {
            string Operand(string loc) => loc switch
            {
                "ones" => "[rel ha_des_ones]",
                _ when loc.StartsWith("slot ", StringComparison.Ordinal) => $"[rsp + %4 + {16 * int.Parse(loc[5..])}]",
                _ when loc.StartsWith("r ", StringComparison.Ordinal) => $"[%1 + {16 * int.Parse(loc[2..])}]",
                _ when loc.StartsWith("l ", StringComparison.Ordinal) => $"[%2 + {16 * int.Parse(loc[2..])}]",
                _ when loc.StartsWith("k ", StringComparison.Ordinal) => $"[%3 + {16 * int.Parse(loc[2..])}]",
                _ => loc,
            };

            string text = $"    {ins.Op,-8}{Operand(ins.Dst)}, {Operand(ins.Src)}";
            s.Append(ins.Note.Length > 0 ? text.PadRight(40) + "; " + ins.Note : text).Append('\n');
        }

        s.Append("%endmacro\n\n");

        // the input transposition: octet k's bit t (from the top) is the block's bit 8k + t + 1,
        // which IP puts at plane IP^-1[8k + t + 1] - 1
        int[] fp = Fips46.InverseIP();
        s.Append("; HA_DES_IN_BYTE x, k, base: x holds octet k (0-7) of 16 blocks; pmovmskb takes their top bits\n");
        s.Append("; (bit 8k + 1 of each block, then 8k + 2 after a doubling, ...) as 16-bit words, stored at\n");
        s.Append("; [base + 16 plane] where IP puts that block bit. base = the state + 2 g (group g's lanes).\n");
        s.Append("; Clobbers eax and x.\n");
        s.Append("%macro HA_DES_IN_BYTE 3\n");
        for (int k = 0; k < 8; k++)
        {
            s.Append(k == 0 ? "%if %2 == 0\n" : $"%elif %2 == {k}\n");
            for (int t = 0; t < 8; t++)
            {
                int bit = (8 * k) + t + 1;
                int plane = fp[bit - 1] - 1;            // IP's output position of input bit `bit`
                s.Append("    pmovmskb eax, %1\n");
                s.Append($"    mov     [%3 + {16 * plane}], ax".PadRight(40) + $"; block bit {bit} -> plane {plane}\n");
                if (t < 7)
                {
                    s.Append("    paddb   %1, %1\n");
                }
            }
        }

        s.Append("%else\n  %error \"HA_DES_IN_BYTE: octet 0-7\"\n%endif\n%endmacro\n\n");

        // the output gather: pmovmskb result bit j is output bit 16q + 8 - j (j < 8) or
        // 16q + 24 - j (j >= 8), which the preoutput R16 || L16 holds at FP's position
        s.Append("; HA_DES_OUT_GATHER q, state, buf: copies the 16 planes of output octets 2q and 2q + 1 to\n");
        s.Append("; buf's lines 0-15 for crypto/des.asm's 16 x 16 octet transposition, whose four unpack stages\n");
        s.Append("; leave the lines in bit-reversed order (its line c holds octet c of buf's lines 0, 8, 4, 12, 2,\n");
        s.Append("; 10, ... 15): so buf's line j gets the plane whose bit pmovmskb must put at result bit\n");
        s.Append("; reverse4(j) - result bits 0-7 octet 2q's from the bottom (bit 7 first), 8-15 octet 2q + 1's\n");
        s.Append("; - with the final permutation folded in, R16 at the state's planes 32-63 and L16 at 0-31 (as\n");
        s.Append("; the stages leave them). Clobbers xmm0.\n");
        s.Append("%macro HA_DES_OUT_GATHER 3\n");
        for (int q = 0; q < 4; q++)
        {
            s.Append(q == 0 ? "%if %1 == 0\n" : $"%elif %1 == {q}\n");
            for (int j = 0; j < 16; j++)
            {
                // the transposition's order: buf line j ends up as result bit reverse4(j)
                int k = ((j & 1) << 3) | ((j & 2) << 1) | ((j & 4) >> 1) | ((j & 8) >> 3);
                int bit = k < 8 ? (16 * q) + 8 - k : (16 * q) + 24 - k;
                int p = Fips46.InverseIP()[bit - 1];    // the preoutput bit that output bit `bit` is
                int plane = p <= 32 ? 32 + p - 1 : p - 33;
                s.Append($"    movdqa  xmm0, [%2 + {16 * plane}]".PadRight(40) + $"; output bit {bit}: plane {plane}\n");
                s.Append($"    movdqa  [%3 + {16 * j}], xmm0\n");
            }
        }

        s.Append("%else\n  %error \"HA_DES_OUT_GATHER: group 0-3\"\n%endif\n%endmacro\n\n");

        s.Append("; HA_DES_KEY_PLANES bits, dst: the 16 rounds' 48 key planes each, [dst + 16 (48 r + j)], from\n");
        s.Append("; a key's 64 bit planes [bits + 16 b] (b = its bit b + 1 from the top, broadcast) - every\n");
        s.Append("; round key bit is one key bit (PC-1, the rotations and PC-2 are only its choice). Clobbers xmm0.\n");
        s.Append("%macro HA_DES_KEY_PLANES 2\n");
        for (int r = 1; r <= 16; r++)
        {
            for (int j = 1; j <= 48; j++)
            {
                s.Append($"    movdqa  xmm0, [%1 + {16 * (Fips46.KeySource(r, j) - 1)}]\n    movdqa  [%2 + {16 * ((48 * (r - 1)) + j - 1)}], xmm0\n");
            }
        }

        s.Append("%endmacro\n");
        return s.ToString();
    }
}
