using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Abc.Cryptography.Algorithms;

internal static class Program
{
    private delegate byte[] Transform(ReadOnlySpan<byte> key, ReadOnlySpan<byte> context, ReadOnlySpan<byte> input);
    private delegate byte[] Authenticate(ReadOnlySpan<byte> key, ReadOnlySpan<byte> input);

    private sealed record Operation(string Name, Transform? Seal, Transform? Open, Authenticate? Authenticate)
    {
        internal byte[] Generate(byte[] key, byte[] context, byte[] input) =>
            Authenticate is null ? Seal!(key, context, input) : Authenticate(key, input);
    }

    private static readonly Operation[] Operations =
    [
    new("aes128-cbc", Aes128Cbc.Seal, Aes128Cbc.Open, null),
    new("aes192-cbc", Aes192Cbc.Seal, Aes192Cbc.Open, null),
    new("aes256-cbc", Aes256Cbc.Seal, Aes256Cbc.Open, null),
    new("aes128-ctr", Aes128Ctr.Seal, Aes128Ctr.Open, null),
    new("aes192-ctr", Aes192Ctr.Seal, Aes192Ctr.Open, null),
    new("aes256-ctr", Aes256Ctr.Seal, Aes256Ctr.Open, null),
    new("aes128-cmac", null, null, Aes128Cmac.Authenticate),
    new("aes192-cmac", null, null, Aes192Cmac.Authenticate),
    new("aes256-cmac", null, null, Aes256Cmac.Authenticate),
    new("aes128-siv", Aes128Siv.Seal, Aes128Siv.Open, null),
    new("aes192-siv", Aes192Siv.Seal, Aes192Siv.Open, null),
    new("aes256-siv", Aes256Siv.Seal, Aes256Siv.Open, null),
    new("aes128-kw", Aes128Kw.Seal, Aes128Kw.Open, null),
    new("aes192-kw", Aes192Kw.Seal, Aes192Kw.Open, null),
    new("aes256-kw", Aes256Kw.Seal, Aes256Kw.Open, null),
    new("aes128-kwp", Aes128Kwp.Seal, Aes128Kwp.Open, null),
    new("aes192-kwp", Aes192Kwp.Seal, Aes192Kwp.Open, null),
    new("aes256-kwp", Aes256Kwp.Seal, Aes256Kwp.Open, null),
    new("aes128-xts", Aes128Xts.Seal, Aes128Xts.Open, null),
    new("aes256-xts", Aes256Xts.Seal, Aes256Xts.Open, null),
    ];

    private static int Main(string[] args)
    {
        if (args.Length != 1)
            throw new ArgumentException("Supply a vector file or --bench.");
        if (args[0] == "--bench")
        {
            Benchmark();
            return 0;
        }
        int[] cases = new int[Operations.Length];
        foreach (string line in File.ReadLines(args[0]))
        {
            if (string.IsNullOrWhiteSpace(line) || line.StartsWith('#')) continue;
            string[] p = line.Split('|');
            int index = int.Parse(p[0]) - 1;
            byte[] key = Convert.FromHexString(p[1]);
            byte[] context = Convert.FromHexString(p[2]);
            byte[] input = Convert.FromHexString(p[3]);
            byte[] expected = Convert.FromHexString(p[4]);
            Operation operation = Operations[index];
            byte[] packet = operation.Generate(key, context, input);
            Equal(packet, expected, operation.Name + " known answer");
            if (operation.Open is not null)
            {
                byte[] original = (byte[])packet.Clone();
                Equal(operation.Open(key, context, packet), input, operation.Name + " open");
                Equal(packet, original, operation.Name + " preserves ciphertext");
            }
            ++cases[index];
        }
        for (int index = 0; index < cases.Length; ++index)
        {
            if (cases[index] == 0) throw new InvalidOperationException($"Missing vectors for {Operations[index].Name}.");
            Boundaries(index, Operations[index]);
        }
        Console.WriteLine($"AES modes passed {cases.Sum()} vectors and all 20 profile boundary suites.");
        return 0;
    }

    private static void Equal(ReadOnlySpan<byte> actual, ReadOnlySpan<byte> expected, string message)
    {
        if (!actual.SequenceEqual(expected)) throw new InvalidOperationException(message);
    }

    private static void Rejects(Action action)
    {
        try { action(); }
        catch (Exception failure) when (failure is ArgumentException or CryptographicException) { return; }
        throw new InvalidOperationException("Accepted an invalid cryptographic input.");
    }

    private static byte[] Key(int index)
    {
        int bytes = index < 18 ? 16 + index % 3 * 8 : index == 18 ? 16 : 32;
        return Pattern(index is >= 9 and < 12 or >= 18 ? bytes * 2 : bytes);
    }

    private static byte[] Context(int index) => index switch
    {
        < 6 or >= 18 => new byte[16],
        >= 9 and < 12 => Encoding.ASCII.GetBytes("ABC benchmark context"),
        _ => [],
    };

    private static byte[] Pattern(int bytes)
    {
        byte[] output = new byte[bytes];
        for (int i = 0; i < bytes; ++i) output[i] = (byte)(i * 29 + 3);
        return output;
    }

    private static void Boundaries(int index, Operation operation)
    {
        byte[] key = Key(index);
        byte[] context = Context(index);
        byte[] input = Pattern(32);
        Rejects(() => operation.Generate(key[..^1], context, input));
        if (index < 3) Rejects(() => operation.Generate(key, context, new byte[17]));
        if (index is >= 3 and < 6)
        {
            byte[] last = new byte[16];
            Array.Fill(last, (byte)0xff);
            byte[] packet = operation.Generate(key, last, new byte[16]);
            Equal(operation.Open!(key, last, packet), new byte[16], "last CTR block");
            Rejects(() => operation.Generate(key, last, new byte[17]));
            Rejects(() => operation.Open!(key, last, new byte[17]));
        }
        if (index is >= 9 and < 18)
        {
            byte[] packet = operation.Generate(key, context, input);
            byte[] damaged = (byte[])packet.Clone();
            damaged[0] ^= 1;
            byte[] original = (byte[])damaged.Clone();
            Rejects(() => operation.Open!(key, context, damaged));
            Equal(damaged, original, "rejection preserves ciphertext");
            Rejects(() => operation.Open!(key, context, new byte[8]));
            if (index < 12)
            {
                byte[] wrongContext = (byte[])context.Clone();
                wrongContext[0] ^= 1;
                Rejects(() => operation.Open!(key, wrongContext, packet));
            }
        }
        if (index >= 18)
        {
            byte[] duplicate = (byte[])key.Clone();
            key.AsSpan(0, key.Length / 2).CopyTo(duplicate.AsSpan(key.Length / 2));
            Rejects(() => operation.Generate(duplicate, context, input));
            Rejects(() => operation.Generate(key, context, new byte[15]));
        }
    }

    private static volatile int sink;

    private static void Benchmark()
    {
        Console.WriteLine("profile,payload_bytes,repetitions,elapsed_ns");
        for (int index = 0; index < Operations.Length; ++index)
        {
            byte[] key = Key(index);
            byte[] context = Context(index);
            Operation operation = Operations[index];
            foreach (int size in new[] { 16, 256, 4096 })
            {
                byte[] input = Pattern(size);
                int repetitions = Math.Max(32, 32_768 / size);
                int observed = 0;
                for (int n = 0; n < 128; ++n) observed ^= operation.Generate(key, context, input)[0];
                long start = Stopwatch.GetTimestamp();
                for (int n = 0; n < repetitions; ++n) observed ^= operation.Generate(key, context, input)[0];
                long nanoseconds = (long)Stopwatch.GetElapsedTime(start).TotalNanoseconds;
                sink = observed;
                Console.WriteLine($"{operation.Name},{size},{repetitions},{nanoseconds}");
            }
        }
    }
}
