using System.Diagnostics;
using System.Globalization;
using Abc.Cryptography.Algorithms;

static class Program
{
    private static readonly byte[] Empty = [];
    private static readonly string[] Names =
    [
        "sha1",
        "sm3",
        "ripemd160",
        "keccak-256",
        "hmac-sha1",
        "hmac-sm3",
        "hmac-ripemd160",
        "hmac-sha224",
        "hmac-sha512-224",
        "hmac-sha512-256",
        "hmac-sha3-224",
        "hmac-sha3-384",
        "hotp-sha1",
        "totp-sha1",
        "totp-sha256",
        "totp-sha512",
        "pbkdf2-hmac-sha1",
        "hkdf-sha3-256",
        "hkdf-sha3-512",
        "hkdf-sm3",
    ];

    private delegate byte[] Operation(byte[] key, byte[] input, byte[] context, ulong factor, int size);

    private static readonly Operation[] Operations =
    [
        (key, input, context, factor, size) => Sha1.Digest(input),
        (key, input, context, factor, size) => Sm3.Digest(input),
        (key, input, context, factor, size) => Ripemd160.Digest(input),
        (key, input, context, factor, size) => Keccak256.Digest(input),
        (key, input, context, factor, size) => HmacSha1.Authenticate(key, input),
        (key, input, context, factor, size) => HmacSm3.Authenticate(key, input),
        (key, input, context, factor, size) => HmacRipemd160.Authenticate(key, input),
        (key, input, context, factor, size) => HmacSha224.Authenticate(key, input),
        (key, input, context, factor, size) => HmacSha512224.Authenticate(key, input),
        (key, input, context, factor, size) => HmacSha512256.Authenticate(key, input),
        (key, input, context, factor, size) => HmacSha3224.Authenticate(key, input),
        (key, input, context, factor, size) => HmacSha3384.Authenticate(key, input),
        (key, input, context, factor, size) => HotpSha1.Generate(key, factor, size),
        (key, input, context, factor, size) => TotpSha1.Generate(key, factor, size),
        (key, input, context, factor, size) => TotpSha256.Generate(key, factor, size),
        (key, input, context, factor, size) => TotpSha512.Generate(key, factor, size),
        (key, input, context, factor, size) => Pbkdf2HmacSha1.Derive(key, input, unchecked((int)factor), size),
        (key, input, context, factor, size) => HkdfSha3256.Derive(key, input, context, size),
        (key, input, context, factor, size) => HkdfSha3512.Derive(key, input, context, size),
        (key, input, context, factor, size) => HkdfSm3.Derive(key, input, context, size),
    ];

    private static volatile int s_sink;

    private static void Main(string[] args)
    {
        if (args.Length != 1) throw new ArgumentException("Supply a vector file or --bench");
        if (args[0] == "--bench")
        {
            Benchmark();
            return;
        }

        int[] totals = new int[Names.Length];
        foreach (string line in File.ReadLines(args[0]))
        {
            if (string.IsNullOrWhiteSpace(line) || line.StartsWith('#')) continue;
            string[] columns = line.Split('|');
            if (columns.Length != 7) throw new ArgumentException("Expected seven vector fields");
            int index = int.Parse(columns[0], CultureInfo.InvariantCulture) - 1;
            byte[] key = Convert.FromHexString(columns[1]);
            byte[] input = Convert.FromHexString(columns[2]);
            byte[] context = Convert.FromHexString(columns[3]);
            ulong factor = ulong.Parse(columns[4], CultureInfo.InvariantCulture);
            int size = int.Parse(columns[5], CultureInfo.InvariantCulture);
            byte[] result = Operations[index](key, input, context, factor, size);
            Equal(result, Convert.FromHexString(columns[6]), Names[index] + " known answer");
            Equal(key, Convert.FromHexString(columns[1]), Names[index] + " preserves key");
            Equal(input, Convert.FromHexString(columns[2]), Names[index] + " preserves input");
            Equal(context, Convert.FromHexString(columns[3]), Names[index] + " preserves context");
            ++totals[index];
        }
        for (int index = 0; index < Names.Length; ++index)
        {
            Require(totals[index] != 0, "Missing vectors for " + Names[index]);
            Boundaries(index, Operations[index]);
        }
        Console.WriteLine($"Interop passed {totals.Sum()} vectors and profile boundaries across 20 public SDKs");
    }

    private static void Boundaries(int index, Operation run)
    {
        if (index is >= 12 and <= 15)
        {
            byte[] key = Pattern(20);
            byte[] six = run(key, Empty, Empty, 0, 6);
            byte[] eight = run(key, Empty, Empty, 0, 8);
            Equal(six, eight.AsSpan(2), "OTP decimal width");
            foreach (byte digit in eight) Require(digit is >= (byte)'0' and <= (byte)'9', "OTP is ASCII decimal");
            Rejects(() => run(Pattern(15), Empty, Empty, 0, 6));
            Rejects(() => run(key, Empty, Empty, 0, 5));
            Rejects(() => run(key, Empty, Empty, 0, 9));
            if (index >= 13)
            {
                Equal(six, run(key, Empty, Empty, 29, 6), "TOTP uses 30-second steps");
                Equal(run(key, Empty, Empty, 30, 6), run(key, Empty, Empty, 59, 6),
                    "TOTP shares the next step");
            }
            return;
        }
        if (index == 16)
        {
            Rejects(() => run(Empty, Empty, Empty, 0, 20));
            Rejects(() => run(Empty, Empty, Empty, 1, 0));
            Rejects(() => run(Empty, Empty, Empty, ulong.MaxValue, 20));
            byte[] shorter = run(Empty, Empty, Empty, 2, 20);
            Equal(shorter, run(Empty, Empty, Empty, 2, 21).AsSpan(0, 20), "PBKDF2 prefix");
            return;
        }
        if (index >= 17)
        {
            int limit = (index == 18 ? 64 : 32) * 255;
            Equal(run(Empty, Empty, Empty, 0, 0), Empty, "HKDF permits empty output");
            byte[] maximum = run(Pattern(24), Empty, Pattern(7), 0, limit);
            Require(maximum.Length == limit, "HKDF accepts the 255th block");
            Equal(run(Pattern(24), Empty, Pattern(7), 0, 65), maximum.AsSpan(0, 65),
                "HKDF requested length truncates the same expansion");
            Rejects(() => run(Empty, Empty, Empty, 0, limit + 1));
            Rejects(() => run(Empty, Empty, Empty, 0, -1));
        }
    }

    private static void Benchmark()
    {
        Console.WriteLine("profile,workload_size,repetitions,elapsed_ns");
        for (int index = 0; index < Names.Length; ++index)
        {
            Operation run = Operations[index];
            byte[] key = index < 4 ? Empty : Pattern(32);
            byte[] context = index >= 17 ? Pattern(24) : Empty;
            int[] widths = index < 12 ? [16, 256, 4096] : index < 16 ? [6, 7, 8] : [16, 32, 64];
            foreach (int width in widths)
            {
                byte[] input = index < 12 ? Pattern(width) : index >= 16 ? Pattern(16) : Empty;
                int size = index < 12 ? 0 : width;
                ulong factor = index < 12 ? 0UL : index == 16 ? 1000UL : index < 16 ? 100UL : 0UL;
                int repetitions = index == 16 ? 64 : index < 12 && width == 4096 ? 800 : 2400;
                for (int i = 0; i < 16; ++i) s_sink = run(key, input, context, factor, size)[0];
                long start = Stopwatch.GetTimestamp();
                for (int i = 0; i < repetitions; ++i) s_sink = run(key, input, context, factor, size)[0];
                long nanos = Stopwatch.GetElapsedTime(start).Ticks * 100;
                Console.WriteLine($"{Names[index]},{width},{repetitions},{nanos}");
            }
        }
    }

    private static byte[] Pattern(int size)
    {
        byte[] bytes = new byte[size];
        for (int i = 0; i < size; ++i) bytes[i] = (byte)i;
        return bytes;
    }

    private static void Rejects(Action action)
    {
        try
        {
            action();
        }
        catch (ArgumentException)
        {
            return;
        }
        throw new InvalidOperationException("Invalid parameters were accepted");
    }

    private static void Equal(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b, string message) =>
        Require(a.SequenceEqual(b), message);

    private static void Require(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
