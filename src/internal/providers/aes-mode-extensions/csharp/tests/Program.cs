using System.Diagnostics;
using Abc.Cryptography.Algorithms;

const int repetitions = 100;

Sdk[] profiles =
[
    new("aes128-cfb8", Aes128Cfb8.Seal, Aes128Cfb8.Open, null),
    new("aes192-cfb8", Aes192Cfb8.Seal, Aes192Cfb8.Open, null),
    new("aes256-cfb8", Aes256Cfb8.Seal, Aes256Cfb8.Open, null),
    new("aes128-cfb128", Aes128Cfb128.Seal, Aes128Cfb128.Open, null),
    new("aes192-cfb128", Aes192Cfb128.Seal, Aes192Cfb128.Open, null),
    new("aes256-cfb128", Aes256Cfb128.Seal, Aes256Cfb128.Open, null),
    new("aes128-ofb", Aes128Ofb.Seal, Aes128Ofb.Open, null),
    new("aes192-ofb", Aes192Ofb.Seal, Aes192Ofb.Open, null),
    new("aes256-ofb", Aes256Ofb.Seal, Aes256Ofb.Open, null),
    new("aes128-cbc-cs1", Aes128CbcCs1.Seal, Aes128CbcCs1.Open, null),
    new("aes192-cbc-cs1", Aes192CbcCs1.Seal, Aes192CbcCs1.Open, null),
    new("aes256-cbc-cs1", Aes256CbcCs1.Seal, Aes256CbcCs1.Open, null),
    new("aes128-cbc-cs2", Aes128CbcCs2.Seal, Aes128CbcCs2.Open, null),
    new("aes192-cbc-cs2", Aes192CbcCs2.Seal, Aes192CbcCs2.Open, null),
    new("aes256-cbc-cs2", Aes256CbcCs2.Seal, Aes256CbcCs2.Open, null),
    new("aes128-cbc-cs3", Aes128CbcCs3.Seal, Aes128CbcCs3.Open, null),
    new("aes192-cbc-cs3", Aes192CbcCs3.Seal, Aes192CbcCs3.Open, null),
    new("aes256-cbc-cs3", Aes256CbcCs3.Seal, Aes256CbcCs3.Open, null),
    new("aes128-gmac", Aes128Gmac.Authenticate, null, Aes128Gmac.Verify),
    new("aes192-gmac", Aes192Gmac.Authenticate, null, Aes192Gmac.Verify),
    new("aes256-gmac", Aes256Gmac.Authenticate, null, Aes256Gmac.Verify),
];

bool benchmark = args.Length == 2 && args[1] == "--bench";
if (args.Length == 0 || args.Length > 2 || args.Length == 2 && !benchmark)
    throw new ArgumentException("Usage: Consumer <vectors> [--bench]");

var workloads = new Dictionary<(string Name, int Size), Vector>();
int count = 0;
foreach (string row in File.ReadLines(args[0]))
{
    if (string.IsNullOrWhiteSpace(row) || row.StartsWith('#')) continue;
    string[] fields = row.Split('|');
    var sdk = profiles[int.Parse(fields[0]) - 1];
    var vector = new Vector(sdk, Convert.FromHexString(fields[1]), Convert.FromHexString(fields[2]),
                            Convert.FromHexString(fields[3]), fields[4] == "-" ? null : Convert.FromHexString(fields[4]));
    Exercise(vector, $"{sdk.Name}, vector {++count}");
    int size = vector.Input.Length;
    if (benchmark && vector.Expected != null && BenchmarkSize(sdk.Name, size))
        workloads.TryAdd((sdk.Name, size), vector);
}

if (benchmark)
{
    Check(workloads.Count == profiles.Length * 3, "Missing benchmark vectors");
    Console.WriteLine("profile,operation,workload_size,repetitions,elapsed_ns");
    foreach (Vector vector in workloads.Values)
    {
        var sdk = vector.Sdk;
        var expected = vector.Expected!;
        MeasureTransform(vector, sdk.Seal, vector.Input, expected, sdk.Verify is null ? "seal" : "authenticate");
        if (sdk.Verify is not null)
        {
            bool accepted = false;
            long start = Stopwatch.GetTimestamp();
            for (int i = 0; i < repetitions; i++)
                accepted = sdk.Verify(vector.Key, vector.Context, vector.Input, expected);
            long elapsed = (long)Stopwatch.GetElapsedTime(start).TotalNanoseconds;
            Check(accepted, $"{sdk.Name}: benchmark verification");
            Print(sdk.Name, "verify", vector.Input.Length, elapsed);
        }
        else
        {
            MeasureTransform(vector, sdk.Open!, expected, vector.Input, "open");
        }
    }
}
else
{
    Console.WriteLine($"{count} AES mode vectors passed (C#)");
}

static bool BenchmarkSize(string name, int size)
    => name.Contains("-cbc-cs", StringComparison.Ordinal)
        ? size is 17 or 257 or 4097
        : size is 16 or 256 or 4096;

static void Check(bool valid, string label)
{
    if (!valid) throw new InvalidOperationException(label);
}

static void Reject(Action operation, string label)
{
    try
    {
        operation();
    }
    catch (ArgumentException)
    {
        return;
    }
    throw new InvalidOperationException($"{label}: invalid input accepted");
}

static void Exercise(Vector vector, string label)
{
    var (sdk, key, context, input, expected) = vector;
    if (expected is null)
    {
        Reject(() => sdk.Seal(key, context, input), label);
        if (sdk.Verify is not null) Check(!sdk.Verify(key, context, input, new byte[16]), label);
        else Reject(() => sdk.Open!(key, context, input), label);
        return;
    }

    Check(sdk.Seal(key, context, input).AsSpan().SequenceEqual(expected), $"{label}: forward");
    if (sdk.Verify is null)
    {
        Check(sdk.Open!(key, context, expected).AsSpan().SequenceEqual(input), $"{label}: open");
    }
    else
    {
        Check(sdk.Verify(key, context, input, expected), $"{label}: verify");
        byte[] altered = (byte[])expected.Clone();
        altered[0] ^= 1;
        Check(!sdk.Verify(key, context, input, altered), $"{label}: altered tag");
        Check(!sdk.Verify(key, context, input, expected.AsSpan(0, 15)), $"{label}: truncated tag");
    }
}

static void MeasureTransform(Vector vector, Transform operation, byte[] input, byte[] expected, string name)
{
    byte[]? output = null;
    long start = Stopwatch.GetTimestamp();
    for (int i = 0; i < repetitions; i++)
        output = operation(vector.Key, vector.Context, input);
    long elapsed = (long)Stopwatch.GetElapsedTime(start).TotalNanoseconds;
    Check(output is not null && output.AsSpan().SequenceEqual(expected), $"{vector.Sdk.Name}: benchmark {name}");
    Print(vector.Sdk.Name, name, vector.Input.Length, elapsed);
}

static void Print(string name, string operation, int size, long elapsed)
    => Console.WriteLine($"{name},{operation},{size},{repetitions},{elapsed}");

delegate byte[] Transform(ReadOnlySpan<byte> key, ReadOnlySpan<byte> context, ReadOnlySpan<byte> input);
delegate bool Verify(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> aad, ReadOnlySpan<byte> tag);
record Sdk(string Name, Transform Seal, Transform? Open, Verify? Verify);
record Vector(Sdk Sdk, byte[] Key, byte[] Context, byte[] Input, byte[]? Expected);
