using System.Diagnostics;
using System.Globalization;
using System.Text;
using Abc.Cryptography.Algorithms;

if (args.Length == 1 && args[0] == "--benchmark")
{
    Benchmark();
    return;
}

int values = 0;
int rejections = 0;
int line = 0;
foreach (string row in File.ReadLines(args[0], Encoding.ASCII))
{
    line++;
    if (row.Length == 0 || row.StartsWith('#'))
        continue;

    string[] fields = row.Split('|');
    byte[][] tuple = fields[5] == "-" ? [] : fields[5].Split(',').Select(Convert.FromHexString).ToArray();
    var inputs = new Inputs(
        Convert.FromHexString(fields[1]), Convert.FromHexString(fields[2]), Convert.FromHexString(fields[3]),
        Convert.FromHexString(fields[4]), tuple, int.Parse(fields[6], CultureInfo.InvariantCulture),
        int.Parse(fields[7], CultureInfo.InvariantCulture), int.Parse(fields[8], CultureInfo.InvariantCulture));
    bool reject = fields[9] == "!";
    byte[] actual;
    try
    {
        actual = Evaluate(fields[0], inputs);
    }
    catch (ArgumentException) when (reject)
    {
        rejections++;
        continue;
    }
    if (reject || !actual.AsSpan().SequenceEqual(Convert.FromHexString(fields[9])))
        throw new InvalidOperationException($"Sponge mismatch at line {line} for {fields[0]}");
    values++;
}

if (values == 0)
    throw new InvalidOperationException("No sponge vectors executed");
Console.WriteLine($"passed {values + rejections} vectors ({values} results, {rejections} rejections)");

static byte[] Evaluate(string profile, Inputs row) =>
    profile switch
    {
        "cshake128" => CShake128.Digest(row.Message, row.Name, row.Custom, row.Length),
        "cshake256" => CShake256.Digest(row.Message, row.Name, row.Custom, row.Length),
        "kmac128" => Kmac128.Authenticate(row.Key, row.Message, row.Custom, row.Length),
        "kmac256" => Kmac256.Authenticate(row.Key, row.Message, row.Custom, row.Length),
        "kmacxof128" => KmacXof128.Authenticate(row.Key, row.Message, row.Custom, row.Length),
        "kmacxof256" => KmacXof256.Authenticate(row.Key, row.Message, row.Custom, row.Length),
        "tuplehash128" => TupleHash128.Digest(row.Tuple, row.Custom, row.Length),
        "tuplehash256" => TupleHash256.Digest(row.Tuple, row.Custom, row.Length),
        "tuplehashxof128" => TupleHashXof128.Digest(row.Tuple, row.Custom, row.Length),
        "tuplehashxof256" => TupleHashXof256.Digest(row.Tuple, row.Custom, row.Length),
        "parallelhash128" => ParallelHash128.Digest(row.Message, row.BlockSize, row.Custom, row.Length),
        "parallelhash256" => ParallelHash256.Digest(row.Message, row.BlockSize, row.Custom, row.Length),
        "parallelhashxof128" => ParallelHashXof128.Digest(row.Message, row.BlockSize, row.Custom, row.Length),
        "parallelhashxof256" => ParallelHashXof256.Digest(row.Message, row.BlockSize, row.Custom, row.Length),
        "turboshake128" => TurboShake128.Digest(row.Message, row.Domain, row.Length),
        "turboshake256" => TurboShake256.Digest(row.Message, row.Domain, row.Length),
        "kt128" => Kt128.Digest(row.Message, row.Custom, row.Length),
        "kt256" => Kt256.Digest(row.Message, row.Custom, row.Length),
        "ascon-hash256" => AsconHash256.Digest(row.Message),
        "ascon-xof128" => AsconXof128.Digest(row.Message, row.Length),
        _ => throw new InvalidOperationException($"Unknown sponge profile {profile}"),
    };

static void Benchmark()
{
    string[] profiles = [
        "cshake128",
        "cshake256",
        "kmac128",
        "kmac256",
        "kmacxof128",
        "kmacxof256",
        "tuplehash128",
        "tuplehash256",
        "tuplehashxof128",
        "tuplehashxof256",
        "parallelhash128",
        "parallelhash256",
        "parallelhashxof128",
        "parallelhashxof256",
        "turboshake128",
        "turboshake256",
        "kt128",
        "kt256",
        "ascon-hash256",
        "ascon-xof128",
    ];
    byte[] custom = "ABC benchmark"u8.ToArray();
    var key = new byte[32];
    Array.Fill(key, (byte)0xa5);
    Console.WriteLine("profile,bytes,repetitions,ns_per_op");
    foreach (string profile in profiles)
    {
        foreach (int size in new[] { 64, 4096, 65536 })
        {
            var message = new byte[size];
            for (int i = 0; i < size; i++)
                message[i] = (byte)(i % 251);
            var row = new Inputs(message, [], custom, key, [message], 8192, 0x1f, 32);
            int repetitions = Math.Max(16, Math.Min(2048, 1048576 / size));
            int checksum = 0;
            for (int i = 0; i < Math.Min(repetitions, 64); i++)
                checksum += Evaluate(profile, row)[0];
            long start = Stopwatch.GetTimestamp();
            for (int i = 0; i < repetitions; i++)
                checksum += Evaluate(profile, row)[0];
            long elapsed = Stopwatch.GetTimestamp() - start;
            GC.KeepAlive(checksum);
            long nanoseconds = (long)(elapsed * (1_000_000_000.0 / Stopwatch.Frequency));
            Console.WriteLine($"{profile},{size},{repetitions},{nanoseconds / repetitions}");
        }
    }
}

internal sealed record Inputs(
    byte[] Message, byte[] Name, byte[] Custom, byte[] Key, byte[][] Tuple, int BlockSize, int Domain, int Length);
