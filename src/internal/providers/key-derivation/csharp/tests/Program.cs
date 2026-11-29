using System.Diagnostics;
using System.Globalization;
using System.Text;
using Abc.Cryptography.Algorithms;

if (args[0] == "--benchmark")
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
    var inputs = new Inputs(
        Convert.FromHexString(fields[1]), Convert.FromHexString(fields[2]), Convert.FromHexString(fields[3]),
        Convert.FromHexString(fields[4]), int.Parse(fields[5], CultureInfo.InvariantCulture));
    bool reject = fields[6] == "!";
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
    if (reject || !actual.AsSpan().SequenceEqual(Convert.FromHexString(fields[6])))
        throw new InvalidOperationException($"KDF mismatch at line {line} for {fields[0]}");
    values++;
}

if (values == 0)
    throw new InvalidOperationException("No KDF known answers executed");
Console.WriteLine($"passed {values + rejections} vectors ({values} results, {rejections} rejections)");

static byte[] Evaluate(string profile, Inputs row) =>
    profile switch
    {
        "kbkdf-ctr-hmac-sha256" => KbkdfCtrHmacSha256.Derive(row.Secret, row.Info, row.Length),
        "kbkdf-ctr-hmac-sha384" => KbkdfCtrHmacSha384.Derive(row.Secret, row.Info, row.Length),
        "kbkdf-ctr-hmac-sha512" => KbkdfCtrHmacSha512.Derive(row.Secret, row.Info, row.Length),
        "kbkdf-ctr-hmac-sha3-256" => KbkdfCtrHmacSha3_256.Derive(row.Secret, row.Info, row.Length),
        "onestep-sha256" => OneStepSha256.Derive(row.Secret, row.Info, row.Length),
        "onestep-sha384" => OneStepSha384.Derive(row.Secret, row.Info, row.Length),
        "onestep-sha512" => OneStepSha512.Derive(row.Secret, row.Info, row.Length),
        "onestep-sha3-256" => OneStepSha3_256.Derive(row.Secret, row.Info, row.Length),
        "onestep-hmac-sha256" => OneStepHmacSha256.Derive(row.Secret, row.Info, row.Salt, row.Length),
        "onestep-hmac-sha384" => OneStepHmacSha384.Derive(row.Secret, row.Info, row.Salt, row.Length),
        "onestep-hmac-sha512" => OneStepHmacSha512.Derive(row.Secret, row.Info, row.Salt, row.Length),
        "onestep-hmac-sha3-256" => OneStepHmacSha3_256.Derive(row.Secret, row.Info, row.Salt, row.Length),
        "x963kdf-sha256" => X963KdfSha256.Derive(row.Secret, row.Info, row.Length),
        "x963kdf-sha384" => X963KdfSha384.Derive(row.Secret, row.Info, row.Length),
        "x963kdf-sha512" => X963KdfSha512.Derive(row.Secret, row.Info, row.Length),
        "x963kdf-sha3-256" => X963KdfSha3_256.Derive(row.Secret, row.Info, row.Length),
        "tls13-expand-label-sha256" => Tls13ExpandLabelSha256.Derive(row.Secret, row.Label, row.Info, row.Length),
        "tls13-expand-label-sha384" => Tls13ExpandLabelSha384.Derive(row.Secret, row.Label, row.Info, row.Length),
        "kbkdf-kmac128" => KbkdfKmac128.Derive(row.Secret, row.Label, row.Info, row.Length),
        "kbkdf-kmac256" => KbkdfKmac256.Derive(row.Secret, row.Label, row.Info, row.Length),
        _ => throw new InvalidOperationException($"Unknown KDF profile {profile}"),
    };

static void Benchmark()
{
    string[] profiles = [
        "kbkdf-ctr-hmac-sha256",
        "kbkdf-ctr-hmac-sha384",
        "kbkdf-ctr-hmac-sha512",
        "kbkdf-ctr-hmac-sha3-256",
        "onestep-sha256",
        "onestep-sha384",
        "onestep-sha512",
        "onestep-sha3-256",
        "onestep-hmac-sha256",
        "onestep-hmac-sha384",
        "onestep-hmac-sha512",
        "onestep-hmac-sha3-256",
        "x963kdf-sha256",
        "x963kdf-sha384",
        "x963kdf-sha512",
        "x963kdf-sha3-256",
        "tls13-expand-label-sha256",
        "tls13-expand-label-sha384",
        "kbkdf-kmac128",
        "kbkdf-kmac256",
    ];
    byte[] info = "ABC benchmark context"u8.ToArray();
    byte[] label = "ABC benchmark"u8.ToArray();
    var salt = new byte[32];
    Array.Fill(salt, (byte)0xa5);

    Console.WriteLine("profile,bytes,repetitions,ns_per_op");
    foreach (string profile in profiles)
    {
        var secret = new byte[profile == "tls13-expand-label-sha384" ? 48 : 32];
        for (int i = 0; i < secret.Length; i++)
            secret[i] = (byte)i;

        foreach (int size in new[] { 32, 64, 1024 })
        {
            var row = new Inputs(secret, info, salt, label, size);
            int repetitions = size == 1024 ? 512 : 2048;
            int checksum = 0;
            for (int i = 0; i < 128; i++)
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

internal sealed record Inputs(byte[] Secret, byte[] Info, byte[] Salt, byte[] Label, int Length);
