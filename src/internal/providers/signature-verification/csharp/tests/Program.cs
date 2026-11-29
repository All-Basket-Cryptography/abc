using System.Diagnostics;
using Abc.Cryptography.Algorithms;

internal static class Program
{
    private static readonly int[] Workloads = [16, 256, 4096];
    private static readonly (string Name, Verification Verify)[] Profiles =
    [
        ("rsa2048-pkcs1-sha256", Rsa2048Pkcs1Sha256.Verify),
        ("rsa2048-pkcs1-sha384", Rsa2048Pkcs1Sha384.Verify),
        ("rsa2048-pkcs1-sha512", Rsa2048Pkcs1Sha512.Verify),
        ("rsa2048-pss-sha256", Rsa2048PssSha256.Verify),
        ("rsa2048-pss-sha384", Rsa2048PssSha384.Verify),
        ("rsa2048-pss-sha512", Rsa2048PssSha512.Verify),
        ("rsa3072-pkcs1-sha256", Rsa3072Pkcs1Sha256.Verify),
        ("rsa3072-pkcs1-sha384", Rsa3072Pkcs1Sha384.Verify),
        ("rsa3072-pkcs1-sha512", Rsa3072Pkcs1Sha512.Verify),
        ("rsa3072-pss-sha256", Rsa3072PssSha256.Verify),
        ("rsa3072-pss-sha384", Rsa3072PssSha384.Verify),
        ("rsa3072-pss-sha512", Rsa3072PssSha512.Verify),
        ("rsa4096-pkcs1-sha256", Rsa4096Pkcs1Sha256.Verify),
        ("rsa4096-pss-sha512", Rsa4096PssSha512.Verify),
        ("ecdsa-p384-sha256", EcdsaP384Sha256.Verify),
        ("ecdsa-p384-sha384", EcdsaP384Sha384.Verify),
        ("ecdsa-p384-sha512", EcdsaP384Sha512.Verify),
        ("ecdsa-p521-sha512", EcdsaP521Sha512.Verify),
        ("ecdsa-secp256k1-sha256", EcdsaSecp256k1Sha256.Verify),
        ("ecdsa-p256-sha384", EcdsaP256Sha384.Verify),
    ];

    private delegate bool Verification(ReadOnlySpan<byte> key, ReadOnlySpan<byte> message,
                                       ReadOnlySpan<byte> signature);

    private sealed record Vector(int Profile, byte[] Key, byte[] Message, byte[] Signature,
                                 bool Accepts, int Line)
    {
        internal bool VerifyWith(Verification verify) => verify(Key, Message, Signature);
    }

    private static void Main(string[] args)
    {
        if (args.Length < 1 || args.Length > 2 || (args.Length == 2 && args[1] != "--bench"))
            throw new ArgumentException("Usage: Consumer vectors.txt [--bench]");
        var vectors = ReadVectors(args[0]).ToArray();
        if (args.Length == 2)
        {
            Benchmark(vectors);
            return;
        }

        var valid = new int[Profiles.Length];
        var invalid = new int[Profiles.Length];
        foreach (var vector in vectors)
        {
            var (name, verify) = Profiles[vector.Profile];
            if (vector.VerifyWith(verify) != vector.Accepts)
                throw new InvalidOperationException($"{name} failed vector at line {vector.Line}");
            ++(vector.Accepts ? valid : invalid)[vector.Profile];
        }
        for (int i = 0; i < Profiles.Length; ++i)
        {
            if (valid[i] == 0 || invalid[i] == 0)
                throw new InvalidOperationException($"Missing acceptance or rejection vectors for {Profiles[i].Name}");
        }
        Console.WriteLine($"Verified {vectors.Length} vectors across {Profiles.Length} public SDKs");
    }

    private static IEnumerable<Vector> ReadVectors(string path)
    {
        int lineNumber = 0;
        foreach (string line in File.ReadLines(path))
        {
            ++lineNumber;
            if (string.IsNullOrWhiteSpace(line) || line.StartsWith('#')) continue;
            string[] fields = line.Split('|');
            if (fields.Length != 5 || (fields[4] != "0" && fields[4] != "1"))
                throw new FormatException($"Invalid vector at line {lineNumber}");
            int profile = int.Parse(fields[0]) - 1;
            if (profile < 0 || profile >= Profiles.Length)
                throw new FormatException($"Unknown profile at line {lineNumber}");
            yield return new Vector(profile, Convert.FromHexString(fields[1]), Convert.FromHexString(fields[2]),
                Convert.FromHexString(fields[3]), fields[4] == "1", lineNumber);
        }
    }

    private static void Benchmark(Vector[] vectors)
    {
        Console.WriteLine("profile,workload_size,repetitions,elapsed_ns");
        for (int profile = 0; profile < Profiles.Length; ++profile)
        {
            var (name, verify) = Profiles[profile];
            foreach (int size in Workloads)
            {
                var sample = Array.Find(vectors, v => v.Profile == profile && v.Accepts && v.Message.Length == size)
                    ?? throw new InvalidOperationException($"Missing benchmark vector for {name}/{size}");
                for (int warmup = 0; warmup < 20; ++warmup)
                {
                    if (!sample.VerifyWith(verify)) throw new InvalidOperationException("Benchmark warmup failed");
                }
                int repetitions = 0;
                TimeSpan elapsed;
                long start = Stopwatch.GetTimestamp();
                do
                {
                    if (!sample.VerifyWith(verify)) throw new InvalidOperationException("Benchmark verification failed");
                    ++repetitions;
                    elapsed = Stopwatch.GetElapsedTime(start);
                } while (elapsed.TotalMilliseconds < 40);
                Console.WriteLine(FormattableString.Invariant($"{name},{size},{repetitions},{elapsed.Ticks * 100}"));
            }
        }
    }
}
