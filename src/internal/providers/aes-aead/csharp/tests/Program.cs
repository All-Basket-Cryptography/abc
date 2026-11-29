using System.Text;
using Abc.Cryptography.Aead;
using Abc.Cryptography.Algorithms;

AesAeadProfile? selected = args.Length == 2 ? AesAead.ParseProfile(args[1]) : null;
var covered = new HashSet<AesAeadProfile>();
int vectors = 0;
int lineNumber = 0;
foreach (string line in File.ReadLines(args[0], Encoding.ASCII))
{
    lineNumber++;
    if (line.Length == 0 || line.StartsWith('#'))
        continue;
    string[] fields = line.Split('|');
    if (fields.Length != 7)
        throw new FormatException($"Invalid vector row {lineNumber}");

    AesAeadProfile profile = AesAead.ParseProfile(fields[0]);
    if (selected is not null && selected != profile)
        continue;
    byte[] key = Convert.FromHexString(fields[2]);
    byte[] nonce = Convert.FromHexString(fields[3]);
    byte[] aad = Convert.FromHexString(fields[4]);
    byte[] input = Convert.FromHexString(fields[5]);
    bool matches;
    switch (fields[1])
    {
        case "seal":
            matches = Seal(profile, key, nonce, aad, input).AsSpan()
                .SequenceEqual(Convert.FromHexString(fields[6]));
            break;
        case "open":
            byte[] original = (byte[])input.Clone();
            byte[]? plaintext = Open(profile, key, nonce, aad, input);
            matches = original.AsSpan().SequenceEqual(input) && (fields[6] == "!"
                ? plaintext is null
                : plaintext is not null && plaintext.AsSpan().SequenceEqual(Convert.FromHexString(fields[6])));
            break;
        default:
            throw new FormatException($"Unknown operation on vector row {lineNumber}");
    }
    if (!matches)
        throw new InvalidOperationException($"Mismatch for {fields[0]} on vector row {lineNumber}");
    vectors++;
    covered.Add(profile);
}

IEnumerable<AesAeadProfile> expected = selected is { } value ? [value] : Enum.GetValues<AesAeadProfile>();
if (!covered.SetEquals(expected))
    throw new InvalidOperationException("Incomplete profile coverage");
Console.WriteLine($"{vectors} {CheckBoundaries()}");

static int CheckBoundaries()
{
    byte[] nonce = new byte[AesAead.NonceBytes];
    byte[] empty = [];
    int checks = 0;
    foreach (AesAeadProfile profile in Enum.GetValues<AesAeadProfile>())
    {
        byte[] key = new byte[AesAead.KeyBytes(profile)];
        if (Open(profile, key, nonce, empty, new byte[AesAead.TagBytes - 1]) is not null)
            throw new InvalidOperationException("Accepted a truncated tag");
        RequireRejected(() => Seal(profile, new byte[key.Length - 1], nonce, empty, empty));
        RequireRejected(() => Open(profile, key, new byte[nonce.Length - 1], empty, empty));
        checks += 3;
    }
    byte[] oversized = new byte[AesAead.MaxCcmPayloadBytes + 1];
    RequireRejected(() => Seal(AesAeadProfile.Aes128Ccm, new byte[16], nonce, empty, oversized));
    return checks + 1;
}

static byte[] Seal(AesAeadProfile profile, byte[] key, byte[] nonce, byte[] aad, byte[] input) =>
    profile switch
    {
        AesAeadProfile.Aes128Ccm => Aes128Ccm.Seal(key, nonce, aad, input),
        AesAeadProfile.Aes192Ccm => Aes192Ccm.Seal(key, nonce, aad, input),
        AesAeadProfile.Aes256Ccm => Aes256Ccm.Seal(key, nonce, aad, input),
        AesAeadProfile.Aes192Gcm => Aes192Gcm.Seal(key, nonce, aad, input),
        _ => throw new ArgumentOutOfRangeException(nameof(profile)),
    };

static byte[]? Open(AesAeadProfile profile, byte[] key, byte[] nonce, byte[] aad, byte[] input) =>
    profile switch
    {
        AesAeadProfile.Aes128Ccm => Aes128Ccm.Open(key, nonce, aad, input),
        AesAeadProfile.Aes192Ccm => Aes192Ccm.Open(key, nonce, aad, input),
        AesAeadProfile.Aes256Ccm => Aes256Ccm.Open(key, nonce, aad, input),
        AesAeadProfile.Aes192Gcm => Aes192Gcm.Open(key, nonce, aad, input),
        _ => throw new ArgumentOutOfRangeException(nameof(profile)),
    };

static void RequireRejected(Action operation)
{
    try
    {
        operation();
    }
    catch (ArgumentException)
    {
        return;
    }
    throw new InvalidOperationException("Accepted invalid parameters");
}
