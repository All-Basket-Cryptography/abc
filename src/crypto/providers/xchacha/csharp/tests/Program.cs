using System.Globalization;
using System.Text;
using Abc.Cryptography.XChaCha;

const string raw = "xchacha20";
const string aead = "xchacha20-poly1305";
HashSet<string> expectedProfiles = args.Length == 2 ? [args[1]] : [raw, aead];
var covered = new HashSet<string>();
int vectors = 0;
int row = 0;
foreach (string line in File.ReadLines(args[0], Encoding.ASCII))
{
    row++;
    if (line.Length == 0 || line.StartsWith('#'))
        continue;
    string[] fields = line.Split('|');
    if (fields.Length != 8 || fields[0] is not (raw or aead))
        throw new ArgumentException($"Invalid fixture row {row}");
    if (!expectedProfiles.Contains(fields[0]))
        continue;

    byte[] key = Convert.FromHexString(fields[2]);
    byte[] nonce = Convert.FromHexString(fields[3]);
    byte[] aad = Convert.FromHexString(fields[5]);
    byte[] input = Convert.FromHexString(fields[6]);
    byte[] original = input.ToArray();
    bool rejected = fields[7] == "!";
    byte[]? expected = rejected ? null : Convert.FromHexString(fields[7]);
    byte[]? actual;
    if (fields[0] == raw && fields[1] == "xor" && aad.Length == 0)
    {
        uint counter = uint.Parse(fields[4], NumberStyles.None, CultureInfo.InvariantCulture);
        if (rejected)
        {
            RequireRejected(() => XChaCha.Xor(key, nonce, counter, input));
            actual = null;
        }
        else
        {
            actual = XChaCha.Xor(key, nonce, counter, input);
            if (!XChaCha.Xor(key, nonce, counter, actual).AsSpan().SequenceEqual(original))
                throw new InvalidOperationException($"XOR involution failed on row {row}");
        }
    }
    else if (fields[0] == aead && fields[4].Length == 0)
    {
        actual = fields[1] switch
        {
            "seal" => XChaCha.Seal(key, nonce, aad, input),
            "open" => XChaCha.Open(key, nonce, aad, input),
            _ => throw new ArgumentException($"Invalid AEAD operation on row {row}"),
        };
    }
    else
    {
        throw new ArgumentException($"Invalid operation on row {row}");
    }

    bool matches = actual is null ? expected is null : expected is not null && actual.AsSpan().SequenceEqual(expected);
    if (!matches || ReferenceEquals(input, actual) || !input.AsSpan().SequenceEqual(original))
        throw new InvalidOperationException($"Unexpected result or mutated input on row {row}");
    covered.Add(fields[0]);
    vectors++;
}
if (!covered.SetEquals(expectedProfiles))
    throw new InvalidOperationException("Incomplete fixture coverage");

Console.WriteLine($"{vectors} {CheckBoundaries()}");

static int CheckBoundaries()
{
    byte[] key = new byte[32];
    byte[] nonce = new byte[24];
    byte[] empty = [];
    RequireRejected(() => XChaCha.Xor(new byte[31], nonce, 0, empty));
    RequireRejected(() => XChaCha.Xor(key, new byte[23], 0, empty));
    RequireRejected(() => XChaCha.Seal(new byte[31], nonce, empty, empty));
    RequireRejected(() => XChaCha.Open(key, new byte[23], empty, empty));
    if (XChaCha.Open(key, nonce, empty, new byte[15]) is not null)
        throw new InvalidOperationException("Accepted an incomplete tag");
    return 5;
}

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
