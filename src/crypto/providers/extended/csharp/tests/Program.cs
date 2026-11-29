using System.Globalization;
using Abc.Cryptography.Extended;

string filter = args.Length == 2 ? args[1] : "";
int count = 0;
int lineNumber = 0;
foreach (string line in File.ReadLines(args[0]))
{
    lineNumber++;
    if (string.IsNullOrWhiteSpace(line) || line.StartsWith('#'))
        continue;
    string[] fields = line.Split('|');
    if (fields.Length != 11)
        throw new InvalidDataException($"Malformed record at line {lineNumber}");
    if (filter.Length > 0 && fields[0] != filter)
        continue;
    byte[]? actual = Execute(fields);
    byte[]? expected = fields[10] == "!" ? null : Convert.FromHexString(fields[10]);
    if ((actual is null) != (expected is null) || (actual is not null && !actual.AsSpan().SequenceEqual(expected)))
        throw new InvalidDataException($"Unexpected result at line {lineNumber} for {fields[0]}");
    count++;
}
if (count == 0)
    throw new InvalidDataException("No matching conformance vectors");
Boundaries();
Console.WriteLine(count.ToString(CultureInfo.InvariantCulture));

static byte[]? Execute(string[] fields)
{
    string profile = fields[0];
    byte[] key = Convert.FromHexString(fields[2]);
    byte[] input = Convert.FromHexString(fields[3]);
    byte[] salt = Convert.FromHexString(fields[4]);
    byte[] info = Convert.FromHexString(fields[5]);
    byte[] nonce = Convert.FromHexString(fields[6]);
    byte[] aad = Convert.FromHexString(fields[7]);
    int iterations = Number(fields[8]);
    int length = Number(fields[9]);
    return fields[1] switch
    {
        "hash" => profile == "shake128" ? ExtendedCrypto.Shake128(input, length) : ExtendedCrypto.Digest(profile, input),
        "mac" => ExtendedCrypto.Authenticate(profile, key, input),
        "derive" when profile.StartsWith("hkdf", StringComparison.Ordinal) => ExtendedCrypto.Hkdf(profile, key, salt, info, length),
        "derive" => ExtendedCrypto.Pbkdf2(profile, key, salt, iterations, length),
        "encrypt" => ExtendedCrypto.EncryptBlock(profile, key, input),
        "decrypt" => ExtendedCrypto.DecryptBlock(profile, key, input),
        "seal" => ExtendedCrypto.Seal(key, nonce, aad, input),
        "open" => ExtendedCrypto.Open(key, nonce, aad, input),
        _ => throw new InvalidDataException($"Unsupported operation {fields[1]}"),
    };
}

static int Number(string value) => value.Length == 0 ? 0 : int.Parse(value, CultureInfo.InvariantCulture);

static void Boundaries()
{
    byte[] empty = [];
    CheckInvalid(() => ExtendedCrypto.Shake128(empty, -1));
    CheckInvalid(() => ExtendedCrypto.Hkdf("hkdf-sha384", empty, empty, empty, 255 * 48 + 1));
    CheckInvalid(() => ExtendedCrypto.Pbkdf2("pbkdf2-hmac-sha512", empty, empty, 0, 1));
    CheckInvalid(() => ExtendedCrypto.Pbkdf2("pbkdf2-hmac-sha512", empty, empty, 1, int.MaxValue / 8 + 1));
    CheckInvalid(() => ExtendedCrypto.DecryptBlock("aes192", new byte[16], new byte[16]));
    CheckInvalid(() => ExtendedCrypto.EncryptBlock("aes128", new byte[16], new byte[17]));
    CheckInvalid(() => ExtendedCrypto.Seal(new byte[16], new byte[11], empty, empty));
    if (ExtendedCrypto.Open(new byte[16], new byte[12], empty, new byte[15]) is not null)
        throw new InvalidDataException("Truncated AES-GCM input was accepted");
}

static void CheckInvalid(Action action)
{
    try
    {
        action();
    }
    catch (ArgumentException)
    {
        return;
    }
    throw new InvalidDataException("Malformed input was accepted");
}
