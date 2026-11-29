using System.Globalization;
using Abc.Cryptography.Algorithms;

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
    return (profile, fields[1]) switch
    {
        ("sha224", "hash") => Sha224.Digest(input),
        ("sha384", "hash") => Sha384.Digest(input),
        ("sha512-224", "hash") => Sha512_224.Digest(input),
        ("sha512-256", "hash") => Sha512_256.Digest(input),
        ("sha3-224", "hash") => Sha3_224.Digest(input),
        ("sha3-384", "hash") => Sha3_384.Digest(input),
        ("sha3-512", "hash") => Sha3_512.Digest(input),
        ("blake2s", "hash") => Blake2s.Digest(input),
        ("shake128", "hash") => Shake128.Digest(input, length),
        ("hmac-sha384", "mac") => HmacSha384.Authenticate(key, input),
        ("hmac-sha512", "mac") => HmacSha512.Authenticate(key, input),
        ("hmac-sha3-256", "mac") => HmacSha3_256.Authenticate(key, input),
        ("hmac-sha3-512", "mac") => HmacSha3_512.Authenticate(key, input),
        ("hkdf-sha384", "derive") => HkdfSha384.Derive(key, salt, info, length),
        ("hkdf-sha512", "derive") => HkdfSha512.Derive(key, salt, info, length),
        ("pbkdf2-hmac-sha384", "derive") => Pbkdf2HmacSha384.Derive(key, salt, iterations, length),
        ("pbkdf2-hmac-sha512", "derive") => Pbkdf2HmacSha512.Derive(key, salt, iterations, length),
        ("aes128", "encrypt") => Aes128.EncryptBlock(key, input),
        ("aes128", "decrypt") => Aes128.DecryptBlock(key, input),
        ("aes192", "encrypt") => Aes192.EncryptBlock(key, input),
        ("aes192", "decrypt") => Aes192.DecryptBlock(key, input),
        ("aes128-gcm", "seal") => Aes128Gcm.Seal(key, nonce, aad, input),
        ("aes128-gcm", "open") => Aes128Gcm.Open(key, nonce, aad, input),
        _ => throw new InvalidDataException($"Unsupported operation {profile}:{fields[1]}"),
    };
}

static int Number(string value) => value.Length == 0 ? 0 : int.Parse(value, CultureInfo.InvariantCulture);

static void Boundaries()
{
    byte[] empty = [];
    CheckInvalid(() => Shake128.Digest(empty, -1));
    CheckInvalid(() => HkdfSha384.Derive(empty, empty, empty, 255 * 48 + 1));
    CheckInvalid(() => Pbkdf2HmacSha512.Derive(empty, empty, 0, 1));
    CheckInvalid(() => Pbkdf2HmacSha512.Derive(empty, empty, 1, int.MaxValue / 8 + 1));
    CheckInvalid(() => Aes192.DecryptBlock(new byte[16], new byte[16]));
    CheckInvalid(() => Aes128.EncryptBlock(new byte[16], new byte[17]));
    CheckInvalid(() => Aes128Gcm.Seal(new byte[16], new byte[11], empty, empty));
    if (Aes128Gcm.Open(new byte[16], new byte[12], empty, new byte[15]) is not null)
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
