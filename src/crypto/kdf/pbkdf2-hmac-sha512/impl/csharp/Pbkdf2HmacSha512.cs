using Abc.Cryptography.Extended;

namespace Abc.Cryptography.Algorithms;

public static class Pbkdf2HmacSha512
{
    public static byte[] Derive(byte[] password, byte[] salt, int iterations, int length) =>
        ExtendedCrypto.Pbkdf2("pbkdf2-hmac-sha512", password, salt, iterations, length);
}
