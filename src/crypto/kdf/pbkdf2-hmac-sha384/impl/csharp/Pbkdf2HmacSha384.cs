using Abc.Cryptography.Extended;

namespace Abc.Cryptography.Algorithms;

public static class Pbkdf2HmacSha384
{
    public static byte[] Derive(byte[] password, byte[] salt, int iterations, int length) =>
        ExtendedCrypto.Pbkdf2("pbkdf2-hmac-sha384", password, salt, iterations, length);
}
