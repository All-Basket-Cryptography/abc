using Abc.Cryptography.Extended;

namespace Abc.Cryptography.Algorithms;

public static class HmacSha512
{
    public static byte[] Authenticate(byte[] key, byte[] input) =>
        ExtendedCrypto.Authenticate("hmac-sha512", key, input);
}
