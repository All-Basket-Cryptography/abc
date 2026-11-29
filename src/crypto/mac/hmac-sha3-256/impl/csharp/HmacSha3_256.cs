using Abc.Cryptography.Extended;

namespace Abc.Cryptography.Algorithms;

public static class HmacSha3_256
{
    public static byte[] Authenticate(byte[] key, byte[] input) =>
        ExtendedCrypto.Authenticate("hmac-sha3-256", key, input);
}
