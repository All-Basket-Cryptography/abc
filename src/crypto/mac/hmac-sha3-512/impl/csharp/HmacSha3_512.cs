using Abc.Cryptography.Extended;

namespace Abc.Cryptography.Algorithms;

public static class HmacSha3_512
{
    public static byte[] Authenticate(byte[] key, byte[] input) =>
        ExtendedCrypto.Authenticate("hmac-sha3-512", key, input);
}
