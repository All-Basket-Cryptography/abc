using Abc.Cryptography.Extended;

namespace Abc.Cryptography.Algorithms;

public static class HmacSha384
{
    public static byte[] Authenticate(byte[] key, byte[] input) =>
        ExtendedCrypto.Authenticate("hmac-sha384", key, input);
}
