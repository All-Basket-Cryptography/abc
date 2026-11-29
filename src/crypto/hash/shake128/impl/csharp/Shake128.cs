using Abc.Cryptography.Extended;

namespace Abc.Cryptography.Algorithms;

public static class Shake128
{
    public static byte[] Digest(byte[] input, int length) =>
        ExtendedCrypto.Shake128(input, length);
}
