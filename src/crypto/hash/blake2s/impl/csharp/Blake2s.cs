using Abc.Cryptography.Extended;

namespace Abc.Cryptography.Algorithms;

public static class Blake2s
{
    public static byte[] Digest(byte[] input) =>
        ExtendedCrypto.Digest("blake2s", input);
}
