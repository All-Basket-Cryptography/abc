using Abc.Cryptography.Extended;

namespace Abc.Cryptography.Algorithms;

public static class Sha3_384
{
    public static byte[] Digest(byte[] input) =>
        ExtendedCrypto.Digest("sha3-384", input);
}
