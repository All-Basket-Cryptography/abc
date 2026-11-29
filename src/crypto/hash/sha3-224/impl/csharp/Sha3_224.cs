using Abc.Cryptography.Extended;

namespace Abc.Cryptography.Algorithms;

public static class Sha3_224
{
    public static byte[] Digest(byte[] input) =>
        ExtendedCrypto.Digest("sha3-224", input);
}
