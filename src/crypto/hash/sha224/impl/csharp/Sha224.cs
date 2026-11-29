using Abc.Cryptography.Extended;

namespace Abc.Cryptography.Algorithms;

public static class Sha224
{
    public static byte[] Digest(byte[] input) =>
        ExtendedCrypto.Digest("sha224", input);
}
