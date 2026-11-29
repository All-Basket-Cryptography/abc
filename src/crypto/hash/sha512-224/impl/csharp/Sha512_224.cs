using Abc.Cryptography.Extended;

namespace Abc.Cryptography.Algorithms;

public static class Sha512_224
{
    public static byte[] Digest(byte[] input) =>
        ExtendedCrypto.Digest("sha512-224", input);
}
