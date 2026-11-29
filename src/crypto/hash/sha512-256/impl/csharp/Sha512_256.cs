using Abc.Cryptography.Extended;

namespace Abc.Cryptography.Algorithms;

public static class Sha512_256
{
    public static byte[] Digest(byte[] input) =>
        ExtendedCrypto.Digest("sha512-256", input);
}
