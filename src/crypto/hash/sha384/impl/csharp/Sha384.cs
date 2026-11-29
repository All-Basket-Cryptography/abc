using Abc.Cryptography.Extended;

namespace Abc.Cryptography.Algorithms;

public static class Sha384
{
    public static byte[] Digest(byte[] input) =>
        ExtendedCrypto.Digest("sha384", input);
}
