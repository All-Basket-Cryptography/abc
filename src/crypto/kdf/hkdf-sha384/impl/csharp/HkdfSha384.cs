using Abc.Cryptography.Extended;

namespace Abc.Cryptography.Algorithms;

public static class HkdfSha384
{
    public static byte[] Derive(byte[] inputKeyMaterial, byte[] salt, byte[] info, int length) =>
        ExtendedCrypto.Hkdf("hkdf-sha384", inputKeyMaterial, salt, info, length);
}
