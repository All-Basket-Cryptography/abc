using Abc.Cryptography.Extended;

namespace Abc.Cryptography.Algorithms;

public static class HkdfSha512
{
    public static byte[] Derive(byte[] inputKeyMaterial, byte[] salt, byte[] info, int length) =>
        ExtendedCrypto.Hkdf("hkdf-sha512", inputKeyMaterial, salt, info, length);
}
