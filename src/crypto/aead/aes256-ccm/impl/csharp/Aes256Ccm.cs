using Abc.Cryptography.Aead;

namespace Abc.Cryptography.Algorithms;

public static class Aes256Ccm
{
    public static byte[] Seal(byte[] key, byte[] nonce, byte[] aad, byte[] plaintext) =>
        AesAead.Seal(AesAeadProfile.Aes256Ccm, key, nonce, aad, plaintext);

    public static byte[]? Open(byte[] key, byte[] nonce, byte[] aad, byte[] packet) =>
        AesAead.Open(AesAeadProfile.Aes256Ccm, key, nonce, aad, packet);
}
