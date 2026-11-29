using Abc.Cryptography.Extended;

namespace Abc.Cryptography.Algorithms;

public static class Aes128Gcm
{
    public static byte[] Seal(byte[] key, byte[] nonce, byte[] aad, byte[] plaintext) =>
        ExtendedCrypto.Seal(key, nonce, aad, plaintext);

    public static byte[]? Open(byte[] key, byte[] nonce, byte[] aad, byte[] packet) =>
        ExtendedCrypto.Open(key, nonce, aad, packet);
}
