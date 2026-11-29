using Abc.Cryptography.Extended;

namespace Abc.Cryptography.Algorithms;

public static class Aes192
{
    public static byte[] EncryptBlock(byte[] key, byte[] block) =>
        ExtendedCrypto.EncryptBlock("aes192", key, block);

    public static byte[] DecryptBlock(byte[] key, byte[] block) =>
        ExtendedCrypto.DecryptBlock("aes192", key, block);
}
