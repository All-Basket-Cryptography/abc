using Abc.Cryptography.Extended;

namespace Abc.Cryptography.Algorithms;

public static class Aes128
{
    public static byte[] EncryptBlock(byte[] key, byte[] block) =>
        ExtendedCrypto.EncryptBlock("aes128", key, block);

    public static byte[] DecryptBlock(byte[] key, byte[] block) =>
        ExtendedCrypto.DecryptBlock("aes128", key, block);
}
