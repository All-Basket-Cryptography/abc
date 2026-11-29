using System.Buffers.Binary;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace Abc.Cryptography.XChaCha;

/// <summary>One-shot XChaCha profiles with a 256-bit key and a 192-bit nonce.</summary>
public static class XChaCha
{
    public const int KeyBytes = 32;
    public const int NonceBytes = 24;
    public const int TagBytes = 16;
    public const int MaxAeadPayload = int.MaxValue - TagBytes;

    /// <summary>Return an owned stream-XOR result. This operation provides no authentication.</summary>
    public static byte[] Xor(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, uint counter, ReadOnlySpan<byte> input)
    {
        Validate(key, nonce);
        if (!ChaCha20Cipher.FitsCounter((ulong)input.Length, counter))
            throw new ArgumentException("Input exceeds the uint32 block range", nameof(input));

        Span<byte> subkey = stackalloc byte[KeyBytes];
        try
        {
            DeriveKey(key, nonce[..16], subkey);
            Span<byte> ietfNonce = stackalloc byte[12];
            ietfNonce.Clear();
            nonce[16..].CopyTo(ietfNonce[4..]);
            byte[] output = new byte[input.Length];
            ChaCha20Cipher.Xor(subkey, ietfNonce, counter, input, output);
            return output;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(subkey);
        }
    }

    /// <summary>Encrypt to an owned ciphertext followed by its 16-byte tag.</summary>
    public static byte[] Seal(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> aad,
                              ReadOnlySpan<byte> plaintext)
    {
        Validate(key, nonce);
        if (plaintext.Length > MaxAeadPayload)
            throw new ArgumentException("Payload exceeds the one-shot AEAD limit", nameof(plaintext));
        byte[] packet = new byte[plaintext.Length + TagBytes];
        if (!Crypt(true, key, nonce, aad, plaintext, packet))
            throw new CryptographicException("Unexpected encryption failure");
        return packet;
    }

    /// <summary>Return owned plaintext after authentication, or null for an invalid or incomplete tag.</summary>
    public static byte[]? Open(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> aad,
                               ReadOnlySpan<byte> packet)
    {
        Validate(key, nonce);
        if (packet.Length < TagBytes)
            return null;
        byte[] plaintext = new byte[packet.Length - TagBytes];
        bool accepted = false;
        try
        {
            accepted = Crypt(false, key, nonce, aad, packet, plaintext);
            return accepted ? plaintext : null;
        }
        finally
        {
            // Bouncy Castle can emit blocks before its final authentication check.
            if (!accepted)
                CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private static bool Crypt(bool encrypt, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> aad,
                              ReadOnlySpan<byte> input, Span<byte> output)
    {
        try
        {
            var cipher = new XChaCha20Poly1305();
            cipher.Init(encrypt, new AeadParameters(new KeyParameter(key), TagBytes * 8, nonce.ToArray()));
            cipher.ProcessAadBytes(aad);
            int written = cipher.ProcessBytes(input, output);
            written += cipher.DoFinal(output[written..]);
            if (written != output.Length)
                throw new CryptographicException("Unexpected AEAD output length");
            return true;
        }
        catch (InvalidCipherTextException)
        {
            return false;
        }
    }

    private static void Validate(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce)
    {
        if (key.Length != KeyBytes)
            throw new ArgumentException("XChaCha requires a 32-byte key", nameof(key));
        if (nonce.Length != NonceBytes)
            throw new ArgumentException("XChaCha requires a 24-byte nonce", nameof(nonce));
    }

    private static void DeriveKey(ReadOnlySpan<byte> key, ReadOnlySpan<byte> prefix, Span<byte> subkey)
    {
        Span<byte> block = stackalloc byte[ChaCha20Cipher.BlockSize];
        try
        {
            // The first prefix word occupies the core's counter word. Its other words fill the 12-byte nonce.
            uint first = BinaryPrimitives.ReadUInt32LittleEndian(prefix);
            ChaCha20Cipher.Block(key, prefix[4..], first, block);
            ReadOnlySpan<byte> constants = "expand 32-byte k"u8;
            for (int index = 0; index < 4; index++)
            {
                int offset = 4 * index;
                // Undo feed-forward modulo 2^32 for HChaCha's selected words.
                WriteRoundWord(block[offset..], constants[offset..], subkey[offset..]);
                WriteRoundWord(block[(48 + offset)..], prefix[offset..], subkey[(16 + offset)..]);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(block);
        }
    }

    private static void WriteRoundWord(ReadOnlySpan<byte> block, ReadOnlySpan<byte> initial, Span<byte> output)
    {
        uint word = BinaryPrimitives.ReadUInt32LittleEndian(block);
        uint original = BinaryPrimitives.ReadUInt32LittleEndian(initial);
        BinaryPrimitives.WriteUInt32LittleEndian(output, unchecked(word - original));
    }
}
