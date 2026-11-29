using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;

namespace Abc.Cryptography.Aead;

public enum AesAeadProfile
{
    Aes192Gcm,
    Aes128Ccm,
    Aes192Ccm,
    Aes256Ccm,
}

/// <summary>One-shot AES AEAD with 12-byte nonces and 16-byte tags.</summary>
public static class AesAead
{
    public const int NonceBytes = 12;
    public const int TagBytes = 16;
    public const int MaxCcmPayloadBytes = (1 << 24) - 1;
    public const int MaxGcmPayloadBytes = int.MaxValue - TagBytes;

    public static AesAeadProfile ParseProfile(string id) => id switch
    {
        "aes192-gcm" => AesAeadProfile.Aes192Gcm,
        "aes128-ccm" => AesAeadProfile.Aes128Ccm,
        "aes192-ccm" => AesAeadProfile.Aes192Ccm,
        "aes256-ccm" => AesAeadProfile.Aes256Ccm,
        _ => throw new ArgumentException("Unknown AES AEAD profile", nameof(id)),
    };

    public static int KeyBytes(AesAeadProfile profile) => profile switch
    {
        AesAeadProfile.Aes128Ccm => 16,
        AesAeadProfile.Aes192Gcm or AesAeadProfile.Aes192Ccm => 24,
        AesAeadProfile.Aes256Ccm => 32,
        _ => throw new ArgumentOutOfRangeException(nameof(profile)),
    };

    /// <summary>Encrypt to a new ciphertext-plus-tag array. Use each nonce once per key.</summary>
    public static byte[] Seal(AesAeadProfile profile, byte[] key, byte[] nonce, byte[] aad, byte[] plaintext)
    {
        RequireInputs(profile, key, nonce, aad, plaintext);
        RequirePayload(profile, plaintext.Length);
        byte[] packet = new byte[plaintext.Length + TagBytes];
        if (profile == AesAeadProfile.Aes192Gcm)
        {
            using var gcm = new AesGcm(key, TagBytes);
            gcm.Encrypt(nonce, plaintext, packet.AsSpan(0, plaintext.Length), packet.AsSpan(plaintext.Length), aad);
        }
        else
        {
            CcmPacket(true, key, nonce, aad, plaintext, packet);
        }
        return packet;
    }

    /// <summary>Return fresh plaintext after authentication, or null for an invalid or incomplete tag.</summary>
    public static byte[]? Open(AesAeadProfile profile, byte[] key, byte[] nonce, byte[] aad, byte[] packet)
    {
        RequireInputs(profile, key, nonce, aad, packet);
        if (packet.Length < TagBytes)
            return null;

        int plaintextLength = packet.Length - TagBytes;
        RequirePayload(profile, plaintextLength);
        byte[] plaintext = new byte[plaintextLength];
        bool accepted = false;
        try
        {
            if (profile == AesAeadProfile.Aes192Gcm)
            {
                using var gcm = new AesGcm(key, TagBytes);
                gcm.Decrypt(nonce, packet.AsSpan(0, plaintextLength), packet.AsSpan(plaintextLength), plaintext, aad);
            }
            else
            {
                CcmPacket(false, key, nonce, aad, packet, plaintext);
            }
            accepted = true;
            return plaintext;
        }
        catch (AuthenticationTagMismatchException)
        {
            return null;
        }
        catch (InvalidCipherTextException)
        {
            return null;
        }
        finally
        {
            if (!accepted)
                CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private static void RequireInputs(AesAeadProfile profile, byte[] key, byte[] nonce, byte[] aad, byte[] input)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(nonce);
        ArgumentNullException.ThrowIfNull(aad);
        ArgumentNullException.ThrowIfNull(input);
        if (key.Length != KeyBytes(profile))
            throw new ArgumentException("Wrong key length for AES AEAD profile", nameof(key));
        if (nonce.Length != NonceBytes)
            throw new ArgumentException("AES AEAD requires a 12-byte nonce", nameof(nonce));
    }

    private static void RequirePayload(AesAeadProfile profile, int length)
    {
        int maximum = profile == AesAeadProfile.Aes192Gcm ? MaxGcmPayloadBytes : MaxCcmPayloadBytes;
        if (length > maximum)
            throw new ArgumentException("Payload exceeds the profile limit");
    }

    private static void CcmPacket(bool encrypt, byte[] key, byte[] nonce, byte[] aad, byte[] input, byte[] output)
    {
        var cipher = new CcmBlockCipher(AesUtilities.CreateEngine());
        cipher.Init(encrypt, new AeadParameters(new KeyParameter(key), TagBytes * 8, nonce, aad));
        int size = cipher.ProcessPacket(input, 0, input.Length, output, 0);
        if (size != output.Length)
            throw new CryptographicException("Unexpected AES-CCM output length");
    }
}
