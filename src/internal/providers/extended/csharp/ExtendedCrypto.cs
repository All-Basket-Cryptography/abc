using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;

namespace Abc.Cryptography.Extended;

/// <summary>Byte-oriented entry points over Bouncy Castle and .NET cryptography.</summary>
public static class ExtendedCrypto
{
    private const int AesBlockBytes = 16;
    private const int GcmNonceBytes = 12;
    private const int GcmTagBytes = 16;

    public static byte[] Digest(string profile, byte[] input)
    {
        IDigest state = profile switch
        {
            "sha224" => new Sha224Digest(),
            "sha384" => new Sha384Digest(),
            "sha512-224" => new Sha512tDigest(224),
            "sha512-256" => new Sha512tDigest(256),
            "sha3-224" => new Sha3Digest(224),
            "sha3-384" => new Sha3Digest(384),
            "sha3-512" => new Sha3Digest(512),
            "blake2s" => new Blake2sDigest(256),
            _ => throw UnknownProfile(profile),
        };
        state.BlockUpdate(input, 0, input.Length);
        byte[] result = new byte[state.GetDigestSize()];
        state.DoFinal(result, 0);
        return result;
    }

    public static byte[] Shake128(byte[] input, int length)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        var state = new ShakeDigest(128);
        state.BlockUpdate(input, 0, input.Length);
        byte[] result = new byte[length];
        state.OutputFinal(result, 0, result.Length);
        return result;
    }

    public static byte[] Authenticate(string profile, byte[] key, byte[] input)
    {
        IDigest hash = profile switch
        {
            "hmac-sha384" => new Sha384Digest(),
            "hmac-sha512" => new Sha512Digest(),
            "hmac-sha3-256" => new Sha3Digest(256),
            "hmac-sha3-512" => new Sha3Digest(512),
            _ => throw UnknownProfile(profile),
        };
        var mac = new HMac(hash);
        mac.Init(new KeyParameter(key));
        mac.BlockUpdate(input, 0, input.Length);
        byte[] result = new byte[mac.GetMacSize()];
        mac.DoFinal(result, 0);
        return result;
    }

    public static byte[] Hkdf(string profile, byte[] inputKeyMaterial, byte[] salt, byte[] info, int length)
    {
        IDigest hash = profile switch
        {
            "hkdf-sha384" => new Sha384Digest(),
            "hkdf-sha512" => new Sha512Digest(),
            _ => throw UnknownProfile(profile),
        };
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(length, 255 * hash.GetDigestSize());
        var generator = new HkdfBytesGenerator(hash);
        generator.Init(new HkdfParameters(inputKeyMaterial, salt, info));
        byte[] result = new byte[length];
        generator.GenerateBytes(result, 0, result.Length);
        return result;
    }

    public static byte[] Pbkdf2(string profile, byte[] password, byte[] salt, int iterations, int length)
    {
        IDigest hash = profile switch
        {
            "pbkdf2-hmac-sha384" => new Sha384Digest(),
            "pbkdf2-hmac-sha512" => new Sha512Digest(),
            _ => throw UnknownProfile(profile),
        };
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(iterations);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(length, int.MaxValue / 8);
        var generator = new Pkcs5S2ParametersGenerator(hash);
        generator.Init(password, salt, iterations);
        return ((KeyParameter)generator.GenerateDerivedMacParameters(length * 8)).GetKey();
    }

    public static byte[] EncryptBlock(string profile, byte[] key, byte[] block)
    {
        using Aes aes = KeyedAes(profile, key, block);
        return aes.EncryptEcb(block, PaddingMode.None);
    }

    public static byte[] DecryptBlock(string profile, byte[] key, byte[] block)
    {
        using Aes aes = KeyedAes(profile, key, block);
        return aes.DecryptEcb(block, PaddingMode.None);
    }

    private static Aes KeyedAes(string profile, byte[] key, byte[] block)
    {
        int keyLength = profile switch
        {
            "aes128" => 16,
            "aes192" => 24,
            _ => throw UnknownProfile(profile),
        };
        RequireLength(nameof(key), key, keyLength);
        RequireLength(nameof(block), block, AesBlockBytes);
        Aes aes = Aes.Create();
        try
        {
            aes.Key = key;
            return aes;
        }
        catch
        {
            aes.Dispose();
            throw;
        }
    }

    /// <summary>Seal to ciphertext followed by a 16-byte tag. Callers allocate a unique nonce per key.</summary>
    public static byte[] Seal(byte[] key, byte[] nonce, byte[] aad, byte[] plaintext)
    {
        RequireGcmInputs(key, nonce);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(plaintext.Length, Array.MaxLength - GcmTagBytes);
        byte[] sealedBytes = new byte[plaintext.Length + GcmTagBytes];
        using var gcm = new AesGcm(key, GcmTagBytes);
        gcm.Encrypt(nonce, plaintext, sealedBytes.AsSpan(0, plaintext.Length), sealedBytes.AsSpan(plaintext.Length), aad);
        return sealedBytes;
    }

    /// <summary>Return plaintext only after authentication, or null for an invalid or absent tag.</summary>
    public static byte[]? Open(byte[] key, byte[] nonce, byte[] aad, byte[] sealedBytes)
    {
        RequireGcmInputs(key, nonce);
        if (sealedBytes.Length < GcmTagBytes)
            return null;
        int payloadLength = sealedBytes.Length - GcmTagBytes;
        byte[] plaintext = new byte[payloadLength];
        using var gcm = new AesGcm(key, GcmTagBytes);
        try
        {
            gcm.Decrypt(nonce, sealedBytes.AsSpan(0, payloadLength), sealedBytes.AsSpan(payloadLength), plaintext, aad);
            return plaintext;
        }
        catch (AuthenticationTagMismatchException)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            return null;
        }
    }

    private static void RequireGcmInputs(byte[] key, byte[] nonce)
    {
        RequireLength(nameof(key), key, 16);
        RequireLength(nameof(nonce), nonce, GcmNonceBytes);
    }

    private static void RequireLength(string parameter, byte[] bytes, int expected)
    {
        ArgumentNullException.ThrowIfNull(bytes, parameter);
        if (bytes.Length != expected)
            throw new ArgumentException($"Expected {expected} bytes.", parameter);
    }

    private static ArgumentException UnknownProfile(string profile) =>
        new($"Unsupported profile for this operation: {profile}", nameof(profile));
}
