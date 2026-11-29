using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Macs;
using Org.BouncyCastle.Crypto.Parameters;

namespace Abc.Cryptography.Internal.Interop;

/// <summary>Shared digest, byte-oriented HMAC, OTP, and derivation for .NET profiles.</summary>
public static class InteropProvider
{
    public static byte[] Run(int id, ReadOnlySpan<byte> key, ReadOnlySpan<byte> input,
        ReadOnlySpan<byte> context, ulong factor, int size)
    {
        IDigest digest = DigestFor(id);
        if (id <= 4)
        {
            byte[] output = new byte[digest.GetDigestSize()];
            digest.BlockUpdate(input);
            digest.DoFinal(output);
            return output;
        }
        if (id <= 12)
        {
            byte[] output = new byte[digest.GetDigestSize()];
            Authenticate(digest, key, input, output);
            return output;
        }
        if (id <= 16)
        {
            if (key.Length < 16 || size < 6 || size > 8)
                throw new ArgumentException("OTP requires at least 16 key bytes and 6 to 8 digits");
            return Otp(digest, key, id == 13 ? factor : factor / 30, size);
        }
        if (id == 17)
        {
            if (factor < 1 || factor > int.MaxValue || size < 1)
                throw new ArgumentException("PBKDF2 iterations and output size must be positive signed integers");
            return Rfc2898DeriveBytes.Pbkdf2(key, input, (int)factor, HashAlgorithmName.SHA1, size);
        }
        if (size < 0 || size > 255 * digest.GetDigestSize())
            throw new ArgumentOutOfRangeException(nameof(size), "HKDF output cannot exceed 255 digest blocks");
        return Hkdf(id, digest, key, input, context, size);
    }

    private static IDigest DigestFor(int id) => id switch
    {
        1 or 5 or 13 or 14 or 17 => new Sha1Digest(),
        2 or 6 or 20 => new SM3Digest(),
        3 or 7 => new RipeMD160Digest(),
        4 => new KeccakDigest(256),
        8 => new Sha224Digest(),
        9 => new Sha512tDigest(224),
        10 => new Sha512tDigest(256),
        11 => new Sha3Digest(224),
        12 => new Sha3Digest(384),
        15 => new Sha256Digest(),
        16 => new Sha512Digest(),
        18 => new Sha3Digest(256),
        19 => new Sha3Digest(512),
        _ => throw new ArgumentOutOfRangeException(nameof(id), "Unknown interoperability profile"),
    };

    private static HMac Keyed(IDigest digest, ReadOnlySpan<byte> key)
    {
        HMac mac = new(digest);
        mac.Init(new KeyParameter(key));
        return mac;
    }

    private static void Authenticate(IDigest digest, ReadOnlySpan<byte> key, ReadOnlySpan<byte> input,
        Span<byte> output)
    {
        HMac mac = Keyed(digest, key);
        mac.BlockUpdate(input);
        mac.DoFinal(output);
    }

    private static byte[] Otp(IDigest digest, ReadOnlySpan<byte> key, ulong counter, int digits)
    {
        Span<byte> moving = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(moving, counter);
        Span<byte> tag = stackalloc byte[digest.GetDigestSize()];
        try
        {
            Authenticate(digest, key, moving, tag);
            int offset = tag[^1] & 0x0f;
            uint value = BinaryPrimitives.ReadUInt32BigEndian(tag[offset..]) & 0x7fffffffu;
            byte[] output = new byte[digits];
            for (int i = digits - 1; i >= 0; --i)
            {
                output[i] = (byte)('0' + value % 10);
                value /= 10;
            }
            return output;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(tag);
        }
    }

    private static byte[] Hkdf(int id, IDigest digest, ReadOnlySpan<byte> ikm, ReadOnlySpan<byte> salt,
        ReadOnlySpan<byte> info, int size)
    {
        byte[] output = new byte[size];
        if (size == 0) return output;
        Span<byte> prk = stackalloc byte[digest.GetDigestSize()];
        Span<byte> step = stackalloc byte[prk.Length];
        try
        {
            Authenticate(digest, salt, ikm, prk);
            HMac mac = Keyed(DigestFor(id), prk);
            for (int offset = 0, block = 1; offset < size; ++block)
            {
                if (block != 1) mac.BlockUpdate(step);
                mac.BlockUpdate(info);
                mac.Update((byte)block);
                mac.DoFinal(step);
                int take = Math.Min(step.Length, size - offset);
                step[..take].CopyTo(output.AsSpan(offset));
                offset += take;
            }
            return output;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(prk);
            CryptographicOperations.ZeroMemory(step);
        }
    }
}
