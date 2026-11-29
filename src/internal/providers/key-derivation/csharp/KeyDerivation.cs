using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using Algorithms = Abc.Cryptography.Algorithms;

namespace Abc.Cryptography.Internal.KeyDerivation;

/// <summary>Byte-oriented counter, one-step, X9.63, TLS and KMAC derivation.</summary>
internal static class KeyDerivation
{
    private const int MaxOutput = 0x1fffffff;
    private static ReadOnlySpan<byte> TlsPrefix => "tls13 "u8;

    internal enum Hash
    {
        Sha256,
        Sha384,
        Sha512,
        Sha3_256,
    }

    private enum Mode
    {
        CounterHmac,
        OneStep,
        OneStepHmac,
        X963,
    }

    internal static byte[] CounterHmac(Hash hash, ReadOnlySpan<byte> key, ReadOnlySpan<byte> fixedInfo, int length) =>
        Blocks(Mode.CounterHmac, hash, key, fixedInfo, default, length);

    internal static byte[] OneStep(Hash hash, ReadOnlySpan<byte> secret, ReadOnlySpan<byte> info, int length) =>
        Blocks(Mode.OneStep, hash, secret, info, default, length);

    internal static byte[] X963(Hash hash, ReadOnlySpan<byte> secret, ReadOnlySpan<byte> info, int length) =>
        Blocks(Mode.X963, hash, secret, info, default, length);

    internal static byte[] OneStepHmac(
        Hash hash, ReadOnlySpan<byte> secret, ReadOnlySpan<byte> info, ReadOnlySpan<byte> salt, int length) =>
        Blocks(Mode.OneStepHmac, hash, secret, info, salt, length);

    internal static byte[] TlsExpandLabel(
        Hash hash, ReadOnlySpan<byte> secret, ReadOnlySpan<byte> label, ReadOnlySpan<byte> context, int length)
    {
        int outputSize = OutputSize(hash);
        if (secret.Length != outputSize || length < 1 || length > 255 * outputSize ||
            label.Length is < 1 or > 249 || context.Length > 255)
            throw new ArgumentException("TLS Expand-Label parameters exceed their bounds.");

        int labelSize = TlsPrefix.Length + label.Length;
        Span<byte> info = stackalloc byte[4 + labelSize + context.Length];
        BinaryPrimitives.WriteUInt16BigEndian(info, (ushort)length);
        info[2] = (byte)labelSize;
        TlsPrefix.CopyTo(info[3..]);
        label.CopyTo(info[(3 + TlsPrefix.Length)..]);
        info[3 + labelSize] = (byte)context.Length;
        context.CopyTo(info[(4 + labelSize)..]);

        using var mac = new Primitive(hash, hmac: true, secret);
        Span<byte> block = stackalloc byte[outputSize];
        Span<byte> counter = stackalloc byte[1];
        var output = new byte[length];
        try
        {
            for (int offset = 0, index = 1; offset < length; index++)
            {
                if (index > 1)
                    mac.Append(block);
                mac.Append(info);
                counter[0] = (byte)index;
                mac.Append(counter);
                mac.Finish(block);
                offset += CopyBlock(block, output.AsSpan(offset));
            }
            return output;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(block);
        }
    }

    internal static byte[] Kmac(
        int strength, ReadOnlySpan<byte> key, ReadOnlySpan<byte> label, ReadOnlySpan<byte> context, int length)
    {
        Validate(key, length);
        if (key.Length < strength / 8)
            throw new ArgumentException("KMAC key is shorter than the derivation profile minimum.", nameof(key));

        return strength == 128
            ? Algorithms.Kmac128.Authenticate(key, context, label, length)
            : Algorithms.Kmac256.Authenticate(key, context, label, length);
    }

    private static byte[] Blocks(
        Mode mode, Hash hash, ReadOnlySpan<byte> secret, ReadOnlySpan<byte> info, ReadOnlySpan<byte> salt, int length)
    {
        Validate(secret, length);
        Span<byte> defaultSalt = stackalloc byte[136];
        defaultSalt.Clear();
        ReadOnlySpan<byte> macKey = mode switch
        {
            Mode.CounterHmac => secret,
            Mode.OneStepHmac => salt.IsEmpty ? defaultSalt[..BlockSize(hash)] : salt,
            _ => default,
        };
        bool hmac = mode is Mode.CounterHmac or Mode.OneStepHmac;
        using var primitive = new Primitive(hash, hmac, macKey);
        Span<byte> counter = stackalloc byte[4];
        Span<byte> block = stackalloc byte[OutputSize(hash)];
        var output = new byte[length];
        try
        {
            for (int offset = 0, index = 1; offset < length; index++)
            {
                BinaryPrimitives.WriteInt32BigEndian(counter, index);
                if (mode == Mode.X963)
                    primitive.Append(secret);
                primitive.Append(counter);
                if (mode is Mode.OneStep or Mode.OneStepHmac)
                    primitive.Append(secret);
                primitive.Append(info);
                primitive.Finish(block);
                offset += CopyBlock(block, output.AsSpan(offset));
            }
            return output;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(block);
        }
    }

    private static int CopyBlock(ReadOnlySpan<byte> block, Span<byte> remainder)
    {
        int take = Math.Min(block.Length, remainder.Length);
        block[..take].CopyTo(remainder);
        return take;
    }

    private static void Validate(ReadOnlySpan<byte> secret, int length)
    {
        if (secret.IsEmpty)
            throw new ArgumentException("KDF secret must be nonempty.", nameof(secret));
        if (length is < 1 or > MaxOutput)
            throw new ArgumentOutOfRangeException(nameof(length), "KDF output length must be in 1..0x1fffffff bytes.");
    }

    private static int OutputSize(Hash hash) => hash switch
    {
        Hash.Sha384 => 48,
        Hash.Sha512 => 64,
        _ => 32,
    };

    private static int BlockSize(Hash hash) => hash switch
    {
        Hash.Sha256 => 64,
        Hash.Sha3_256 => 136,
        _ => 128,
    };

    private static HashAlgorithmName AlgorithmName(Hash hash) => hash switch
    {
        Hash.Sha256 => HashAlgorithmName.SHA256,
        Hash.Sha384 => HashAlgorithmName.SHA384,
        Hash.Sha512 => HashAlgorithmName.SHA512,
        Hash.Sha3_256 => HashAlgorithmName.SHA3_256,
        _ => throw new ArgumentOutOfRangeException(nameof(hash)),
    };

    private sealed class Primitive : IDisposable
    {
        private readonly IncrementalHash? platform;
        private readonly KeccakSponge? sponge;
        private readonly byte[]? innerPad;
        private readonly byte[]? outerPad;

        public Primitive(Hash hash, bool hmac, ReadOnlySpan<byte> key)
        {
            if (hash != Hash.Sha3_256 || (hmac ? HMACSHA3_256.IsSupported : SHA3_256.IsSupported))
            {
                HashAlgorithmName name = AlgorithmName(hash);
                platform = hmac ? IncrementalHash.CreateHMAC(name, key) : IncrementalHash.CreateHash(name);
                return;
            }

            sponge = new KeccakSponge();
            if (!hmac)
                return;
            int width = BlockSize(hash);
            innerPad = new byte[width];
            outerPad = new byte[width];
            if (key.Length > width)
            {
                sponge.Update(key);
                byte[] compressed = sponge.Sha3Digest();
                compressed.CopyTo(innerPad, 0);
                CryptographicOperations.ZeroMemory(compressed);
                sponge.Reset();
            }
            else
            {
                key.CopyTo(innerPad);
            }
            for (int i = 0; i < width; i++)
            {
                outerPad[i] = (byte)(innerPad[i] ^ 0x5c);
                innerPad[i] ^= 0x36;
            }
            sponge.Update(innerPad);
        }

        public void Append(ReadOnlySpan<byte> bytes)
        {
            if (platform is not null)
                platform.AppendData(bytes);
            else
                sponge!.Update(bytes);
        }

        public void Finish(Span<byte> output)
        {
            if (platform is not null)
            {
                platform.GetHashAndReset(output);
                return;
            }

            byte[] digest = sponge!.Sha3Digest();
            sponge.Reset();
            if (outerPad is not null)
            {
                sponge.Update(outerPad);
                sponge.Update(digest);
                CryptographicOperations.ZeroMemory(digest);
                digest = sponge.Sha3Digest();
                sponge.Reset();
                sponge.Update(innerPad);
            }
            digest.CopyTo(output);
            CryptographicOperations.ZeroMemory(digest);
        }

        public void Dispose()
        {
            platform?.Dispose();
            sponge?.Reset();
            if (innerPad is not null)
                CryptographicOperations.ZeroMemory(innerPad);
            if (outerPad is not null)
                CryptographicOperations.ZeroMemory(outerPad);
        }
    }
}
