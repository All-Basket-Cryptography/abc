using System;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Abc.Cryptography.Internal.AesModes;

/// <summary>Shared AES mode composition for the .NET SDKs.</summary>
public static class AesModesProvider
{
    private const int BlockBytes = 16;
    private const int MaxXts = 1 << 24;
    private const int MaxInput = int.MaxValue - 32;
    private static ReadOnlySpan<byte> KwIv => [0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6, 0xa6];

    private enum Mode { Cbc, Ctr, Cmac, Siv, Kw, Kwp, Xts }

    public static byte[] Seal(int id, ReadOnlySpan<byte> key, ReadOnlySpan<byte> context, ReadOnlySpan<byte> input) =>
        Apply(id, key, context, input, true);

    public static byte[] Open(int id, ReadOnlySpan<byte> key, ReadOnlySpan<byte> context, ReadOnlySpan<byte> input) =>
        Apply(id, key, context, input, false);

    private static byte[] Apply(int id, ReadOnlySpan<byte> key, ReadOnlySpan<byte> context,
        ReadOnlySpan<byte> input, bool sealing)
    {
        if (id is < 1 or > 20)
            throw new ArgumentException("Invalid AES mode arguments.");
        Mode mode = id <= 18 ? (Mode)((id - 1) / 3) : Mode.Xts;
        int half = id <= 18 ? 16 + 8 * ((id - 1) % 3) : id == 19 ? 16 : 32;
        bool splitKey = mode is Mode.Siv or Mode.Xts;
        int contextBytes = mode is Mode.Cbc or Mode.Ctr or Mode.Xts ? BlockBytes : 0;
        int overhead = mode is Mode.Siv ? BlockBytes : mode is Mode.Kw ? 8 : mode is Mode.Kwp ? 15 : 0;
        if (key.Length != (splitKey ? 2 * half : half) || (mode != Mode.Siv && context.Length != contextBytes))
            throw new ArgumentException("Invalid key or context length.");
        if (context.Length > MaxInput || input.Length > MaxInput + (sealing ? 0 : overhead))
            throw new ArgumentException("AES input exceeds the supported length.");
        ValidateLength(mode, input.Length, sealing);
        if (mode == Mode.Siv)
            return Siv(key[..half], key[half..], context, input, sealing);
        if (mode == Mode.Xts)
        {
            if (CryptographicOperations.FixedTimeEquals(key[..half], key[half..]))
                throw new ArgumentException("AES-XTS key halves must differ.");
            return Xts(key[..half], key[half..], context, input, sealing);
        }
        using Aes aes = NewAes(key);
        return mode switch
        {
            Mode.Cbc => sealing ? aes.EncryptCbc(input, context, PaddingMode.None)
                : aes.DecryptCbc(input, context, PaddingMode.None),
            Mode.Ctr => CheckedCtr(aes, context, input),
            Mode.Cmac => Cmac(aes, input),
            Mode.Kw => KeyWrap(aes, input, sealing),
            Mode.Kwp => sealing ? aes.EncryptKeyWrapPadded(input) : aes.DecryptKeyWrapPadded(input),
            _ => throw new InvalidOperationException("Unreachable AES mode."),
        };
    }

    private static void ValidateLength(Mode mode, int length, bool sealing)
    {
        bool valid = mode switch
        {
            Mode.Cbc => length >= BlockBytes && length % BlockBytes == 0,
            Mode.Cmac => sealing,
            Mode.Siv => sealing || length >= BlockBytes,
            Mode.Kw => length % 8 == 0 && length >= (sealing ? 16 : 24),
            Mode.Kwp => sealing ? length >= 1 : length >= 16 && length % 8 == 0,
            Mode.Xts => length is >= BlockBytes and <= MaxXts,
            _ => true,
        };
        if (!valid) throw new ArgumentException("Invalid AES input length or direction.");
    }

    private static Aes NewAes(ReadOnlySpan<byte> key)
    {
        Aes aes = Aes.Create();
        try
        {
            aes.Mode = CipherMode.ECB;
            aes.Padding = PaddingMode.None;
            aes.SetKey(key);
            return aes;
        }
        catch
        {
            aes.Dispose();
            throw;
        }
    }

    // Reuse the provider's initialized ECB transform for block-composed modes.
    private sealed class BlockCipher : IDisposable
    {
        private readonly ICryptoTransform transform;
        private readonly byte[] source = new byte[BlockBytes];
        private readonly byte[] target = new byte[BlockBytes];

        internal BlockCipher(Aes aes, bool encrypt) => transform = encrypt ? aes.CreateEncryptor() : aes.CreateDecryptor();

        internal void Invoke(ReadOnlySpan<byte> input, Span<byte> output)
        {
            input.CopyTo(source);
            if (transform.TransformBlock(source, 0, BlockBytes, target, 0) != BlockBytes)
                throw new CryptographicException("AES provider buffered a complete ECB block.");
            target.CopyTo(output);
        }

        public void Dispose()
        {
            transform.Dispose();
            CryptographicOperations.ZeroMemory(source);
            CryptographicOperations.ZeroMemory(target);
        }
    }

    private static byte[] CheckedCtr(Aes aes, ReadOnlySpan<byte> counter, ReadOnlySpan<byte> data)
    {
        int carry = data.IsEmpty ? 0 : (data.Length - 1) / BlockBytes;
        for (int i = BlockBytes - 1; i >= 0; --i) carry = (counter[i] + carry) >> 8;
        if (carry != 0) throw new ArgumentException("AES-CTR counter range would repeat.");
        return Ctr(aes, counter, data);
    }

    private static byte[] Ctr(Aes aes, ReadOnlySpan<byte> counter, ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty) return [];
        const int batch = 256;
        Span<byte> next = stackalloc byte[BlockBytes];
        counter.CopyTo(next);
        byte[] blocks = new byte[batch];
        byte[] stream = new byte[batch];
        byte[] result = new byte[data.Length];
        using ICryptoTransform cipher = aes.CreateEncryptor();
        try
        {
            for (int offset = 0; offset < data.Length;)
            {
                int count = Math.Min(batch, data.Length - offset);
                int capacity = (count + BlockBytes - 1) / BlockBytes * BlockBytes;
                for (int index = 0; index < capacity; index += BlockBytes)
                {
                    next.CopyTo(blocks.AsSpan(index));
                    for (int i = BlockBytes - 1; i >= 0 && ++next[i] == 0; --i) { }
                }
                if (cipher.TransformBlock(blocks, 0, capacity, stream, 0) != capacity)
                    throw new CryptographicException("AES provider buffered complete CTR blocks.");
                for (int index = 0; index < count; ++index)
                    result[offset + index] = (byte)(data[offset + index] ^ stream[index]);
                offset += count;
            }
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(next);
            CryptographicOperations.ZeroMemory(blocks);
            CryptographicOperations.ZeroMemory(stream);
        }
    }

    private static void TimesX(Span<byte> value, bool littleEndian)
    {
        int carry = 0;
        for (int i = 0; i < BlockBytes; ++i)
        {
            int index = littleEndian ? i : BlockBytes - 1 - i;
            int octet = value[index];
            value[index] = (byte)((octet << 1) | carry);
            carry = octet >> 7;
        }
        value[littleEndian ? 0 : BlockBytes - 1] ^= (byte)(0x87 & -carry);
    }

    private static void Xor(Span<byte> input, ReadOnlySpan<byte> mask)
    {
        for (int i = 0; i < mask.Length; ++i) input[i] ^= mask[i];
    }

    private static byte[] Cmac(Aes aes, ReadOnlySpan<byte> message)
    {
        using var cipher = new BlockCipher(aes, true);
        byte[] tag = new byte[BlockBytes];
        Cmac(cipher, message, tag);
        return tag;
    }

    private static void Cmac(BlockCipher cipher, ReadOnlySpan<byte> message, Span<byte> tag)
    {
        Span<byte> subkey = stackalloc byte[BlockBytes];
        Span<byte> state = stackalloc byte[BlockBytes];
        state.Clear();
        try
        {
            cipher.Invoke(state, subkey);
            TimesX(subkey, false);
            while (message.Length > BlockBytes)
            {
                Xor(state, message[..BlockBytes]);
                cipher.Invoke(state, state);
                message = message[BlockBytes..];
            }
            if (message.Length != BlockBytes)
            {
                TimesX(subkey, false);
                subkey[message.Length] ^= 0x80;
            }
            Xor(state, subkey);
            Xor(state, message);
            cipher.Invoke(state, tag);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(subkey);
            CryptographicOperations.ZeroMemory(state);
        }
    }

    private static void SyntheticIv(BlockCipher cipher, ReadOnlySpan<byte> associated,
        ReadOnlySpan<byte> plaintext, Span<byte> tag)
    {
        Span<byte> combined = stackalloc byte[BlockBytes];
        Span<byte> padded = stackalloc byte[BlockBytes];
        padded.Clear();
        try
        {
            Cmac(cipher, padded, combined);
            TimesX(combined, false);
            Cmac(cipher, associated, tag);
            Xor(combined, tag);
            if (plaintext.Length >= BlockBytes)
            {
                byte[] input = plaintext.ToArray();
                try
                {
                    Xor(input.AsSpan(input.Length - BlockBytes), combined);
                    Cmac(cipher, input, tag);
                }
                finally { CryptographicOperations.ZeroMemory(input); }
            }
            else
            {
                plaintext.CopyTo(padded);
                padded[plaintext.Length] = 0x80;
                TimesX(combined, false);
                Xor(padded, combined);
                Cmac(cipher, padded, tag);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(combined);
            CryptographicOperations.ZeroMemory(padded);
        }
    }

    private static byte[] Siv(ReadOnlySpan<byte> macKey, ReadOnlySpan<byte> ctrKey,
        ReadOnlySpan<byte> associated, ReadOnlySpan<byte> input, bool sealing)
    {
        using Aes mac = NewAes(macKey);
        using var cmac = new BlockCipher(mac, true);
        using Aes ctr = NewAes(ctrKey);
        Span<byte> tag = stackalloc byte[BlockBytes];
        if (sealing) SyntheticIv(cmac, associated, input, tag);
        else input[..BlockBytes].CopyTo(tag);
        Span<byte> counter = stackalloc byte[BlockBytes];
        tag.CopyTo(counter);
        counter[8] &= 0x7f;
        counter[12] &= 0x7f;
        if (sealing)
        {
            byte[] body = Ctr(ctr, counter, input);
            byte[] packet = new byte[BlockBytes + body.Length];
            tag.CopyTo(packet);
            body.CopyTo(packet.AsSpan(BlockBytes));
            return packet;
        }
        byte[] plaintext = Ctr(ctr, counter, input[BlockBytes..]);
        bool authenticated = false;
        try
        {
            Span<byte> expected = stackalloc byte[BlockBytes];
            SyntheticIv(cmac, associated, plaintext, expected);
            authenticated = CryptographicOperations.FixedTimeEquals(tag, expected);
            if (!authenticated) throw new CryptographicException("AES authentication failed.");
            return plaintext;
        }
        finally
        {
            if (!authenticated) CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private static byte[] KeyWrap(Aes aes, ReadOnlySpan<byte> input, bool sealing)
    {
        using var cipher = new BlockCipher(aes, sealing);
        byte[] work = new byte[input.Length + (sealing ? 8 : 0)];
        if (sealing) KwIv.CopyTo(work);
        input.CopyTo(work.AsSpan(sealing ? 8 : 0));
        Span<byte> block = stackalloc byte[BlockBytes];
        Span<byte> a = work.AsSpan(0, 8);
        int count = work.Length / 8 - 1;
        bool returned = false;
        try
        {
            for (int round = 0; round < 6; ++round)
            {
                for (int index = 0; index < count; ++index)
                {
                    int j = sealing ? round : 5 - round;
                    int i = sealing ? index + 1 : count - index;
                    ulong t = (ulong)count * (ulong)j + (ulong)i;
                    Span<byte> r = work.AsSpan(i * 8, 8);
                    a.CopyTo(block);
                    r.CopyTo(block[8..]);
                    if (!sealing) XorWrapStep(block, t);
                    cipher.Invoke(block, block);
                    if (sealing) XorWrapStep(block, t);
                    block[..8].CopyTo(a);
                    block[8..].CopyTo(r);
                }
            }
            if (sealing)
            {
                returned = true;
                return work;
            }
            if (!CryptographicOperations.FixedTimeEquals(a, KwIv))
                throw new CryptographicException("AES authentication failed.");
            return work.AsSpan(8).ToArray();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(block);
            if (!returned) CryptographicOperations.ZeroMemory(work);
        }
    }

    private static void XorWrapStep(Span<byte> block, ulong step) =>
        BinaryPrimitives.WriteUInt64BigEndian(block, BinaryPrimitives.ReadUInt64BigEndian(block) ^ step);

    private static void Tweaked(BlockCipher cipher, ReadOnlySpan<byte> input, Span<byte> output,
        ReadOnlySpan<byte> tweak, Span<byte> work)
    {
        input[..BlockBytes].CopyTo(work);
        Xor(work, tweak);
        cipher.Invoke(work, work);
        Xor(work, tweak);
        work.CopyTo(output);
    }

    private static byte[] Xts(ReadOnlySpan<byte> dataKey, ReadOnlySpan<byte> tweakKey,
        ReadOnlySpan<byte> context, ReadOnlySpan<byte> source, bool sealing)
    {
        using Aes tweakAes = NewAes(tweakKey);
        using Aes dataAes = NewAes(dataKey);
        using var dataCipher = new BlockCipher(dataAes, sealing);
        Span<byte> tweak = stackalloc byte[BlockBytes];
        Span<byte> work = stackalloc byte[BlockBytes];
        Span<byte> stolen = stackalloc byte[BlockBytes];
        byte[] result = new byte[source.Length];
        try
        {
            tweakAes.EncryptEcb(context, tweak, PaddingMode.None);
            int tail = source.Length % BlockBytes;
            int regular = tail == 0 ? source.Length : source.Length - tail - BlockBytes;
            for (int offset = 0; offset < regular; offset += BlockBytes)
            {
                Tweaked(dataCipher, source[offset..], result.AsSpan(offset), tweak, work);
                TimesX(tweak, true);
            }
            if (tail != 0)
            {
                Span<byte> next = stackalloc byte[BlockBytes];
                tweak.CopyTo(next);
                TimesX(next, true);
                Tweaked(dataCipher, source[regular..], stolen, sealing ? tweak : next, work);
                stolen[..tail].CopyTo(result.AsSpan(regular + BlockBytes));
                source[(regular + BlockBytes)..].CopyTo(stolen);
                Tweaked(dataCipher, stolen, result.AsSpan(regular), sealing ? next : tweak, work);
            }
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(work);
            CryptographicOperations.ZeroMemory(stolen);
        }
    }
}
