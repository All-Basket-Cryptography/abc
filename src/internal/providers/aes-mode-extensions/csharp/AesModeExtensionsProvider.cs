using System;
using System.Security.Cryptography;

namespace Abc.Cryptography.Internal.AesModeExtensions;

internal static class AesModeExtensionsProvider
{
    private const int Block = 16;
    private const int Nonce = 12;
    private const int Cs1 = 3;
    private const int Cs3 = 5;

    private static bool MatchesProfile(int profile, bool authenticating, int keyLength, int contextLength)
    {
        return profile is >= 1 and <= 21
            && (profile > 18) == authenticating
            && keyLength == Block + 8 * ((profile - 1) % 3)
            && contextLength == (authenticating ? Nonce : Block);
    }

    private static byte[] OutputFeedback(Aes aes, ReadOnlySpan<byte> iv, ReadOnlySpan<byte> input)
    {
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        using var transform = aes.CreateEncryptor();
        byte[] feedback = iv.ToArray();
        byte[] next = new byte[Block];
        byte[] result = new byte[input.Length];
        try
        {
            for (int offset = 0; offset < input.Length;)
            {
                transform.TransformBlock(feedback, 0, Block, next, 0);
                (feedback, next) = (next, feedback);
                int used = Math.Min(Block, input.Length - offset);
                for (int index = 0; index < used; index++)
                    result[offset + index] = (byte)(input[offset + index] ^ feedback[index]);
                offset += used;
            }
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(feedback);
            CryptographicOperations.ZeroMemory(next);
        }
    }

    private static byte[] SealStolen(Aes aes, int mode, ReadOnlySpan<byte> iv, ReadOnlySpan<byte> input,
                                      int tailWidth, int prefixSize)
    {
        int bodyLength = prefixSize + Block;
        byte[] body = aes.EncryptCbc(input[..bodyLength], iv, PaddingMode.None);
        Span<byte> padded = stackalloc byte[Block];
        Span<byte> last = stackalloc byte[Block];
        padded.Clear();
        input[bodyLength..].CopyTo(padded);
        try
        {
            aes.EncryptCbc(padded, body.AsSpan(prefixSize), last, PaddingMode.None);
            byte[] result = new byte[input.Length];
            body.AsSpan(0, prefixSize).CopyTo(result);
            int stolenAt = mode == Cs1 ? prefixSize : prefixSize + Block;
            int lastAt = mode == Cs1 ? prefixSize + tailWidth : prefixSize;
            body.AsSpan(prefixSize, tailWidth).CopyTo(result.AsSpan(stolenAt));
            last.CopyTo(result.AsSpan(lastAt));
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(padded);
        }
    }

    private static byte[] OpenStolen(Aes aes, int mode, ReadOnlySpan<byte> iv, ReadOnlySpan<byte> input,
                                      int tailWidth, int prefixSize)
    {
        int stolenAt = mode == Cs1 ? prefixSize : prefixSize + Block;
        int lastAt = mode == Cs1 ? prefixSize + tailWidth : prefixSize;
        var stolen = input.Slice(stolenAt, tailWidth);
        var last = input.Slice(lastAt, Block);
        byte[] body = new byte[tailWidth == Block ? input.Length : prefixSize + Block];
        byte[] result = new byte[input.Length];
        input[..prefixSize].CopyTo(body);
        stolen.CopyTo(body.AsSpan(prefixSize));
        if (tailWidth == Block)
        {
            last.CopyTo(body.AsSpan(prefixSize + Block));
            aes.DecryptCbc(body, iv, result, PaddingMode.None);
            return result;
        }

        // Undo the final block to reconstruct the missing CBC predecessor bytes.
        Span<byte> unmasked = stackalloc byte[Block];
        try
        {
            aes.DecryptEcb(last, unmasked, PaddingMode.None);
            unmasked[tailWidth..].CopyTo(body.AsSpan(prefixSize + tailWidth));
            aes.DecryptCbc(body, iv, result, PaddingMode.None);
            for (int index = 0; index < tailWidth; index++)
                result[prefixSize + Block + index] = (byte)(unmasked[index] ^ stolen[index]);
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(unmasked);
        }
    }

    private static byte[] Transform(int profile, ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv,
                                    ReadOnlySpan<byte> input, bool opening)
    {
        if (!MatchesProfile(profile, false, key.Length, iv.Length))
            throw new ArgumentException("Wrong AES profile, key length, or IV length");
        int mode = (profile - 1) / 3;
        int remainder = input.Length % Block;
        if (mode == 1 && remainder != 0)
            throw new ArgumentException("CFB128 requires complete 16-byte segments");
        if (mode >= Cs1 && input.Length < Block)
            throw new ArgumentException("CBC ciphertext stealing requires at least one block");
        if (input.IsEmpty) return Array.Empty<byte>();

        using var aes = Aes.Create();
        aes.SetKey(key);
        if (mode < 2)
        {
            int feedback = mode == 0 ? 8 : 128;
            return opening ? aes.DecryptCfb(input, iv, PaddingMode.None, feedback)
                           : aes.EncryptCfb(input, iv, PaddingMode.None, feedback);
        }
        if (mode == 2) return OutputFeedback(aes, iv, input);
        if (input.Length == Block || (remainder == 0 && mode != Cs3))
            return opening ? aes.DecryptCbc(input, iv, PaddingMode.None)
                           : aes.EncryptCbc(input, iv, PaddingMode.None);

        int tailWidth = remainder == 0 ? Block : remainder;
        int prefixSize = input.Length - Block - tailWidth;
        return opening ? OpenStolen(aes, mode, iv, input, tailWidth, prefixSize)
                       : SealStolen(aes, mode, iv, input, tailWidth, prefixSize);
    }

    internal static byte[] Seal(int profile, ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv,
                                ReadOnlySpan<byte> input)
        => Transform(profile, key, iv, input, false);

    internal static byte[] Open(int profile, ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv,
                                ReadOnlySpan<byte> input)
        => Transform(profile, key, iv, input, true);

    internal static byte[] Authenticate(int profile, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce,
                                        ReadOnlySpan<byte> aad)
    {
        if (!MatchesProfile(profile, true, key.Length, nonce.Length))
            throw new ArgumentException("Wrong AES-GMAC profile, key length, or nonce length");
        using var gcm = new AesGcm(key, Block);
        byte[] tag = new byte[Block];
        gcm.Encrypt(nonce, ReadOnlySpan<byte>.Empty, Span<byte>.Empty, tag, aad);
        return tag;
    }

    internal static bool Verify(int profile, ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce,
                                ReadOnlySpan<byte> aad, ReadOnlySpan<byte> tag)
    {
        if (tag.Length != Block || !MatchesProfile(profile, true, key.Length, nonce.Length)) return false;
        using var gcm = new AesGcm(key, Block);
        try
        {
            gcm.Decrypt(nonce, ReadOnlySpan<byte>.Empty, tag, Span<byte>.Empty, aad);
            return true;
        }
        catch (AuthenticationTagMismatchException)
        {
            return false;
        }
    }
}
