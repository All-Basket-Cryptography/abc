using System;
using System.Collections.Generic;
using System.Numerics;

namespace Abc.Cryptography.Internal.Sponge;

/// <summary>Byte-oriented compositions from SP 800-185 and RFC 9861.</summary>
internal static class SpongeProfiles
{
    private const byte ShakeSuffix = 0x1f;
    private const byte CShakeSuffix = 0x04;
    private const int KtChunk = 8192;
    private static readonly byte[] Zeroes = new byte[168];
    private static ReadOnlySpan<byte> KtDivider => [3, 0, 0, 0, 0, 0, 0, 0];
    private static ReadOnlySpan<byte> KtEnd => [0xff, 0xff];

    internal static byte[] Cshake(
        int rate, ReadOnlySpan<byte> message, ReadOnlySpan<byte> name, ReadOnlySpan<byte> custom, int length)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        bool useShake = name.IsEmpty && custom.IsEmpty;
        KeccakSponge sponge = useShake ? new KeccakSponge(rate, 24) : Customized(rate, name, custom);
        sponge.Update(message);
        return sponge.Squeeze(useShake ? ShakeSuffix : CShakeSuffix, length);
    }

    internal static byte[] Kmac(
        int rate, ReadOnlySpan<byte> key, ReadOnlySpan<byte> message, ReadOnlySpan<byte> custom, int length, bool xof)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        KeccakSponge sponge = Customized(rate, "KMAC"u8, custom);
        try
        {
            long prefix = AbsorbInteger(sponge, rate, right: false) + AbsorbString(sponge, key);
            Pad(sponge, prefix, rate);
            sponge.Update(message);
            return Finish(sponge, length, xof);
        }
        finally
        {
            sponge.Reset();
        }
    }

    internal static byte[] TupleHash(
        int rate, IReadOnlyList<byte[]> tuple, ReadOnlySpan<byte> custom, int length, bool xof)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        KeccakSponge sponge = Customized(rate, "TupleHash"u8, custom);
        for (int i = 0; i < tuple.Count; i++)
            AbsorbString(sponge, tuple[i]);

        return Finish(sponge, length, xof);
    }

    internal static byte[] ParallelHash(
        int rate, ReadOnlySpan<byte> message, int blockSize, ReadOnlySpan<byte> custom, int length, bool xof)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(blockSize);
        KeccakSponge root = Customized(rate, "ParallelHash"u8, custom);
        AbsorbInteger(root, blockSize, right: false);
        var leaf = new KeccakSponge(rate, 24);
        int leafLength = 200 - rate;
        int blocks = 0;
        while (!message.IsEmpty)
        {
            int count = Math.Min(blockSize, message.Length);
            leaf.Update(message[..count]);
            root.Update(leaf.Squeeze(ShakeSuffix, leafLength));
            leaf.Reset();
            message = message[count..];
            blocks++;
        }
        AbsorbInteger(root, blocks, right: true);
        return Finish(root, length, xof);
    }

    internal static byte[] TurboShake(int rate, ReadOnlySpan<byte> message, int domain, int length)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);
        if (domain is < 1 or > 127)
            throw new ArgumentOutOfRangeException(nameof(domain), "TurboSHAKE domain must be in 1..127.");

        var sponge = new KeccakSponge(rate, 12);
        sponge.Update(message);
        return sponge.Squeeze((byte)domain, length);
    }

    internal static byte[] KangarooTwelve(int rate, ReadOnlySpan<byte> message, ReadOnlySpan<byte> custom, int length)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);
        Span<byte> encoded = stackalloc byte[9];
        encoded[0] = 0;
        int encodedSize = custom.IsEmpty ? 1 : EncodeInteger(encoded, custom.Length, right: true);
        ReadOnlySpan<byte> suffix = encoded[..encodedSize];
        long total = (long)message.Length + custom.Length + suffix.Length;
        var root = new KeccakSponge(rate, 12);
        if (total <= KtChunk)
        {
            root.Update(message);
            root.Update(custom);
            root.Update(suffix);
            return root.Squeeze(0x07, length);
        }

        var leaf = new KeccakSponge(rate, 12);
        int leafLength = 200 - rate;
        bool first = true;
        int used = 0;
        AbsorbTreeSegment(root, leaf, leafLength, ref first, ref used, message);
        AbsorbTreeSegment(root, leaf, leafLength, ref first, ref used, custom);
        AbsorbTreeSegment(root, leaf, leafLength, ref first, ref used, suffix);
        if (used != 0)
            root.Update(leaf.Squeeze(0x0b, leafLength));

        AbsorbInteger(root, (total - 1) / KtChunk, right: true);
        root.Update(KtEnd);
        return root.Squeeze(0x06, length);
    }

    private static void AbsorbTreeSegment(
        KeccakSponge root, KeccakSponge leaf, int leafLength, ref bool first, ref int used, ReadOnlySpan<byte> segment)
    {
        while (!segment.IsEmpty)
        {
            int count = Math.Min(KtChunk - used, segment.Length);
            (first ? root : leaf).Update(segment[..count]);
            segment = segment[count..];
            used += count;
            if (used != KtChunk)
                continue;

            if (first)
            {
                root.Update(KtDivider);
                first = false;
            }
            else
            {
                root.Update(leaf.Squeeze(0x0b, leafLength));
                leaf.Reset();
            }
            used = 0;
        }
    }

    private static KeccakSponge Customized(int rate, ReadOnlySpan<byte> name, ReadOnlySpan<byte> custom)
    {
        var sponge = new KeccakSponge(rate, 24);
        long prefix = AbsorbInteger(sponge, rate, right: false) + AbsorbString(sponge, name) + AbsorbString(sponge, custom);
        Pad(sponge, prefix, rate);
        return sponge;
    }

    private static byte[] Finish(KeccakSponge sponge, int length, bool xof)
    {
        AbsorbInteger(sponge, xof ? 0 : 8L * length, right: true);
        return sponge.Squeeze(CShakeSuffix, length);
    }

    private static long AbsorbString(KeccakSponge sponge, ReadOnlySpan<byte> value)
    {
        int prefix = AbsorbInteger(sponge, 8L * value.Length, right: false);
        sponge.Update(value);
        return (long)prefix + value.Length;
    }

    private static int AbsorbInteger(KeccakSponge sponge, long value, bool right)
    {
        Span<byte> encoded = stackalloc byte[9];
        int length = EncodeInteger(encoded, value, right);
        sponge.Update(encoded[..length]);
        return length;
    }

    private static int EncodeInteger(Span<byte> destination, long value, bool right)
    {
        int octets = Math.Max(1, (64 - BitOperations.LeadingZeroCount((ulong)value) + 7) / 8);
        int start = right ? 0 : 1;
        destination[right ? octets : 0] = (byte)octets;
        for (int i = start + octets - 1; i >= start; i--)
        {
            destination[i] = (byte)value;
            value >>= 8;
        }
        return octets + 1;
    }

    private static void Pad(KeccakSponge sponge, long prefix, int rate) =>
        sponge.Update(Zeroes.AsSpan(0, (int)((rate - prefix % rate) % rate)));
}
