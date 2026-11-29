using System;
using System.Buffers.Binary;
using System.Numerics;

namespace Abc.Cryptography;

/// <summary>Byte-oriented Keccak-p[1600] sponge with rates used by the SHAKE family.</summary>
public sealed class KeccakSponge
{
    public const int RateBytes = 136;
    private static readonly int[] Rotation =
    [
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39,
        41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
    ];
    private static readonly int[] Pi =
    [
        0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22,
        23, 8, 18, 3, 13, 14, 24, 9, 19, 4,
    ];
    private static readonly ulong[] Iota =
    [
        0x0000000000000001UL, 0x0000000000008082UL, 0x800000000000808aUL, 0x8000000080008000UL,
        0x000000000000808bUL, 0x0000000080000001UL, 0x8000000080008081UL, 0x8000000000008009UL,
        0x000000000000008aUL, 0x0000000000000088UL, 0x0000000080008009UL, 0x000000008000000aUL,
        0x000000008000808bUL, 0x800000000000008bUL, 0x8000000000008089UL, 0x8000000000008003UL,
        0x8000000000008002UL, 0x8000000000000080UL, 0x000000000000800aUL, 0x800000008000000aUL,
        0x8000000080008081UL, 0x8000000000008080UL, 0x0000000080000001UL, 0x8000000080008008UL,
    ];

    private readonly ulong[] lanes = new ulong[25];
    private readonly byte[] pending;
    private readonly int rate;
    private readonly int rounds;
    private int used;

    public KeccakSponge() : this(RateBytes, 24)
    {
    }

    public KeccakSponge(int rate, int rounds)
    {
        if (rate is not (136 or 168))
            throw new ArgumentOutOfRangeException(nameof(rate));
        if (rounds is not (12 or 24))
            throw new ArgumentOutOfRangeException(nameof(rounds));
        this.rate = rate;
        this.rounds = rounds;
        pending = new byte[rate];
    }

    public void Reset()
    {
        lanes.AsSpan().Clear();
        pending.AsSpan().Clear();
        used = 0;
    }

    public void Update(ReadOnlySpan<byte> input)
    {
        if (used != 0)
        {
            int count = Math.Min(input.Length, rate - used);
            input[..count].CopyTo(pending.AsSpan(used));
            used += count;
            if (used < rate)
                return;

            Absorb(lanes, pending);
            input = input[count..];
        }

        while (input.Length >= rate)
        {
            Absorb(lanes, input[..rate]);
            input = input[rate..];
        }
        input.CopyTo(pending);
        used = input.Length;
    }

    public byte[] Sha3Digest()
    {
        var digest = new byte[32];
        Encode(FinalizeLanes(0x06), digest);
        return digest;
    }

    public Reader ShakeReader() => new(FinalizeLanes(0x1f), rate, rounds);

    public byte[] Squeeze(byte suffix, int length)
    {
        if (suffix is < 1 or > 127)
            throw new ArgumentOutOfRangeException(nameof(suffix));
        var reader = new Reader(FinalizeLanes(suffix), rate, rounds);
        try
        {
            return reader.Read(length);
        }
        finally
        {
            reader.Clear();
        }
    }

    private ulong[] FinalizeLanes(byte suffix)
    {
        Span<byte> block = stackalloc byte[rate];
        block.Clear();
        pending.AsSpan(0, used).CopyTo(block);
        block[used] = suffix;
        block[^1] |= 0x80;
        ulong[] snapshot = (ulong[])lanes.Clone();
        Absorb(snapshot, block);
        block.Clear();
        return snapshot;
    }

    private void Absorb(Span<ulong> state, ReadOnlySpan<byte> block)
    {
        for (int lane = 0; lane < rate / 8; lane++)
            state[lane] ^= BinaryPrimitives.ReadUInt64LittleEndian(block[(8 * lane)..]);

        Permute(state, rounds);
    }

    private static void Encode(ReadOnlySpan<ulong> state, Span<byte> block)
    {
        for (int lane = 0; lane < block.Length / 8; lane++)
            BinaryPrimitives.WriteUInt64LittleEndian(block[(8 * lane)..], state[lane]);
    }

    /// <summary>Apply the 24 rounds to lanes in x + 5*y order.</summary>
    public static void Permute(Span<ulong> state) => Permute(state, 24);

    /// <summary>Apply the last 12 or all 24 Keccak-p[1600] rounds.</summary>
    public static void Permute(Span<ulong> state, int rounds)
    {
        if (rounds is not (12 or 24))
            throw new ArgumentOutOfRangeException(nameof(rounds));
        if (state.Length != 25)
            throw new ArgumentException("Keccak-p[1600] requires 25 lanes", nameof(state));

        Span<ulong> parity = stackalloc ulong[5];
        Span<ulong> theta = stackalloc ulong[5];
        Span<ulong> shuffled = stackalloc ulong[25];
        for (int round = Iota.Length - rounds; round < Iota.Length; round++)
        {
            for (int x = 0; x < 5; x++)
                parity[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];

            for (int x = 0; x < 5; x++)
                theta[x] = parity[(x + 4) % 5] ^ BitOperations.RotateLeft(parity[(x + 1) % 5], 1);

            for (int source = 0; source < 25; source++)
                shuffled[Pi[source]] = BitOperations.RotateLeft(state[source] ^ theta[source % 5], Rotation[source]);

            for (int row = 0; row < 25; row += 5)
            {
                ulong a = shuffled[row];
                ulong b = shuffled[row + 1];
                ulong c = shuffled[row + 2];
                ulong d = shuffled[row + 3];
                ulong e = shuffled[row + 4];
                state[row] = a ^ (~b & c);
                state[row + 1] = b ^ (~c & d);
                state[row + 2] = c ^ (~d & e);
                state[row + 3] = d ^ (~e & a);
                state[row + 4] = e ^ (~a & b);
            }
            state[0] ^= Iota[round];
        }
    }

    /// <summary>A sponge snapshot with an independent output cursor.</summary>
    public sealed class Reader
    {
        private readonly ulong[] lanes;
        private readonly byte[] block;
        private readonly int rounds;
        private int offset;

        internal Reader(ulong[] lanes, int rate, int rounds)
        {
            this.lanes = lanes;
            this.rounds = rounds;
            block = new byte[rate];
            Encode(lanes, block);
        }

        internal void Clear()
        {
            lanes.AsSpan().Clear();
            block.AsSpan().Clear();
        }

        public byte[] Read(int length)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(length);
            var result = new byte[length];
            ReadInto(result);
            return result;
        }

        public void ReadInto(Span<byte> destination)
        {
            while (!destination.IsEmpty)
            {
                if (offset == block.Length)
                {
                    Permute(lanes, rounds);
                    Encode(lanes, block);
                    offset = 0;
                }
                int count = Math.Min(destination.Length, block.Length - offset);
                block.AsSpan(offset, count).CopyTo(destination);
                offset += count;
                destination = destination[count..];
            }
        }
    }
}
