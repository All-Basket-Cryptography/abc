using System;
using System.Buffers.Binary;
using System.Numerics;

namespace Abc.Cryptography.Internal.Sponge;

/// <summary>The byte-aligned little-endian sponge from SP 800-232.</summary>
internal static class Ascon
{
    private static readonly ulong[] HashState = InitialState(0x0000080100cc0002);
    private static readonly ulong[] XofState = InitialState(0x0000080000cc0003);

    internal static byte[] Hash256(ReadOnlySpan<byte> message) => Digest(HashState, message, 32);

    internal static byte[] Xof128(ReadOnlySpan<byte> message, int length)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(length);
        return Digest(XofState, message, length);
    }

    private static byte[] Digest(ReadOnlySpan<ulong> initial, ReadOnlySpan<byte> message, int length)
    {
        Span<ulong> state = stackalloc ulong[5];
        initial.CopyTo(state);
        while (message.Length >= sizeof(ulong))
        {
            state[0] ^= BinaryPrimitives.ReadUInt64LittleEndian(message);
            Permute(state);
            message = message[sizeof(ulong)..];
        }
        ulong tail = 1UL << (8 * message.Length);
        for (int i = 0; i < message.Length; i++)
            tail |= (ulong)message[i] << (8 * i);

        state[0] ^= tail;
        Permute(state);
        var output = new byte[length];
        Span<byte> remaining = output;
        while (remaining.Length > sizeof(ulong))
        {
            BinaryPrimitives.WriteUInt64LittleEndian(remaining, state[0]);
            Permute(state);
            remaining = remaining[sizeof(ulong)..];
        }
        for (int i = 0; i < remaining.Length; i++)
            remaining[i] = (byte)(state[0] >> (8 * i));

        return output;
    }

    private static ulong[] InitialState(ulong iv)
    {
        ulong[] state = [iv, 0, 0, 0, 0];
        Permute(state);
        return state;
    }

    private static void Permute(Span<ulong> state)
    {
        ulong x0 = state[0], x1 = state[1], x2 = state[2], x3 = state[3], x4 = state[4];
        for (int round = 0; round < 12; round++)
        {
            x2 ^= (ulong)(0xf0 - 0x0f * round);
            x0 ^= x4;
            x4 ^= x3;
            x2 ^= x1;
            ulong t0 = x0 ^ (~x1 & x2);
            ulong t1 = x1 ^ (~x2 & x3);
            ulong t2 = x2 ^ (~x3 & x4);
            ulong t3 = x3 ^ (~x4 & x0);
            ulong t4 = x4 ^ (~x0 & x1);
            x0 = Diffuse(t0 ^ t4, 19, 28);
            x1 = Diffuse(t1 ^ t0, 61, 39);
            x2 = Diffuse(~t2, 1, 6);
            x3 = Diffuse(t3 ^ t2, 10, 17);
            x4 = Diffuse(t4, 7, 41);
        }
        state[0] = x0;
        state[1] = x1;
        state[2] = x2;
        state[3] = x3;
        state[4] = x4;
    }

    private static ulong Diffuse(ulong word, int first, int second) =>
        word ^ BitOperations.RotateRight(word, first) ^ BitOperations.RotateRight(word, second);
}
