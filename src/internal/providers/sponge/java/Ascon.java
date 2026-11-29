package org.allbasket.abc.internal.sponge;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.ByteOrder;

/** The byte-aligned little-endian sponge from SP 800-232. */
public final class Ascon {
    private static final VarHandle WORD = MethodHandles.byteArrayViewVarHandle(long[].class, ByteOrder.LITTLE_ENDIAN);
    private static final long[] HASH_STATE = initialState(0x0000080100cc0002L);
    private static final long[] XOF_STATE = initialState(0x0000080000cc0003L);

    private Ascon() {}

    public static byte[] hash256(byte[] message) {
        return digest(HASH_STATE, message, 32);
    }

    public static byte[] xof128(byte[] message, int length) {
        SpongeProfiles.checkPositiveLength(length);
        return digest(XOF_STATE, message, length);
    }

    private static byte[] digest(long[] initial, byte[] message, int length) {
        long[] state = initial.clone();
        int offset = 0;
        while (message.length - offset >= Long.BYTES) {
            state[0] ^= (long) WORD.get(message, offset);
            permute(state);
            offset += Long.BYTES;
        }
        int tail = message.length - offset;
        long last = 1L << (8 * tail);
        for (int i = 0; i < tail; i++) {
            last |= (long) (message[offset + i] & 0xff) << (8 * i);
        }
        state[0] ^= last;
        permute(state);

        byte[] output = new byte[length];
        offset = 0;
        while (length - offset > Long.BYTES) {
            WORD.set(output, offset, state[0]);
            permute(state);
            offset += Long.BYTES;
        }
        for (int i = 0; i < length - offset; i++) {
            output[offset + i] = (byte) (state[0] >>> (8 * i));
        }
        return output;
    }

    private static long[] initialState(long iv) {
        long[] state = {iv, 0, 0, 0, 0};
        permute(state);
        return state;
    }

    private static void permute(long[] state) {
        long x0 = state[0], x1 = state[1], x2 = state[2], x3 = state[3], x4 = state[4];
        for (int round = 0; round < 12; round++) {
            x2 ^= 0xf0 - 0x0f * round;
            x0 ^= x4;
            x4 ^= x3;
            x2 ^= x1;
            long t0 = x0 ^ (~x1 & x2);
            long t1 = x1 ^ (~x2 & x3);
            long t2 = x2 ^ (~x3 & x4);
            long t3 = x3 ^ (~x4 & x0);
            long t4 = x4 ^ (~x0 & x1);
            t1 ^= t0;
            t0 ^= t4;
            t3 ^= t2;
            t2 = ~t2;
            x0 = diffuse(t0, 19, 28);
            x1 = diffuse(t1, 61, 39);
            x2 = diffuse(t2, 1, 6);
            x3 = diffuse(t3, 10, 17);
            x4 = diffuse(t4, 7, 41);
        }
        state[0] = x0;
        state[1] = x1;
        state[2] = x2;
        state[3] = x3;
        state[4] = x4;
    }

    private static long diffuse(long word, int first, int second) {
        return word ^ Long.rotateRight(word, first) ^ Long.rotateRight(word, second);
    }
}
