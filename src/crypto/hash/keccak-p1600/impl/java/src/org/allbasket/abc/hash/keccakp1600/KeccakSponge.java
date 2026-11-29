package org.allbasket.abc.hash.keccakp1600;

import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.ByteOrder;
import java.util.Arrays;
import java.util.Objects;

/** Byte-oriented Keccak-p[1600] sponge with rates used by the SHAKE family. */
public final class KeccakSponge {
    public static final int RATE_BYTES = 136;
    private static final VarHandle WORD = MethodHandles.byteArrayViewVarHandle(long[].class, ByteOrder.LITTLE_ENDIAN);
    private static final int[] ROTATION = {
        0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39,
        41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
    };
    private static final int[] PI = {
        0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2, 12, 22,
        23, 8, 18, 3, 13, 14, 24, 9, 19, 4,
    };
    private static final long[] IOTA = {
        0x0000000000000001L, 0x0000000000008082L, 0x800000000000808aL, 0x8000000080008000L,
        0x000000000000808bL, 0x0000000080000001L, 0x8000000080008081L, 0x8000000000008009L,
        0x000000000000008aL, 0x0000000000000088L, 0x0000000080008009L, 0x000000008000000aL,
        0x000000008000808bL, 0x800000000000008bL, 0x8000000000008089L, 0x8000000000008003L,
        0x8000000000008002L, 0x8000000000000080L, 0x000000000000800aL, 0x800000008000000aL,
        0x8000000080008081L, 0x8000000000008080L, 0x0000000080000001L, 0x8000000080008008L,
    };

    private final long[] lanes = new long[25];
    private final Workspace workspace = new Workspace();
    private final byte[] pending;
    private final int rate;
    private final int rounds;
    private int used;

    public KeccakSponge() {
        this(RATE_BYTES, 24);
    }

    public KeccakSponge(int rate, int rounds) {
        if ((rate != 136 && rate != 168) || (rounds != 12 && rounds != 24)) {
            throw new IllegalArgumentException("Expected a rate of 136 or 168 bytes and 12 or 24 rounds");
        }
        this.rate = rate;
        this.rounds = rounds;
        this.pending = new byte[rate];
    }

    public void reset() {
        Arrays.fill(lanes, 0);
        Arrays.fill(pending, (byte) 0);
        workspace.clear();
        used = 0;
    }

    public void update(byte[] input, int start, int length) {
        Objects.checkFromIndexSize(start, length, input.length);
        int offset = start;
        int end = start + length;
        if (used != 0) {
            int count = Math.min(end - offset, rate - used);
            System.arraycopy(input, offset, pending, used, count);
            used += count;
            offset += count;
            if (used < rate) {
                return;
            }
            absorb(lanes, pending, 0);
        }
        while (end - offset >= rate) {
            absorb(lanes, input, offset);
            offset += rate;
        }
        used = end - offset;
        System.arraycopy(input, offset, pending, 0, used);
    }

    public byte[] sha3Digest() {
        byte[] digest = new byte[32];
        encode(finish(0x06), digest);
        return digest;
    }

    public Reader shakeReader() {
        return new Reader(finish(0x1f), rate, rounds);
    }

    public byte[] squeeze(int suffix, int length) {
        if (suffix < 1 || suffix > 127) {
            throw new IllegalArgumentException("Delimited suffix must be in 1..127");
        }
        Reader reader = new Reader(finish(suffix), rate, rounds);
        try {
            return reader.read(length);
        } finally {
            reader.clear();
        }
    }

    private long[] finish(int suffix) {
        byte[] block = pending.clone();
        Arrays.fill(block, used, rate, (byte) 0);
        block[used] = (byte) suffix;
        block[rate - 1] |= (byte) 0x80;
        long[] state = lanes.clone();
        absorb(state, block, 0);
        Arrays.fill(block, (byte) 0);
        return state;
    }

    private void absorb(long[] state, byte[] block, int offset) {
        for (int lane = 0; lane < rate / 8; lane++) {
            state[lane] ^= (long) WORD.get(block, offset + 8 * lane);
        }
        permute(state, rounds, workspace);
    }

    private static void encode(long[] state, byte[] block) {
        for (int lane = 0; lane < block.length / 8; lane++) {
            WORD.set(block, 8 * lane, state[lane]);
        }
    }

    /** Apply the 24 rounds to lanes in x + 5*y order. */
    public static void permute(long[] state) {
        permute(state, 24);
    }

    /** Apply the last 12 or all 24 Keccak-p[1600] rounds. */
    public static void permute(long[] state, int rounds) {
        if (rounds != 12 && rounds != 24) {
            throw new IllegalArgumentException("Keccak-p[1600] rounds must be 12 or 24");
        }
        permute(state, rounds, new Workspace());
    }

    private static void permute(long[] state, int rounds, Workspace workspace) {
        if (state.length != 25) {
            throw new IllegalArgumentException("Keccak-p[1600] requires 25 lanes");
        }
        long[] parity = workspace.parity;
        long[] theta = workspace.theta;
        long[] shuffled = workspace.shuffled;
        for (int round = IOTA.length - rounds; round < IOTA.length; round++) {
            for (int x = 0; x < 5; x++) {
                parity[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
            }
            for (int x = 0; x < 5; x++) {
                theta[x] = parity[(x + 4) % 5] ^ Long.rotateLeft(parity[(x + 1) % 5], 1);
            }
            for (int source = 0; source < 25; source++) {
                shuffled[PI[source]] = Long.rotateLeft(state[source] ^ theta[source % 5], ROTATION[source]);
            }
            for (int row = 0; row < 25; row += 5) {
                long a = shuffled[row];
                long b = shuffled[row + 1];
                long c = shuffled[row + 2];
                long d = shuffled[row + 3];
                long e = shuffled[row + 4];
                state[row] = a ^ (~b & c);
                state[row + 1] = b ^ (~c & d);
                state[row + 2] = c ^ (~d & e);
                state[row + 3] = d ^ (~e & a);
                state[row + 4] = e ^ (~a & b);
            }
            state[0] ^= IOTA[round];
        }
    }

    private static final class Workspace {
        final long[] parity = new long[5];
        final long[] theta = new long[5];
        final long[] shuffled = new long[25];

        void clear() {
            Arrays.fill(parity, 0);
            Arrays.fill(theta, 0);
            Arrays.fill(shuffled, 0);
        }
    }

    /** A sponge snapshot with an independent output cursor. */
    public static final class Reader {
        private final long[] lanes;
        private final byte[] block;
        private final int rounds;
        private final Workspace workspace = new Workspace();
        private int offset;

        private Reader(long[] lanes, int rate, int rounds) {
            this.lanes = lanes;
            this.rounds = rounds;
            this.block = new byte[rate];
            encode(lanes, block);
        }

        private void clear() {
            Arrays.fill(lanes, 0);
            Arrays.fill(block, (byte) 0);
            workspace.clear();
        }

        public byte[] read(int length) {
            if (length < 0) {
                throw new IllegalArgumentException("SHAKE length must be nonnegative");
            }
            byte[] result = new byte[length];
            readInto(result, 0, length);
            return result;
        }

        public void readInto(byte[] output, int start, int length) {
            Objects.checkFromIndexSize(start, length, output.length);
            int end = start + length;
            int cursor = start;
            while (cursor < end) {
                if (offset == block.length) {
                    permute(lanes, rounds, workspace);
                    encode(lanes, block);
                    offset = 0;
                }
                int count = Math.min(end - cursor, block.length - offset);
                System.arraycopy(block, offset, output, cursor, count);
                offset += count;
                cursor += count;
            }
        }
    }
}
