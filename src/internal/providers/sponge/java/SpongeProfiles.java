package org.allbasket.abc.internal.sponge;

import java.nio.charset.StandardCharsets;
import org.allbasket.abc.hash.keccakp1600.KeccakSponge;

/** Byte-oriented compositions from SP 800-185 and RFC 9861. */
public final class SpongeProfiles {
    private static final int SHAKE_SUFFIX = 0x1f;
    private static final int CSHAKE_SUFFIX = 0x04;
    private static final int KT_CHUNK = 8192;
    private static final byte[] ZEROES = new byte[168];
    private static final byte[] KMAC = "KMAC".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] TUPLE_HASH = "TupleHash".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] PARALLEL_HASH = "ParallelHash".getBytes(StandardCharsets.US_ASCII);
    private static final byte[] KT_DIVIDER = {3, 0, 0, 0, 0, 0, 0, 0};
    private static final byte[] KT_END = {(byte) 0xff, (byte) 0xff};

    private SpongeProfiles() {}

    public static byte[] cshake(int rate, byte[] message, byte[] name, byte[] custom, int length) {
        checkLength(length);
        boolean useShake = name.length == 0 && custom.length == 0;
        KeccakSponge sponge = useShake ? new KeccakSponge(rate, 24) : customized(rate, name, custom);
        update(sponge, message);
        return sponge.squeeze(useShake ? SHAKE_SUFFIX : CSHAKE_SUFFIX, length);
    }

    public static byte[] kmac(int rate, byte[] key, byte[] message, byte[] custom, int length, boolean xof) {
        checkLength(length);
        KeccakSponge sponge = customized(rate, KMAC, custom);
        try {
            long prefix = absorbInteger(sponge, rate, false) + absorbString(sponge, key);
            pad(sponge, prefix, rate);
            update(sponge, message);
            return finish(sponge, length, xof);
        } finally {
            sponge.reset();
        }
    }

    public static byte[] tupleHash(int rate, byte[][] tuple, byte[] custom, int length, boolean xof) {
        checkLength(length);
        KeccakSponge sponge = customized(rate, TUPLE_HASH, custom);
        for (byte[] item : tuple) {
            absorbString(sponge, item);
        }
        return finish(sponge, length, xof);
    }

    public static byte[] parallelHash(
        int rate, byte[] message, int blockSize, byte[] custom, int length, boolean xof
    ) {
        checkLength(length);
        if (blockSize <= 0) {
            throw new IllegalArgumentException("ParallelHash block size must be positive");
        }
        KeccakSponge root = customized(rate, PARALLEL_HASH, custom);
        absorbInteger(root, blockSize, false);
        KeccakSponge leaf = new KeccakSponge(rate, 24);
        int leafLength = 200 - rate;
        int blocks = 0;
        for (int offset = 0; offset < message.length; blocks++) {
            int count = Math.min(blockSize, message.length - offset);
            leaf.update(message, offset, count);
            update(root, leaf.squeeze(SHAKE_SUFFIX, leafLength));
            leaf.reset();
            offset += count;
        }
        absorbInteger(root, blocks, true);
        return finish(root, length, xof);
    }

    public static byte[] turboShake(int rate, byte[] message, int domain, int length) {
        checkPositiveLength(length);
        if (domain < 1 || domain > 127) {
            throw new IllegalArgumentException("TurboSHAKE domain must be in 1..127");
        }
        KeccakSponge sponge = new KeccakSponge(rate, 12);
        update(sponge, message);
        return sponge.squeeze(domain, length);
    }

    public static byte[] kangarooTwelve(int rate, byte[] message, byte[] custom, int length) {
        checkPositiveLength(length);
        byte[] suffix = custom.length == 0 ? new byte[1] : encodeInteger(custom.length, true);
        long total = (long) message.length + custom.length + suffix.length;
        KeccakSponge root = new KeccakSponge(rate, 12);
        if (total <= KT_CHUNK) {
            update(root, message);
            update(root, custom);
            update(root, suffix);
            return root.squeeze(0x07, length);
        }

        KeccakSponge leaf = new KeccakSponge(rate, 12);
        int leafLength = 200 - rate;
        boolean first = true;
        int used = 0;
        for (byte[] segment : new byte[][] {message, custom, suffix}) {
            for (int offset = 0; offset < segment.length;) {
                int count = Math.min(KT_CHUNK - used, segment.length - offset);
                (first ? root : leaf).update(segment, offset, count);
                offset += count;
                used += count;
                if (used == KT_CHUNK) {
                    if (first) {
                        update(root, KT_DIVIDER);
                        first = false;
                    } else {
                        update(root, leaf.squeeze(0x0b, leafLength));
                        leaf.reset();
                    }
                    used = 0;
                }
            }
        }
        if (used != 0) {
            update(root, leaf.squeeze(0x0b, leafLength));
        }
        absorbInteger(root, (total - 1) / KT_CHUNK, true);
        update(root, KT_END);
        return root.squeeze(0x06, length);
    }

    private static KeccakSponge customized(int rate, byte[] name, byte[] custom) {
        KeccakSponge sponge = new KeccakSponge(rate, 24);
        long prefix = absorbInteger(sponge, rate, false) + absorbString(sponge, name) + absorbString(sponge, custom);
        pad(sponge, prefix, rate);
        return sponge;
    }

    private static byte[] finish(KeccakSponge sponge, int length, boolean xof) {
        absorbInteger(sponge, xof ? 0 : 8L * length, true);
        return sponge.squeeze(CSHAKE_SUFFIX, length);
    }

    private static long absorbString(KeccakSponge sponge, byte[] value) {
        int prefix = absorbInteger(sponge, 8L * value.length, false);
        update(sponge, value);
        return (long) prefix + value.length;
    }

    private static int absorbInteger(KeccakSponge sponge, long value, boolean right) {
        byte[] encoded = encodeInteger(value, right);
        update(sponge, encoded);
        return encoded.length;
    }

    private static byte[] encodeInteger(long value, boolean right) {
        int octets = Math.max(1, (64 - Long.numberOfLeadingZeros(value) + 7) / 8);
        byte[] result = new byte[octets + 1];
        int start = right ? 0 : 1;
        result[right ? octets : 0] = (byte) octets;
        for (int i = start + octets - 1; i >= start; i--) {
            result[i] = (byte) value;
            value >>>= 8;
        }
        return result;
    }

    private static void pad(KeccakSponge sponge, long prefix, int rate) {
        int padding = (int) ((rate - prefix % rate) % rate);
        sponge.update(ZEROES, 0, padding);
    }

    private static void update(KeccakSponge sponge, byte[] bytes) {
        sponge.update(bytes, 0, bytes.length);
    }

    private static void checkLength(int length) {
        if (length < 0) {
            throw new IllegalArgumentException("Output length must be nonnegative");
        }
    }

    static void checkPositiveLength(int length) {
        if (length <= 0) {
            throw new IllegalArgumentException("Output length must be positive");
        }
    }
}
