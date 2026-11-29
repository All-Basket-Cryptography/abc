package org.allbasket.abc.internal.interop;

import java.util.Arrays;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.KeccakDigest;
import org.bouncycastle.crypto.digests.RIPEMD160Digest;
import org.bouncycastle.crypto.digests.SHA1Digest;
import org.bouncycastle.crypto.digests.SHA224Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.digests.SHA512tDigest;
import org.bouncycastle.crypto.digests.SM3Digest;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.util.Pack;

/** Shared digest, byte-oriented HMAC, OTP, and derivation implementation for JVM profiles. */
public final class InteropProvider {
    private InteropProvider() {}

    public static byte[] run(int id, byte[] key, byte[] input, byte[] context, long factor, int size) {
        Digest digest = digestFor(id);
        if (id <= 4) {
            byte[] output = new byte[digest.getDigestSize()];
            digest.update(input, 0, input.length);
            digest.doFinal(output, 0);
            return output;
        }
        if (id <= 12) return authenticate(digest, key, input);
        if (id <= 16) {
            if (key.length < 16 || size < 6 || size > 8) {
                throw new IllegalArgumentException("OTP requires at least 16 key bytes and 6 to 8 digits");
            }
            // Java carries the 64-bit unsigned value as a signed long bit pattern.
            long counter = id == 13 ? factor : Long.divideUnsigned(factor, 30);
            return otp(digest, key, counter, size);
        }
        if (id == 17) {
            if (factor < 1 || factor > Integer.MAX_VALUE || size < 1) {
                throw new IllegalArgumentException("PBKDF2 iterations and output size must be positive signed integers");
            }
            return pbkdf2(digest, key, input, (int) factor, size);
        }
        if (size < 0 || size > 255 * digest.getDigestSize()) {
            throw new IllegalArgumentException("HKDF output cannot exceed 255 digest blocks");
        }
        return hkdf(id, digest, key, input, context, size);
    }

    private static Digest digestFor(int id) {
        return switch (id) {
            case 1, 5, 13, 14, 17 -> new SHA1Digest();
            case 2, 6, 20 -> new SM3Digest();
            case 3, 7 -> new RIPEMD160Digest();
            case 4 -> new KeccakDigest(256);
            case 8 -> new SHA224Digest();
            case 9 -> new SHA512tDigest(224);
            case 10 -> new SHA512tDigest(256);
            case 11 -> new SHA3Digest(224);
            case 12 -> new SHA3Digest(384);
            case 15 -> new SHA256Digest();
            case 16 -> new SHA512Digest();
            case 18 -> new SHA3Digest(256);
            case 19 -> new SHA3Digest(512);
            default -> throw new IllegalArgumentException("Unknown interoperability profile");
        };
    }

    private static HMac keyed(Digest digest, byte[] key) {
        HMac mac = new HMac(digest);
        KeyParameter parameter = new KeyParameter(key);
        try {
            mac.init(parameter);
            return mac;
        } finally {
            Arrays.fill(parameter.getKey(), (byte) 0);
        }
    }

    private static byte[] authenticate(Digest digest, byte[] key, byte[] input) {
        HMac mac = keyed(digest, key);
        byte[] output = new byte[mac.getMacSize()];
        mac.update(input, 0, input.length);
        mac.doFinal(output, 0);
        return output;
    }

    private static byte[] otp(Digest digest, byte[] key, long counter, int digits) {
        byte[] tag = authenticate(digest, key, Pack.longToBigEndian(counter));
        try {
            int offset = tag[tag.length - 1] & 0x0f;
            int value = Pack.bigEndianToInt(tag, offset) & 0x7fffffff;
            byte[] output = new byte[digits];
            for (int i = digits - 1; i >= 0; --i) {
                output[i] = (byte) ('0' + value % 10);
                value /= 10;
            }
            return output;
        } finally {
            Arrays.fill(tag, (byte) 0);
        }
    }

    private static byte[] pbkdf2(Digest digest, byte[] password, byte[] salt, int rounds, int size) {
        HMac mac = keyed(digest, password);
        byte[] output = new byte[size];
        byte[] step = new byte[mac.getMacSize()];
        byte[] accumulator = new byte[step.length];
        byte[] counter = new byte[4];
        try {
            for (int offset = 0, block = 1; offset < size; ++block) {
                Pack.intToBigEndian(block, counter, 0);
                mac.update(salt, 0, salt.length);
                mac.update(counter, 0, counter.length);
                mac.doFinal(step, 0);
                System.arraycopy(step, 0, accumulator, 0, step.length);
                for (int round = 1; round < rounds; ++round) {
                    mac.update(step, 0, step.length);
                    mac.doFinal(step, 0);
                    for (int i = 0; i < step.length; ++i) accumulator[i] ^= step[i];
                }
                int take = Math.min(step.length, size - offset);
                System.arraycopy(accumulator, 0, output, offset, take);
                offset += take;
            }
            return output;
        } finally {
            Arrays.fill(step, (byte) 0);
            Arrays.fill(accumulator, (byte) 0);
        }
    }

    private static byte[] hkdf(int id, Digest digest, byte[] ikm, byte[] salt, byte[] info, int size) {
        byte[] output = new byte[size];
        if (size == 0) return output;
        byte[] prk = authenticate(digest, salt, ikm);
        byte[] step = new byte[digest.getDigestSize()];
        try {
            HMac mac = keyed(digestFor(id), prk);
            for (int offset = 0, block = 1; offset < size; ++block) {
                if (block != 1) mac.update(step, 0, step.length);
                mac.update(info, 0, info.length);
                mac.update((byte) block);
                mac.doFinal(step, 0);
                int take = Math.min(step.length, size - offset);
                System.arraycopy(step, 0, output, offset, take);
                offset += take;
            }
            return output;
        } finally {
            Arrays.fill(prk, (byte) 0);
            Arrays.fill(step, (byte) 0);
        }
    }
}
