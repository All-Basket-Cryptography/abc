package org.allbasket.abc.internal.aesmodes;

import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Shared AES mode composition used by the Java and Kotlin SDKs. */
public final class AesModesProvider {
    private static final int BLOCK = 16;
    private static final int MAX_XTS = 1 << 24;
    private static final int MAX_INPUT = Integer.MAX_VALUE - 32;
    private static final int CBC = 0, CTR = 1, CMAC = 2, SIV = 3, KW = 4, KWP = 5, XTS = 6;

    private AesModesProvider() {}

    public static byte[] seal(int id, byte[] key, byte[] context, byte[] input) {
        return apply(id, key, context, input, true);
    }

    public static byte[] open(int id, byte[] key, byte[] context, byte[] input) {
        return apply(id, key, context, input, false);
    }

    private static byte[] apply(int id, byte[] key, byte[] context, byte[] input, boolean sealing) {
        if (id < 1 || id > 20 || key == null || context == null || input == null) {
            throw new IllegalArgumentException("invalid AES mode arguments");
        }
        int mode = id <= 18 ? (id - 1) / 3 : XTS;
        int keyBytes = id <= 18 ? 16 + 8 * ((id - 1) % 3) : id == 19 ? 16 : 32;
        boolean splitKey = mode == SIV || mode == XTS;
        int contextBytes = mode == CBC || mode == CTR || mode == XTS ? BLOCK : 0;
        int overhead = mode == SIV ? BLOCK : mode == KW ? 8 : mode == KWP ? 15 : 0;
        if (key.length != (splitKey ? 2 * keyBytes : keyBytes)
                || (mode != SIV && context.length != contextBytes)) {
            throw new IllegalArgumentException("invalid key or context length");
        }
        if (context.length > MAX_INPUT || input.length > MAX_INPUT + (sealing ? 0 : overhead)) {
            throw new IllegalArgumentException("AES input exceeds the supported length");
        }
        validateLength(mode, input.length, sealing);
        int direction = sealing ? Cipher.ENCRYPT_MODE : Cipher.DECRYPT_MODE;
        try {
            return switch (mode) {
                case CBC -> oneShot("AES/CBC/NoPadding", direction, key, context, input);
                case CTR -> {
                    checkCounter(context, input.length);
                    yield oneShot("AES/CTR/NoPadding", Cipher.ENCRYPT_MODE, key, context, input);
                }
                case CMAC -> cmac(ecb(key, Cipher.ENCRYPT_MODE), input);
                case SIV, XTS -> splitKeyApply(mode, key, keyBytes, context, input, direction);
                case KW -> oneShot("AES/KW/NoPadding", direction, key, null, input);
                case KWP -> oneShot("AES/KWP/NoPadding", direction, key, null, input);
                default -> throw new IllegalStateException("unreachable AES mode");
            };
        } catch (BadPaddingException | IllegalBlockSizeException rejected) {
            if (!sealing && (mode == KW || mode == KWP)) {
                throw new IllegalArgumentException("AES authentication failed");
            }
            throw new IllegalStateException("AES provider rejected an admitted input", rejected);
        } catch (GeneralSecurityException unavailable) {
            throw new IllegalStateException("AES provider operation failed", unavailable);
        }
    }

    private static void validateLength(int mode, int length, boolean sealing) {
        boolean valid = switch (mode) {
            case CBC -> length >= BLOCK && length % BLOCK == 0;
            case CMAC -> sealing;
            case SIV -> sealing || length >= BLOCK;
            case KW -> length % 8 == 0 && length >= (sealing ? 16 : 24);
            case KWP -> sealing ? length >= 1 : length >= 16 && length % 8 == 0;
            case XTS -> length >= BLOCK && length <= MAX_XTS;
            default -> true;
        };
        if (!valid) throw new IllegalArgumentException("invalid AES input length or direction");
    }

    private static void checkCounter(byte[] counter, int length) {
        int carry = length == 0 ? 0 : (length - 1) / BLOCK;
        for (int i = BLOCK - 1; i >= 0; --i) carry = ((counter[i] & 255) + carry) >>> 8;
        if (carry != 0) throw new IllegalArgumentException("AES-CTR counter range would repeat");
    }

    private static Cipher ecb(byte[] key, int direction) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/ECB/NoPadding");
        cipher.init(direction, new SecretKeySpec(key, "AES"));
        return cipher;
    }

    private static byte[] oneShot(String name, int direction, byte[] key, byte[] iv, byte[] data)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance(name);
        SecretKeySpec secret = new SecretKeySpec(key, "AES");
        if (iv == null) cipher.init(direction, secret);
        else cipher.init(direction, secret, new IvParameterSpec(iv));
        return cipher.doFinal(data);
    }

    private static void block(Cipher cipher, byte[] in, int offset, byte[] out)
            throws GeneralSecurityException {
        if (cipher.update(in, offset, BLOCK, out, 0) != BLOCK) {
            throw new IllegalStateException("AES provider buffered a complete ECB block");
        }
    }

    private static void timesX(byte[] value, boolean littleEndian) {
        int carry = 0;
        for (int i = 0; i < BLOCK; ++i) {
            int index = littleEndian ? i : BLOCK - 1 - i;
            int octet = value[index] & 255;
            value[index] = (byte) ((octet << 1) | carry);
            carry = octet >>> 7;
        }
        value[littleEndian ? 0 : BLOCK - 1] ^= (byte) (0x87 & -carry);
    }

    private static void xor(byte[] into, byte[] other) {
        for (int i = 0; i < BLOCK; ++i) into[i] ^= other[i];
    }

    private static byte[] cmac(Cipher cipher, byte[] message) throws GeneralSecurityException {
        byte[] subkey = new byte[BLOCK];
        byte[] state = new byte[BLOCK];
        byte[] work = new byte[BLOCK];
        try {
            block(cipher, state, 0, subkey);
            timesX(subkey, false);
            int finalOffset = message.length == 0 ? 0 : ((message.length - 1) / BLOCK) * BLOCK;
            for (int offset = 0; offset < finalOffset; offset += BLOCK) {
                for (int i = 0; i < BLOCK; ++i) work[i] = (byte) (state[i] ^ message[offset + i]);
                block(cipher, work, 0, state);
            }
            int tail = message.length - finalOffset;
            if (tail != BLOCK) {
                timesX(subkey, false);
                subkey[tail] ^= (byte) 0x80;
            }
            for (int i = 0; i < tail; ++i) subkey[i] ^= message[finalOffset + i];
            xor(subkey, state);
            block(cipher, subkey, 0, work);
            return work.clone();
        } finally {
            Arrays.fill(subkey, (byte) 0);
            Arrays.fill(state, (byte) 0);
            Arrays.fill(work, (byte) 0);
        }
    }

    private static byte[] syntheticIv(byte[] key, byte[] associated, byte[] plaintext)
            throws GeneralSecurityException {
        Cipher cipher = ecb(key, Cipher.ENCRYPT_MODE);
        byte[] combined = cmac(cipher, new byte[BLOCK]);
        byte[] tag = cmac(cipher, associated);
        byte[] finalInput = plaintext.length >= BLOCK ? plaintext.clone() : new byte[BLOCK];
        try {
            timesX(combined, false);
            xor(combined, tag);
            if (plaintext.length >= BLOCK) {
                int tail = plaintext.length - BLOCK;
                for (int i = 0; i < BLOCK; ++i) finalInput[tail + i] ^= combined[i];
            } else {
                System.arraycopy(plaintext, 0, finalInput, 0, plaintext.length);
                finalInput[plaintext.length] = (byte) 0x80;
                timesX(combined, false);
                xor(finalInput, combined);
            }
            return cmac(cipher, finalInput);
        } finally {
            Arrays.fill(combined, (byte) 0);
            Arrays.fill(tag, (byte) 0);
            Arrays.fill(finalInput, (byte) 0);
        }
    }

    private static byte[] siv(byte[] macKey, byte[] ctrKey, byte[] associated, byte[] input, boolean sealing)
            throws GeneralSecurityException {
        byte[] tag = sealing ? syntheticIv(macKey, associated, input) : Arrays.copyOf(input, BLOCK);
        byte[] counter = tag.clone();
        counter[8] &= 0x7f;
        counter[12] &= 0x7f;
        if (sealing) {
            byte[] encrypted = oneShot("AES/CTR/NoPadding", Cipher.ENCRYPT_MODE, ctrKey, counter, input);
            byte[] packet = Arrays.copyOf(tag, BLOCK + encrypted.length);
            System.arraycopy(encrypted, 0, packet, BLOCK, encrypted.length);
            return packet;
        }
        byte[] ciphertext = Arrays.copyOfRange(input, BLOCK, input.length);
        byte[] plaintext = oneShot("AES/CTR/NoPadding", Cipher.ENCRYPT_MODE, ctrKey, counter, ciphertext);
        boolean authenticated = false;
        try {
            authenticated = MessageDigest.isEqual(tag, syntheticIv(macKey, associated, plaintext));
            if (!authenticated) throw new IllegalArgumentException("AES authentication failed");
            return plaintext;
        } finally {
            if (!authenticated) Arrays.fill(plaintext, (byte) 0);
        }
    }

    private static byte[] splitKeyApply(int mode, byte[] key, int half, byte[] context, byte[] data, int direction)
            throws GeneralSecurityException {
        byte[] first = Arrays.copyOf(key, half);
        byte[] second = Arrays.copyOfRange(key, half, key.length);
        try {
            if (mode == SIV) return siv(first, second, context, data, direction == Cipher.ENCRYPT_MODE);
            if (MessageDigest.isEqual(first, second)) {
                throw new IllegalArgumentException("AES-XTS key halves must differ");
            }
            return xts(first, second, context, data, direction);
        } finally {
            Arrays.fill(first, (byte) 0);
            Arrays.fill(second, (byte) 0);
        }
    }

    private static void tweaked(Cipher dataCipher, byte[] data, int in, byte[] result, int out,
                                byte[] tweak, byte[] work, byte[] processed) throws GeneralSecurityException {
        for (int i = 0; i < BLOCK; ++i) work[i] = (byte) (data[in + i] ^ tweak[i]);
        block(dataCipher, work, 0, processed);
        for (int i = 0; i < BLOCK; ++i) result[out + i] = (byte) (processed[i] ^ tweak[i]);
    }

    private static byte[] xts(byte[] dataKey, byte[] tweakKey, byte[] context, byte[] data, int direction)
            throws GeneralSecurityException {
        Cipher dataCipher = ecb(dataKey, direction);
        byte[] tweak = new byte[BLOCK];
        byte[] work = new byte[BLOCK];
        byte[] processed = new byte[BLOCK];
        byte[] stolen = new byte[BLOCK];
        byte[] result = new byte[data.length];
        try {
            block(ecb(tweakKey, Cipher.ENCRYPT_MODE), context, 0, tweak);
            int tail = data.length % BLOCK;
            int regular = tail == 0 ? data.length : data.length - tail - BLOCK;
            for (int offset = 0; offset < regular; offset += BLOCK) {
                tweaked(dataCipher, data, offset, result, offset, tweak, work, processed);
                timesX(tweak, true);
            }
            if (tail != 0) {
                byte[] next = tweak.clone();
                timesX(next, true);
                boolean sealing = direction == Cipher.ENCRYPT_MODE;
                tweaked(dataCipher, data, regular, stolen, 0, sealing ? tweak : next, work, processed);
                System.arraycopy(stolen, 0, result, regular + BLOCK, tail);
                System.arraycopy(data, regular + BLOCK, stolen, 0, tail);
                tweaked(dataCipher, stolen, 0, result, regular, sealing ? next : tweak, work, processed);
            }
            return result;
        } finally {
            Arrays.fill(work, (byte) 0);
            Arrays.fill(processed, (byte) 0);
            Arrays.fill(stolen, (byte) 0);
        }
    }
}
