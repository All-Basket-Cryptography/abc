package org.allbasket.abc.internal.aesmodeextensions;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** AES mode compositions on the JDK cryptography provider. */
public final class AesModeExtensionsProvider {
    private static final int BLOCK = 16;
    private static final int NONCE = 12;
    private static final int[] KEY_WIDTHS = {16, 24, 32};
    private static final String[] FEEDBACK = {"CFB8", "CFB128", "OFB128"};
    private static final int CS1 = 3;
    private static final int CS3 = 5;
    private static final byte[] EMPTY = new byte[0];

    private AesModeExtensionsProvider() {}

    private static int mode(int profile, byte[] key, byte[] context, byte[] input, boolean authenticating) {
        if (profile < 1 || profile > 21 || (profile > 18) != authenticating) {
            throw new IllegalArgumentException("Unknown AES mode");
        }
        if (key == null || key.length != KEY_WIDTHS[(profile - 1) % 3]) {
            throw new IllegalArgumentException("Wrong AES key length");
        }
        if (context == null || context.length != (authenticating ? NONCE : BLOCK)) {
            throw new IllegalArgumentException(authenticating ? "Expected a 12-byte GMAC nonce" : "Expected a 16-byte AES IV");
        }
        if (input == null) throw new IllegalArgumentException("Expected input bytes");
        int mode = (profile - 1) / 3;
        if (mode == 1 && input.length % BLOCK != 0) {
            throw new IllegalArgumentException("CFB128 requires complete 16-byte segments");
        }
        if (mode >= CS1 && mode <= CS3 && input.length < BLOCK) {
            throw new IllegalArgumentException("CBC ciphertext stealing requires at least one block");
        }
        return mode;
    }

    private static Cipher start(String mode, SecretKeySpec key, byte[] iv, boolean opening)
            throws GeneralSecurityException {
        var cipher = Cipher.getInstance("AES/" + mode + "/NoPadding");
        int direction = opening ? Cipher.DECRYPT_MODE : Cipher.ENCRYPT_MODE;
        if (iv == null) cipher.init(direction, key);
        else cipher.init(direction, key, new IvParameterSpec(iv));
        return cipher;
    }

    private static byte[] sealStolen(int mode, SecretKeySpec key, byte[] iv, byte[] input,
                                     int tailWidth, int prefixSize) throws GeneralSecurityException {
        var cipher = start("CBC", key, iv, false);
        byte[] tail = new byte[BLOCK];
        System.arraycopy(input, input.length - tailWidth, tail, 0, tailWidth);
        try {
            byte[] body = cipher.update(input, 0, prefixSize + BLOCK);
            byte[] last = cipher.doFinal(tail);
            byte[] output = new byte[input.length];
            System.arraycopy(body, 0, output, 0, prefixSize);
            int stolenAt = mode == CS1 ? prefixSize : prefixSize + BLOCK;
            int lastAt = mode == CS1 ? prefixSize + tailWidth : prefixSize;
            System.arraycopy(body, prefixSize, output, stolenAt, tailWidth);
            System.arraycopy(last, 0, output, lastAt, BLOCK);
            return output;
        } finally {
            Arrays.fill(tail, (byte) 0);
        }
    }

    private static byte[] openStolen(int mode, SecretKeySpec key, byte[] iv, byte[] input,
                                     int tailWidth, int prefixSize) throws GeneralSecurityException {
        int stolenAt = mode == CS1 ? prefixSize : prefixSize + BLOCK;
        int lastAt = mode == CS1 ? prefixSize + tailWidth : prefixSize;
        var cipher = start("CBC", key, iv, true);
        byte[] output = new byte[input.length];
        int written = prefixSize > 0 ? cipher.update(input, 0, prefixSize, output, 0) : 0;
        if (tailWidth == BLOCK) {
            written += cipher.update(input, stolenAt, BLOCK, output, written);
            cipher.doFinal(input, lastAt, BLOCK, output, written);
            return output;
        }

        // The zero-padded plaintext tail reveals the untransmitted suffix of its CBC predecessor.
        byte[] unmasked = start("ECB", key, null, true).doFinal(input, lastAt, BLOCK);
        byte[] predecessor = unmasked.clone();
        System.arraycopy(input, stolenAt, predecessor, 0, tailWidth);
        try {
            cipher.doFinal(predecessor, 0, BLOCK, output, written);
            for (int index = 0; index < tailWidth; index++) {
                output[prefixSize + BLOCK + index] = (byte) (unmasked[index] ^ input[stolenAt + index]);
            }
            return output;
        } finally {
            Arrays.fill(unmasked, (byte) 0);
            Arrays.fill(predecessor, (byte) 0);
        }
    }

    private static byte[] transform(int profile, byte[] key, byte[] iv, byte[] input, boolean opening) {
        int mode = mode(profile, key, iv, input, false);
        if (input.length == 0) return EMPTY;
        var aes = new SecretKeySpec(key, "AES");
        try {
            if (mode < CS1) return start(FEEDBACK[mode], aes, iv, opening).doFinal(input);
            int remainder = input.length % BLOCK;
            if (input.length == BLOCK || (remainder == 0 && mode != CS3)) {
                return start("CBC", aes, iv, opening).doFinal(input);
            }
            int tailWidth = remainder == 0 ? BLOCK : remainder;
            int prefixSize = input.length - BLOCK - tailWidth;
            return opening ? openStolen(mode, aes, iv, input, tailWidth, prefixSize)
                           : sealStolen(mode, aes, iv, input, tailWidth, prefixSize);
        } catch (GeneralSecurityException error) {
            throw new IllegalStateException("JDK AES operation failed", error);
        }
    }

    private static Cipher gmac(byte[] key, byte[] nonce, byte[] aad, boolean verifying)
            throws GeneralSecurityException {
        var cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(verifying ? Cipher.DECRYPT_MODE : Cipher.ENCRYPT_MODE,
            new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(aad);
        return cipher;
    }

    public static byte[] seal(int profile, byte[] key, byte[] iv, byte[] input) {
        return transform(profile, key, iv, input, false);
    }

    public static byte[] open(int profile, byte[] key, byte[] iv, byte[] input) {
        return transform(profile, key, iv, input, true);
    }

    public static byte[] authenticate(int profile, byte[] key, byte[] nonce, byte[] aad) {
        mode(profile, key, nonce, aad, true);
        try {
            return gmac(key, nonce, aad, false).doFinal();
        } catch (GeneralSecurityException error) {
            throw new IllegalStateException("JDK GMAC operation failed", error);
        }
    }

    public static boolean verify(int profile, byte[] key, byte[] nonce, byte[] aad, byte[] tag) {
        if (tag == null || tag.length != BLOCK) return false;
        try {
            mode(profile, key, nonce, aad, true);
            gmac(key, nonce, aad, true).doFinal(tag);
            return true;
        } catch (AEADBadTagException | IllegalArgumentException mismatch) {
            return false;
        } catch (GeneralSecurityException error) {
            throw new IllegalStateException("JDK GMAC operation failed", error);
        }
    }
}
