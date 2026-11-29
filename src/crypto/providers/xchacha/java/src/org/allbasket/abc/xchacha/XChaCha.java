package org.allbasket.abc.xchacha;

import java.util.Arrays;
import java.util.Objects;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.engines.ChaChaEngine;
import org.bouncycastle.crypto.modes.XChaCha20Poly1305;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.params.ParametersWithIV;
import org.bouncycastle.util.Pack;

/** One-shot XChaCha profiles with a 256-bit key and a 192-bit nonce. */
public final class XChaCha {
    public static final int KEY_BYTES = 32;
    public static final int NONCE_BYTES = 24;
    public static final int TAG_BYTES = 16;
    public static final int MAX_AEAD_PAYLOAD = Integer.MAX_VALUE - TAG_BYTES;
    private static final long COUNTER_LIMIT = 1L << 32;

    private XChaCha() {}

    /** Return an owned stream-XOR result. This operation provides no authentication. */
    public static byte[] xor(byte[] key, byte[] nonce, long counter, byte[] input) {
        validate(key, nonce);
        Objects.requireNonNull(input, "input");
        if (counter < 0 || counter >= COUNTER_LIMIT || (input.length + 63L) / 64 > COUNTER_LIMIT - counter) {
            throw new IllegalArgumentException("Initial counter or input exceeds the uint32 block range");
        }
        byte[] subkey = hchacha(key, nonce);
        try {
            // The original layout's high counter word is the IETF layout's zero nonce word.
            ChaChaEngine engine = new ChaChaEngine();
            engine.init(true, new ParametersWithIV(new KeyParameter(subkey), nonce, 16, 8));
            if (counter != 0) {
                engine.seekTo(counter * 64);
            }
            byte[] output = new byte[input.length];
            engine.processBytes(input, 0, input.length, output, 0);
            return output;
        } finally {
            Arrays.fill(subkey, (byte) 0);
        }
    }

    /** Encrypt to an owned ciphertext followed by its 16-byte tag. */
    public static byte[] seal(byte[] key, byte[] nonce, byte[] aad, byte[] plaintext) {
        validate(key, nonce);
        Objects.requireNonNull(aad, "aad");
        Objects.requireNonNull(plaintext, "plaintext");
        if (plaintext.length > MAX_AEAD_PAYLOAD) {
            throw new IllegalArgumentException("Payload exceeds the one-shot AEAD limit");
        }
        byte[] packet = new byte[plaintext.length + TAG_BYTES];
        if (!crypt(true, key, nonce, aad, plaintext, packet)) {
            throw new IllegalStateException("Unexpected encryption failure");
        }
        return packet;
    }

    /** Return owned plaintext after authentication, or null for an invalid or incomplete tag. */
    public static byte[] open(byte[] key, byte[] nonce, byte[] aad, byte[] packet) {
        validate(key, nonce);
        Objects.requireNonNull(aad, "aad");
        Objects.requireNonNull(packet, "packet");
        if (packet.length < TAG_BYTES) {
            return null;
        }
        byte[] plaintext = new byte[packet.length - TAG_BYTES];
        boolean accepted = false;
        try {
            accepted = crypt(false, key, nonce, aad, packet, plaintext);
            return accepted ? plaintext : null;
        } finally {
            if (!accepted) {
                // Bouncy Castle can emit blocks before its final authentication check.
                Arrays.fill(plaintext, (byte) 0);
            }
        }
    }

    private static boolean crypt(boolean encrypt, byte[] key, byte[] nonce, byte[] aad,
                                  byte[] input, byte[] output) {
        try {
            XChaCha20Poly1305 cipher = new XChaCha20Poly1305();
            cipher.init(encrypt, new AEADParameters(new KeyParameter(key), TAG_BYTES * 8, nonce));
            cipher.processAADBytes(aad, 0, aad.length);
            int written = cipher.processBytes(input, 0, input.length, output, 0);
            written += cipher.doFinal(output, written);
            if (written != output.length) {
                throw new IllegalStateException("Unexpected AEAD output length");
            }
            return true;
        } catch (InvalidCipherTextException invalidTag) {
            return false;
        }
    }

    private static void validate(byte[] key, byte[] nonce) {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(nonce, "nonce");
        if (key.length != KEY_BYTES || nonce.length != NONCE_BYTES) {
            throw new IllegalArgumentException("XChaCha requires a 32-byte key and a 24-byte nonce");
        }
    }

    private static byte[] hchacha(byte[] key, byte[] nonce) {
        int[] state = {0x61707865, 0x3320646e, 0x79622d32, 0x6b206574, 0, 0, 0, 0,
                       0, 0, 0, 0, 0, 0, 0, 0};
        int[] block = new int[16];
        try {
            for (int index = 0; index < 8; index++) {
                state[4 + index] = Pack.littleEndianToInt(key, 4 * index);
            }
            for (int index = 0; index < 4; index++) {
                state[12 + index] = Pack.littleEndianToInt(nonce, 4 * index);
            }
            ChaChaEngine.chachaCore(20, state, block);
            byte[] subkey = new byte[KEY_BYTES];
            for (int index = 0; index < 4; index++) {
                // Undo ChaCha's feed-forward modulo 2^32 for HChaCha's selected words.
                Pack.intToLittleEndian(block[index] - state[index], subkey, 4 * index);
                Pack.intToLittleEndian(block[12 + index] - state[12 + index], subkey, 16 + 4 * index);
            }
            return subkey;
        } finally {
            Arrays.fill(state, 0);
            Arrays.fill(block, 0);
        }
    }
}
