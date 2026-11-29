package org.allbasket.abc.aesaead;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.CCMBlockCipher;
import org.bouncycastle.crypto.modes.CCMModeCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.KeyParameter;

/** One-shot AES AEAD with 12-byte nonces and 16-byte tags. */
public final class AesAead {
    public static final int NONCE_BYTES = 12;
    public static final int TAG_BYTES = 16;
    public static final int MAX_CCM_PAYLOAD_BYTES = (1 << 24) - 1;
    public static final int MAX_GCM_PAYLOAD_BYTES = Integer.MAX_VALUE - TAG_BYTES;

    public enum Profile {
        AES192_GCM("aes192-gcm", 24, MAX_GCM_PAYLOAD_BYTES),
        AES128_CCM("aes128-ccm", 16, MAX_CCM_PAYLOAD_BYTES),
        AES192_CCM("aes192-ccm", 24, MAX_CCM_PAYLOAD_BYTES),
        AES256_CCM("aes256-ccm", 32, MAX_CCM_PAYLOAD_BYTES);

        private final String id;
        private final int keyBytes;
        private final int maximumPayload;

        Profile(String id, int keyBytes, int maximumPayload) {
            this.id = id;
            this.keyBytes = keyBytes;
            this.maximumPayload = maximumPayload;
        }

        public String id() {
            return id;
        }

        public int keyBytes() {
            return keyBytes;
        }

        public int maximumPayloadBytes() {
            return maximumPayload;
        }

        public static Profile fromId(String id) {
            for (Profile profile : values()) {
                if (profile.id.equals(id)) {
                    return profile;
                }
            }
            throw new IllegalArgumentException("Unknown AES AEAD profile");
        }
    }

    private AesAead() {}

    /** Encrypt to a new ciphertext-plus-tag array. Use each nonce once per key. */
    public static byte[] seal(Profile profile, byte[] key, byte[] nonce, byte[] aad, byte[] plaintext)
            throws GeneralSecurityException {
        requireInputs(profile, key, nonce, aad, plaintext);
        requirePayload(profile, plaintext.length);
        if (profile == Profile.AES192_GCM) {
            return gcm(Cipher.ENCRYPT_MODE, key, nonce, aad).doFinal(plaintext);
        }

        byte[] packet = new byte[plaintext.length + TAG_BYTES];
        try {
            ccmPacket(true, key, nonce, aad, plaintext, packet);
            return packet;
        } catch (InvalidCipherTextException error) {
            throw new GeneralSecurityException("AES-CCM encryption failed", error);
        }
    }

    /** Return fresh plaintext after authentication, or empty for an invalid or incomplete tag. */
    public static Optional<byte[]> open(Profile profile, byte[] key, byte[] nonce, byte[] aad, byte[] packet)
            throws GeneralSecurityException {
        requireInputs(profile, key, nonce, aad, packet);
        if (packet.length < TAG_BYTES) {
            return Optional.empty();
        }
        int plaintextLength = packet.length - TAG_BYTES;
        requirePayload(profile, plaintextLength);
        if (profile == Profile.AES192_GCM) {
            try {
                return Optional.of(gcm(Cipher.DECRYPT_MODE, key, nonce, aad).doFinal(packet));
            } catch (AEADBadTagException rejected) {
                return Optional.empty();
            }
        }

        byte[] plaintext = new byte[plaintextLength];
        boolean accepted = false;
        try {
            ccmPacket(false, key, nonce, aad, packet, plaintext);
            accepted = true;
            return Optional.of(plaintext);
        } catch (InvalidCipherTextException rejected) {
            return Optional.empty();
        } finally {
            if (!accepted) {
                Arrays.fill(plaintext, (byte) 0);
            }
        }
    }

    private static void requireInputs(Profile profile, byte[] key, byte[] nonce, byte[] aad, byte[] input) {
        Objects.requireNonNull(profile, "profile");
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(nonce, "nonce");
        Objects.requireNonNull(aad, "aad");
        Objects.requireNonNull(input, "input");
        if (key.length != profile.keyBytes) {
            throw new IllegalArgumentException("Wrong key length for AES AEAD profile");
        }
        if (nonce.length != NONCE_BYTES) {
            throw new IllegalArgumentException("AES AEAD requires a 12-byte nonce");
        }
    }

    private static void requirePayload(Profile profile, int length) {
        if (length > profile.maximumPayload) {
            throw new IllegalArgumentException("Payload exceeds the profile limit");
        }
    }

    private static Cipher gcm(int operation, byte[] key, byte[] nonce, byte[] aad)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding", "SunJCE");
        cipher.init(operation, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BYTES * 8, nonce));
        cipher.updateAAD(aad);
        return cipher;
    }

    private static void ccmPacket(boolean encrypt, byte[] key, byte[] nonce, byte[] aad,
                                  byte[] input, byte[] output) throws InvalidCipherTextException {
        CCMModeCipher cipher = CCMBlockCipher.newInstance(AESEngine.newInstance());
        cipher.init(encrypt, new AEADParameters(new KeyParameter(key), TAG_BYTES * 8, nonce, aad));
        int offset = cipher.processBytes(input, 0, input.length, output, 0);
        int size = offset + cipher.doFinal(output, offset);
        if (size != output.length) {
            throw new IllegalStateException("Unexpected AES-CCM output length");
        }
    }
}
