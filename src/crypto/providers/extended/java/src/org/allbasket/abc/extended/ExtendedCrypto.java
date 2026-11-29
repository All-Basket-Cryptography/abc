package org.allbasket.abc.extended;

import java.security.GeneralSecurityException;
import java.util.Optional;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.digests.Blake2sDigest;
import org.bouncycastle.crypto.digests.SHA224Digest;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.digests.SHA512tDigest;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.crypto.params.KeyParameter;

/** Byte-oriented entry points over Bouncy Castle and the JDK's SunJCE provider. */
public final class ExtendedCrypto {
    private static final int AES_BLOCK_BYTES = 16;
    private static final int GCM_NONCE_BYTES = 12;
    private static final int GCM_TAG_BYTES = 16;

    private ExtendedCrypto() {}

    public static byte[] digest(String profile, byte[] input) {
        Digest state = switch (profile) {
            case "sha224" -> new SHA224Digest();
            case "sha384" -> new SHA384Digest();
            case "sha512-224" -> new SHA512tDigest(224);
            case "sha512-256" -> new SHA512tDigest(256);
            case "sha3-224" -> new SHA3Digest(224);
            case "sha3-384" -> new SHA3Digest(384);
            case "sha3-512" -> new SHA3Digest(512);
            case "blake2s" -> new Blake2sDigest(256);
            default -> throw unknownProfile(profile);
        };
        state.update(input, 0, input.length);
        byte[] output = new byte[state.getDigestSize()];
        state.doFinal(output, 0);
        return output;
    }

    public static byte[] shake128(byte[] input, int length) {
        if (length < 0) {
            throw new IllegalArgumentException("SHAKE128 output length must be non-negative");
        }
        SHAKEDigest state = new SHAKEDigest(128);
        state.update(input, 0, input.length);
        byte[] output = new byte[length];
        state.doFinal(output, 0, output.length);
        return output;
    }

    public static byte[] authenticate(String profile, byte[] key, byte[] input) {
        Digest hash = switch (profile) {
            case "hmac-sha384" -> new SHA384Digest();
            case "hmac-sha512" -> new SHA512Digest();
            case "hmac-sha3-256" -> new SHA3Digest(256);
            case "hmac-sha3-512" -> new SHA3Digest(512);
            default -> throw unknownProfile(profile);
        };
        HMac mac = new HMac(hash);
        mac.init(new KeyParameter(key));
        mac.update(input, 0, input.length);
        byte[] output = new byte[mac.getMacSize()];
        mac.doFinal(output, 0);
        return output;
    }

    public static byte[] hkdf(String profile, byte[] inputKeyMaterial, byte[] salt, byte[] info, int length) {
        Digest hash = switch (profile) {
            case "hkdf-sha384" -> new SHA384Digest();
            case "hkdf-sha512" -> new SHA512Digest();
            default -> throw unknownProfile(profile);
        };
        if (length < 0 || length > 255 * hash.getDigestSize()) {
            throw new IllegalArgumentException("HKDF output length exceeds its profile bounds");
        }
        HKDFBytesGenerator generator = new HKDFBytesGenerator(hash);
        generator.init(new HKDFParameters(inputKeyMaterial, salt, info));
        byte[] output = new byte[length];
        generator.generateBytes(output, 0, output.length);
        return output;
    }

    public static byte[] pbkdf2(String profile, byte[] password, byte[] salt, int iterations, int length) {
        Digest hash = switch (profile) {
            case "pbkdf2-hmac-sha384" -> new SHA384Digest();
            case "pbkdf2-hmac-sha512" -> new SHA512Digest();
            default -> throw unknownProfile(profile);
        };
        if (iterations < 1 || length < 1 || length > Integer.MAX_VALUE / Byte.SIZE) {
            throw new IllegalArgumentException("PBKDF2 requires positive iterations and an in-range byte length");
        }
        PKCS5S2ParametersGenerator generator = new PKCS5S2ParametersGenerator(hash);
        generator.init(password, salt, iterations);
        return ((KeyParameter) generator.generateDerivedParameters(length * Byte.SIZE)).getKey();
    }

    public static byte[] encryptBlock(String profile, byte[] key, byte[] block) {
        return cipherBlock(Cipher.ENCRYPT_MODE, profile, key, block);
    }

    public static byte[] decryptBlock(String profile, byte[] key, byte[] block) {
        return cipherBlock(Cipher.DECRYPT_MODE, profile, key, block);
    }

    private static byte[] cipherBlock(int mode, String profile, byte[] key, byte[] block) {
        int keyLength = switch (profile) {
            case "aes128" -> 16;
            case "aes192" -> 24;
            default -> throw unknownProfile(profile);
        };
        requireLength("AES key", key, keyLength);
        requireLength("AES block", block, AES_BLOCK_BYTES);
        try {
            Cipher cipher = Cipher.getInstance("AES/ECB/NoPadding", "SunJCE");
            cipher.init(mode, new SecretKeySpec(key, "AES"));
            return cipher.doFinal(block);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SunJCE AES block operation failed", e);
        }
    }

    /** Seal to ciphertext followed by a 16-byte tag. Callers allocate a unique nonce per key. */
    public static byte[] seal(byte[] key, byte[] nonce, byte[] aad, byte[] plaintext) {
        requireGcmInputs(key, nonce);
        if (plaintext.length > Integer.MAX_VALUE - GCM_TAG_BYTES) {
            throw new IllegalArgumentException("AES-GCM ciphertext and tag exceed the array size range");
        }
        try {
            return gcm(Cipher.ENCRYPT_MODE, key, nonce, aad).doFinal(plaintext);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SunJCE AES-GCM seal failed", e);
        }
    }

    /** Return plaintext only after authentication, or empty for an invalid tag or missing tag bytes. */
    public static Optional<byte[]> open(byte[] key, byte[] nonce, byte[] aad, byte[] sealed) {
        requireGcmInputs(key, nonce);
        if (sealed.length < GCM_TAG_BYTES) {
            return Optional.empty();
        }
        try {
            return Optional.of(gcm(Cipher.DECRYPT_MODE, key, nonce, aad).doFinal(sealed));
        } catch (AEADBadTagException e) {
            return Optional.empty();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("SunJCE AES-GCM open failed", e);
        }
    }

    private static Cipher gcm(int mode, byte[] key, byte[] nonce, byte[] aad)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding", "SunJCE");
        cipher.init(mode, new SecretKeySpec(key, "AES"), new GCMParameterSpec(GCM_TAG_BYTES * Byte.SIZE, nonce));
        cipher.updateAAD(aad);
        return cipher;
    }

    private static void requireGcmInputs(byte[] key, byte[] nonce) {
        requireLength("AES-128-GCM key", key, 16);
        requireLength("AES-GCM nonce", nonce, GCM_NONCE_BYTES);
    }

    private static void requireLength(String label, byte[] value, int expected) {
        if (value.length != expected) {
            throw new IllegalArgumentException(label + " must contain " + expected + " bytes");
        }
    }

    private static IllegalArgumentException unknownProfile(String profile) {
        return new IllegalArgumentException("Unsupported profile for this operation: " + profile);
    }
}
