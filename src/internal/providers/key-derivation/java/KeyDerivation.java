package org.allbasket.abc.internal.keyderivation;

import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.DigestException;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import javax.crypto.Mac;
import javax.crypto.ShortBufferException;
import javax.crypto.spec.SecretKeySpec;
import org.allbasket.abc.algorithms.Kmac128;
import org.allbasket.abc.algorithms.Kmac256;

/** Byte-oriented KDF constructions using JDK hash and HMAC primitives. */
public final class KeyDerivation {
    private static final int MAX_OUTPUT = 0x1fffffff;
    private static final byte[] TLS_PREFIX = "tls13 ".getBytes(StandardCharsets.US_ASCII);

    public enum Hash {
        SHA256("SHA-256", "HmacSHA256", 32, 64),
        SHA384("SHA-384", "HmacSHA384", 48, 128),
        SHA512("SHA-512", "HmacSHA512", 64, 128),
        SHA3_256("SHA3-256", "HmacSHA3-256", 32, 136);

        private final String digest;
        private final String mac;
        private final int outputSize;
        private final int blockSize;

        Hash(String digest, String mac, int outputSize, int blockSize) {
            this.digest = digest;
            this.mac = mac;
            this.outputSize = outputSize;
            this.blockSize = blockSize;
        }
    }

    private KeyDerivation() {}

    public static byte[] counterHmac(Hash hash, byte[] key, byte[] fixedInfo, int length) {
        validate(key, length);
        Mac mac = mac(hash, key);
        return blocks(hash, length, (counter, block) -> {
            mac.update(counter);
            mac.update(fixedInfo);
            finish(mac, block);
        });
    }

    public static byte[] oneStep(Hash hash, byte[] secret, byte[] info, int length) {
        return hashBlocks(hash, secret, info, length, false);
    }

    public static byte[] x963(Hash hash, byte[] secret, byte[] info, int length) {
        return hashBlocks(hash, secret, info, length, true);
    }

    private static byte[] hashBlocks(Hash hash, byte[] secret, byte[] info, int length, boolean secretFirst) {
        validate(secret, length);
        MessageDigest digest = digest(hash);
        return blocks(hash, length, (counter, block) -> {
            digest.update(secretFirst ? secret : counter);
            digest.update(secretFirst ? counter : secret);
            digest.update(info);
            try {
                digest.digest(block, 0, block.length);
            } catch (DigestException error) {
                throw new IllegalStateException("Unexpected hash output size", error);
            }
        });
    }

    public static byte[] oneStepHmac(Hash hash, byte[] secret, byte[] info, byte[] salt, int length) {
        validate(secret, length);
        Mac mac = mac(hash, salt.length == 0 ? new byte[hash.blockSize] : salt);
        return blocks(hash, length, (counter, block) -> {
            mac.update(counter);
            mac.update(secret);
            mac.update(info);
            finish(mac, block);
        });
    }

    public static byte[] tlsExpandLabel(Hash hash, byte[] secret, byte[] label, byte[] context, int length) {
        if (secret.length != hash.outputSize || length < 1 || length > 255 * hash.outputSize ||
                label.length < 1 || label.length > 249 || context.length > 255) {
            throw new IllegalArgumentException("TLS Expand-Label parameters exceed their bounds");
        }
        byte[] info = ByteBuffer.allocate(4 + TLS_PREFIX.length + label.length + context.length)
                .putShort((short) length)
                .put((byte) (TLS_PREFIX.length + label.length))
                .put(TLS_PREFIX).put(label)
                .put((byte) context.length).put(context).array();
        Mac mac = mac(hash, secret);
        byte[] output = new byte[length];
        byte[] block = new byte[hash.outputSize];
        try {
            for (int offset = 0, index = 1; offset < length; index++) {
                if (index > 1) {
                    mac.update(block);
                }
                mac.update(info);
                mac.update((byte) index);
                finish(mac, block);
                offset += copyBlock(block, output, offset);
            }
            return output;
        } finally {
            Arrays.fill(block, (byte) 0);
        }
    }

    public static byte[] kmac(int strength, byte[] key, byte[] label, byte[] context, int length) {
        validate(key, length);
        if (key.length < strength / 8) {
            throw new IllegalArgumentException("KMAC key is shorter than the derivation profile minimum");
        }
        return strength == 128
            ? Kmac128.authenticate(key, context, label, length)
            : Kmac256.authenticate(key, context, label, length);
    }

    private static void validate(byte[] secret, int length) {
        if (secret.length == 0) {
            throw new IllegalArgumentException("KDF secret must be nonempty");
        }
        if (length < 1 || length > MAX_OUTPUT) {
            throw new IllegalArgumentException("KDF output length must be in 1..0x1fffffff bytes");
        }
    }

    @FunctionalInterface
    private interface DeriveBlock {
        void derive(byte[] counter, byte[] block);
    }

    private static byte[] blocks(Hash hash, int length, DeriveBlock derive) {
        byte[] output = new byte[length];
        byte[] block = new byte[hash.outputSize];
        ByteBuffer counter = ByteBuffer.allocate(Integer.BYTES);
        try {
            for (int offset = 0, index = 1; offset < length; index++) {
                counter.putInt(0, index);
                derive.derive(counter.array(), block);
                offset += copyBlock(block, output, offset);
            }
            return output;
        } finally {
            Arrays.fill(block, (byte) 0);
        }
    }

    private static int copyBlock(byte[] block, byte[] output, int offset) {
        int take = Math.min(block.length, output.length - offset);
        System.arraycopy(block, 0, output, offset, take);
        return take;
    }

    private static Mac mac(Hash hash, byte[] key) {
        try {
            Mac mac = Mac.getInstance(hash.mac);
            mac.init(new SecretKeySpec(key, hash.mac));
            return mac;
        } catch (GeneralSecurityException error) {
            throw new IllegalStateException("Required JDK MAC is unavailable", error);
        }
    }

    private static MessageDigest digest(Hash hash) {
        try {
            return MessageDigest.getInstance(hash.digest);
        } catch (GeneralSecurityException error) {
            throw new IllegalStateException("Required JDK hash is unavailable", error);
        }
    }

    private static void finish(Mac mac, byte[] block) {
        try {
            mac.doFinal(block, 0);
        } catch (ShortBufferException error) {
            throw new IllegalStateException("Unexpected MAC output size", error);
        }
    }
}
