package org.allbasket.abc.internal.signatureverification;

import java.math.BigInteger;
import java.util.Arrays;
import java.util.HexFormat;
import org.bouncycastle.asn1.x9.X9ECParameters;
import org.bouncycastle.crypto.Digest;
import org.bouncycastle.crypto.RuntimeCryptoException;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA384Digest;
import org.bouncycastle.crypto.digests.SHA512Digest;
import org.bouncycastle.crypto.ec.CustomNamedCurves;
import org.bouncycastle.crypto.engines.RSAEngine;
import org.bouncycastle.crypto.params.ECDomainParameters;
import org.bouncycastle.crypto.params.ECPublicKeyParameters;
import org.bouncycastle.crypto.params.RSAKeyParameters;
import org.bouncycastle.crypto.signers.ECDSASigner;
import org.bouncycastle.crypto.signers.PSSSigner;

/** Shared implementation for the Java and Kotlin algorithm-owned SDKs. */
public final class VerificationProvider {
    private static final BigInteger EXPONENT = BigInteger.valueOf(65537);
    private static final ECDomainParameters P256 = domain("secp256r1");
    private static final ECDomainParameters P384 = domain("secp384r1");
    private static final ECDomainParameters P521 = domain("secp521r1");
    private static final ECDomainParameters SECP256K1 = domain("secp256k1");

    private enum Hash {
        SHA256("3031300d060960864801650304020105000420"),
        SHA384("3041300d060960864801650304020205000430"),
        SHA512("3051300d060960864801650304020305000440");

        private final byte[] digestInfo;

        Hash(String prefix) {
            digestInfo = HexFormat.of().parseHex(prefix);
        }

        Digest digest() {
            return switch (this) {
                case SHA256 -> new SHA256Digest();
                case SHA384 -> new SHA384Digest();
                case SHA512 -> new SHA512Digest();
            };
        }

        byte[] hash(byte[] message) {
            var digest = digest();
            var result = new byte[digest.getDigestSize()];
            digest.update(message, 0, message.length);
            digest.doFinal(result, 0);
            return result;
        }
    }

    private enum Scheme { PKCS1, PSS, ECDSA }

    private record Profile(Scheme scheme, Hash hash, int width, ECDomainParameters domain) {
        Profile(Scheme scheme, Hash hash, int width) {
            this(scheme, hash, width, null);
        }
    }

    private static final Profile[] PROFILES = {
        new Profile(Scheme.PKCS1, Hash.SHA256, 256),
        new Profile(Scheme.PKCS1, Hash.SHA384, 256),
        new Profile(Scheme.PKCS1, Hash.SHA512, 256),
        new Profile(Scheme.PSS, Hash.SHA256, 256),
        new Profile(Scheme.PSS, Hash.SHA384, 256),
        new Profile(Scheme.PSS, Hash.SHA512, 256),
        new Profile(Scheme.PKCS1, Hash.SHA256, 384),
        new Profile(Scheme.PKCS1, Hash.SHA384, 384),
        new Profile(Scheme.PKCS1, Hash.SHA512, 384),
        new Profile(Scheme.PSS, Hash.SHA256, 384),
        new Profile(Scheme.PSS, Hash.SHA384, 384),
        new Profile(Scheme.PSS, Hash.SHA512, 384),
        new Profile(Scheme.PKCS1, Hash.SHA256, 512),
        new Profile(Scheme.PSS, Hash.SHA512, 512),
        new Profile(Scheme.ECDSA, Hash.SHA256, 48, P384),
        new Profile(Scheme.ECDSA, Hash.SHA384, 48, P384),
        new Profile(Scheme.ECDSA, Hash.SHA512, 48, P384),
        new Profile(Scheme.ECDSA, Hash.SHA512, 66, P521),
        new Profile(Scheme.ECDSA, Hash.SHA256, 32, SECP256K1),
        new Profile(Scheme.ECDSA, Hash.SHA384, 32, P256),
    };

    private VerificationProvider() {}

    public static boolean verify(int id, byte[] key, byte[] message, byte[] signature) {
        if (id < 1 || id > PROFILES.length || key == null || message == null || signature == null) {
            return false;
        }
        var profile = PROFILES[id - 1];
        try {
            if (profile.scheme == Scheme.ECDSA) {
                return verifyEc(profile, key, message, signature);
            }
            if (key.length != profile.width || signature.length != profile.width
                || (key[0] & 0x80) == 0 || (key[key.length - 1] & 1) == 0) {
                return false;
            }
            var modulus = new BigInteger(1, key);
            var representative = new BigInteger(1, signature);
            if (representative.compareTo(modulus) >= 0) return false;
            return profile.scheme == Scheme.PSS
                ? verifyPss(profile.hash, modulus, message, signature)
                : verifyPkcs1(profile, modulus, representative, message);
        } catch (IllegalArgumentException | RuntimeCryptoException failure) {
            return false;
        }
    }

    private static boolean verifyPkcs1(Profile profile, BigInteger modulus, BigInteger signature,
                                       byte[] message) {
        // RFC 8017 requires the complete DER DigestInfo, including the NULL parameters.
        byte[] digest = profile.hash.hash(message);
        byte[] digestInfo = profile.hash.digestInfo;
        byte[] encoded = new byte[profile.width];
        int digestStart = encoded.length - digest.length - digestInfo.length;
        encoded[1] = 1;
        Arrays.fill(encoded, 2, digestStart - 1, (byte) 0xff);
        System.arraycopy(digestInfo, 0, encoded, digestStart, digestInfo.length);
        System.arraycopy(digest, 0, encoded, digestStart + digestInfo.length, digest.length);
        // At the fixed modulus width, integer equality is equivalent to equality of I2OSP outputs.
        return signature.modPow(EXPONENT, modulus).equals(new BigInteger(1, encoded));
    }

    private static boolean verifyPss(Hash hash, BigInteger modulus, byte[] message, byte[] signature) {
        var digest = hash.digest();
        var signer = new PSSSigner(new RSAEngine(), digest, hash.digest(), digest.getDigestSize());
        signer.init(false, new RSAKeyParameters(false, modulus, EXPONENT));
        signer.update(message, 0, message.length);
        return signer.verifySignature(signature);
    }

    private static boolean verifyEc(Profile profile, byte[] key, byte[] message, byte[] signature) {
        int width = profile.width;
        if (key.length != 1 + 2 * width || key[0] != 4 || signature.length != 2 * width) {
            return false;
        }
        var domain = profile.domain;
        var point = domain.getCurve().decodePoint(key);
        var signer = new ECDSASigner();
        signer.init(false, new ECPublicKeyParameters(point, domain));
        return signer.verifySignature(profile.hash.hash(message),
            new BigInteger(1, signature, 0, width), new BigInteger(1, signature, width, width));
    }

    private static ECDomainParameters domain(String name) {
        X9ECParameters named = CustomNamedCurves.getByName(name);
        return new ECDomainParameters(named.getCurve(), named.getG(), named.getN(), named.getH());
    }
}
