package org.allbasket.abc.extended.kotlin

import java.security.GeneralSecurityException
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.digests.Blake2sDigest
import org.bouncycastle.crypto.digests.SHA224Digest
import org.bouncycastle.crypto.digests.SHA384Digest
import org.bouncycastle.crypto.digests.SHA3Digest
import org.bouncycastle.crypto.digests.SHA512Digest
import org.bouncycastle.crypto.digests.SHA512tDigest
import org.bouncycastle.crypto.digests.SHAKEDigest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.generators.PKCS5S2ParametersGenerator
import org.bouncycastle.crypto.macs.HMac
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.KeyParameter

/** Byte-oriented entry points over Bouncy Castle and the JDK's SunJCE provider. */
object ExtendedCrypto {
    private const val AES_BLOCK_BYTES = 16
    private const val GCM_NONCE_BYTES = 12
    private const val GCM_TAG_BYTES = 16

    fun digest(profile: String, input: ByteArray): ByteArray {
        val state = when (profile) {
            "sha224" -> SHA224Digest()
            "sha384" -> SHA384Digest()
            "sha512-224" -> SHA512tDigest(224)
            "sha512-256" -> SHA512tDigest(256)
            "sha3-224" -> SHA3Digest(224)
            "sha3-384" -> SHA3Digest(384)
            "sha3-512" -> SHA3Digest(512)
            "blake2s" -> Blake2sDigest(256)
            else -> unknownProfile(profile)
        }
        state.update(input, 0, input.size)
        return ByteArray(state.digestSize).also { state.doFinal(it, 0) }
    }

    fun shake128(input: ByteArray, length: Int): ByteArray {
        require(length >= 0) { "SHAKE128 output length must be non-negative" }
        val state = SHAKEDigest(128)
        state.update(input, 0, input.size)
        return ByteArray(length).also { state.doFinal(it, 0, it.size) }
    }

    fun authenticate(profile: String, key: ByteArray, input: ByteArray): ByteArray {
        val hash = when (profile) {
            "hmac-sha384" -> SHA384Digest()
            "hmac-sha512" -> SHA512Digest()
            "hmac-sha3-256" -> SHA3Digest(256)
            "hmac-sha3-512" -> SHA3Digest(512)
            else -> unknownProfile(profile)
        }
        val mac = HMac(hash)
        mac.init(KeyParameter(key))
        mac.update(input, 0, input.size)
        return ByteArray(mac.macSize).also { mac.doFinal(it, 0) }
    }

    fun hkdf(profile: String, inputKeyMaterial: ByteArray, salt: ByteArray, info: ByteArray, length: Int): ByteArray {
        val hash = when (profile) {
            "hkdf-sha384" -> SHA384Digest()
            "hkdf-sha512" -> SHA512Digest()
            else -> unknownProfile(profile)
        }
        require(length in 0..255 * hash.digestSize) { "HKDF output length exceeds its profile bounds" }
        val generator = HKDFBytesGenerator(hash)
        generator.init(HKDFParameters(inputKeyMaterial, salt, info))
        return ByteArray(length).also { generator.generateBytes(it, 0, it.size) }
    }

    fun pbkdf2(profile: String, password: ByteArray, salt: ByteArray, iterations: Int, length: Int): ByteArray {
        val hash = when (profile) {
            "pbkdf2-hmac-sha384" -> SHA384Digest()
            "pbkdf2-hmac-sha512" -> SHA512Digest()
            else -> unknownProfile(profile)
        }
        require(iterations > 0 && length in 1..Int.MAX_VALUE / 8) {
            "PBKDF2 requires positive iterations and an in-range byte length"
        }
        val generator = PKCS5S2ParametersGenerator(hash)
        generator.init(password, salt, iterations)
        return (generator.generateDerivedParameters(length * 8) as KeyParameter).key
    }

    fun encryptBlock(profile: String, key: ByteArray, block: ByteArray): ByteArray =
        cipherBlock(Cipher.ENCRYPT_MODE, profile, key, block)

    fun decryptBlock(profile: String, key: ByteArray, block: ByteArray): ByteArray =
        cipherBlock(Cipher.DECRYPT_MODE, profile, key, block)

    private fun cipherBlock(mode: Int, profile: String, key: ByteArray, block: ByteArray): ByteArray {
        val keyLength = when (profile) {
            "aes128" -> 16
            "aes192" -> 24
            else -> unknownProfile(profile)
        }
        requireLength("AES key", key, keyLength)
        requireLength("AES block", block, AES_BLOCK_BYTES)
        return try {
            val cipher = Cipher.getInstance("AES/ECB/NoPadding", "SunJCE")
            cipher.init(mode, SecretKeySpec(key, "AES"))
            cipher.doFinal(block)
        } catch (e: GeneralSecurityException) {
            throw IllegalStateException("SunJCE AES block operation failed", e)
        }
    }

    /** Seal to ciphertext followed by a 16-byte tag. Callers allocate a unique nonce per key. */
    fun seal(key: ByteArray, nonce: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray {
        requireGcmInputs(key, nonce)
        require(plaintext.size <= Int.MAX_VALUE - GCM_TAG_BYTES) {
            "AES-GCM ciphertext and tag exceed the array size range"
        }
        return try {
            gcm(Cipher.ENCRYPT_MODE, key, nonce, aad).doFinal(plaintext)
        } catch (e: GeneralSecurityException) {
            throw IllegalStateException("SunJCE AES-GCM seal failed", e)
        }
    }

    /** Return plaintext only after authentication, or null for an invalid tag or missing tag bytes. */
    fun open(key: ByteArray, nonce: ByteArray, aad: ByteArray, sealed: ByteArray): ByteArray? {
        requireGcmInputs(key, nonce)
        if (sealed.size < GCM_TAG_BYTES) return null
        return try {
            gcm(Cipher.DECRYPT_MODE, key, nonce, aad).doFinal(sealed)
        } catch (_: AEADBadTagException) {
            null
        } catch (e: GeneralSecurityException) {
            throw IllegalStateException("SunJCE AES-GCM open failed", e)
        }
    }

    private fun gcm(mode: Int, key: ByteArray, nonce: ByteArray, aad: ByteArray): Cipher =
        Cipher.getInstance("AES/GCM/NoPadding", "SunJCE").apply {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(GCM_TAG_BYTES * 8, nonce))
            updateAAD(aad)
        }

    private fun requireGcmInputs(key: ByteArray, nonce: ByteArray) {
        requireLength("AES-128-GCM key", key, 16)
        requireLength("AES-GCM nonce", nonce, GCM_NONCE_BYTES)
    }

    private fun requireLength(label: String, value: ByteArray, expected: Int) {
        require(value.size == expected) { "$label must contain $expected bytes" }
    }

    private fun unknownProfile(profile: String): Nothing =
        throw IllegalArgumentException("Unsupported profile for this operation: $profile")
}
