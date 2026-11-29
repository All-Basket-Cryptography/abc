package org.allbasket.abc.aesaead.kotlin

import java.security.GeneralSecurityException
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.engines.AESEngine
import org.bouncycastle.crypto.modes.CCMBlockCipher
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter

/** One-shot AES AEAD with 12-byte nonces and 16-byte tags. */
object AesAead {
    const val NONCE_BYTES = 12
    const val TAG_BYTES = 16
    const val MAX_CCM_PAYLOAD_BYTES = (1 shl 24) - 1
    const val MAX_GCM_PAYLOAD_BYTES = Int.MAX_VALUE - TAG_BYTES

    enum class Profile(val id: String, val keyBytes: Int, val maximumPayloadBytes: Int) {
        AES192_GCM("aes192-gcm", 24, MAX_GCM_PAYLOAD_BYTES),
        AES128_CCM("aes128-ccm", 16, MAX_CCM_PAYLOAD_BYTES),
        AES192_CCM("aes192-ccm", 24, MAX_CCM_PAYLOAD_BYTES),
        AES256_CCM("aes256-ccm", 32, MAX_CCM_PAYLOAD_BYTES);

        companion object {
            fun fromId(id: String): Profile =
                entries.firstOrNull { it.id == id } ?: throw IllegalArgumentException("Unknown AES AEAD profile")
        }
    }

    /** Encrypt to a new ciphertext-plus-tag array. Use each nonce once per key. */
    fun seal(profile: Profile, key: ByteArray, nonce: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray {
        validateInputs(profile, key, nonce)
        validatePayload(profile, plaintext.size)
        if (profile == Profile.AES192_GCM) {
            return gcm(Cipher.ENCRYPT_MODE, key, nonce, aad).doFinal(plaintext)
        }

        val packet = ByteArray(plaintext.size + TAG_BYTES)
        try {
            ccmPacket(true, key, nonce, aad, plaintext, packet)
        } catch (error: InvalidCipherTextException) {
            throw GeneralSecurityException("AES-CCM encryption failed", error)
        }
        return packet
    }

    /** Return fresh plaintext after authentication, or null for an invalid or incomplete tag. */
    fun open(profile: Profile, key: ByteArray, nonce: ByteArray, aad: ByteArray, packet: ByteArray): ByteArray? {
        validateInputs(profile, key, nonce)
        if (packet.size < TAG_BYTES) return null
        val plaintextLength = packet.size - TAG_BYTES
        validatePayload(profile, plaintextLength)
        if (profile == Profile.AES192_GCM) {
            return try {
                gcm(Cipher.DECRYPT_MODE, key, nonce, aad).doFinal(packet)
            } catch (rejected: AEADBadTagException) {
                null
            }
        }

        val plaintext = ByteArray(plaintextLength)
        var accepted = false
        return try {
            ccmPacket(false, key, nonce, aad, packet, plaintext)
            accepted = true
            plaintext
        } catch (rejected: InvalidCipherTextException) {
            null
        } finally {
            if (!accepted) plaintext.fill(0)
        }
    }

    private fun validateInputs(profile: Profile, key: ByteArray, nonce: ByteArray) {
        require(key.size == profile.keyBytes) { "Wrong key length for AES AEAD profile" }
        require(nonce.size == NONCE_BYTES) { "AES AEAD requires a 12-byte nonce" }
    }

    private fun validatePayload(profile: Profile, length: Int) {
        require(length <= profile.maximumPayloadBytes) { "Payload exceeds the profile limit" }
    }

    private fun gcm(operation: Int, key: ByteArray, nonce: ByteArray, aad: ByteArray): Cipher {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding", "SunJCE")
        cipher.init(operation, SecretKeySpec(key, "AES"), GCMParameterSpec(TAG_BYTES * 8, nonce))
        cipher.updateAAD(aad)
        return cipher
    }

    private fun ccmPacket(
        encrypt: Boolean, key: ByteArray, nonce: ByteArray, aad: ByteArray, input: ByteArray, output: ByteArray,
    ) {
        val cipher = CCMBlockCipher.newInstance(AESEngine.newInstance())
        cipher.init(encrypt, AEADParameters(KeyParameter(key), TAG_BYTES * 8, nonce, aad))
        val offset = cipher.processBytes(input, 0, input.size, output, 0)
        check(offset + cipher.doFinal(output, offset) == output.size) { "Unexpected AES-CCM output length" }
    }
}
