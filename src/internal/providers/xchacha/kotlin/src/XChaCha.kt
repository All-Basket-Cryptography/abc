package org.allbasket.abc.xchacha.kotlin

import org.bouncycastle.crypto.InvalidCipherTextException
import org.bouncycastle.crypto.engines.ChaChaEngine
import org.bouncycastle.crypto.modes.XChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.ParametersWithIV
import org.bouncycastle.util.Pack

/** One-shot XChaCha profiles with a 256-bit key and a 192-bit nonce. */
object XChaCha {
    const val KEY_BYTES = 32
    const val NONCE_BYTES = 24
    const val TAG_BYTES = 16
    const val MAX_AEAD_PAYLOAD = Int.MAX_VALUE - TAG_BYTES
    private const val COUNTER_LIMIT = 1L shl 32

    /** Return an owned stream-XOR result. This operation provides no authentication. */
    fun xor(key: ByteArray, nonce: ByteArray, counter: UInt, input: ByteArray): ByteArray {
        validate(key, nonce)
        val block = counter.toLong()
        require((input.size + 63L) / 64 <= COUNTER_LIMIT - block) { "Input exceeds the uint32 block range" }
        val subkey = hchacha(key, nonce)
        try {
            // The original layout's high counter word is the IETF layout's zero nonce word.
            val engine = ChaChaEngine()
            engine.init(true, ParametersWithIV(KeyParameter(subkey), nonce, 16, 8))
            if (block != 0L) engine.seekTo(block * 64)
            val output = ByteArray(input.size)
            engine.processBytes(input, 0, input.size, output, 0)
            return output
        } finally {
            subkey.fill(0)
        }
    }

    /** Encrypt to an owned ciphertext followed by its 16-byte tag. */
    fun seal(key: ByteArray, nonce: ByteArray, aad: ByteArray, plaintext: ByteArray): ByteArray {
        validate(key, nonce)
        require(plaintext.size <= MAX_AEAD_PAYLOAD) { "Payload exceeds the one-shot AEAD limit" }
        val packet = ByteArray(plaintext.size + TAG_BYTES)
        check(crypt(true, key, nonce, aad, plaintext, packet)) { "Unexpected encryption failure" }
        return packet
    }

    /** Return owned plaintext after authentication, or null for an invalid or incomplete tag. */
    fun open(key: ByteArray, nonce: ByteArray, aad: ByteArray, packet: ByteArray): ByteArray? {
        validate(key, nonce)
        if (packet.size < TAG_BYTES) return null
        val plaintext = ByteArray(packet.size - TAG_BYTES)
        var accepted = false
        try {
            accepted = crypt(false, key, nonce, aad, packet, plaintext)
            return if (accepted) plaintext else null
        } finally {
            // Bouncy Castle can emit blocks before its final authentication check.
            if (!accepted) plaintext.fill(0)
        }
    }

    private fun crypt(
        encrypt: Boolean, key: ByteArray, nonce: ByteArray, aad: ByteArray, input: ByteArray, output: ByteArray,
    ): Boolean = try {
        val cipher = XChaCha20Poly1305()
        cipher.init(encrypt, AEADParameters(KeyParameter(key), TAG_BYTES * 8, nonce))
        cipher.processAADBytes(aad, 0, aad.size)
        val bodySize = cipher.processBytes(input, 0, input.size, output, 0)
        val finalSize = cipher.doFinal(output, bodySize)
        check(bodySize + finalSize == output.size) { "Unexpected AEAD output length" }
        true
    } catch (_: InvalidCipherTextException) {
        false
    }

    private fun validate(key: ByteArray, nonce: ByteArray) {
        require(key.size == KEY_BYTES && nonce.size == NONCE_BYTES) {
            "XChaCha requires a 32-byte key and a 24-byte nonce"
        }
    }

    private fun hchacha(key: ByteArray, nonce: ByteArray): ByteArray {
        val state = intArrayOf(0x61707865, 0x3320646e, 0x79622d32, 0x6b206574, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
        val block = IntArray(16)
        try {
            for (index in 0 until 8) state[4 + index] = Pack.littleEndianToInt(key, 4 * index)
            for (index in 0 until 4) state[12 + index] = Pack.littleEndianToInt(nonce, 4 * index)
            ChaChaEngine.chachaCore(20, state, block)
            val subkey = ByteArray(KEY_BYTES)
            for (index in 0 until 4) {
                // Undo ChaCha's feed-forward modulo 2^32 for HChaCha's selected words.
                Pack.intToLittleEndian(block[index] - state[index], subkey, 4 * index)
                Pack.intToLittleEndian(block[12 + index] - state[12 + index], subkey, 16 + 4 * index)
            }
            return subkey
        } finally {
            state.fill(0)
            block.fill(0)
        }
    }
}
