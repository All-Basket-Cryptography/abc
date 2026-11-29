package org.allbasket.abc.internal.keyderivation.kotlin

import java.nio.ByteBuffer
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.allbasket.abc.algorithms.kotlin.Kmac128
import org.allbasket.abc.algorithms.kotlin.Kmac256

/** Byte-oriented KDF constructions using the JVM hash and HMAC APIs. */
object KeyDerivation {
    private const val MAX_OUTPUT = 0x1fffffff
    private val tlsPrefix = "tls13 ".encodeToByteArray()

    enum class Hash(val digest: String, val mac: String, val outputSize: Int, val blockSize: Int) {
        SHA256("SHA-256", "HmacSHA256", 32, 64),
        SHA384("SHA-384", "HmacSHA384", 48, 128),
        SHA512("SHA-512", "HmacSHA512", 64, 128),
        SHA3_256("SHA3-256", "HmacSHA3-256", 32, 136),
    }

    fun counterHmac(hash: Hash, key: ByteArray, fixedInfo: ByteArray, length: Int): ByteArray {
        validate(key, length)
        val mac = mac(hash, key)
        return deriveBlocks(hash, length) { counter, block ->
            mac.update(counter)
            mac.update(fixedInfo)
            mac.doFinal(block, 0)
        }
    }

    fun oneStep(hash: Hash, secret: ByteArray, info: ByteArray, length: Int): ByteArray =
        hashBlocks(hash, secret, info, length, secretFirst = false)

    fun x963(hash: Hash, secret: ByteArray, info: ByteArray, length: Int): ByteArray =
        hashBlocks(hash, secret, info, length, secretFirst = true)

    private fun hashBlocks(hash: Hash, secret: ByteArray, info: ByteArray, length: Int, secretFirst: Boolean): ByteArray {
        validate(secret, length)
        val digest = MessageDigest.getInstance(hash.digest)
        return deriveBlocks(hash, length) { counter, block ->
            digest.update(if (secretFirst) secret else counter)
            digest.update(if (secretFirst) counter else secret)
            digest.update(info)
            digest.digest(block, 0, block.size)
        }
    }

    fun oneStepHmac(hash: Hash, secret: ByteArray, info: ByteArray, salt: ByteArray, length: Int): ByteArray {
        validate(secret, length)
        val mac = mac(hash, salt.ifEmptyOrZero(hash.blockSize))
        return deriveBlocks(hash, length) { counter, block ->
            mac.update(counter)
            mac.update(secret)
            mac.update(info)
            mac.doFinal(block, 0)
        }
    }

    fun tlsExpandLabel(hash: Hash, secret: ByteArray, label: ByteArray, context: ByteArray, length: Int): ByteArray {
        require(secret.size == hash.outputSize && length in 1..255 * hash.outputSize &&
            label.size in 1..249 && context.size <= 255) { "TLS Expand-Label parameters exceed their bounds" }
        val info = ByteBuffer.allocate(4 + tlsPrefix.size + label.size + context.size)
            .putShort(length.toShort())
            .put((tlsPrefix.size + label.size).toByte())
            .put(tlsPrefix).put(label)
            .put(context.size.toByte()).put(context).array()
        val mac = mac(hash, secret)
        val output = ByteArray(length)
        val block = ByteArray(hash.outputSize)
        try {
            var offset = 0
            var index = 1
            while (offset < length) {
                if (index > 1) mac.update(block)
                mac.update(info)
                mac.update(index.toByte())
                mac.doFinal(block, 0)
                offset += copyBlock(block, output, offset)
                index++
            }
            return output
        } finally {
            block.fill(0)
        }
    }

    fun kmac(strength: Int, key: ByteArray, label: ByteArray, context: ByteArray, length: Int): ByteArray {
        validate(key, length)
        require(key.size >= strength / 8) { "KMAC key is shorter than the derivation profile minimum" }
        return if (strength == 128) Kmac128.authenticate(key, context, label, length)
            else Kmac256.authenticate(key, context, label, length)
    }

    private fun validate(secret: ByteArray, length: Int) {
        require(secret.isNotEmpty()) { "KDF secret must be nonempty" }
        require(length in 1..MAX_OUTPUT) { "KDF output length must be in 1..0x1fffffff bytes" }
    }

    private inline fun deriveBlocks(hash: Hash, length: Int, derive: (ByteArray, ByteArray) -> Unit): ByteArray {
        val output = ByteArray(length)
        val block = ByteArray(hash.outputSize)
        val counter = ByteBuffer.allocate(Int.SIZE_BYTES)
        try {
            var offset = 0
            var index = 1
            while (offset < length) {
                counter.putInt(0, index)
                derive(counter.array(), block)
                offset += copyBlock(block, output, offset)
                index++
            }
            return output
        } finally {
            block.fill(0)
        }
    }

    private fun copyBlock(block: ByteArray, output: ByteArray, offset: Int): Int {
        val take = minOf(block.size, output.size - offset)
        block.copyInto(output, offset, endIndex = take)
        return take
    }

    private fun ByteArray.ifEmptyOrZero(size: Int): ByteArray = if (isEmpty()) ByteArray(size) else this

    private fun mac(hash: Hash, key: ByteArray): Mac =
        Mac.getInstance(hash.mac).apply { init(SecretKeySpec(key, hash.mac)) }
}
