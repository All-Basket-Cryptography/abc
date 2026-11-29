package org.allbasket.abc.internal.sponge.kotlin

import org.allbasket.abc.hash.keccakp1600.kotlin.KeccakSponge

/** Byte-oriented compositions from SP 800-185 and RFC 9861. */
object SpongeProfiles {
    private const val SHAKE_SUFFIX = 0x1f
    private const val CSHAKE_SUFFIX = 0x04
    private const val KT_CHUNK = 8192
    private val zeroes = ByteArray(168)
    private val kmacName = "KMAC".encodeToByteArray()
    private val tupleName = "TupleHash".encodeToByteArray()
    private val parallelName = "ParallelHash".encodeToByteArray()
    private val ktDivider = byteArrayOf(3, 0, 0, 0, 0, 0, 0, 0)
    private val ktEnd = byteArrayOf(-1, -1)

    fun cshake(rate: Int, message: ByteArray, name: ByteArray, custom: ByteArray, length: Int): ByteArray {
        checkLength(length)
        val useShake = name.isEmpty() && custom.isEmpty()
        val sponge = if (useShake) KeccakSponge(rate, 24) else customized(rate, name, custom)
        sponge.absorb(message)
        return sponge.squeeze(if (useShake) SHAKE_SUFFIX else CSHAKE_SUFFIX, length)
    }

    fun kmac(rate: Int, key: ByteArray, message: ByteArray, custom: ByteArray, length: Int, xof: Boolean): ByteArray {
        checkLength(length)
        val sponge = customized(rate, kmacName, custom)
        return try {
            val prefix = sponge.absorbInteger(rate.toLong(), right = false) + sponge.absorbString(key)
            sponge.pad(prefix, rate)
            sponge.absorb(message)
            sponge.finish(length, xof)
        } finally {
            sponge.reset()
        }
    }

    fun tupleHash(rate: Int, tuple: List<ByteArray>, custom: ByteArray, length: Int, xof: Boolean): ByteArray {
        checkLength(length)
        val sponge = customized(rate, tupleName, custom)
        for (item in tuple) sponge.absorbString(item)
        return sponge.finish(length, xof)
    }

    fun parallelHash(
        rate: Int, message: ByteArray, blockSize: Int, custom: ByteArray, length: Int, xof: Boolean,
    ): ByteArray {
        checkLength(length)
        require(blockSize > 0) { "ParallelHash block size must be positive" }
        val root = customized(rate, parallelName, custom)
        root.absorbInteger(blockSize.toLong(), right = false)
        val leaf = KeccakSponge(rate, 24)
        val leafLength = 200 - rate
        var blocks = 0
        var offset = 0
        while (offset < message.size) {
            val count = minOf(blockSize, message.size - offset)
            leaf.update(message, offset, count)
            root.absorb(leaf.squeeze(SHAKE_SUFFIX, leafLength))
            leaf.reset()
            offset += count
            blocks++
        }
        root.absorbInteger(blocks.toLong(), right = true)
        return root.finish(length, xof)
    }

    fun turboShake(rate: Int, message: ByteArray, domain: Int, length: Int): ByteArray {
        checkPositiveLength(length)
        require(domain in 1..127) { "TurboSHAKE domain must be in 1..127" }
        val sponge = KeccakSponge(rate, 12)
        sponge.absorb(message)
        return sponge.squeeze(domain, length)
    }

    fun kangarooTwelve(rate: Int, message: ByteArray, custom: ByteArray, length: Int): ByteArray {
        checkPositiveLength(length)
        val suffix = if (custom.isEmpty()) byteArrayOf(0) else encodeInteger(custom.size.toLong(), right = true)
        val total = message.size.toLong() + custom.size + suffix.size
        val root = KeccakSponge(rate, 12)
        if (total <= KT_CHUNK) {
            root.absorb(message)
            root.absorb(custom)
            root.absorb(suffix)
            return root.squeeze(0x07, length)
        }

        val leaf = KeccakSponge(rate, 12)
        val leafLength = 200 - rate
        var first = true
        var used = 0
        for (segment in arrayOf(message, custom, suffix)) {
            var offset = 0
            while (offset < segment.size) {
                val count = minOf(KT_CHUNK - used, segment.size - offset)
                (if (first) root else leaf).update(segment, offset, count)
                offset += count
                used += count
                if (used == KT_CHUNK) {
                    if (first) {
                        root.absorb(ktDivider)
                        first = false
                    } else {
                        root.absorb(leaf.squeeze(0x0b, leafLength))
                        leaf.reset()
                    }
                    used = 0
                }
            }
        }
        if (used != 0) root.absorb(leaf.squeeze(0x0b, leafLength))
        root.absorbInteger((total - 1) / KT_CHUNK, right = true)
        root.absorb(ktEnd)
        return root.squeeze(0x06, length)
    }

    private fun customized(rate: Int, name: ByteArray, custom: ByteArray): KeccakSponge {
        val sponge = KeccakSponge(rate, 24)
        val prefix = sponge.absorbInteger(rate.toLong(), right = false) + sponge.absorbString(name) +
            sponge.absorbString(custom)
        sponge.pad(prefix, rate)
        return sponge
    }

    private fun KeccakSponge.finish(length: Int, xof: Boolean): ByteArray {
        absorbInteger(if (xof) 0 else 8L * length, right = true)
        return squeeze(CSHAKE_SUFFIX, length)
    }

    private fun KeccakSponge.absorbString(bytes: ByteArray): Long {
        val prefix = absorbInteger(8L * bytes.size, right = false)
        absorb(bytes)
        return prefix.toLong() + bytes.size
    }

    private fun KeccakSponge.absorbInteger(value: Long, right: Boolean): Int {
        val bytes = encodeInteger(value, right)
        absorb(bytes)
        return bytes.size
    }

    private fun encodeInteger(value: Long, right: Boolean): ByteArray {
        val octets = maxOf(1, (64 - java.lang.Long.numberOfLeadingZeros(value) + 7) / 8)
        val encoded = ByteArray(octets + 1)
        val start = if (right) 0 else 1
        encoded[if (right) octets else 0] = octets.toByte()
        for (i in 0 until octets) encoded[start + i] = (value ushr (8 * (octets - 1 - i))).toByte()
        return encoded
    }

    private fun KeccakSponge.pad(prefix: Long, rate: Int) {
        update(zeroes, 0, ((rate - prefix % rate) % rate).toInt())
    }

    private fun KeccakSponge.absorb(bytes: ByteArray) = update(bytes, 0, bytes.size)

    private fun checkLength(length: Int) = require(length >= 0) { "Output length must be nonnegative" }

    internal fun checkPositiveLength(length: Int) = require(length > 0) { "Output length must be positive" }
}
