package org.allbasket.abc.internal.sponge.kotlin

import java.lang.Long.rotateRight

/** The byte-aligned little-endian sponge from SP 800-232. */
object Ascon {
    private val hashState = initialState(0x0000080100cc0002L)
    private val xofState = initialState(0x0000080000cc0003L)

    fun hash256(message: ByteArray): ByteArray = digest(hashState, message, 32)

    fun xof128(message: ByteArray, length: Int): ByteArray {
        SpongeProfiles.checkPositiveLength(length)
        return digest(xofState, message, length)
    }

    private fun digest(initial: LongArray, message: ByteArray, length: Int): ByteArray {
        val state = initial.copyOf()
        var offset = 0
        while (message.size - offset >= 8) {
            state[0] = state[0] xor loadWord(message, offset, 8)
            permute(state)
            offset += 8
        }
        val tail = message.size - offset
        state[0] = state[0] xor (loadWord(message, offset, tail) or (1L shl (8 * tail)))
        permute(state)
        val output = ByteArray(length)
        offset = 0
        while (offset < length) {
            val count = minOf(8, length - offset)
            for (i in 0 until count) output[offset + i] = (state[0] ushr (8 * i)).toByte()
            offset += count
            if (offset < length) permute(state)
        }
        return output
    }

    private fun loadWord(input: ByteArray, offset: Int, count: Int): Long {
        var word = 0L
        for (i in 0 until count) word = word or ((input[offset + i].toLong() and 255L) shl (8 * i))
        return word
    }

    private fun initialState(iv: Long): LongArray = longArrayOf(iv, 0, 0, 0, 0).also { permute(it) }

    private fun permute(state: LongArray) {
        var x0 = state[0]
        var x1 = state[1]
        var x2 = state[2]
        var x3 = state[3]
        var x4 = state[4]
        for (round in 0 until 12) {
            x2 = x2 xor (0xf0 - 0x0f * round).toLong()
            x0 = x0 xor x4
            x4 = x4 xor x3
            x2 = x2 xor x1
            val t0 = x0 xor (x1.inv() and x2)
            val t1 = x1 xor (x2.inv() and x3)
            val t2 = x2 xor (x3.inv() and x4)
            val t3 = x3 xor (x4.inv() and x0)
            val t4 = x4 xor (x0.inv() and x1)
            x0 = diffuse(t0 xor t4, 19, 28)
            x1 = diffuse(t1 xor t0, 61, 39)
            x2 = diffuse(t2.inv(), 1, 6)
            x3 = diffuse(t3 xor t2, 10, 17)
            x4 = diffuse(t4, 7, 41)
        }
        state[0] = x0
        state[1] = x1
        state[2] = x2
        state[3] = x3
        state[4] = x4
    }

    private fun diffuse(word: Long, first: Int, second: Int): Long = word xor rotateRight(word, first) xor rotateRight(word, second)
}
