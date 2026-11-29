package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.interop.InteropProvider

object Keccak256 {
    fun digest(input: ByteArray): ByteArray =
        InteropProvider.run(4, byteArrayOf(), input, byteArrayOf(), 0, 0)
}
