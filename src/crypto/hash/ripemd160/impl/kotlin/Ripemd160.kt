package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.interop.InteropProvider

object Ripemd160 {
    fun digest(input: ByteArray): ByteArray =
        InteropProvider.run(3, byteArrayOf(), input, byteArrayOf(), 0, 0)
}
