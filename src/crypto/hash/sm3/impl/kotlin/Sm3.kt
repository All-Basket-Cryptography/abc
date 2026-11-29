package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.interop.InteropProvider

object Sm3 {
    fun digest(input: ByteArray): ByteArray =
        InteropProvider.run(2, byteArrayOf(), input, byteArrayOf(), 0, 0)
}
