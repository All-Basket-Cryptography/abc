package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.interop.InteropProvider

object HmacSm3 {
    fun authenticate(key: ByteArray, input: ByteArray): ByteArray =
        InteropProvider.run(6, key, input, byteArrayOf(), 0, 0)
}
