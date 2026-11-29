package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.interop.InteropProvider

object HmacSha3224 {
    fun authenticate(key: ByteArray, input: ByteArray): ByteArray =
        InteropProvider.run(11, key, input, byteArrayOf(), 0, 0)
}
