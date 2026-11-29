package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.interop.InteropProvider

object HmacSha512256 {
    fun authenticate(key: ByteArray, input: ByteArray): ByteArray =
        InteropProvider.run(10, key, input, byteArrayOf(), 0, 0)
}
