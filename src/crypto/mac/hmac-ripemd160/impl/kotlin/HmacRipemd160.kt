package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.interop.InteropProvider

object HmacRipemd160 {
    fun authenticate(key: ByteArray, input: ByteArray): ByteArray =
        InteropProvider.run(7, key, input, byteArrayOf(), 0, 0)
}
