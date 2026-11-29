package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.interop.InteropProvider

object Sha1 {
    fun digest(input: ByteArray): ByteArray =
        InteropProvider.run(1, byteArrayOf(), input, byteArrayOf(), 0, 0)
}
