package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.interop.InteropProvider

object HotpSha1 {
    fun generate(key: ByteArray, counter: Long, digits: Int): ByteArray =
        InteropProvider.run(13, key, byteArrayOf(), byteArrayOf(), counter, digits)
}
