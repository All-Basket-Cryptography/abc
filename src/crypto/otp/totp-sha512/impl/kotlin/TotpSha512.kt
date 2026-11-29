package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.interop.InteropProvider

object TotpSha512 {
    fun generate(key: ByteArray, unixSeconds: Long, digits: Int): ByteArray =
        InteropProvider.run(16, key, byteArrayOf(), byteArrayOf(), unixSeconds, digits)
}
