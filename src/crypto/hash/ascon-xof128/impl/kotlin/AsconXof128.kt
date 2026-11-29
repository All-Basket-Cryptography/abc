package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.sponge.kotlin.Ascon

object AsconXof128 {
    fun digest(message: ByteArray, length: Int): ByteArray =
        Ascon.xof128(message, length)
}
