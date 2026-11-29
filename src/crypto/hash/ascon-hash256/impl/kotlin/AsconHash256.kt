package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.sponge.kotlin.Ascon

object AsconHash256 {
    fun digest(message: ByteArray): ByteArray =
        Ascon.hash256(message)
}
