package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.aesmodes.AesModesProvider

object Aes128Cmac {
    fun authenticate(key: ByteArray, input: ByteArray): ByteArray =
        AesModesProvider.seal(7, key, byteArrayOf(), input)
}
