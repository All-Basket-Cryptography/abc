package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.aesmodes.AesModesProvider

object Aes256Cmac {
    fun authenticate(key: ByteArray, input: ByteArray): ByteArray =
        AesModesProvider.seal(9, key, byteArrayOf(), input)
}
