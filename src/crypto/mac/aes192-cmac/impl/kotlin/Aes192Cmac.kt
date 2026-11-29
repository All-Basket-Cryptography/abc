package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.aesmodes.AesModesProvider

object Aes192Cmac {
    fun authenticate(key: ByteArray, input: ByteArray): ByteArray =
        AesModesProvider.seal(8, key, byteArrayOf(), input)
}
