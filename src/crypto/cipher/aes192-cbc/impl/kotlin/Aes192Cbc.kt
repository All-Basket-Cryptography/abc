package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.aesmodes.AesModesProvider

object Aes192Cbc {
    fun seal(key: ByteArray, context: ByteArray, input: ByteArray): ByteArray =
        AesModesProvider.seal(2, key, context, input)

    fun open(key: ByteArray, context: ByteArray, input: ByteArray): ByteArray =
        AesModesProvider.open(2, key, context, input)
}
