package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.aesmodes.AesModesProvider

object Aes128Siv {
    fun seal(key: ByteArray, context: ByteArray, input: ByteArray): ByteArray =
        AesModesProvider.seal(10, key, context, input)

    fun open(key: ByteArray, context: ByteArray, input: ByteArray): ByteArray =
        AesModesProvider.open(10, key, context, input)
}
