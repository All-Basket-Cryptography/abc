package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.aesmodes.AesModesProvider

object Aes256Kw {
    fun seal(key: ByteArray, context: ByteArray, input: ByteArray): ByteArray =
        AesModesProvider.seal(15, key, context, input)

    fun open(key: ByteArray, context: ByteArray, input: ByteArray): ByteArray =
        AesModesProvider.open(15, key, context, input)
}
