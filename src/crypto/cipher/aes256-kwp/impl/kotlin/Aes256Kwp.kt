package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.aesmodes.AesModesProvider

object Aes256Kwp {
    fun seal(key: ByteArray, context: ByteArray, input: ByteArray): ByteArray =
        AesModesProvider.seal(18, key, context, input)

    fun open(key: ByteArray, context: ByteArray, input: ByteArray): ByteArray =
        AesModesProvider.open(18, key, context, input)
}
