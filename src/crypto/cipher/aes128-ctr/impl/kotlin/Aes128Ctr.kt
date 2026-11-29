package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.aesmodes.AesModesProvider

object Aes128Ctr {
    fun seal(key: ByteArray, context: ByteArray, input: ByteArray): ByteArray =
        AesModesProvider.seal(4, key, context, input)

    fun open(key: ByteArray, context: ByteArray, input: ByteArray): ByteArray =
        AesModesProvider.open(4, key, context, input)
}
