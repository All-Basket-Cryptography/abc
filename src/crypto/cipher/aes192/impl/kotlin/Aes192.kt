package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.extended.kotlin.ExtendedCrypto

object Aes192 {
    fun encryptBlock(key: ByteArray, block: ByteArray): ByteArray =
        ExtendedCrypto.encryptBlock("aes192", key, block)

    fun decryptBlock(key: ByteArray, block: ByteArray): ByteArray =
        ExtendedCrypto.decryptBlock("aes192", key, block)
}
