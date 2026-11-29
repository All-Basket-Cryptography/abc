package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.extended.kotlin.ExtendedCrypto

object Aes128 {
    fun encryptBlock(key: ByteArray, block: ByteArray): ByteArray =
        ExtendedCrypto.encryptBlock("aes128", key, block)

    fun decryptBlock(key: ByteArray, block: ByteArray): ByteArray =
        ExtendedCrypto.decryptBlock("aes128", key, block)
}
