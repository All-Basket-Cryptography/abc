package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.keyderivation.kotlin.KeyDerivation

object KbkdfCtrHmacSha3_256 {
    fun derive(key: ByteArray, fixedInfo: ByteArray, length: Int): ByteArray =
        KeyDerivation.counterHmac(KeyDerivation.Hash.SHA3_256, key, fixedInfo, length)
}
