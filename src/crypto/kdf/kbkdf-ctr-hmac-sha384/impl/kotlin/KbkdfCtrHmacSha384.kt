package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.keyderivation.kotlin.KeyDerivation

object KbkdfCtrHmacSha384 {
    fun derive(key: ByteArray, fixedInfo: ByteArray, length: Int): ByteArray =
        KeyDerivation.counterHmac(KeyDerivation.Hash.SHA384, key, fixedInfo, length)
}
