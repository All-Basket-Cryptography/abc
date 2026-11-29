package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.keyderivation.kotlin.KeyDerivation

object Tls13ExpandLabelSha256 {
    fun derive(secret: ByteArray, label: ByteArray, context: ByteArray, length: Int): ByteArray =
        KeyDerivation.tlsExpandLabel(KeyDerivation.Hash.SHA256, secret, label, context, length)
}
