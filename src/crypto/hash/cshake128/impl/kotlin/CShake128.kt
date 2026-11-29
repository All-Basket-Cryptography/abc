package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.sponge.kotlin.SpongeProfiles

object CShake128 {
    fun digest(message: ByteArray, name: ByteArray, custom: ByteArray, length: Int): ByteArray =
        SpongeProfiles.cshake(168, message, name, custom, length)
}
