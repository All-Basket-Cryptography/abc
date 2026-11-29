package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.sponge.kotlin.SpongeProfiles

object Kmac128 {
    fun authenticate(key: ByteArray, message: ByteArray, custom: ByteArray, length: Int): ByteArray =
        SpongeProfiles.kmac(168, key, message, custom, length, xof = false)
}
