package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.sponge.kotlin.SpongeProfiles

object Kt256 {
    fun digest(message: ByteArray, custom: ByteArray, length: Int): ByteArray =
        SpongeProfiles.kangarooTwelve(136, message, custom, length)
}
