package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.sponge.kotlin.SpongeProfiles

object TurboShake128 {
    fun digest(message: ByteArray, domain: Int, length: Int): ByteArray =
        SpongeProfiles.turboShake(168, message, domain, length)
}
