package org.allbasket.abc.algorithms.kotlin

import org.allbasket.abc.internal.sponge.kotlin.SpongeProfiles

object TupleHash128 {
    fun digest(tuple: List<ByteArray>, custom: ByteArray, length: Int): ByteArray =
        SpongeProfiles.tupleHash(168, tuple, custom, length, xof = false)
}
