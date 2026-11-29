package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.interop.InteropProvider;

public final class HotpSha1 {
    private HotpSha1() {}

    public static byte[] generate(byte[] key, long counter, int digits) {
        return InteropProvider.run(13, key, new byte[0], new byte[0], counter, digits);
    }
}
