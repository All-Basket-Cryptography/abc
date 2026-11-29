package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.interop.InteropProvider;

public final class TotpSha1 {
    private TotpSha1() {}

    public static byte[] generate(byte[] key, long unixSeconds, int digits) {
        return InteropProvider.run(14, key, new byte[0], new byte[0], unixSeconds, digits);
    }
}
