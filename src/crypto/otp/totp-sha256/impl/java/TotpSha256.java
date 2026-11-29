package org.allbasket.abc.algorithms;

import org.allbasket.abc.internal.interop.InteropProvider;

public final class TotpSha256 {
    private TotpSha256() {}

    public static byte[] generate(byte[] key, long unixSeconds, int digits) {
        return InteropProvider.run(15, key, new byte[0], new byte[0], unixSeconds, digits);
    }
}
