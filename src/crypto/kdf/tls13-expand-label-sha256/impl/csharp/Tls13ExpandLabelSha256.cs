using System;
using Abc.Cryptography.Internal.KeyDerivation;

namespace Abc.Cryptography.Algorithms;

public static class Tls13ExpandLabelSha256
{
    public static byte[] Derive(ReadOnlySpan<byte> secret, ReadOnlySpan<byte> label, ReadOnlySpan<byte> context, int length) =>
        KeyDerivation.TlsExpandLabel(KeyDerivation.Hash.Sha256, secret, label, context, length);
}
