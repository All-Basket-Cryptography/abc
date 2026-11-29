using System;
using Abc.Cryptography.Internal.KeyDerivation;

namespace Abc.Cryptography.Algorithms;

public static class Tls13ExpandLabelSha384
{
    public static byte[] Derive(ReadOnlySpan<byte> secret, ReadOnlySpan<byte> label, ReadOnlySpan<byte> context, int length) =>
        KeyDerivation.TlsExpandLabel(KeyDerivation.Hash.Sha384, secret, label, context, length);
}
