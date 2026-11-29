# KT256

[Hashes and XOFs](../README.md) · [Language SDKs](impl/README.md) · [Sponge profiles](../../../internal/providers/sponge/README.md#profiles)

KT256 (KangarooTwelve) is a tree XOF built on TurboSHAKE256.
It appends the customization and its encoded byte length to the message.
Inputs framed within 8,192 bytes use a single node. Longer inputs use
8,192-byte chunks, 64-byte chaining values, and a domain-separated
root. [RFC 9861 §3.4](https://www.rfc-editor.org/rfc/rfc9861.html#section-3.4)

## API

| Input or result | Contract |
| --- | --- |
| Message | Byte string, including empty. |
| Customization | Exact protocol-defined bytes, or empty when the protocol omits customization. |
| Output length | Positive byte count. |

## Applications and trade-offs

Use it for protocol-defined tree hashing on large files or streams whose
customization can be reproduced. Each side must use the same input bytes,
profile, customization and output length. [RFC 9861 §3.1](https://www.rfc-editor.org/rfc/rfc9861.html#section-3.1)

The single-node path keeps short messages on one sponge. Independently
hashable leaves allow scalable parallel execution on long messages.
The tree path adds chaining values and root work. The threshold applies to
the framed input, including customization. [RFC 9861 §3](https://www.rfc-editor.org/rfc/rfc9861.html#section-3) · [KangarooTwelve design paper](https://eprint.iacr.org/2016/770)

Related profile. [TurboSHAKE256](../turboshake256/README.md)

## Evidence and follow-up

Use the shared fixture to replay this profile through the language SDKs.
The qualification report records the Lean model, benchmark procedure and
open source-refinement and platform questions.
[Shared vectors](../../../internal/providers/sponge/vectors.txt) · [Published RFC vectors](https://www.rfc-editor.org/rfc/rfc9861.html#section-5) · [Qualification](../../../../docs/plan/sponge-qualification.md) · [Benchmarks](../../../../docs/plan/sponge-qualification.md#benchmarks)
