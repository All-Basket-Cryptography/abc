# TurboSHAKE128

[Hashes and XOFs](../README.md) · [Language SDKs](impl/README.md) · [Sponge profiles](../../../internal/providers/sponge/README.md#profiles)

TurboSHAKE128 is an XOF with a 168-byte rate and the last 12 rounds of
Keccak-p[1600]. It absorbs the message with a one-byte delimited domain and
squeezes the requested bytes. [RFC 9861 §2](https://www.rfc-editor.org/rfc/rfc9861.html#section-2) · [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final)

## API

| Input or result | Contract |
| --- | --- |
| Message | Byte string, including empty. |
| Domain | Integer in `1..127`. Use `0x1f` when the protocol follows the RFC default. |
| Output length | Positive byte count. |

## Applications and trade-offs

Use it when a protocol specifies TurboSHAKE and binds a domain byte. The
domain value must agree across producers and verifiers. Use output sizes
appropriate to the protocol's security strength. [RFC 9861 §2.1](https://www.rfc-editor.org/rfc/rfc9861.html#section-2.1) · [RFC 9861 §7](https://www.rfc-editor.org/rfc/rfc9861.html#section-7)

The 12-round construction uses less permutation work per rate block
than the 24-round SHAKE construction. Domain separation is expressed with
a bounded byte value. Throughput depends on the actual implementation and
workload. [RFC 9861 §2.2](https://www.rfc-editor.org/rfc/rfc9861.html#section-2.2)

Related profile. [KT128](../kt128/README.md)

## Evidence and follow-up

Use the shared fixture to replay this profile through the language SDKs.
The qualification report records the Lean model, benchmark procedure and
open source-refinement and platform questions.
[Shared vectors](../../../internal/providers/sponge/vectors.txt) · [Published RFC vectors](https://www.rfc-editor.org/rfc/rfc9861.html#section-5) · [Qualification](../../../../docs/plan/sponge-qualification.md) · [Benchmarks](../../../../docs/plan/sponge-qualification.md#benchmarks)
