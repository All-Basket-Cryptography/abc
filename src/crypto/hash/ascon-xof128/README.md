# Ascon-XOF128

[Hashes and XOFs](../README.md) · [Language SDKs](impl/README.md) · [Sponge profiles](../../../internal/providers/sponge/README.md#profiles)

Ascon-XOF128 uses a 8-byte rate and 12-round Ascon-p over five
64-bit state words. It follows the little-endian encoding and
variant-specific initialization value in the final standard.
[NIST SP 800-232 §5.2 (August 2025)](https://doi.org/10.6028/NIST.SP.800-232)

## API

| Input or result | Contract |
| --- | --- |
| Message | Byte string, including empty. |
| Output length | Positive byte count. Shorter requests are prefixes of longer ones for the same message. |

## Applications and trade-offs

Use it where a constrained-device protocol requires a byte-oriented
extendable digest. The protocol must bind the algorithm identifier and the
output size. [NIST SP 800-232 §5.2 (August 2025)](https://doi.org/10.6028/NIST.SP.800-232)

The compact 320-bit permutation needs five 64-bit state words.
The 8-byte absorb and squeeze rate incurs frequent permutations on large
inputs. Actual code size and latency depend on the target. [NIST SP 800-232 §5.2 (August 2025)](https://doi.org/10.6028/NIST.SP.800-232)

Related profile. [Ascon-Hash256](../ascon-hash256/README.md)

## Evidence and follow-up

Use the shared fixture to replay this profile through the language SDKs.
The qualification report records the Lean model, benchmark procedure and
open source-refinement and platform questions.
[Shared vectors](../../../internal/providers/sponge/vectors.txt) · [Upstream Ascon-XOF128 known answers](https://raw.githubusercontent.com/ascon/ascon-c/446347f21b209f3921c65ece70027c366cbe1693/crypto_hash/asconxof128/LWC_XOF_KAT_128_512.txt) · [Qualification](../../../../docs/plan/sponge-qualification.md) · [Benchmarks](../../../../docs/plan/sponge-qualification.md#benchmarks)
