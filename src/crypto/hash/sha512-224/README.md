# SHA-512/224

[Hashes and XOFs](../README.md) · [11 language implementations](../../providers/extended/README.md)

SHA-512/224 uses SHA-512 compression over 128-byte blocks and the derived SHA-512/224 initial state, then emits the leftmost 28 digest bytes. [NIST FIPS 180-4 Sections 5.3.6 and 6.6](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)

## Use and limits

Use it for formats that require the SHA-512/224 identifier or its exact 28-byte digest encoding.

SHA-224 and SHA-512/224 have the same output length and separate compression and initialization rules.

## Implementation and evidence

Use the ABC profile ID `sha512-224` with the digest operation. The language guides document each call signature, dependency, and provider. [11 language implementations](../../providers/extended/README.md)

Reproduce byte comparisons with the [shared public vectors](../../providers/extended/vectors.txt). The qualification page records runtime and benchmark evidence, the scope of Lean checks, and remaining provider-level obligations. [Qualification, Lean scope and benchmarks](../../../../docs/plan/extended-qualification.md) · [Registry entry](../../../../registry/records/algorithm/sha-512-224.json)
