# SHA3-384

[Hashes and XOFs](../README.md) · [11 language implementations](../../providers/extended/README.md)

SHA3-384 uses SHA-3 domain separation with a Keccak sponge rate of 104 bytes per block and a 48-byte output. [NIST FIPS 202 Sections 4 and 6.1](https://csrc.nist.gov/pubs/fips/202/final)

## Use and limits

Use it for a SHA-3 profile that specifies a 384-bit digest, including a digest incorporated into a larger construction.

The narrower rate and larger stored digest are trade-offs for the stronger generic collision bound relative to shorter SHA-3 members.

## Implementation and evidence

Use the ABC profile ID `sha3-384` with the digest operation. The language guides document each call signature, dependency, and provider. [11 language implementations](../../providers/extended/README.md)

Reproduce byte comparisons with the [shared public vectors](../../providers/extended/vectors.txt). The qualification page records runtime and benchmark evidence, the scope of Lean checks, and remaining provider-level obligations. [Qualification, Lean scope and benchmarks](../../../../docs/plan/extended-qualification.md) · [Registry entry](../../../../registry/records/algorithm/sha3-384.json)
