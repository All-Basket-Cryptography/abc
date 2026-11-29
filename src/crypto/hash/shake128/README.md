# SHAKE128

[Hashes and XOFs](../README.md) · [11 language implementations](impl/README.md)

SHAKE128 uses a Keccak sponge rate of 168 bytes per block, SHAKE domain separation and a caller-selected output length. The byte-oriented ABC profile admits zero output bytes. [NIST FIPS 202 Sections 6.2 and A.2](https://csrc.nist.gov/pubs/fips/202/final)

## Use and limits

Use it for constructions that specify SHAKE128 and an exact output length, such as transcript hashing or expansion.

Increasing the output length reaches the 128-bit security target and does not raise that target. Short outputs have correspondingly weaker generic bounds.

## Implementation and evidence

The [language implementations](impl/README.md) document each call signature, dependency, and provider for the extendable-output digest operation.

Reproduce byte comparisons with the [shared public vectors](../../../internal/providers/extended/vectors.txt). The qualification page records runtime and benchmark evidence, the scope of Lean checks, and remaining provider-level obligations. [Qualification, Lean scope and benchmarks](../../../../docs/plan/extended-qualification.md) · [Registry entry](../../../../registry/records/algorithm/shake128.json)
