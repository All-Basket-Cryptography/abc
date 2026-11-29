# SHA3-512

[Hashes and XOFs](../README.md) · [11 language implementations](../../providers/extended/README.md)

SHA3-512 uses the SHA-3 domain and Keccak sponge at a rate of 72 bytes per block. Its fixed output is 64 bytes. [NIST FIPS 202 Sections 4 and 6.1](https://csrc.nist.gov/pubs/fips/202/final)

## Use and limits

Use it when the containing protocol or digest format requires the 512-bit SHA-3 member.

Its smaller sponge rate can cost throughput relative to shorter SHA-3 members. Reader and writer must agree on the exact digest identifier.

## Implementation and evidence

Use the ABC profile ID `sha3-512` with the digest operation. The language guides document each call signature, dependency, and provider. [11 language implementations](../../providers/extended/README.md)

Reproduce byte comparisons with the [shared public vectors](../../providers/extended/vectors.txt). The qualification page records runtime and benchmark evidence, the scope of Lean checks, and remaining provider-level obligations. [Qualification, Lean scope and benchmarks](../../../../docs/plan/extended-qualification.md) · [Registry entry](../../../../registry/records/algorithm/sha3-512.json)
