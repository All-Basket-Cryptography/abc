# SHA3-224

[Hashes and XOFs](../README.md) · [11 language implementations](../../providers/extended/README.md)

SHA3-224 absorbs bytes into the FIPS 202 Keccak sponge at 144 bytes per block with SHA-3 domain separation. It emits a 28-byte digest. [NIST FIPS 202 Sections 4 and 6.1](https://csrc.nist.gov/pubs/fips/202/final)

## Use and limits

Use it where a format requires the SHA-3 family and a 224-bit digest.

The 224-bit output limits generic collision work relative to wider SHA-3 profiles. Select a keyed construction when authentication is required.

## Implementation and evidence

Use the ABC profile ID `sha3-224` with the digest operation. The language guides document each call signature, dependency, and provider. [11 language implementations](../../providers/extended/README.md)

Reproduce byte comparisons with the [shared public vectors](../../providers/extended/vectors.txt). The qualification page records runtime and benchmark evidence, the scope of Lean checks, and remaining provider-level obligations. [Qualification, Lean scope and benchmarks](../../../../docs/plan/extended-qualification.md) · [Registry entry](../../../../registry/records/algorithm/sha3-224.json)
