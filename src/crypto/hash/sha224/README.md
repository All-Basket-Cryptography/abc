# SHA-224

[Hashes and XOFs](../README.md) · [11 language implementations](../../providers/extended/README.md)

SHA-224 starts from its own initial values, processes 64-byte blocks with SHA-256 compression, and returns 28 digest bytes. [NIST FIPS 180-4 Sections 5.3.2 and 6.3](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)

## Use and limits

Use it when a file format or protocol fixes the SHA-224 identifier and digest encoding.

Its shorter output lowers generic collision work compared with SHA-256. An unkeyed digest needs a trusted comparison value.

## Implementation and evidence

Use the ABC profile ID `sha224` with the digest operation. The language guides document each call signature, dependency, and provider. [11 language implementations](../../providers/extended/README.md)

Reproduce byte comparisons with the [shared public vectors](../../providers/extended/vectors.txt). The qualification page records runtime and benchmark evidence, the scope of Lean checks, and remaining provider-level obligations. [Qualification, Lean scope and benchmarks](../../../../docs/plan/extended-qualification.md) · [Registry entry](../../../../registry/records/algorithm/sha-224.json)
