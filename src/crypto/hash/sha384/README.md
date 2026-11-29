# SHA-384

[Hashes and XOFs](../README.md) · [11 language implementations](../../providers/extended/README.md)

SHA-384 uses the SHA-512 compression function on 128-byte blocks with its own initial state. It serializes the first six 64-bit state words as a 48-byte digest. [NIST FIPS 180-4 Sections 5.3.4 and 6.5](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)

## Use and limits

Use the profile for protocols that name SHA-384 directly or as a digest dependency in a matching HMAC and key schedule.

The exact SHA-384 initial state matters for interoperability even in an application that already supports full SHA-512.

## Implementation and evidence

Use the ABC profile ID `sha384` with the digest operation. The language guides document each call signature, dependency, and provider. [11 language implementations](../../providers/extended/README.md)

Reproduce byte comparisons with the [shared public vectors](../../providers/extended/vectors.txt). The qualification page records runtime and benchmark evidence, the scope of Lean checks, and remaining provider-level obligations. [Qualification, Lean scope and benchmarks](../../../../docs/plan/extended-qualification.md) · [Registry entry](../../../../registry/records/algorithm/sha-384.json)
