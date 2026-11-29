# AES-128

[Block and stream ciphers](../README.md) · [11 language implementations](impl/README.md)

AES-128 encrypts or decrypts one 16-byte block under a 16-byte key. Its FIPS 197 key schedule supplies round keys for 10 rounds. [NIST FIPS 197 Sections 5.1–5.3](https://csrc.nist.gov/pubs/fips/197/final)

## Use and limits

Use the raw block operation when a larger standardized construction explicitly requires this key size.

The API operates on one complete block without padding or authentication. Use an approved authenticated-encryption profile for protecting whole application messages. Record hardware and provider dispatch when comparing performance.

## Implementation and evidence

The [language implementations](impl/README.md) document each call signature, dependency, and provider for the single-block cipher operation.

Reproduce byte comparisons with the [shared public vectors](../../../internal/providers/extended/vectors.txt). The qualification page records runtime and benchmark evidence, the scope of Lean checks, and remaining provider-level obligations. [Qualification, Lean scope and benchmarks](../../../../docs/plan/extended-qualification.md) · [Registry entry](../../../../registry/records/algorithm/aes-128.json)
