# BLAKE2s

[Hashes and XOFs](../README.md) · [11 language implementations](../../providers/extended/README.md)

BLAKE2s uses 32-bit arithmetic, 64-byte message blocks and ten mixing rounds per block. The ABC profile fixes an unkeyed sequential computation and a 32-byte result. [RFC 7693 Sections 2 and 3](https://www.rfc-editor.org/rfc/rfc7693.html)

## Use and limits

Use it for digests in formats that specify BLAKE2s-256, particularly when evaluating 32-bit systems.

The digest length is part of the BLAKE2 parameter block. Keyed, shortened and tree variants need independently selected parameters.

## Implementation and evidence

Use the ABC profile ID `blake2s` with the digest operation. The language guides document each call signature, dependency, and provider. [11 language implementations](../../providers/extended/README.md)

Reproduce byte comparisons with the [shared public vectors](../../providers/extended/vectors.txt). The qualification page records runtime and benchmark evidence, the scope of Lean checks, and remaining provider-level obligations. [Qualification, Lean scope and benchmarks](../../../../docs/plan/extended-qualification.md) · [Registry entry](../../../../registry/records/algorithm/blake2s.json)
