# HMAC-SHA3-256

[Message authentication](../README.md) · [11 language implementations](../../providers/extended/README.md)

HMAC authenticates messages using inner and outer hash invocations keyed by the normalized shared secret. With SHA3-256, the HMAC block length is 136 bytes. ABC returns the full 32-byte tag. [RFC 2104 Section 2](https://www.rfc-editor.org/rfc/rfc2104.html) · [NIST FIPS 202 Section 6.1](https://csrc.nist.gov/pubs/fips/202/final)

## Use and limits

Select it when the authenticated format or protocol names HMAC with SHA3-256. Use the provider's constant-time tag comparison mechanism during protocol verification.

The containing protocol supplies confidentiality, framing, replay protection and key lifecycle.

## Implementation and evidence

Use the ABC profile ID `hmac-sha3-256` with the MAC operation. The language guides document each call signature, dependency, and provider. [11 language implementations](../../providers/extended/README.md)

Reproduce byte comparisons with the [shared public vectors](../../providers/extended/vectors.txt). The qualification page records runtime and benchmark evidence, the scope of Lean checks, and remaining provider-level obligations. [Qualification, Lean scope and benchmarks](../../../../docs/plan/extended-qualification.md) · [Registry entry](../../../../registry/records/construction/hmac-sha3-256.json)
