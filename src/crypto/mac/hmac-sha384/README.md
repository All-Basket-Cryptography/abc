# HMAC-SHA-384

[Message authentication](../README.md) · [11 language implementations](../../providers/extended/README.md)

HMAC authenticates messages using inner and outer hash invocations keyed by the normalized shared secret. With SHA-384, the HMAC block length is 128 bytes. ABC returns the full 48-byte tag. [RFC 2104 Section 2](https://www.rfc-editor.org/rfc/rfc2104.html) · [NIST FIPS 180-4 Section 6.5](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) · [RFC 4231 Section 4](https://www.rfc-editor.org/rfc/rfc4231.html)

## Use and limits

Select it when the authenticated format or protocol names HMAC with SHA-384. Use the provider's constant-time tag comparison mechanism during protocol verification.

The containing protocol supplies confidentiality, framing, replay protection and key lifecycle.

## Implementation and evidence

Use the ABC profile ID `hmac-sha384` with the MAC operation. The language guides document each call signature, dependency, and provider. [11 language implementations](../../providers/extended/README.md)

Reproduce byte comparisons with the [shared public vectors](../../providers/extended/vectors.txt). The qualification page records runtime and benchmark evidence, the scope of Lean checks, and remaining provider-level obligations. [Qualification, Lean scope and benchmarks](../../../../docs/plan/extended-qualification.md) · [Registry entry](../../../../registry/records/construction/hmac-sha-384.json)
