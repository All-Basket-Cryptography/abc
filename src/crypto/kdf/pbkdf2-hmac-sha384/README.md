# PBKDF2-HMAC-SHA-384

[Key derivation](../README.md) · [11 language implementations](../../providers/extended/README.md)

PBKDF2 derives bytes by iterating HMAC-SHA-384 over the password, salt and indexed blocks, then XOR-folding intermediate values. Each PRF result is 48 bytes. [RFC 8018 Sections 4, 5.2 and Appendix A.2](https://www.rfc-editor.org/rfc/rfc8018.html) · [NIST FIPS 180-4 Section 6.5](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)

## Use and limits

Use it for password-protected formats that specify PBKDF2 with HMAC-SHA-384 and store the salt, iteration count and key size as interoperable parameters.

Use binary password encoding, a random salt, and positive iterations and output length. The shared ABC interface bounds output by floor(Int32.MaxValue / 8). Apply application work and allocation limits because PBKDF2 raises CPU cost without a memory-hard design.

## Implementation and evidence

Use the ABC profile ID `pbkdf2-hmac-sha384` with the derivation operation. The language guides document each call signature, dependency, and provider. [11 language implementations](../../providers/extended/README.md)

Reproduce byte comparisons with the [shared public vectors](../../providers/extended/vectors.txt). The qualification page records runtime and benchmark evidence, the scope of Lean checks, and remaining provider-level obligations. [Qualification, Lean scope and benchmarks](../../../../docs/plan/extended-qualification.md) · [Registry entry](../../../../registry/records/construction/pbkdf2-hmac-sha-384.json)
