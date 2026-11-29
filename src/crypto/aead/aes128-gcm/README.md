# AES-128-GCM

[Authenticated encryption](../README.md) · [11 language implementations](../../providers/extended/README.md)

AES-128-GCM combines AES-128 counter-mode confidentiality and GHASH authentication of associated data and ciphertext. The wire profile uses a 16-byte key, a 12-byte nonce and a 16-byte tag appended to the ciphertext. [NIST SP 800-38D Sections 5, 7 and 8](https://csrc.nist.gov/pubs/sp/800/38/d/final) · [NIST FIPS 197 Sections 5.1 and 5.2](https://csrc.nist.gov/pubs/fips/197/final)

## Use and limits

Use it for interoperable authenticated encryption where the containing protocol specifies AES-128-GCM and its exact nonce and associated-data encoding.

Allocate a unique nonce for each encryption under a key, include the exact associated-data bytes in both operations, and release plaintext only after authentication. The provider determines resource and platform limits.

## Implementation and evidence

Use the ABC profile ID `aes128-gcm` with the authenticated encryption operation. The language guides document each call signature, dependency, and provider. [11 language implementations](../../providers/extended/README.md)

Reproduce byte comparisons with the [shared public vectors](../../providers/extended/vectors.txt). The qualification page records runtime and benchmark evidence, the scope of Lean checks, and remaining provider-level obligations. [Qualification, Lean scope and benchmarks](../../../../docs/plan/extended-qualification.md) · [Registry entry](../../../../registry/records/construction/aes-128-gcm.json)
