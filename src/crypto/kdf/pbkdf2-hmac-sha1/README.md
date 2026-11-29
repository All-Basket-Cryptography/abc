# PBKDF2-HMAC-SHA1

[Algorithm family](../README.md) · [Language SDKs](impl/README.md) · [Qualification](../../../../docs/plan/interop-qualification.md)

The API accepts byte passwords and salt, a positive iteration count, and a positive byte output length. Applications set trusted work limits and the password policy.
SHA-1 keyed profiles are present for legacy interoperability. For new deployments, follow the protocol's current algorithms and work factors.

The shared replay covers published and generated vectors. The qualification report contains the Lean model scope and benchmark workloads.
[RFC 8018](https://www.rfc-editor.org/rfc/rfc8018.html#section-5.2) · [Benchmarks](../../../../docs/plan/interop-qualification.md#benchmarks)
