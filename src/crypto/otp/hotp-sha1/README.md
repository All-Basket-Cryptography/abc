# HOTP-SHA1

[Algorithm family](../README.md) · [Language SDKs](impl/README.md) · [Qualification](../../../../docs/plan/interop-qualification.md)

The API accepts a key of at least 16 bytes, an unsigned 64-bit counter, and 6, 7 or 8 digits. The output includes leading zeros. The application manages counter resynchronization, rate limits and replay.
SHA-1 keyed profiles are present for legacy interoperability. For new deployments, follow the protocol's current algorithms and work factors.

The shared replay covers published and generated vectors. The qualification report contains the Lean model scope and benchmark workloads.
[RFC 4226](https://www.rfc-editor.org/rfc/rfc4226.html) · [Benchmarks](../../../../docs/plan/interop-qualification.md#benchmarks)
