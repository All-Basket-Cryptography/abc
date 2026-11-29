# HKDF-SHA3-512

[Algorithm family](../README.md) · [Language SDKs](impl/README.md) · [Qualification](../../../../docs/plan/interop-qualification.md)

The API accepts byte IKM, salt and context information. An empty salt selects the RFC default. Output may be empty and is limited to 255 digest blocks.

The shared replay covers published and generated vectors. The qualification report contains the Lean model scope and benchmark workloads.
[RFC 5869](https://www.rfc-editor.org/rfc/rfc5869.html) · [Benchmarks](../../../../docs/plan/interop-qualification.md#benchmarks)
