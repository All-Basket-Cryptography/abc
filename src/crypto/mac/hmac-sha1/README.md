# HMAC-SHA1

[Algorithm family](../README.md) · [Language SDKs](impl/README.md) · [Qualification](../../../../docs/plan/interop-qualification.md)

The API accepts a byte key and an arbitrary message, including empty inputs. Select a high-entropy key according to the consuming protocol and compare full tags with a constant-time comparison.
SHA-1 keyed profiles are present for legacy interoperability. For new deployments, follow the protocol's current algorithms and work factors.

The shared replay covers published and generated vectors. The qualification report contains the Lean model scope and benchmark workloads.
[RFC 2104](https://www.rfc-editor.org/rfc/rfc2104.html) · [Benchmarks](../../../../docs/plan/interop-qualification.md#benchmarks)
