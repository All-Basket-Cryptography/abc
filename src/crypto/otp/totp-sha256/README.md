# TOTP-SHA256

[Algorithm family](../README.md) · [Language SDKs](impl/README.md) · [Qualification](../../../../docs/plan/interop-qualification.md)

The API accepts a key of at least 16 bytes, unsigned Unix seconds and 6, 7 or 8 digits. It uses epoch zero and 30-second time steps. The application owns clock windows, constant-time comparison, rate limits and replay protection.

The shared replay covers published and generated vectors. The qualification report contains the Lean model scope and benchmark workloads.
[RFC 6238](https://www.rfc-editor.org/rfc/rfc6238.html) · [Benchmarks](../../../../docs/plan/interop-qualification.md#benchmarks)
