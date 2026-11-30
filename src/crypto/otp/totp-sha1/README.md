# TOTP-SHA1

[Algorithm family](../README.md) · [Language SDKs](impl/README.md) · [Qualification](../../../../docs/plan/interop-qualification.md)

The portable generation API accepts a key of at least 16 bytes, unsigned
Unix seconds and 6, 7 or 8 digits. It uses epoch zero and 30-second time
steps. The Rust SDK also exposes `Params`, `generate_at` and `check`.
The default Rust verification policy uses six digits and permits one
step on each side. `check` prepares one keyed HMAC state for the window.
It compares every candidate's fixed-width ASCII code with `subtle` and
selects the earliest matching step for the application's atomic replay
check. Use distinct secrets of 20 bytes or more for enrollment.
Rate limits, one-time claims and clock selection belong to the caller.
SHA-1 keyed profiles are present for legacy interoperability. For new deployments, follow the protocol's current algorithms and work factors.

The shared replay covers published and generated vectors. The qualification report contains the Lean model scope and benchmark workloads.
[RFC 6238](https://www.rfc-editor.org/rfc/rfc6238.html) · [Benchmarks](../../../../docs/plan/interop-qualification.md#benchmarks)
