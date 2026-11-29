# Pure deterministic ML-DSA-65 in native C

[Implementations](../README.md) · [Algorithm guide](../../README.md)

The [C header](abc_mldsa65_c.h) exposes public-key derivation,
`abc_mldsa65_c_sign` and `abc_mldsa65_c_verify`.
The [adapter](abc_mldsa65_c.c) stages Pure deterministic signing
and delegates the lattice implementation to pinned AWS-LC 5.5.0.
Supply a 32-byte private seed, a 1,952-byte public key when
verifying, and the same optional context of up to 255 bytes on
both paths. A signature is 3,309 bytes. An operation error leaves
its output unchanged.

From the repository root, check the pinned FIPS 204 vectors and
use the [Windows x64 native C replay](../../../../../../tools/compatibility/portfolio/README.md#native-c-post-quantum-supplement)
for the provider build and independent OpenSSL interoperability cases.

```sh
python -B src/crypto/signature/ml-dsa-65/impl/c/check.py --check-fixtures
python -B -m tools.compatibility.portfolio.native_pq --output .abc/native-pq-c
```

[Specification and conformance scope](../../spec/README.md) records
the provider build and exact conformance samples. Provider and API
source refinement and compiled side-channel assurance remain open.
