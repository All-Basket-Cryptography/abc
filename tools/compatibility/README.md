# Compatibility and conformance

[Tools](../README.md) · [Integration guide](../../docs/guides/integration.md)

- [Portfolio replay](portfolio/README.md) selects native leaf suites, logs execution, verifies digests and supplies a native C post-quantum supplement.
- [ECMAScript byte views](ecmascript-views/README.md) exercises offset, detached and shared buffers through the public APIs.
- [Portable AEAD checks](portable-aead/README.md) exercise runtime interoperability and rejection behavior.
- [External SDK consumers](consumers/README.md) install research artifacts in separate projects and test real package interfaces.

Profile compatibility depends on encoding, parameter bounds, output and error semantics, and the provider and runtime. Keep the executed scope and those parameters alongside the expected results. [Qualification matrix](../../docs/plan/multi-language-qualification.md)
