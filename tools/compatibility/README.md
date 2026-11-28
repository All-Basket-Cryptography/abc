# Compatibility and conformance

[Tools](../README.md) · [Integration guide](../../docs/guides/integration.md)

- [Portfolio replay](portfolio/README.md) selects native leaf suites, logs execution, verifies digests and supplies a native C post-quantum supplement.
- [ECMAScript byte views](ecmascript-views/README.md) exercises offset, detached and shared buffers through the public APIs.
- [Portable AEAD checks](portable-aead/README.md) exercise runtime interoperability and rejection behavior.
- [External SDK consumers](consumers/README.md) install research artifacts in separate projects and test real package interfaces.

Profile compatibility depends on encoding, parameter bounds, output and error semantics, and the actual runtime/provider. Record these alongside expected results. [Qualification matrix](../../docs/plan/multi-language-qualification.md)

相容性涵蓋原生語言測試、API 邊界、跨 provider 互通及外部套件安裝。每份結果保留實際執行的範圍。
