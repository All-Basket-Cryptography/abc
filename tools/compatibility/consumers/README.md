# External SDK consumers

[Compatibility tools](../README.md) · [SHA-256 SDKs](../../../src/crypto/hash/sha256/sdk/README.md) · [Release tooling](../../release/README.md)

Reusable consumer projects exercise [Rust](rust), [npm](npm), [Go](go), and [Java](java) artifacts from outside the source workspace. The Rust and npm CLI flows accept built artifacts. The Go and Java consumers use the platform-specific outputs described in their SDK README. Other SDK consumers are colocated with their packages to capture those package-specific dependencies.

Keep a fresh output directory per run. Save exact artifact digests and the consumer's compiler, host and test output so the result can be attributed to the distributable.

外部消費端會安裝實際成品，再驗證介面及範例。請保留套件雜湊、環境及測試紀錄。
