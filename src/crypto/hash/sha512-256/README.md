# SHA-512/256

[Hashes and XOFs](../README.md) · [11 language implementations](../../providers/extended/README.md) · [繁體中文](#繁體中文)

SHA-512/256 processes 128-byte blocks with SHA-512 compression and the derived SHA-512/256 initial state. The output consists of the leftmost 32 bytes of the final state. [NIST FIPS 180-4 Sections 5.3.6 and 6.7](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)

## Use and limits

Use it where the protocol fixes SHA-512/256 and selects the SHA-512 word width with a 32-byte wire digest.

SHA-256 shares the output width and has its own initial state and compression. Relative speed depends on the provider and target.

## Implementation and evidence

Use the ABC profile ID `sha512-256` with the digest operation. The language guides document each call signature, dependency, and provider. [11 language implementations](../../providers/extended/README.md)

Reproduce byte comparisons with the [shared public vectors](../../providers/extended/vectors.txt). The qualification page records runtime and benchmark evidence, the scope of Lean checks, and remaining provider-level obligations. [Qualification, Lean scope and benchmarks](../../../../docs/plan/extended-qualification.md) · [Registry entry](../../../../registry/records/algorithm/sha-512-256.json)

## 繁體中文

SHA-512/256 使用 SHA-512 的 128 位元組區塊與 SHA-512/256 專用初始狀態，回傳最左 32 位元組。它提供指定 SHA-512/256 的 32 位元組摘要。比較 SHA-256 時請核對初始狀態、摘要識別碼及各平台的實測效能。

以 `sha512-256` 選擇本方案。API、平台與 provider 請參閱[各語言實作指南](../../providers/extended/README.md)，驗證命令、Lean 證明範圍與效能量測請參閱[資格驗證紀錄](../../../../docs/plan/extended-qualification.md)。
