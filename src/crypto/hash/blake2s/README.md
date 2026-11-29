# BLAKE2s

[Hashes and XOFs](../README.md) · [11 language implementations](../../providers/extended/README.md) · [繁體中文](#繁體中文)

BLAKE2s uses 32-bit arithmetic, 64-byte message blocks and ten mixing rounds per block. The ABC profile fixes an unkeyed sequential computation and a 32-byte result. [RFC 7693 Sections 2 and 3](https://www.rfc-editor.org/rfc/rfc7693.html)

## Use and limits

Use it for digests in formats that specify BLAKE2s-256, particularly when evaluating 32-bit systems.

The digest length is part of the BLAKE2 parameter block. Keyed, shortened and tree variants need independently selected parameters.

## Implementation and evidence

Use the ABC profile ID `blake2s` with the digest operation. The language guides document each call signature, dependency, and provider. [11 language implementations](../../providers/extended/README.md)

Reproduce byte comparisons with the [shared public vectors](../../providers/extended/vectors.txt). The qualification page records runtime and benchmark evidence, the scope of Lean checks, and remaining provider-level obligations. [Qualification, Lean scope and benchmarks](../../../../docs/plan/extended-qualification.md) · [Registry entry](../../../../registry/records/algorithm/blake2s.json)

## 繁體中文

BLAKE2s 以 32 位元運算、64 位元組區塊與十輪混合壓縮資料。ABC 固定無金鑰的循序模式及 32 位元組輸出，適用於指定 BLAKE2s-256 的格式。短摘要、金鑰模式與樹狀參數各需另外約定。

以 `blake2s` 選擇本方案。API、平台與 provider 請參閱[各語言實作指南](../../providers/extended/README.md)，驗證命令、Lean 證明範圍與效能量測請參閱[資格驗證紀錄](../../../../docs/plan/extended-qualification.md)。
