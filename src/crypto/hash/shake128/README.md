# SHAKE128

[Hashes and XOFs](../README.md) · [11 language implementations](../../providers/extended/README.md) · [繁體中文](#繁體中文)

SHAKE128 uses a Keccak sponge rate of 168 bytes per block, SHAKE domain separation and a caller-selected output length. The byte-oriented ABC profile admits zero output bytes. [NIST FIPS 202 Sections 6.2 and A.2](https://csrc.nist.gov/pubs/fips/202/final)

## Use and limits

Use it for constructions that specify SHAKE128 and an exact output length, such as transcript hashing or expansion.

Increasing the output length reaches the 128-bit security target and does not raise that target. Short outputs have correspondingly weaker generic bounds.

## Implementation and evidence

Use the ABC profile ID `shake128` with the extendable-output digest operation. The language guides document each call signature, dependency, and provider. [11 language implementations](../../providers/extended/README.md)

Reproduce byte comparisons with the [shared public vectors](../../providers/extended/vectors.txt). The qualification page records runtime and benchmark evidence, the scope of Lean checks, and remaining provider-level obligations. [Qualification, Lean scope and benchmarks](../../../../docs/plan/extended-qualification.md) · [Registry entry](../../../../registry/records/algorithm/shake128.json)

## 繁體中文

SHAKE128 使用 168 位元組吸收速率及 SHAKE 網域分隔，輸出位元組數由呼叫端指定，允許零長度。協定應固定資料編碼與輸出長度。長輸出的安全目標上限為 128 位元，輸出過短時須另評估相應安全界。

以 `shake128` 選擇本方案。API、平台與 provider 請參閱[各語言實作指南](../../providers/extended/README.md)，驗證命令、Lean 證明範圍與效能量測請參閱[資格驗證紀錄](../../../../docs/plan/extended-qualification.md)。
