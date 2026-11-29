# SHA3-384

[Hashes and XOFs](../README.md) · [11 language implementations](../../providers/extended/README.md) · [繁體中文](#繁體中文)

SHA3-384 uses SHA-3 domain separation with a Keccak sponge rate of 104 bytes per block and a 48-byte output. [NIST FIPS 202 Sections 4 and 6.1](https://csrc.nist.gov/pubs/fips/202/final)

## Use and limits

Use it for a SHA-3 profile that specifies a 384-bit digest, including a digest incorporated into a larger construction.

The narrower rate and larger stored digest are trade-offs for the stronger generic collision bound relative to shorter SHA-3 members.

## Implementation and evidence

Use the ABC profile ID `sha3-384` with the digest operation. The language guides document each call signature, dependency, and provider. [11 language implementations](../../providers/extended/README.md)

Reproduce byte comparisons with the [shared public vectors](../../providers/extended/vectors.txt). The qualification page records runtime and benchmark evidence, the scope of Lean checks, and remaining provider-level obligations. [Qualification, Lean scope and benchmarks](../../../../docs/plan/extended-qualification.md) · [Registry entry](../../../../registry/records/algorithm/sha3-384.json)

## 繁體中文

SHA3-384 使用 SHA-3 網域分隔、104 位元組吸收速率與 48 位元組輸出。適用於指定 SHA3-384 的格式或上層構造。與較短輸出比較時，請一併評估一般碰撞界、資料大小與吞吐需求。

以 `sha3-384` 選擇本方案。API、平台與 provider 請參閱[各語言實作指南](../../providers/extended/README.md)，驗證命令、Lean 證明範圍與效能量測請參閱[資格驗證紀錄](../../../../docs/plan/extended-qualification.md)。
