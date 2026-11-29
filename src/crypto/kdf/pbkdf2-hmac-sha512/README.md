# PBKDF2-HMAC-SHA-512

[Key derivation](../README.md) · [11 language implementations](../../providers/extended/README.md) · [繁體中文](#繁體中文)

PBKDF2 derives bytes by iterating HMAC-SHA-512 over the password, salt and indexed blocks, then XOR-folding intermediate values. Each PRF result is 64 bytes. [RFC 8018 Sections 4, 5.2 and Appendix A.2](https://www.rfc-editor.org/rfc/rfc8018.html) · [NIST FIPS 180-4 Section 6.4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final)

## Use and limits

Use it for password-protected formats that specify PBKDF2 with HMAC-SHA-512 and store the salt, iteration count and key size as interoperable parameters.

Use binary password encoding, a random salt, and positive iterations and output length. The shared ABC interface bounds output by floor(Int32.MaxValue / 8). Apply application work and allocation limits because PBKDF2 raises CPU cost without a memory-hard design.

## Implementation and evidence

Use the ABC profile ID `pbkdf2-hmac-sha512` with the derivation operation. The language guides document each call signature, dependency, and provider. [11 language implementations](../../providers/extended/README.md)

Reproduce byte comparisons with the [shared public vectors](../../providers/extended/vectors.txt). The qualification page records runtime and benchmark evidence, the scope of Lean checks, and remaining provider-level obligations. [Qualification, Lean scope and benchmarks](../../../../docs/plan/extended-qualification.md) · [Registry entry](../../../../registry/records/construction/pbkdf2-hmac-sha-512.json)

## 繁體中文

PBKDF2-HMAC-SHA-512 對密碼、salt 與區塊索引進行重複 HMAC，再以 XOR 合併每輪輸出。適用於指定此 PRF 的密碼保護格式。密碼採位元組編碼，迭代次數與輸出長度皆須為正數。部署須限定成本與記憶體配置，並依規格保存 salt 與工作參數。

以 `pbkdf2-hmac-sha512` 選擇本方案。API、平台與 provider 請參閱[各語言實作指南](../../providers/extended/README.md)，驗證命令、Lean 證明範圍與效能量測請參閱[資格驗證紀錄](../../../../docs/plan/extended-qualification.md)。
