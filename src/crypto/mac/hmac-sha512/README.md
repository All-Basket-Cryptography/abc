# HMAC-SHA-512

[Message authentication](../README.md) · [11 language implementations](../../providers/extended/README.md) · [繁體中文](#繁體中文)

HMAC authenticates messages using inner and outer hash invocations keyed by the normalized shared secret. With SHA-512, the HMAC block length is 128 bytes. ABC returns the full 64-byte tag. [RFC 2104 Section 2](https://www.rfc-editor.org/rfc/rfc2104.html) · [NIST FIPS 180-4 Section 6.4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final) · [RFC 4231 Section 4](https://www.rfc-editor.org/rfc/rfc4231.html)

## Use and limits

Select it when the authenticated format or protocol names HMAC with SHA-512. Use the provider's constant-time tag comparison mechanism during protocol verification.

The containing protocol supplies confidentiality, framing, replay protection and key lifecycle.

## Implementation and evidence

Use the ABC profile ID `hmac-sha512` with the MAC operation. The language guides document each call signature, dependency, and provider. [11 language implementations](../../providers/extended/README.md)

Reproduce byte comparisons with the [shared public vectors](../../providers/extended/vectors.txt). The qualification page records runtime and benchmark evidence, the scope of Lean checks, and remaining provider-level obligations. [Qualification, Lean scope and benchmarks](../../../../docs/plan/extended-qualification.md) · [Registry entry](../../../../registry/records/construction/hmac-sha-512.json)

## 繁體中文

HMAC-SHA-512 以 SHA-512 實作 HMAC 的內外層雜湊，使用 128 位元組的 HMAC 區塊，輸出完整 64 位元組標籤。適用於雙方共享金鑰的訊息驗證。驗證端需以固定時間比較標籤，機密性、序列化、防重播與金鑰輪替由上層協定負責。

以 `hmac-sha512` 選擇本方案。API、平台與 provider 請參閱[各語言實作指南](../../providers/extended/README.md)，驗證命令、Lean 證明範圍與效能量測請參閱[資格驗證紀錄](../../../../docs/plan/extended-qualification.md)。
