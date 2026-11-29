# AES authenticated encryption in Go

[Provider index](../README.md) · [Go source](aes_aead.go) · [Vectors](../vectors.txt)

The Go module uses the standard library `crypto/aes` and `cipher.NewGCM`
for AES-192-GCM. Go's first-party CCM mode implementation composes
`crypto/aes` and CTR with the CCM B0, AAD-length encoding, CBC-MAC, and
counter-zero tag mask. The Go module has no external dependencies.
[Go crypto/cipher](https://pkg.go.dev/crypto/cipher) · [NIST SP 800-38C](https://csrc.nist.gov/pubs/sp/800/38/c/upd1/final)

Select one of the four exported `Profile` constants and call `Seal` or
`Open`. Both take byte slices. The packet is ciphertext followed by a
16-byte tag. A 12-byte nonce is required, and assigning a unique nonce to
every seal under the same key remains the caller's responsibility.

`Open` returns `nil, ErrAuthentication` when the tag fails, and
`ErrInvalid` for invalid profile, key or nonce lengths, or oversized inputs.
CCM authenticates the temporary plaintext with a constant-time tag
comparison before returning it and clears it on rejection. For CCM, the
payload limit is 16,777,215 bytes. GCM uses a one-shot cap of 2,147,483,631
plaintext bytes, and the AAD limit is 2,147,483,647 bytes. Choose smaller
resource limits according to the application.

```sh
go test -C src/crypto/providers/aes-aead/go -count=1 -v .
```

The tests use all four profiles, verify that Open preserves the input bytes,
and exercise the exact CCM payload bound and nonce validation. Two frozen
AES-192-CCM packets from Python cryptography's OpenSSL-backed AESCCM independently
cover the change from the two-byte AAD-length field at `0xfeff` to the
six-byte representation at `0xff00`. The full compiled AES provider and
runtime timing properties are separate from the Go tag-comparison behavior.

## 繁體中文

Go 以標準函式庫的 AES 與 GCM 提供 AES-192-GCM，並用相同 AES 核心
自行組合 CCM 的格式、CTR 和 CBC-MAC。四種方案皆使用 12 位元組 nonce
和完整 16 位元組標籤。認證失敗時不回傳明文，CCM 也會清除暫存明文。

測試含共用向量、最大 CCM 明文、無效 nonce，以及 AAD 長度
`0xfeff`／`0xff00` 造成的編碼切換。兩筆切換案例另用 OpenSSL
實作產生固定答案。實際部署仍需依平台和資料規模評估效能及金鑰管理。
