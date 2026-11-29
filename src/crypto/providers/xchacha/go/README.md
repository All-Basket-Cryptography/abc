# XChaCha20 and XChaCha20-Poly1305 in Go

[Provider index](../README.md) · [Go implementation](xchacha.go) · [Shared vectors](../vectors.txt) · [Portable ChaCha20](../../../cipher/chacha20/impl/go/README.md) · [Portable ChaCha20-Poly1305](../../../aead/chacha20-poly1305/impl/go/README.md)

The Go module implements HChaCha20 and delegates the stream and authenticated
operations to ABC's portable Go ChaCha20 and ChaCha20-Poly1305 modules. The
local module graph uses the Go standard library and ABC's Poly1305. The raw
stream `XOR` takes an explicit 32-bit starting block counter. `Seal` returns
ciphertext followed by a full 16-byte tag. `Open` authenticates the packet and
AAD before writing to private plaintext storage. It returns `nil` with
`ErrAuthentication` for a truncated or incorrect tag, and with `ErrInvalid`
for invalid input dimensions. All successful calls return newly owned slices.

Both profiles use 32-byte keys and 24-byte nonces. Use a unique nonce for each
message under a key, and separate keys for the unauthenticated raw stream and
the AEAD construction. Raw input and AAD are limited to 2,147,483,647 bytes,
and AEAD plaintext to 2,147,483,631 bytes. Use practical resource limits at
the application boundary.

```sh
go test -C src/crypto/providers/xchacha/go -mod=readonly -count=1 -v .
```

The tests cover the published HChaCha20 subkey separately from the shared
packet and stream vectors. The module calls portable Go cryptographic cores.
The timing and throughput of those cores depend on the Go compiler and target.

[XChaCha Internet-Draft](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03) · [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439)

## 繁體中文

Go 實作先以 HChaCha20 衍生子金鑰，再重用專案內的純 Go ChaCha20、
ChaCha20-Poly1305 與 Poly1305。`XOR` 接受明確的 32 位元區塊計數器。
`Seal` 將 16 位元組標籤附在密文後面，`Open` 先驗證封包與 AAD，
認證失敗時回傳 `nil, ErrAuthentication`。方案皆使用 32 位元組金鑰和
24 位元組 nonce；同一金鑰下每則訊息都需要不同 nonce，raw 與 AEAD
也應分開使用金鑰。測試包含公開 HChaCha20 子金鑰向量和所有共用向量。
