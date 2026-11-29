# Go implementation

[Algorithm](../../README.md) · [Shared backend](../../../../../internal/providers/xchacha/go/README.md)

Import `github.com/All-Basket-Cryptography/abc/src/crypto/aead/xchacha20-poly1305/impl/go` from the ABC Go module. `Seal` returns combined ciphertext and tag. `Open` authenticates the packet before returning plaintext. Use a distinct nonce under each key.
