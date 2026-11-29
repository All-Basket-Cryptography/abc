# Go implementation

[Algorithm](../../README.md) · [Shared backend](../../../../../internal/providers/aes-aead/go/README.md)

Import `github.com/All-Basket-Cryptography/abc/src/crypto/aead/aes192-ccm/impl/go` from the ABC Go module. `Seal` appends the full tag to ciphertext. `Open` returns plaintext after authenticating the packet. Use a unique nonce under each key.
