# XChaCha20 and XChaCha20-Poly1305 in Go

[Provider index](../README.md) · [Go implementation](xchacha.go) · [Shared vectors](../vectors.txt) · [Portable ChaCha20](../../../../crypto/cipher/chacha20/impl/go/README.md) · [Portable ChaCha20-Poly1305](../../../../crypto/aead/chacha20-poly1305/impl/go/README.md)

The [XChaCha20](../../../../crypto/cipher/xchacha20/impl/go/README.md) and
[XChaCha20-Poly1305](../../../../crypto/aead/xchacha20-poly1305/impl/go/README.md)
Go packages share this HChaCha20 backend. It delegates the stream and authenticated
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
go test -C src/crypto -count=1 -v ../../tools/compatibility/portfolio/go/xchacha_test.go
go test -C src/internal/providers/xchacha/go -mod=readonly -count=1 -v .
```

The tests cover the published HChaCha20 subkey separately from the shared
packet and stream vectors. The module calls portable Go cryptographic cores.
The timing and throughput of those cores depend on the Go compiler and target.

[XChaCha Internet-Draft](https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-xchacha-03) · [RFC 8439](https://www.rfc-editor.org/rfc/rfc8439)
