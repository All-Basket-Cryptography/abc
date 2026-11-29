module github.com/All-Basket-Cryptography/abc/src/internal/providers/xchacha/go

go 1.24.0

toolchain go1.24.9

require (
	github.com/All-Basket-Cryptography/abc/src/crypto/aead/chacha20-poly1305/impl/go v0.0.0
	github.com/All-Basket-Cryptography/abc/src/crypto/cipher/chacha20/impl/go v0.0.0
)

require github.com/All-Basket-Cryptography/abc/src/crypto/mac/poly1305/impl/go v0.0.0 // indirect

replace github.com/All-Basket-Cryptography/abc/src/crypto/aead/chacha20-poly1305/impl/go => ../../../../crypto/aead/chacha20-poly1305/impl/go

replace github.com/All-Basket-Cryptography/abc/src/crypto/cipher/chacha20/impl/go => ../../../../crypto/cipher/chacha20/impl/go

replace github.com/All-Basket-Cryptography/abc/src/crypto/mac/poly1305/impl/go => ../../../../crypto/mac/poly1305/impl/go
