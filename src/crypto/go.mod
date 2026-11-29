module github.com/All-Basket-Cryptography/abc/src/crypto

go 1.27.0

toolchain go1.27.4

require (
	github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-aead/go v0.0.0
	github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-mode-extensions/go v0.0.0
	github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-modes/go v0.0.0
	github.com/All-Basket-Cryptography/abc/src/internal/providers/extended/go v0.0.0
	github.com/All-Basket-Cryptography/abc/src/internal/providers/interop/go v0.0.0
	github.com/All-Basket-Cryptography/abc/src/internal/providers/key-derivation/go v0.0.0
	github.com/All-Basket-Cryptography/abc/src/internal/providers/signature-verification/go v0.0.0
	github.com/All-Basket-Cryptography/abc/src/internal/providers/sponge/go v0.0.0
	github.com/All-Basket-Cryptography/abc/src/internal/providers/xchacha/go v0.0.0
)

require (
	github.com/All-Basket-Cryptography/abc/src/crypto/aead/chacha20-poly1305/impl/go v0.0.0 // indirect
	github.com/All-Basket-Cryptography/abc/src/crypto/cipher/chacha20/impl/go v0.0.0 // indirect
	github.com/All-Basket-Cryptography/abc/src/crypto/hash/keccak-p1600/impl/go v0.0.0 // indirect
	github.com/All-Basket-Cryptography/abc/src/crypto/mac/poly1305/impl/go v0.0.0 // indirect
	github.com/decred/dcrd/dcrec/secp256k1/v4 v4.4.1 // indirect
	github.com/emmansun/gmsm v0.32.0 // indirect
	golang.org/x/crypto v0.47.0 // indirect
	golang.org/x/sys v0.40.0 // indirect
)

replace (
	github.com/All-Basket-Cryptography/abc/src/crypto/aead/chacha20-poly1305/impl/go => ./aead/chacha20-poly1305/impl/go
	github.com/All-Basket-Cryptography/abc/src/crypto/cipher/chacha20/impl/go => ./cipher/chacha20/impl/go
	github.com/All-Basket-Cryptography/abc/src/crypto/hash/keccak-p1600/impl/go => ./hash/keccak-p1600/impl/go
	github.com/All-Basket-Cryptography/abc/src/crypto/mac/poly1305/impl/go => ./mac/poly1305/impl/go
	github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-aead/go => ../internal/providers/aes-aead/go
	github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-mode-extensions/go => ../internal/providers/aes-mode-extensions/go
	github.com/All-Basket-Cryptography/abc/src/internal/providers/aes-modes/go => ../internal/providers/aes-modes/go
	github.com/All-Basket-Cryptography/abc/src/internal/providers/extended/go => ../internal/providers/extended/go
	github.com/All-Basket-Cryptography/abc/src/internal/providers/interop/go => ../internal/providers/interop/go
	github.com/All-Basket-Cryptography/abc/src/internal/providers/key-derivation/go => ../internal/providers/key-derivation/go
	github.com/All-Basket-Cryptography/abc/src/internal/providers/signature-verification/go => ../internal/providers/signature-verification/go
	github.com/All-Basket-Cryptography/abc/src/internal/providers/sponge/go => ../internal/providers/sponge/go
	github.com/All-Basket-Cryptography/abc/src/internal/providers/xchacha/go => ../internal/providers/xchacha/go
)
