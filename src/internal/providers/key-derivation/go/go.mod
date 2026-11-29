module github.com/All-Basket-Cryptography/abc/src/internal/providers/key-derivation/go

go 1.27.0

toolchain go1.27.4

require github.com/All-Basket-Cryptography/abc/src/internal/providers/sponge/go v0.0.0

require github.com/All-Basket-Cryptography/abc/src/crypto/hash/keccak-p1600/impl/go v0.0.0 // indirect

replace github.com/All-Basket-Cryptography/abc/src/internal/providers/sponge/go => ../../sponge/go

replace github.com/All-Basket-Cryptography/abc/src/crypto/hash/keccak-p1600/impl/go => ../../../../crypto/hash/keccak-p1600/impl/go
