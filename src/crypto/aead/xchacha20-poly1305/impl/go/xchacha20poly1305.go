// Package xchacha20poly1305 exposes the xchacha20-poly1305 profile for Go.
package xchacha20poly1305

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/xchacha/go"

const (
	KeySize   = 32
	NonceSize = xchacha.NonceBytes
	TagSize   = xchacha.TagBytes
)

var (
	ErrInvalid        = xchacha.ErrInvalid
	ErrAuthentication = xchacha.ErrAuthentication
)

// Seal returns ciphertext followed by a full tag. Use a unique nonce for the key.
func Seal(key, nonce, aad, plaintext []byte) ([]byte, error) {
	return xchacha.Seal(key, nonce, aad, plaintext)
}

// Open returns plaintext after verifying the complete tag.
func Open(key, nonce, aad, packet []byte) ([]byte, error) {
	return xchacha.Open(key, nonce, aad, packet)
}
