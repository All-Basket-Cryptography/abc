// Package aes128gcm exposes the aes128-gcm profile for Go.
package aes128gcm

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/extended/go"

const (
	KeySize   = 16
	NonceSize = 12
	TagSize   = 16
)

var (
	ErrLength         = extended.ErrLength
	ErrAuthentication = extended.ErrAuthentication
)

// Seal returns ciphertext followed by a full tag. Use a unique nonce for the key.
func Seal(key, nonce, aad, plaintext []byte) ([]byte, error) {
	return extended.Seal(key, nonce, aad, plaintext)
}

// Open returns plaintext after verifying the complete tag.
func Open(key, nonce, aad, packet []byte) ([]byte, error) {
	return extended.Open(key, nonce, aad, packet)
}
