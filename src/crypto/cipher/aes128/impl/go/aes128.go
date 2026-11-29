// Package aes128 exposes the aes128 profile for Go.
package aes128

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/extended/go"

const (
	KeySize   = 16
	BlockSize = 16
)

// ErrLength reports an invalid key or block length.
var ErrLength = extended.ErrLength

// Encrypt encrypts one AES block.
func Encrypt(key, input []byte) ([]byte, error) {
	return extended.Block(extended.AES128, key, input, false)
}

// Decrypt decrypts one AES block.
func Decrypt(key, input []byte) ([]byte, error) {
	return extended.Block(extended.AES128, key, input, true)
}
