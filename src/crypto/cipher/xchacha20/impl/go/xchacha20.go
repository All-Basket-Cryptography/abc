// Package xchacha20 exposes the xchacha20 profile for Go.
package xchacha20

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/xchacha/go"

const (
	KeySize   = xchacha.KeyBytes
	NonceSize = xchacha.NonceBytes
	MaxInput  = xchacha.MaxInput
)

// ErrInvalid reports an invalid key, nonce, length, or counter range.
var ErrInvalid = xchacha.ErrInvalid

// XOR applies the unauthenticated stream from the specified block counter.
func XOR(key, nonce []byte, counter uint32, input []byte) ([]byte, error) {
	return xchacha.XOR(key, nonce, counter, input)
}
