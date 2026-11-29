// Package hmacsha3256 exposes the hmac-sha3-256 profile for Go.
package hmacsha3256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/extended/go"

// TagSize is the length of the full HMAC tag in bytes.
const TagSize = 32

// Authenticate returns the full tag for data under key.
func Authenticate(key, data []byte) ([]byte, error) {
	return extended.Authenticate(extended.HMACSHA3256, key, data)
}
