// Package hmacsha3512 exposes the hmac-sha3-512 profile for Go.
package hmacsha3512

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/extended/go"

// TagSize is the length of the full HMAC tag in bytes.
const TagSize = 64

// Authenticate returns the full tag for data under key.
func Authenticate(key, data []byte) ([]byte, error) {
	return extended.Authenticate(extended.HMACSHA3512, key, data)
}
