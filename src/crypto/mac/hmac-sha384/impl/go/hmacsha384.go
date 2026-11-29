// Package hmacsha384 exposes the hmac-sha384 profile for Go.
package hmacsha384

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/extended/go"

// TagSize is the length of the full HMAC tag in bytes.
const TagSize = 48

// Authenticate returns the full tag for data under key.
func Authenticate(key, data []byte) ([]byte, error) {
	return extended.Authenticate(extended.HMACSHA384, key, data)
}
