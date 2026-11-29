// Package sha512224 exposes the sha512-224 profile for Go.
package sha512224

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/extended/go"

// Size is the digest length in bytes.
const Size = 28

// Digest returns the full digest of data.
func Digest(data []byte) ([]byte, error) {
	return extended.Digest(extended.SHA512224, data, Size)
}
