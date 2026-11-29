// Package sha3512 exposes the sha3-512 profile for Go.
package sha3512

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/extended/go"

// Size is the digest length in bytes.
const Size = 64

// Digest returns the full digest of data.
func Digest(data []byte) ([]byte, error) {
	return extended.Digest(extended.SHA3512, data, Size)
}
