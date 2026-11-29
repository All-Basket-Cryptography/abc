// Package sha3384 exposes the sha3-384 profile for Go.
package sha3384

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/extended/go"

// Size is the digest length in bytes.
const Size = 48

// Digest returns the full digest of data.
func Digest(data []byte) ([]byte, error) {
	return extended.Digest(extended.SHA3384, data, Size)
}
