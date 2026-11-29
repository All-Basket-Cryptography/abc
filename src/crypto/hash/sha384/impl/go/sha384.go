// Package sha384 exposes the sha384 profile for Go.
package sha384

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/extended/go"

// Size is the digest length in bytes.
const Size = 48

// Digest returns the full digest of data.
func Digest(data []byte) ([]byte, error) {
	return extended.Digest(extended.SHA384, data, Size)
}
