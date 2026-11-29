// Package shake128 exposes the shake128 profile for Go.
package shake128

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/extended/go"

// ErrLength reports a negative output length.
var ErrLength = extended.ErrLength

// Digest returns outputBytes bytes of SHAKE128 output, including zero.
func Digest(data []byte, outputBytes int) ([]byte, error) {
	return extended.Digest(extended.SHAKE128, data, outputBytes)
}
