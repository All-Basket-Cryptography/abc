// Package hkdfsha384 exposes the hkdf-sha384 profile for Go.
package hkdfsha384

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/extended/go"

// MaxOutputBytes is the largest permitted derived output length.
const MaxOutputBytes = 255 * 48

// ErrLength reports an output length outside the HKDF limit.
var ErrLength = extended.ErrLength

// Derive runs HKDF-Extract and HKDF-Expand with the given context.
func Derive(ikm, salt, info []byte, length int) ([]byte, error) {
	return extended.Derive(extended.HKDFSHA384, ikm, salt, info, 0, length)
}
