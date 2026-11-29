// Package kt128 implements the kt128 profile.
package kt128

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/sponge/go"

// Digest fills positive-length output for the message and customization string.
func Digest(message, custom, output []byte) error {
	return sponge.KT(128, message, custom, output)
}
