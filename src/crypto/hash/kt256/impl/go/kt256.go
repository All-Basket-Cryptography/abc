// Package kt256 implements the kt256 profile.
package kt256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/sponge/go"

// Digest fills positive-length output for the message and customization string.
func Digest(message, custom, output []byte) error {
	return sponge.KT(256, message, custom, output)
}
