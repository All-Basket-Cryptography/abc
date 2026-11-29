// Package kmac128 implements the kmac128 profile.
package kmac128

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/sponge/go"

// Authenticate fills output with a tag for the key, message and customization string.
func Authenticate(key, message, custom, output []byte) error {
	return sponge.KMAC(128, false, key, message, custom, output)
}
