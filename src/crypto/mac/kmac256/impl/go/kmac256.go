// Package kmac256 implements the kmac256 profile.
package kmac256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/sponge/go"

// Authenticate fills output with a tag for the key, message and customization string.
func Authenticate(key, message, custom, output []byte) error {
	return sponge.KMAC(256, false, key, message, custom, output)
}
