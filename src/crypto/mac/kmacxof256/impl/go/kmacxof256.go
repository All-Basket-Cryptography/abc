// Package kmacxof256 implements the kmacxof256 profile.
package kmacxof256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/sponge/go"

// Authenticate fills output with a tag for the key, message and customization string.
func Authenticate(key, message, custom, output []byte) error {
	return sponge.KMAC(256, true, key, message, custom, output)
}
