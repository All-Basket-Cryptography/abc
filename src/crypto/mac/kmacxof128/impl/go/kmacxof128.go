// Package kmacxof128 implements the kmacxof128 profile.
package kmacxof128

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/sponge/go"

// Authenticate fills output with a tag for the key, message and customization string.
func Authenticate(key, message, custom, output []byte) error {
	return sponge.KMAC(128, true, key, message, custom, output)
}
