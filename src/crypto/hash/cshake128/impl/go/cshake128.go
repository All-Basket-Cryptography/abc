// Package cshake128 implements the cshake128 profile.
package cshake128

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/sponge/go"

// Digest fills output using the message, function name and customization string.
func Digest(message, name, custom, output []byte) error {
	return sponge.CShake(128, message, name, custom, output)
}
