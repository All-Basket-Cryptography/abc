// Package cshake256 implements the cshake256 profile.
package cshake256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/sponge/go"

// Digest fills output using the message, function name and customization string.
func Digest(message, name, custom, output []byte) error {
	return sponge.CShake(256, message, name, custom, output)
}
