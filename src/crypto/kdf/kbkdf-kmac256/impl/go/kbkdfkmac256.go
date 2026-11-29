// Package kbkdfkmac256 exposes the kbkdf-kmac256 derivation profile.
package kbkdfkmac256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/key-derivation/go"

// Derive fills output with the derived keying material.
func Derive(key, label, context, output []byte) error {
	return keyderivation.KMAC(256, key, label, context, output)
}
