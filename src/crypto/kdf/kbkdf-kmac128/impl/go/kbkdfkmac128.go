// Package kbkdfkmac128 exposes the kbkdf-kmac128 derivation profile.
package kbkdfkmac128

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/key-derivation/go"

// Derive fills output with the derived keying material.
func Derive(key, label, context, output []byte) error {
	return keyderivation.KMAC(128, key, label, context, output)
}
