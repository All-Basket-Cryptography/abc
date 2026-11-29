// Package onestepsha256 exposes the onestep-sha256 derivation profile.
package onestepsha256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/key-derivation/go"

// Derive fills output with the derived keying material.
func Derive(secret, info, output []byte) error {
	return keyderivation.OneStep(keyderivation.SHA256, secret, info, output)
}
