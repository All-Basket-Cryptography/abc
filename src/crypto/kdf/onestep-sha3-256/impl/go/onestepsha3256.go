// Package onestepsha3256 exposes the onestep-sha3-256 derivation profile.
package onestepsha3256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/key-derivation/go"

// Derive fills output with the derived keying material.
func Derive(secret, info, output []byte) error {
	return keyderivation.OneStep(keyderivation.SHA3256, secret, info, output)
}
