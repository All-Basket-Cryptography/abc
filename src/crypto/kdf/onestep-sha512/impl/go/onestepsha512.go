// Package onestepsha512 exposes the onestep-sha512 derivation profile.
package onestepsha512

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/key-derivation/go"

// Derive fills output with the derived keying material.
func Derive(secret, info, output []byte) error {
	return keyderivation.OneStep(keyderivation.SHA512, secret, info, output)
}
