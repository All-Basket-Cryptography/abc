// Package onestepsha384 exposes the onestep-sha384 derivation profile.
package onestepsha384

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/key-derivation/go"

// Derive fills output with the derived keying material.
func Derive(secret, info, output []byte) error {
	return keyderivation.OneStep(keyderivation.SHA384, secret, info, output)
}
