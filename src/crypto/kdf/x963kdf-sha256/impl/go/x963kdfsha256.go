// Package x963kdfsha256 exposes the x963kdf-sha256 derivation profile.
package x963kdfsha256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/key-derivation/go"

// Derive fills output with the derived keying material.
func Derive(secret, sharedInfo, output []byte) error {
	return keyderivation.X963(keyderivation.SHA256, secret, sharedInfo, output)
}
