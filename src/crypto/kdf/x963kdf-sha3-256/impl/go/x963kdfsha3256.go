// Package x963kdfsha3256 exposes the x963kdf-sha3-256 derivation profile.
package x963kdfsha3256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/key-derivation/go"

// Derive fills output with the derived keying material.
func Derive(secret, sharedInfo, output []byte) error {
	return keyderivation.X963(keyderivation.SHA3256, secret, sharedInfo, output)
}
