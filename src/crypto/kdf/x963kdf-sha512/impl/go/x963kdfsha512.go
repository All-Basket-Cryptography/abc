// Package x963kdfsha512 exposes the x963kdf-sha512 derivation profile.
package x963kdfsha512

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/key-derivation/go"

// Derive fills output with the derived keying material.
func Derive(secret, sharedInfo, output []byte) error {
	return keyderivation.X963(keyderivation.SHA512, secret, sharedInfo, output)
}
