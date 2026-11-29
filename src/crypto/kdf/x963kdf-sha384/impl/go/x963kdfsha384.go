// Package x963kdfsha384 exposes the x963kdf-sha384 derivation profile.
package x963kdfsha384

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/key-derivation/go"

// Derive fills output with the derived keying material.
func Derive(secret, sharedInfo, output []byte) error {
	return keyderivation.X963(keyderivation.SHA384, secret, sharedInfo, output)
}
