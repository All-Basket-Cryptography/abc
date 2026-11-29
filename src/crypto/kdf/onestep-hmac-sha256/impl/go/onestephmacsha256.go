// Package onestephmacsha256 exposes the onestep-hmac-sha256 derivation profile.
package onestephmacsha256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/key-derivation/go"

// Derive fills output with the derived keying material.
func Derive(secret, info, salt, output []byte) error {
	return keyderivation.OneStepHMAC(keyderivation.SHA256, secret, info, salt, output)
}
