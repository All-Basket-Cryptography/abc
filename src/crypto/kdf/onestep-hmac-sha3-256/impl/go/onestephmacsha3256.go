// Package onestephmacsha3256 exposes the onestep-hmac-sha3-256 derivation profile.
package onestephmacsha3256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/key-derivation/go"

// Derive fills output with the derived keying material.
func Derive(secret, info, salt, output []byte) error {
	return keyderivation.OneStepHMAC(keyderivation.SHA3256, secret, info, salt, output)
}
