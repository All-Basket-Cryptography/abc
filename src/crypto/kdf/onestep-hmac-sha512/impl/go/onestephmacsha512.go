// Package onestephmacsha512 exposes the onestep-hmac-sha512 derivation profile.
package onestephmacsha512

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/key-derivation/go"

// Derive fills output with the derived keying material.
func Derive(secret, info, salt, output []byte) error {
	return keyderivation.OneStepHMAC(keyderivation.SHA512, secret, info, salt, output)
}
