// Package onestephmacsha384 exposes the onestep-hmac-sha384 derivation profile.
package onestephmacsha384

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/key-derivation/go"

// Derive fills output with the derived keying material.
func Derive(secret, info, salt, output []byte) error {
	return keyderivation.OneStepHMAC(keyderivation.SHA384, secret, info, salt, output)
}
