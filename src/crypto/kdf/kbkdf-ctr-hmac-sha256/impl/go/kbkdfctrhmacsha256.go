// Package kbkdfctrhmacsha256 exposes the kbkdf-ctr-hmac-sha256 derivation profile.
package kbkdfctrhmacsha256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/key-derivation/go"

// Derive fills output with the derived keying material.
func Derive(key, fixedInfo, output []byte) error {
	return keyderivation.CounterHMAC(keyderivation.SHA256, key, fixedInfo, output)
}
