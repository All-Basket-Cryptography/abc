// Package kbkdfctrhmacsha3256 exposes the kbkdf-ctr-hmac-sha3-256 derivation profile.
package kbkdfctrhmacsha3256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/key-derivation/go"

// Derive fills output with the derived keying material.
func Derive(key, fixedInfo, output []byte) error {
	return keyderivation.CounterHMAC(keyderivation.SHA3256, key, fixedInfo, output)
}
