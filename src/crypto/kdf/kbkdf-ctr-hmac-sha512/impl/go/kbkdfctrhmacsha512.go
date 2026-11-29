// Package kbkdfctrhmacsha512 exposes the kbkdf-ctr-hmac-sha512 derivation profile.
package kbkdfctrhmacsha512

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/key-derivation/go"

// Derive fills output with the derived keying material.
func Derive(key, fixedInfo, output []byte) error {
	return keyderivation.CounterHMAC(keyderivation.SHA512, key, fixedInfo, output)
}
