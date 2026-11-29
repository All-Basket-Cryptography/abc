// Package kbkdfctrhmacsha384 exposes the kbkdf-ctr-hmac-sha384 derivation profile.
package kbkdfctrhmacsha384

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/key-derivation/go"

// Derive fills output with the derived keying material.
func Derive(key, fixedInfo, output []byte) error {
	return keyderivation.CounterHMAC(keyderivation.SHA384, key, fixedInfo, output)
}
