// Package asconhash256 implements the ascon-hash256 profile.
package asconhash256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/sponge/go"

// Digest returns the 32-byte digest of the message.
func Digest(message []byte) [32]byte {
	return sponge.AsconHash(message)
}
