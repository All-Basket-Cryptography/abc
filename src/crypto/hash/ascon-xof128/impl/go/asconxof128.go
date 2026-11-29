// Package asconxof128 implements the ascon-xof128 profile.
package asconxof128

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/sponge/go"

// Digest fills positive-length output for the message.
func Digest(message, output []byte) error {
	return sponge.AsconXOF(message, output)
}
