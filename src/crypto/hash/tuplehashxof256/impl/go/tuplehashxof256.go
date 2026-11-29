// Package tuplehashxof256 implements the tuplehashxof256 profile.
package tuplehashxof256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/sponge/go"

// Digest fills output for the ordered tuple and customization string.
func Digest(tuple [][]byte, custom, output []byte) error {
	return sponge.TupleHash(256, true, tuple, custom, output)
}
