// Package tuplehash128 implements the tuplehash128 profile.
package tuplehash128

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/sponge/go"

// Digest fills output for the ordered tuple and customization string.
func Digest(tuple [][]byte, custom, output []byte) error {
	return sponge.TupleHash(128, false, tuple, custom, output)
}
