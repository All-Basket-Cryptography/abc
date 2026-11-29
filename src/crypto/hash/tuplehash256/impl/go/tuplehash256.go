// Package tuplehash256 implements the tuplehash256 profile.
package tuplehash256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/sponge/go"

// Digest fills output for the ordered tuple and customization string.
func Digest(tuple [][]byte, custom, output []byte) error {
	return sponge.TupleHash(256, false, tuple, custom, output)
}
