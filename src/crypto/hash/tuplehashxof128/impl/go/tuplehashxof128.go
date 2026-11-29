// Package tuplehashxof128 implements the tuplehashxof128 profile.
package tuplehashxof128

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/sponge/go"

// Digest fills output for the ordered tuple and customization string.
func Digest(tuple [][]byte, custom, output []byte) error {
	return sponge.TupleHash(128, true, tuple, custom, output)
}
