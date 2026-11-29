// Package parallelhash256 implements the parallelhash256 profile.
package parallelhash256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/sponge/go"

// Digest fills output using the message, positive block size and customization string.
func Digest(message []byte, blockSize int, custom, output []byte) error {
	return sponge.ParallelHash(256, false, message, blockSize, custom, output)
}
