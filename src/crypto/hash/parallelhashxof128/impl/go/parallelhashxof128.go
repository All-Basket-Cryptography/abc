// Package parallelhashxof128 implements the parallelhashxof128 profile.
package parallelhashxof128

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/sponge/go"

// Digest fills output using the message, positive block size and customization string.
func Digest(message []byte, blockSize int, custom, output []byte) error {
	return sponge.ParallelHash(128, true, message, blockSize, custom, output)
}
