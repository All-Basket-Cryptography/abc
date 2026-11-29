// Package parallelhashxof256 implements the parallelhashxof256 profile.
package parallelhashxof256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/sponge/go"

// Digest fills output using the message, positive block size and customization string.
func Digest(message []byte, blockSize int, custom, output []byte) error {
	return sponge.ParallelHash(256, true, message, blockSize, custom, output)
}
