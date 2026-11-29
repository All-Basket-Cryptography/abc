// Package turboshake256 implements the turboshake256 profile.
package turboshake256

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/sponge/go"

// Digest fills positive-length output using a domain byte in 1 through 127.
func Digest(message []byte, domain byte, output []byte) error {
	return sponge.TurboShake(256, message, domain, output)
}
