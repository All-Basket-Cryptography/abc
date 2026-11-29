// Package turboshake128 implements the turboshake128 profile.
package turboshake128

import "github.com/All-Basket-Cryptography/abc/src/internal/providers/sponge/go"

// Digest fills positive-length output using a domain byte in 1 through 127.
func Digest(message []byte, domain byte, output []byte) error {
	return sponge.TurboShake(128, message, domain, output)
}
