// Package xchacha implements the 24-byte-nonce XChaCha20 and XChaCha20-Poly1305 profiles.
package xchacha

import (
	"encoding/binary"
	"errors"
	"math/bits"

	aead "github.com/All-Basket-Cryptography/abc/src/crypto/aead/chacha20-poly1305/impl/go"
	chacha "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/chacha20/impl/go"
)

const (
	KeyBytes     = chacha.KeyBytes
	NonceBytes   = 24
	TagBytes     = aead.TagBytes
	MaxInput     = 0x7fffffff
	MaxPlaintext = MaxInput - TagBytes
)

var (
	ErrInvalid        = errors.New("xchacha: invalid key, nonce, length, or counter range")
	ErrAuthentication = aead.ErrAuthentication
)

// XOR applies the unauthenticated XChaCha20 stream and returns a new slice.
// Use a fresh nonce for each message under a key and separate raw and AEAD keys.
func XOR(key, nonce []byte, counter uint32, input []byte) ([]byte, error) {
	if !validKeyNonce(key, nonce) || len(input) > MaxInput || !chacha.FitsCounter(uint64(len(input)), counter) {
		return nil, ErrInvalid
	}
	out := make([]byte, len(input))
	if len(input) == 0 {
		return out, nil
	}
	subkey, iv := derive(key, nonce)
	err := chacha.XOR(out, input, subkey, iv, counter)
	clear(subkey[:])
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Seal returns the ciphertext followed by its 16-byte tag.
// Use a distinct 24-byte nonce for each call under a key.
func Seal(key, nonce, associatedData, plaintext []byte) ([]byte, error) {
	if !validKeyNonce(key, nonce) || len(associatedData) > MaxInput || len(plaintext) > MaxPlaintext {
		return nil, ErrInvalid
	}
	packet := make([]byte, len(plaintext)+TagBytes)
	subkey, iv := derive(key, nonce)
	tag, err := aead.SealDetached(packet[:len(plaintext)], plaintext, associatedData, subkey, iv)
	clear(subkey[:])
	if err != nil {
		return nil, err
	}
	copy(packet[len(plaintext):], tag[:])
	return packet, nil
}

// Open verifies the associated data and tag before returning plaintext.
// It returns nil, ErrAuthentication for a short packet or a tag mismatch.
func Open(key, nonce, associatedData, packet []byte) ([]byte, error) {
	if !validKeyNonce(key, nonce) || len(associatedData) > MaxInput || len(packet) > MaxInput {
		return nil, ErrInvalid
	}
	if len(packet) < TagBytes {
		return nil, ErrAuthentication
	}
	ciphertext, tag := packet[:len(packet)-TagBytes], [TagBytes]byte(packet[len(packet)-TagBytes:])
	plaintext := make([]byte, len(ciphertext))
	subkey, iv := derive(key, nonce)
	err := aead.OpenDetached(plaintext, ciphertext, associatedData, tag, subkey, iv)
	clear(subkey[:])
	if err != nil {
		return nil, err
	}
	return plaintext, nil
}

func validKeyNonce(key, nonce []byte) bool {
	return len(key) == KeyBytes && len(nonce) == NonceBytes
}

func derive(key, nonce []byte) ([KeyBytes]byte, [chacha.NonceBytes]byte) {
	var iv [chacha.NonceBytes]byte
	copy(iv[4:], nonce[16:])
	return hchacha20(key, nonce[:16]), iv
}

func hchacha20(key, noncePrefix []byte) [KeyBytes]byte {
	s := [16]uint32{0x61707865, 0x3320646e, 0x79622d32, 0x6b206574}
	for i := range 8 {
		s[4+i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	for i := range 4 {
		s[12+i] = binary.LittleEndian.Uint32(noncePrefix[4*i:])
	}
	for range 10 {
		quarter(&s[0], &s[4], &s[8], &s[12])
		quarter(&s[1], &s[5], &s[9], &s[13])
		quarter(&s[2], &s[6], &s[10], &s[14])
		quarter(&s[3], &s[7], &s[11], &s[15])
		quarter(&s[0], &s[5], &s[10], &s[15])
		quarter(&s[1], &s[6], &s[11], &s[12])
		quarter(&s[2], &s[7], &s[8], &s[13])
		quarter(&s[3], &s[4], &s[9], &s[14])
	}
	var subkey [KeyBytes]byte
	for i := range 4 {
		binary.LittleEndian.PutUint32(subkey[4*i:], s[i])
		binary.LittleEndian.PutUint32(subkey[16+4*i:], s[12+i])
	}
	clear(s[:])
	return subkey
}

func quarter(a, b, c, d *uint32) {
	*a += *b
	*d = bits.RotateLeft32(*d^*a, 16)
	*c += *d
	*b = bits.RotateLeft32(*b^*c, 12)
	*a += *b
	*d = bits.RotateLeft32(*d^*a, 8)
	*c += *d
	*b = bits.RotateLeft32(*b^*c, 7)
}
