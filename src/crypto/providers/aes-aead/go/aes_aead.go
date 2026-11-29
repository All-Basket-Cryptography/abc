// Package aesaead implements the ABC fixed-nonce AES-192-GCM and AES-CCM profiles.
package aesaead

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math"
)

type Profile string

const (
	AES192GCM Profile = "aes192-gcm"
	AES128CCM Profile = "aes128-ccm"
	AES192CCM Profile = "aes192-ccm"
	AES256CCM Profile = "aes256-ccm"

	NonceSize = 12
	TagSize   = 16

	ccmMaximumPayload = 1<<24 - 1
	gcmMaximumPayload = math.MaxInt32 - TagSize
)

var (
	ErrInvalid        = errors.New("invalid AES AEAD profile or input size")
	ErrAuthentication = errors.New("AES AEAD authentication failed")
)

func check(profile Profile, key, nonce, aad []byte, length int) error {
	var keySize int
	limit := ccmMaximumPayload
	switch profile {
	case AES192GCM:
		keySize = 24
		limit = gcmMaximumPayload
	case AES128CCM:
		keySize = 16
	case AES192CCM:
		keySize = 24
	case AES256CCM:
		keySize = 32
	default:
		return ErrInvalid
	}
	if len(key) != keySize || len(nonce) != NonceSize || len(aad) > math.MaxInt32 || length > limit {
		return ErrInvalid
	}
	return nil
}

// Seal returns ciphertext followed by a 16-byte tag. The nonce must be
// unique for this key and profile.
func Seal(profile Profile, key, nonce, aad, plaintext []byte) ([]byte, error) {
	if err := check(profile, key, nonce, aad, len(plaintext)); err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if profile == AES192GCM {
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		return gcm.Seal(nil, nonce, plaintext, aad), nil
	}
	packet := make([]byte, len(plaintext)+TagSize)
	tag := ccmTag(block, nonce, aad, plaintext)
	ccmStream(block, nonce).XORKeyStream(packet[:len(plaintext)], plaintext)
	copy(packet[len(plaintext):], tag[:])
	return packet, nil
}

// Open verifies the full tag before returning plaintext. Authentication
// failure returns nil and ErrAuthentication.
func Open(profile Profile, key, nonce, aad, packet []byte) ([]byte, error) {
	length := max(0, len(packet)-TagSize)
	if err := check(profile, key, nonce, aad, length); err != nil {
		return nil, err
	}
	if len(packet) < TagSize {
		return nil, ErrAuthentication
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	if profile == AES192GCM {
		gcm, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		plaintext, err := gcm.Open(nil, nonce, packet, aad)
		if err != nil {
			return nil, ErrAuthentication
		}
		return plaintext, nil
	}
	plaintext := make([]byte, length)
	ccmStream(block, nonce).XORKeyStream(plaintext, packet[:length])
	tag := ccmTag(block, nonce, aad, plaintext)
	if subtle.ConstantTimeCompare(tag[:], packet[length:]) != 1 {
		clear(plaintext)
		return nil, ErrAuthentication
	}
	return plaintext, nil
}

func ccmCounter(nonce []byte, first byte) [aes.BlockSize]byte {
	var counter [aes.BlockSize]byte
	counter[0] = 2 // The fixed 12-byte nonce leaves a 3-byte counter.
	copy(counter[1:13], nonce)
	counter[15] = first
	return counter
}

func ccmStream(block cipher.Block, nonce []byte) cipher.Stream {
	counter := ccmCounter(nonce, 1)
	// At most 2^20 payload blocks are admitted, so incrementing this block
	// as a big-endian integer cannot carry into its nonce.
	return cipher.NewCTR(block, counter[:])
}

type ccmMAC struct {
	block cipher.Block
	state [aes.BlockSize]byte
	used  int
}

func (m *ccmMAC) write(data []byte) {
	for len(data) > 0 {
		count := min(len(data), aes.BlockSize-m.used)
		dst := m.state[m.used:]
		subtle.XORBytes(dst, dst[:count], data[:count])
		m.used += count
		if m.used == aes.BlockSize {
			m.block.Encrypt(m.state[:], m.state[:])
			m.used = 0
		}
		data = data[count:]
	}
}

func (m *ccmMAC) finishPartialBlock() {
	if m.used != 0 {
		m.block.Encrypt(m.state[:], m.state[:])
		m.used = 0
	}
}

func ccmAADLength(length int) ([6]byte, int) {
	var encoded [6]byte
	if length < 0xff00 {
		binary.BigEndian.PutUint16(encoded[:2], uint16(length))
		return encoded, 2
	}
	encoded[0], encoded[1] = 0xff, 0xfe
	binary.BigEndian.PutUint32(encoded[2:], uint32(length))
	return encoded, 6
}

func ccmTag(block cipher.Block, nonce, aad, plaintext []byte) [TagSize]byte {
	first := ccmCounter(nonce, byte(len(plaintext)))
	first[0] |= ((TagSize - 2) / 2) << 3
	first[13] = byte(len(plaintext) >> 16)
	first[14] = byte(len(plaintext) >> 8)
	if len(aad) != 0 {
		first[0] |= 1 << 6
	}

	mac := ccmMAC{block: block}
	block.Encrypt(mac.state[:], first[:])
	if len(aad) != 0 {
		encoded, length := ccmAADLength(len(aad))
		mac.write(encoded[:length])
		mac.write(aad)
		mac.finishPartialBlock()
	}
	mac.write(plaintext)
	mac.finishPartialBlock()

	mask := ccmCounter(nonce, 0)
	block.Encrypt(mask[:], mask[:])
	subtle.XORBytes(mask[:], mask[:], mac.state[:])
	return mask
}
