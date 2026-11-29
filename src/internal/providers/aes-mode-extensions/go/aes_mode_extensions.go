// Package aesmodeextensions implements the fixed feedback, CBC-CS and GMAC
// profiles using the platform's portable AES and GCM implementations.
package aesmodeextensions

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"math"
)

var errInvalidInput = errors.New("input does not match the fixed AES profile")

func keySize(profile int) int {
	return [...]int{16, 24, 32}[(profile-1)%3]
}

func Seal(profile int, key, iv, input []byte) ([]byte, error) {
	return transform(profile, key, iv, input, true)
}

func Open(profile int, key, iv, input []byte) ([]byte, error) {
	return transform(profile, key, iv, input, false)
}

func transform(profile int, key, iv, input []byte, encrypt bool) ([]byte, error) {
	if profile < 1 || profile > 18 || len(key) != keySize(profile) || len(iv) != aes.BlockSize || len(input) > math.MaxInt32 {
		return nil, errInvalidInput
	}
	mode := (profile - 1) / 3
	if (mode == 1 && len(input)%aes.BlockSize != 0) || (mode >= 3 && len(input) < aes.BlockSize) {
		return nil, errInvalidInput
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	output := make([]byte, len(input))
	state := [aes.BlockSize]byte(iv)
	switch mode {
	case 0:
		cfb(block, state, output, input, 1, encrypt)
	case 1:
		cfb(block, state, output, input, aes.BlockSize, encrypt)
	case 2:
		for offset := 0; offset < len(input); {
			end := offset + min(aes.BlockSize, len(input)-offset)
			block.Encrypt(state[:], state[:])
			writeXOR(output[offset:end], input[offset:end], state[:])
			offset = end
		}
	default:
		cts(block, state, output, input, mode, encrypt)
	}
	return output, nil
}

func writeXOR(output, input, mask []byte) {
	for i := range output {
		output[i] = input[i] ^ mask[i]
	}
}

func cfb(block cipher.Block, state [16]byte, output, input []byte, size int, encrypt bool) {
	var mask [16]byte
	for start := 0; start < len(input); start += size {
		end := start + size
		block.Encrypt(mask[:], state[:])
		writeXOR(output[start:end], input[start:end], mask[:])
		ciphertext := input[start:end]
		if encrypt {
			ciphertext = output[start:end]
		}
		copy(state[:], state[size:])
		copy(state[16-size:], ciphertext)
	}
}

func cbc(block cipher.Block, iv [16]byte, output, input []byte, encrypt bool) [16]byte {
	if len(input) == 0 {
		return iv
	}
	if encrypt {
		cipher.NewCBCEncrypter(block, iv[:]).CryptBlocks(output, input)
		return [16]byte(output[len(output)-16:])
	}
	cipher.NewCBCDecrypter(block, iv[:]).CryptBlocks(output, input)
	return [16]byte(input[len(input)-16:])
}

func cts(block cipher.Block, iv [16]byte, output, input []byte, mode int, encrypt bool) {
	if len(input) == 16 {
		cbc(block, iv, output, input, encrypt)
		return
	}
	prefix := ((len(input)-1)/16 - 1) * 16
	previous := cbc(block, iv, output[:prefix], input[:prefix], encrypt)
	tail, tailOut := input[prefix:], output[prefix:]
	width := len(tail) - 16
	shortFirst := mode == 3 || (mode == 4 && width == 16)
	if encrypt {
		var stolen, last [16]byte
		writeXOR(stolen[:], previous[:], tail[:16])
		block.Encrypt(stolen[:], stolen[:])
		copy(last[:], tail[16:])
		writeXOR(last[:], last[:], stolen[:])
		block.Encrypt(last[:], last[:])
		shortOut, lastOut := tailBlocks(tailOut, width, shortFirst)
		copy(shortOut, stolen[:width])
		copy(lastOut, last[:])
		return
	}

	short, last := tailBlocks(tail, width, shortFirst)
	var unmasked [16]byte
	block.Decrypt(unmasked[:], last)
	stolen := unmasked
	copy(stolen[:width], short)
	block.Decrypt(stolen[:], stolen[:])
	writeXOR(tailOut[:16], stolen[:], previous[:])
	writeXOR(tailOut[16:], unmasked[:], short)
}

func tailBlocks(tail []byte, width int, shortFirst bool) ([]byte, []byte) {
	if shortFirst {
		return tail[:width], tail[width:]
	}
	return tail[16:], tail[:16]
}

func gmac(profile int, key, nonce, aad []byte) (cipher.AEAD, error) {
	if profile < 19 || profile > 21 || len(key) != keySize(profile) || len(nonce) != 12 || len(aad) > math.MaxInt32 {
		return nil, errInvalidInput
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func Authenticate(profile int, key, nonce, aad []byte) ([]byte, error) {
	engine, err := gmac(profile, key, nonce, aad)
	if err != nil {
		return nil, err
	}
	return engine.Seal(nil, nonce, nil, aad), nil
}

func Verify(profile int, key, nonce, aad, tag []byte) bool {
	if len(tag) != 16 {
		return false
	}
	engine, err := gmac(profile, key, nonce, aad)
	if err != nil {
		return false
	}
	_, err = engine.Open(nil, nonce, tag, aad)
	return err == nil
}
