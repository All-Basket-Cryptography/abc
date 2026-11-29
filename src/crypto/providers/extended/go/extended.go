package extended

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"errors"
	"hash"
	"io"
)

// Profile identifies one parameter set in the extended portfolio.
type Profile string

const (
	SHA224       Profile = "sha224"
	SHA384       Profile = "sha384"
	SHA512224    Profile = "sha512-224"
	SHA512256    Profile = "sha512-256"
	SHA3224      Profile = "sha3-224"
	SHA3384      Profile = "sha3-384"
	SHA3512      Profile = "sha3-512"
	SHAKE128     Profile = "shake128"
	BLAKE2s      Profile = "blake2s"
	HMACSHA384   Profile = "hmac-sha384"
	HMACSHA512   Profile = "hmac-sha512"
	HMACSHA3256  Profile = "hmac-sha3-256"
	HMACSHA3512  Profile = "hmac-sha3-512"
	HKDFSHA384   Profile = "hkdf-sha384"
	HKDFSHA512   Profile = "hkdf-sha512"
	PBKDF2SHA384 Profile = "pbkdf2-hmac-sha384"
	PBKDF2SHA512 Profile = "pbkdf2-hmac-sha512"
	AES128       Profile = "aes128"
	AES192       Profile = "aes192"
	AES128GCM    Profile = "aes128-gcm"
)

var (
	ErrProfile        = errors.New("ABC: profile does not support the requested operation")
	ErrLength         = errors.New("ABC: input or output length is out of range")
	ErrAuthentication = errors.New("ABC: tag verification failed")
)

// MaxPBKDF2Output permits a signed 32-bit bit length on interoperating providers.
const MaxPBKDF2Output = (1<<31 - 1) / 8

// Digest hashes data. length is the required output size in bytes. SHAKE accepts
// a variable output length, including zero. BLAKE2s uses the unkeyed 32-byte profile.
func Digest(profile Profile, data []byte, length int) ([]byte, error) {
	var h hash.Hash
	switch profile {
	case SHA224:
		h = sha256.New224()
	case SHA384:
		h = sha512.New384()
	case SHA512224:
		h = sha512.New512_224()
	case SHA512256:
		h = sha512.New512_256()
	case SHA3224:
		h = sha3.New224()
	case SHA3384:
		h = sha3.New384()
	case SHA3512:
		h = sha3.New512()
	case SHAKE128:
		if length < 0 {
			return nil, ErrLength
		}
		xof := sha3.NewSHAKE128()
		_, _ = xof.Write(data)
		output := make([]byte, length)
		_, err := io.ReadFull(xof, output)
		if err != nil {
			return nil, err
		}
		return output, nil
	case BLAKE2s:
		if length != 32 {
			return nil, ErrLength
		}
		output := blake2s256(data)
		return output[:], nil
	default:
		return nil, ErrProfile
	}
	if length != h.Size() {
		return nil, ErrLength
	}
	_, _ = h.Write(data)
	return h.Sum(nil), nil
}

// Authenticate returns the full HMAC for the selected digest.
func Authenticate(profile Profile, key, data []byte) ([]byte, error) {
	var digest func() hash.Hash
	switch profile {
	case HMACSHA384:
		digest = sha512.New384
	case HMACSHA512:
		digest = sha512.New
	case HMACSHA3256:
		digest = func() hash.Hash { return sha3.New256() }
	case HMACSHA3512:
		digest = func() hash.Hash { return sha3.New512() }
	default:
		return nil, ErrProfile
	}
	h := hmac.New(digest, key)
	_, _ = h.Write(data)
	return h.Sum(nil), nil
}

// Derive uses HKDF extract-and-expand with iterations zero, or PBKDF2 with
// positive iterations and empty info. secret consists of unmodified bytes.
func Derive(profile Profile, secret, salt, info []byte, iterations, length int) ([]byte, error) {
	switch profile {
	case HKDFSHA384, HKDFSHA512:
		digest := sha512.New
		if profile == HKDFSHA384 {
			digest = sha512.New384
		}
		if iterations != 0 || length < 0 || length > 255*digest().Size() {
			return nil, ErrLength
		}
		return hkdf.Key(digest, secret, salt, string(info), length)
	case PBKDF2SHA384, PBKDF2SHA512:
		digest := sha512.New
		if profile == PBKDF2SHA384 {
			digest = sha512.New384
		}
		if len(info) != 0 || iterations <= 0 || iterations > 1<<31-1 || length <= 0 || length > MaxPBKDF2Output {
			return nil, ErrLength
		}
		return pbkdf2.Key(digest, string(secret), salt, iterations, length)
	default:
		return nil, ErrProfile
	}
}

// Block encrypts or decrypts a single AES block. Use an authenticated mode
// with a protocol-defined nonce and encoding for general application data.
func Block(profile Profile, key, input []byte, decrypt bool) ([]byte, error) {
	var keyLength int
	switch profile {
	case AES128:
		keyLength = 16
	case AES192:
		keyLength = 24
	default:
		return nil, ErrProfile
	}
	if len(key) != keyLength || len(input) != aes.BlockSize {
		return nil, ErrLength
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	output := make([]byte, aes.BlockSize)
	if decrypt {
		block.Decrypt(output, input)
	} else {
		block.Encrypt(output, input)
	}
	return output, nil
}

func newGCM(key, nonce []byte) (cipher.AEAD, error) {
	if len(key) != 16 || len(nonce) != 12 {
		return nil, ErrLength
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

const maxGCMPayload = (uint64(1)<<32 - 2) * aes.BlockSize

// Seal returns ciphertext followed by a full 16-byte tag. Use a nonce that
// has never been used with this key for encryption.
func Seal(key, nonce, associatedData, plaintext []byte) ([]byte, error) {
	if uint64(len(plaintext)) > maxGCMPayload || uint64(len(associatedData)) > ^uint64(0)/8 {
		return nil, ErrLength
	}
	aead, err := newGCM(key, nonce)
	if err != nil {
		return nil, err
	}
	if len(plaintext) > int(^uint(0)>>1)-aead.Overhead() {
		return nil, ErrLength
	}
	return aead.Seal(nil, nonce, plaintext, associatedData), nil
}

// Open releases plaintext only when a full tag has been authenticated.
func Open(key, nonce, associatedData, ciphertextAndTag []byte) ([]byte, error) {
	aead, err := newGCM(key, nonce)
	if err != nil {
		return nil, err
	}
	size := len(ciphertextAndTag) - aead.Overhead()
	if size < 0 || uint64(size) > maxGCMPayload || uint64(len(associatedData)) > ^uint64(0)/8 {
		return nil, ErrLength
	}
	output, err := aead.Open(nil, nonce, ciphertextAndTag, associatedData)
	if err != nil {
		return nil, ErrAuthentication
	}
	return output, nil
}
