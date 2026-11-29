package aesaead

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

func TestCCMAADLengthBoundary(t *testing.T) {
	key := bytes.Repeat([]byte{0x39}, 24)
	nonce := bytes.Repeat([]byte{0x81}, NonceSize)
	message := []byte("ccm AAD boundary")
	// Frozen outputs from Python cryptography's OpenSSL-backed AESCCM.
	cases := []struct {
		length int
		packet string
	}{
		{0xfeff, "f57c09fde15005b2bfa72efbaee1f9c7ecce76d7586cb7caf5f7ca0a23cbf4f8"},
		{0xff00, "f57c09fde15005b2bfa72efbaee1f9c7acccacd436b28c6118daa72cf4e82ede"},
	}
	for _, tc := range cases {
		aad := bytes.Repeat([]byte{0xa9}, tc.length)
		packet, err := Seal(AES192CCM, key, nonce, aad, message)
		if err != nil || hex.EncodeToString(packet) != tc.packet {
			t.Fatalf("AAD length %#x: %x (%v)", tc.length, packet, err)
		}
		output, err := Open(AES192CCM, key, nonce, aad, packet)
		if err != nil || !bytes.Equal(output, message) {
			t.Fatalf("AAD length %#x did not round trip: %v", tc.length, err)
		}
	}
}

func TestCCMPayloadLimit(t *testing.T) {
	key := make([]byte, 16)
	nonce := make([]byte, NonceSize)
	message := make([]byte, ccmMaximumPayload+1)
	if _, err := Seal(AES128CCM, key, nonce, nil, message); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversized plaintext accepted: %v", err)
	}
	packet, err := Seal(AES128CCM, key, nonce, nil, message[:ccmMaximumPayload])
	if err != nil {
		t.Fatal(err)
	}
	output, err := Open(AES128CCM, key, nonce, nil, packet)
	if err != nil || !bytes.Equal(output, message[:ccmMaximumPayload]) {
		t.Fatalf("maximum payload did not round trip: %v", err)
	}
	packet = append(packet, 0)
	if _, err := Open(AES128CCM, key, nonce, nil, packet); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oversized packet accepted: %v", err)
	}
}

func TestParameterGuards(t *testing.T) {
	nonce := make([]byte, NonceSize)
	cases := []struct {
		profile Profile
		keyLen  int
	}{
		{AES192GCM, 24}, {AES128CCM, 16}, {AES192CCM, 24}, {AES256CCM, 32},
	}
	for _, tc := range cases {
		key := make([]byte, tc.keyLen)
		if _, err := Seal(tc.profile, key, nonce[:NonceSize-1], nil, nil); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s accepted a short nonce: %v", tc.profile, err)
		}
		if _, err := Seal(tc.profile, key[:tc.keyLen-1], nonce, nil, nil); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s accepted a short key: %v", tc.profile, err)
		}
		if output, err := Open(tc.profile, key, nonce, nil, make([]byte, TagSize-1)); output != nil ||
			!errors.Is(err, ErrAuthentication) {
			t.Errorf("%s accepted a short packet: %v", tc.profile, err)
		}
	}
}
