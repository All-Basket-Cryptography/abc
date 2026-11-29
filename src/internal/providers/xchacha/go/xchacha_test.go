package xchacha

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func decode(t *testing.T, field string) []byte {
	t.Helper()
	data, err := hex.DecodeString(field)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestHChaCha20DraftVector(t *testing.T) {
	key := decode(t, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
	nonce := decode(t, "000000090000004a0000000031415927")
	want := decode(t, "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc")
	got := hchacha20(key, nonce)
	if !bytes.Equal(got[:], want) {
		t.Fatalf("subkey = %x, want %x", got, want)
	}
}
