package portfolio

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/All-Basket-Cryptography/abc/src/crypto/hash/ascon-hash256/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/hash/ascon-xof128/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/hash/cshake128/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/hash/cshake256/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/hash/kt128/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/hash/kt256/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/hash/parallelhash128/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/hash/parallelhash256/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/hash/parallelhashxof128/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/hash/parallelhashxof256/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/hash/tuplehash128/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/hash/tuplehash256/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/hash/tuplehashxof128/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/hash/tuplehashxof256/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/hash/turboshake128/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/hash/turboshake256/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/mac/kmac128/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/mac/kmac256/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/mac/kmacxof128/impl/go"
	"github.com/All-Basket-Cryptography/abc/src/crypto/mac/kmacxof256/impl/go"
)

type inputs struct {
	message, name, custom, key []byte
	tuple                      [][]byte
	blockSize                  int
	domain                     byte
}

var spongeProfiles = map[string]func(inputs, []byte) error{
	"cshake128": func(v inputs, output []byte) error {
		return cshake128.Digest(v.message, v.name, v.custom, output)
	},
	"cshake256": func(v inputs, output []byte) error {
		return cshake256.Digest(v.message, v.name, v.custom, output)
	},
	"kmac128": func(v inputs, output []byte) error {
		return kmac128.Authenticate(v.key, v.message, v.custom, output)
	},
	"kmacxof128": func(v inputs, output []byte) error {
		return kmacxof128.Authenticate(v.key, v.message, v.custom, output)
	},
	"kmac256": func(v inputs, output []byte) error {
		return kmac256.Authenticate(v.key, v.message, v.custom, output)
	},
	"kmacxof256": func(v inputs, output []byte) error {
		return kmacxof256.Authenticate(v.key, v.message, v.custom, output)
	},
	"tuplehash128": func(v inputs, output []byte) error {
		return tuplehash128.Digest(v.tuple, v.custom, output)
	},
	"tuplehashxof128": func(v inputs, output []byte) error {
		return tuplehashxof128.Digest(v.tuple, v.custom, output)
	},
	"tuplehash256": func(v inputs, output []byte) error {
		return tuplehash256.Digest(v.tuple, v.custom, output)
	},
	"tuplehashxof256": func(v inputs, output []byte) error {
		return tuplehashxof256.Digest(v.tuple, v.custom, output)
	},
	"parallelhash128": func(v inputs, output []byte) error {
		return parallelhash128.Digest(v.message, v.blockSize, v.custom, output)
	},
	"parallelhashxof128": func(v inputs, output []byte) error {
		return parallelhashxof128.Digest(v.message, v.blockSize, v.custom, output)
	},
	"parallelhash256": func(v inputs, output []byte) error {
		return parallelhash256.Digest(v.message, v.blockSize, v.custom, output)
	},
	"parallelhashxof256": func(v inputs, output []byte) error {
		return parallelhashxof256.Digest(v.message, v.blockSize, v.custom, output)
	},
	"turboshake128": func(v inputs, output []byte) error {
		return turboshake128.Digest(v.message, v.domain, output)
	},
	"turboshake256": func(v inputs, output []byte) error {
		return turboshake256.Digest(v.message, v.domain, output)
	},
	"kt128": func(v inputs, output []byte) error {
		return kt128.Digest(v.message, v.custom, output)
	},
	"kt256": func(v inputs, output []byte) error {
		return kt256.Digest(v.message, v.custom, output)
	},
	"ascon-hash256": func(v inputs, output []byte) error {
		digest := asconhash256.Digest(v.message)
		if len(output) != len(digest) {
			return fmt.Errorf("expected %d output bytes", len(digest))
		}
		copy(output, digest[:])
		return nil
	},
	"ascon-xof128": func(v inputs, output []byte) error {
		return asconxof128.Digest(v.message, output)
	},
}

func TestSpongeProfiles(t *testing.T) {
	file, err := os.Open("../../../../src/internal/providers/sponge/vectors.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	rows := bufio.NewScanner(file)
	rows.Buffer(make([]byte, 4096), 8<<20)
	count := 0
	for line := 1; rows.Scan(); line++ {
		text := rows.Text()
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		fields := strings.Split(text, "|")
		if len(fields) != 10 {
			t.Fatalf("line %d: expected ten fields", line)
		}
		run := spongeProfiles[fields[0]]
		if run == nil {
			t.Fatalf("line %d: unknown profile %q", line, fields[0])
		}
		decode := func(s string) []byte {
			decoded, err := hex.DecodeString(s)
			if err != nil {
				t.Fatalf("line %d: %v", line, err)
			}
			return decoded
		}
		number := func(s string, bits int) int {
			n, err := strconv.ParseUint(s, 10, bits)
			if err != nil {
				t.Fatalf("line %d: %v", line, err)
			}
			return int(n)
		}
		v := inputs{
			message: decode(fields[1]), name: decode(fields[2]), custom: decode(fields[3]), key: decode(fields[4]),
			blockSize: number(fields[6], 31), domain: byte(number(fields[7], 8)),
		}
		if fields[5] != "-" {
			for _, item := range strings.Split(fields[5], ",") {
				v.tuple = append(v.tuple, decode(item))
			}
		}
		output := bytes.Repeat([]byte{0xa5}, number(fields[8], 31))
		err := run(v, output)
		if fields[9] == "!" {
			if err == nil || !bytes.Equal(output, bytes.Repeat([]byte{0xa5}, len(output))) {
				t.Fatalf("line %d %s: expected rejection with unchanged output", line, fields[0])
			}
		} else if err != nil || !bytes.Equal(output, decode(fields[9])) {
			t.Fatalf("line %d %s: got %x (%v), want %s", line, fields[0], output, err, fields[9])
		}
		count++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if count == 0 {
		t.Fatal("fixture has no vectors")
	}
	t.Logf("passed %d vectors", count)
}

var benchmarkSpongeByte byte

func BenchmarkSpongeProfiles(b *testing.B) {
	profiles := make([]string, 0, len(spongeProfiles))
	for profile := range spongeProfiles {
		profiles = append(profiles, profile)
	}
	sort.Strings(profiles)
	for _, profile := range profiles {
		run := spongeProfiles[profile]
		for _, size := range []int{64, 4096, 65536} {
			b.Run(fmt.Sprintf("%s/%d", profile, size), func(b *testing.B) {
				message := make([]byte, size)
				for i := range message {
					message[i] = byte(i % 251)
				}
				v := inputs{message: message, custom: []byte("ABC benchmark"), key: bytes.Repeat([]byte{0xa5}, 32),
					tuple: [][]byte{message}, blockSize: 8192, domain: 0x1f}
				var output [32]byte
				b.SetBytes(int64(size))
				b.ReportAllocs()
				for b.Loop() {
					if err := run(v, output[:]); err != nil {
						b.Fatal(err)
					}
				}
				benchmarkSpongeByte = output[0]
			})
		}
	}
}
