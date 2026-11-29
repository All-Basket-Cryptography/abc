package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	aes128cbc "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes128-cbc/impl/go"
	aes192cbc "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes192-cbc/impl/go"
	aes256cbc "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes256-cbc/impl/go"
	aes128ctr "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes128-ctr/impl/go"
	aes192ctr "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes192-ctr/impl/go"
	aes256ctr "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes256-ctr/impl/go"
	aes128cmac "github.com/All-Basket-Cryptography/abc/src/crypto/mac/aes128-cmac/impl/go"
	aes192cmac "github.com/All-Basket-Cryptography/abc/src/crypto/mac/aes192-cmac/impl/go"
	aes256cmac "github.com/All-Basket-Cryptography/abc/src/crypto/mac/aes256-cmac/impl/go"
	aes128siv "github.com/All-Basket-Cryptography/abc/src/crypto/aead/aes128-siv/impl/go"
	aes192siv "github.com/All-Basket-Cryptography/abc/src/crypto/aead/aes192-siv/impl/go"
	aes256siv "github.com/All-Basket-Cryptography/abc/src/crypto/aead/aes256-siv/impl/go"
	aes128kw "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes128-kw/impl/go"
	aes192kw "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes192-kw/impl/go"
	aes256kw "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes256-kw/impl/go"
	aes128kwp "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes128-kwp/impl/go"
	aes192kwp "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes192-kwp/impl/go"
	aes256kwp "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes256-kwp/impl/go"
	aes128xts "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes128-xts/impl/go"
	aes256xts "github.com/All-Basket-Cryptography/abc/src/crypto/cipher/aes256-xts/impl/go"
)

type op func([]byte, []byte, []byte) ([]byte, error)

type profile struct {
	id         int
	name       string
	keySize    int
	seal, open op
}

var profiles = [...]profile{
	{1, "aes128-cbc", 16, aes128cbc.Seal, aes128cbc.Open},
	{2, "aes192-cbc", 24, aes192cbc.Seal, aes192cbc.Open},
	{3, "aes256-cbc", 32, aes256cbc.Seal, aes256cbc.Open},
	{4, "aes128-ctr", 16, aes128ctr.Seal, aes128ctr.Open},
	{5, "aes192-ctr", 24, aes192ctr.Seal, aes192ctr.Open},
	{6, "aes256-ctr", 32, aes256ctr.Seal, aes256ctr.Open},
	{7, "aes128-cmac", 16, func(key, _, input []byte) ([]byte, error) { return aes128cmac.Authenticate(key, input) }, nil},
	{8, "aes192-cmac", 24, func(key, _, input []byte) ([]byte, error) { return aes192cmac.Authenticate(key, input) }, nil},
	{9, "aes256-cmac", 32, func(key, _, input []byte) ([]byte, error) { return aes256cmac.Authenticate(key, input) }, nil},
	{10, "aes128-siv", 32, aes128siv.Seal, aes128siv.Open},
	{11, "aes192-siv", 48, aes192siv.Seal, aes192siv.Open},
	{12, "aes256-siv", 64, aes256siv.Seal, aes256siv.Open},
	{13, "aes128-kw", 16, aes128kw.Seal, aes128kw.Open},
	{14, "aes192-kw", 24, aes192kw.Seal, aes192kw.Open},
	{15, "aes256-kw", 32, aes256kw.Seal, aes256kw.Open},
	{16, "aes128-kwp", 16, aes128kwp.Seal, aes128kwp.Open},
	{17, "aes192-kwp", 24, aes192kwp.Seal, aes192kwp.Open},
	{18, "aes256-kwp", 32, aes256kwp.Seal, aes256kwp.Open},
	{19, "aes128-xts", 32, aes128xts.Seal, aes128xts.Open},
	{20, "aes256-xts", 64, aes256xts.Seal, aes256xts.Open},
}

func hexBytes(s string) []byte {
	value, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return value
}

func require(ok bool, name, what string) {
	if !ok {
		panic(name + ": " + what)
	}
}

func check(path string) {
	vectors, err := os.Open(path)
	if err != nil {
		panic(err)
	}
	defer vectors.Close()
	var coverage [20]int
	count := 0
	scanner := bufio.NewScanner(vectors)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "|")
		id, err := strconv.Atoi(fields[0])
		if err != nil || id < 1 || id > 20 || len(fields) != 5 {
			panic("invalid fixture")
		}
		p := profiles[id-1]
		coverage[id-1]++
		count++
		key, context, input, want := hexBytes(fields[1]), hexBytes(fields[2]), hexBytes(fields[3]), hexBytes(fields[4])
		got, err := p.seal(key, context, input)
		require(err == nil && bytes.Equal(got, want), p.name, "seal known answer")
		_, err = p.seal(key[:len(key)-1], context, input)
		require(err != nil, p.name, "key size enforcement")
		if p.open != nil {
			plain, err := p.open(key, context, want)
			require(err == nil && bytes.Equal(plain, input), p.name, "open known answer")
			if id >= 10 && id <= 18 {
				bad := bytes.Clone(want)
				bad[id%len(bad)] ^= 1
				out, err := p.open(key, context, bad)
				require(err != nil && out == nil, p.name, "tamper rejection")
				if id <= 12 {
					badContext := append(bytes.Clone(context), 1)
					out, err = p.open(key, badContext, want)
					require(err != nil && out == nil, p.name, "associated-data rejection")
				}
			}
		}
	}
	if scanner.Err() != nil {
		panic(scanner.Err())
	}
	for i, c := range coverage {
		p := profiles[i]
		require(c > 0, p.name, "missing vector")
		key := sequence(p.keySize)
		switch {
		case p.id <= 3:
			_, err := p.seal(key, make([]byte, 16), make([]byte, 17))
			require(err != nil, p.name, "CBC alignment")
		case p.id <= 6:
			counter := bytes.Repeat([]byte{255}, 16)
			_, err := p.seal(key, counter, make([]byte, 16))
			require(err == nil, p.name, "last usable counter")
			_, err = p.seal(key, counter, make([]byte, 17))
			require(err != nil, p.name, "CTR wrap prevention")
		case p.id >= 19:
			_, err := p.seal(make([]byte, p.keySize), make([]byte, 16), make([]byte, 16))
			require(err != nil, p.name, "distinct XTS halves")
		}
	}
	fmt.Printf("Go: %d vectors across %d public profiles\n", count, len(profiles))
}

func sequence(size int) []byte {
	result := make([]byte, size)
	for i := range result {
		result[i] = byte(i)
	}
	return result
}

func benchmark() {
	fmt.Println("profile,payload_bytes,repetitions,elapsed_ns")
	for _, p := range profiles {
		key := sequence(p.keySize)
		var context []byte
		switch {
		case p.id <= 6 || p.id >= 19:
			context = make([]byte, 16)
		case p.id >= 10 && p.id <= 12:
			context = []byte("ABC benchmark context")
		}
		for _, size := range []int{16, 256, 4096} {
			input := sequence(size)
			repetitions := 512
			if size == 4096 {
				repetitions = 64
			}
			for i := 0; i < 16; i++ {
				_, err := p.seal(key, context, input)
				if err != nil {
					panic(err)
				}
			}
			for {
				start := time.Now()
				for i := 0; i < repetitions; i++ {
					_, err := p.seal(key, context, input)
					if err != nil {
						panic(err)
					}
				}
				elapsed := time.Since(start)
				if elapsed >= 20*time.Millisecond {
					fmt.Printf("%s,%d,%d,%d\n", p.name, size, repetitions, elapsed.Nanoseconds())
					break
				}
				repetitions *= 2
			}
		}
	}
}

func main() {
	if len(os.Args) != 2 {
		panic("pass a vector file or --bench")
	}
	if os.Args[1] == "--bench" {
		benchmark()
	} else {
		check(os.Args[1])
	}
}
