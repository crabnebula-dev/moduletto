package moduletto

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"
)

type kat struct {
	Message string            `json:"message"`
	Context string            `json:"context"`
	SHA256  map[string]string `json:"sha256"`
}

func loadKAT(t *testing.T) kat {
	t.Helper()
	data, err := os.ReadFile("../kat.json")
	if err != nil {
		t.Fatal(err)
	}
	var k kat
	if err := json.Unmarshal(data, &k); err != nil {
		t.Fatal(err)
	}
	return k
}

func seed(n int) []byte {
	s := make([]byte, n)
	for i := range s {
		s[i] = byte(i)
	}
	return s
}

func digest(parts ...[]byte) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func TestVersion(t *testing.T) {
	if Version() == "" {
		t.Fatal("empty version")
	}
}

func TestKEM(t *testing.T) {
	k := loadKAT(t)
	for _, m := range KEMs {
		t.Run(m.Name, func(t *testing.T) {
			ek, dk, err := m.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			if err := m.CheckEncapsulationKey(ek); err != nil {
				t.Fatal(err)
			}
			if err := m.CheckDecapsulationKey(dk); err != nil {
				t.Fatal(err)
			}
			ct, ss, err := m.Encapsulate(ek)
			if err != nil {
				t.Fatal(err)
			}
			ss2, err := m.Decapsulate(dk, ct)
			if err != nil || !bytes.Equal(ss, ss2) {
				t.Fatalf("decapsulation: %v", err)
			}
			ct[0] ^= 1
			if ss3, _ := m.Decapsulate(dk, ct); bytes.Equal(ss, ss3) {
				t.Fatal("altered ciphertext gave the same secret")
			}

			ek, dk, err = m.NewKeyFromSeed(seed(m.SeedSize))
			if err != nil {
				t.Fatal(err)
			}
			if got := digest(ek, dk); got != k.SHA256[m.Name] {
				t.Fatalf("known answer: got %s", got)
			}

			if _, _, err := m.Encapsulate(ek[1:]); !errors.Is(err, ErrLength) {
				t.Fatalf("short ek: %v", err)
			}
			if _, _, err := m.NewKeyFromSeed(nil); !errors.Is(err, ErrLength) {
				t.Fatalf("nil seed: %v", err)
			}
			dk[len(dk)-64] ^= 1 // H(ek)
			if _, err := m.Decapsulate(dk, ct); !errors.Is(err, ErrInvalidKey) {
				t.Fatalf("altered dk: %v", err)
			}
		})
	}
}

func TestSigner(t *testing.T) {
	k := loadKAT(t)
	msg, ctx := []byte(k.Message), []byte(k.Context)
	for _, s := range Signers {
		t.Run(s.Name, func(t *testing.T) {
			pk, sk, err := s.GenerateKey()
			if err != nil {
				t.Fatal(err)
			}
			sig, err := s.Sign(sk, []byte("message"), []byte("app"))
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Verify(pk, []byte("message"), sig, []byte("app")); err != nil {
				t.Fatal(err)
			}
			if err := s.Verify(pk, []byte("message"), sig, nil); !errors.Is(err, ErrVerify) {
				t.Fatalf("other context: %v", err)
			}
			sig, err = s.Sign(sk, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Verify(pk, nil, sig, nil); err != nil {
				t.Fatal(err)
			}

			pk, sk, err = s.NewKeyFromSeed(seed(s.SeedSize))
			if err != nil {
				t.Fatal(err)
			}
			sig, err = s.SignDeterministic(sk, msg, ctx)
			if err != nil {
				t.Fatal(err)
			}
			if got := digest(pk, sk, sig); got != k.SHA256[s.Name] {
				t.Fatalf("known answer: got %s", got)
			}

			if _, err := s.Sign(sk, msg, make([]byte, 256)); !errors.Is(err, ErrContext) {
				t.Fatalf("long context: %v", err)
			}
			if err := s.Verify(pk, msg, sig[1:], ctx); !errors.Is(err, ErrLength) {
				t.Fatalf("short signature: %v", err)
			}
		})
	}
}
