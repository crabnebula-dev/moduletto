// Package moduletto is ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA
// (FIPS 205) from the Rust library moduletto, through its C ABI with cgo.
//
// The package links the static library libmoduletto_ffi.a from the
// repository's target/release directory; build it first with
//
//	cargo build --release -p moduletto-ffi
//
// Each parameter set is a package variable: MLKEM512, MLKEM768 and
// MLKEM1024 are *KEM; MLDSA65, MLDSA87, SLHDSASHAKE256s and SLHDSASHAKE256f
// are *Signer. Slices are passed to the library without copying, and every
// function is safe for concurrent use. The library wipes its own copies of
// secrets; clear the returned secret slices with clear() when done.
package moduletto

/*
#cgo CFLAGS: -I${SRCDIR}/../c/include
#cgo LDFLAGS: ${SRCDIR}/../../target/release/libmoduletto_ffi.a
#cgo linux LDFLAGS: -lm -ldl -lpthread
#include "moduletto.h"
*/
import "C"

import "unsafe"

// Error is a negative return code of the C ABI.
type Error int32

func (e Error) Error() string {
	return "moduletto: " + C.GoString(C.moduletto_error_message(C.int32_t(e)))
}

func check(rc C.int32_t) error {
	if rc == 0 {
		return nil
	}
	return Error(rc)
}

func in(b []byte) (*C.uint8_t, C.size_t) {
	if len(b) == 0 {
		return nil, 0
	}
	return (*C.uint8_t)(unsafe.Pointer(&b[0])), C.size_t(len(b))
}

func out(b []byte) (*C.uint8_t, C.size_t) {
	return in(b)
}

// Version is the version of the linked library.
func Version() string {
	return C.GoString(C.moduletto_version())
}

// KEM is an ML-KEM parameter set (FIPS 203).
type KEM struct {
	Name                 string
	id                   int
	EncapsulationKeySize int
	DecapsulationKeySize int
	CiphertextSize       int
	SharedSecretSize     int
	SeedSize             int
}

func (k *KEM) keypair(seed []byte) (ek, dk []byte, err error) {
	ek, dk = make([]byte, k.EncapsulationKeySize), make([]byte, k.DecapsulationKeySize)
	var rc C.int32_t
	if seed == nil {
		rc = kemKeygen(k.id, ek, dk)
	} else {
		rc = kemKeygenFromSeed(k.id, seed, ek, dk)
	}
	if err = check(rc); err != nil {
		return nil, nil, err
	}
	return ek, dk, nil
}

// GenerateKey returns a fresh key pair from the operating system's random
// source.
func (k *KEM) GenerateKey() (ek, dk []byte, err error) {
	return k.keypair(nil)
}

// NewKeyFromSeed returns the key pair of a 64-byte seed d || z
// (FIPS 203 ML-KEM.KeyGen_internal).
func (k *KEM) NewKeyFromSeed(seed []byte) (ek, dk []byte, err error) {
	if seed == nil {
		seed = []byte{}
	}
	return k.keypair(seed)
}

// Encapsulate returns a ciphertext and a fresh shared secret for ek.
func (k *KEM) Encapsulate(ek []byte) (ct, ss []byte, err error) {
	ct, ss = make([]byte, k.CiphertextSize), make([]byte, k.SharedSecretSize)
	if err = check(kemEncaps(k.id, ek, ct, ss)); err != nil {
		return nil, nil, err
	}
	return ct, ss, nil
}

// Decapsulate returns the shared secret of ct. An invalid ciphertext gives
// the implicit-rejection secret, not an error.
func (k *KEM) Decapsulate(dk, ct []byte) (ss []byte, err error) {
	ss = make([]byte, k.SharedSecretSize)
	if err = check(kemDecaps(k.id, dk, ct, ss)); err != nil {
		return nil, err
	}
	return ss, nil
}

// CheckEncapsulationKey reports whether ek passes the FIPS 203 7.2 check.
func (k *KEM) CheckEncapsulationKey(ek []byte) error {
	return check(kemCheckEncapsulationKey(k.id, ek))
}

// CheckDecapsulationKey reports whether dk passes the FIPS 203 7.3 check.
func (k *KEM) CheckDecapsulationKey(dk []byte) error {
	return check(kemCheckDecapsulationKey(k.id, dk))
}

// Signer is an ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) parameter set.
type Signer struct {
	Name          string
	id            int
	PublicKeySize int
	SecretKeySize int
	SignatureSize int
	SeedSize      int
}

func (s *Signer) keypair(seed []byte) (pk, sk []byte, err error) {
	pk, sk = make([]byte, s.PublicKeySize), make([]byte, s.SecretKeySize)
	var rc C.int32_t
	if seed == nil {
		rc = sigKeygen(s.id, pk, sk)
	} else {
		rc = sigKeygenFromSeed(s.id, seed, pk, sk)
	}
	if err = check(rc); err != nil {
		return nil, nil, err
	}
	return pk, sk, nil
}

// GenerateKey returns a fresh key pair from the operating system's random
// source.
func (s *Signer) GenerateKey() (pk, sk []byte, err error) {
	return s.keypair(nil)
}

// NewKeyFromSeed returns the key pair of a seed: 32 bytes xi for ML-DSA,
// 96 bytes SK.seed || SK.prf || PK.seed for SLH-DSA.
func (s *Signer) NewKeyFromSeed(seed []byte) (pk, sk []byte, err error) {
	if seed == nil {
		seed = []byte{}
	}
	return s.keypair(seed)
}

// Sign signs msg under the context string ctx (at most 255 bytes, may be
// nil), hedged with fresh randomness.
func (s *Signer) Sign(sk, msg, ctx []byte) ([]byte, error) {
	sig := make([]byte, s.SignatureSize)
	if err := check(sigSign(s.id, sk, msg, ctx, sig)); err != nil {
		return nil, err
	}
	return sig, nil
}

// SignDeterministic signs msg under ctx deterministically: the same key,
// message and context always give the same signature.
func (s *Signer) SignDeterministic(sk, msg, ctx []byte) ([]byte, error) {
	sig := make([]byte, s.SignatureSize)
	if err := check(sigSignDeterministic(s.id, sk, msg, ctx, sig)); err != nil {
		return nil, err
	}
	return sig, nil
}

// Verify returns nil if sig is a valid signature of msg under ctx and pk,
// ErrVerify if it is not, and another Error for a key or signature of the
// wrong size or a context string over 255 bytes.
func (s *Signer) Verify(pk, msg, sig, ctx []byte) error {
	return check(sigVerify(s.id, pk, msg, ctx, sig))
}
