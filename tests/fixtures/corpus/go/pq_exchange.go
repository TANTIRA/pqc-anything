// Package exchange sets up the key exchange and the signatures of the settlement link,
// which runs ML-KEM beside X25519 and signs with ML-DSA beside Ed25519.
package exchange

import (
	"crypto/aes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"

	"golang.org/x/crypto/curve25519"
)

// Keys are the long-lived keys of one side of the link.
type Keys struct {
	Kem     *mlkem.DecapsulationKey768 // expect: go-mlkem-768
	Classic *ecdh.PrivateKey           // expect: go-ecdh
	Sign    ed25519.PrivateKey         // expect: go-ed25519
}

// NewKeys makes a fresh set of keys.
func NewKeys() (*Keys, error) {
	kem, err := mlkem.GenerateKey768() // expect: go-mlkem-768
	if err != nil {
		return nil, err
	}
	classic, err := ecdh.X25519().GenerateKey(rand.Reader) // expect: go-ecdh-x25519
	if err != nil {
		return nil, err
	}
	_, sign, err := ed25519.GenerateKey(rand.Reader) // expect: go-ed25519
	if err != nil {
		return nil, err
	}
	return &Keys{Kem: kem, Classic: classic, Sign: sign}, nil
}

// HighValue makes the ML-KEM-1024 key used for the settlement batches.
func HighValue() (*mlkem.DecapsulationKey1024, error) { // expect: go-mlkem-1024
	return mlkem.GenerateKey1024() // expect: go-mlkem-1024
}

// Encapsulate answers a peer's ML-KEM-768 key.
func Encapsulate(peer []byte) (shared, ct []byte, err error) {
	ek, err := mlkem.NewEncapsulationKey768(peer) // expect: go-mlkem-768
	if err != nil {
		return nil, nil, err
	}
	shared, ct = ek.Encapsulate()
	return shared, ct, nil
}

// LegacyShare is the X25519 share of peers that have not moved yet.
func LegacyShare(scalar []byte) ([]byte, error) {
	return curve25519.X25519(scalar, curve25519.Basepoint) // expect: go-x-curve25519
}

// SignBatch signs a settlement batch with ML-DSA-65.
func SignBatch(batch []byte) ([]byte, error) {
	params := mldsa.MLDSA65() // expect: go-mldsa-65
	sk, err := mldsa.GenerateKey(rand.Reader, params)
	if err != nil {
		return nil, err
	}
	return sk.Sign(rand.Reader, batch, nil)
}

// SealBlock makes the AES block cipher for stored batches; the key length picks the size.
func SealBlock(key []byte) error {
	_, err := aes.NewCipher(key) // expect: go-aes-new-cipher
	return err
}
