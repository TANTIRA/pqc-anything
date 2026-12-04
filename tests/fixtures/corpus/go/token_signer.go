// Package auth signs the session tokens of the billing API.
package auth

import (
	"crypto"
	"crypto/rand"
	gorsa "crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
)

// Signer holds the token key, read from the path in TOKEN_KEY_PATH.
type Signer struct {
	key *gorsa.PrivateKey // expect: go-rsa
}

// Load reads the PKCS#1 key the deploy job wrote.
func Load() (*Signer, error) {
	raw, err := os.ReadFile(os.Getenv("TOKEN_KEY_PATH"))
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("no PEM block in the token key file; write the key in PEM form")
	}
	k, err := x509.ParsePKCS1PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	return &Signer{key: k}, nil
}

// NewForTests makes a fresh key at run time.
func NewForTests() (*Signer, error) {
	k, err := gorsa.GenerateKey(rand.Reader, 2048) // expect: go-rsa-generate-key
	return &Signer{key: k}, err
}

// Sign returns the base64 RS256 signature of the token body.
func (s *Signer) Sign(body []byte) (string, error) {
	sum := sha256.Sum256(body)
	sig, err := gorsa.SignPKCS1v15( // expect: go-rsa
		rand.Reader,
		s.key,
		crypto.SHA256,
		sum[:],
	)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(sig), nil
}

// Verify checks a signature made by Sign.
func (s *Signer) Verify(body []byte, sig []byte) error {
	sum := sha256.Sum256(body)
	return gorsa.VerifyPKCS1v15(&s.key.PublicKey, crypto.SHA256, sum[:], sig) // expect: go-rsa
}

// SealForPartner encrypts a webhook secret to the partner's RSA key.
func SealForPartner(pub *gorsa.PublicKey, secret []byte) ([]byte, error) { // expect: go-rsa
	return gorsa.EncryptOAEP(sha256.New(), rand.Reader, pub, secret, nil) // expect: go-rsa
}
