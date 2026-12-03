package fixtures

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
)

func newKey() {
	ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}
