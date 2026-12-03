package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
)

func main() {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	_ = key
	cfg := &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}
	_ = cfg
}
