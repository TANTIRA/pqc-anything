// Package edge runs the public HTTPS listener of the billing API. It pins the key-exchange
// groups and makes a throwaway certificate when the operator configures none.
package edge

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"time"
)

// ServerConfig is the listener setup for profile "modern" or "legacy".
func ServerConfig(profile string, cert tls.Certificate) *tls.Config {
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	switch profile {
	case "modern":
		cfg.MinVersion = tls.VersionTLS13
		cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519} // expect: tls-groups
	case "legacy":
		cfg.MaxVersion = tls.VersionTLS12 // expect: tls-protocols
		cfg.CurvePreferences = []tls.CurveID{ // expect: tls-groups
			tls.CurveP256,
			tls.CurveP384,
		}
		cfg.CipherSuites = []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
		}
	}
	return cfg
}

// Partner is the listener for the partner bank, which offers only P-256.
var Partner = &tls.Config{
	MinVersion:       tls.VersionTLS12,
	CurvePreferences: []tls.CurveID{tls.CurveP256}, // expect: tls-groups
}

// SelfSigned makes a one-day certificate for local runs.
func SelfSigned(host string) (tls.Certificate, error) {
	curve := elliptic.P256() // expect: go-elliptic-p256
	key, err := ecdsa.GenerateKey(curve, rand.Reader) // expect: go-ecdsa
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{host},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// Serve starts the listener.
func Serve(addr string, h http.Handler, cfg *tls.Config) error {
	srv := &http.Server{Addr: addr, Handler: h, TLSConfig: cfg}
	return srv.ListenAndServeTLS("", "")
}
