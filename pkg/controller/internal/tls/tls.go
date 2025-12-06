package tls

import (
	"crypto/x509"
	"encoding/pem"
	"time"
)

// IsCACertificateValid determines whether a raw PEM encoded certificate is
// well-formed, within valid issuing bounds and is an actual CA certificate.
func IsCACertificateValid(raw []byte) bool {
	block, _ := pem.Decode(raw)
	if block == nil {
		return false
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}

	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return false
	}

	if !cert.IsCA || !cert.BasicConstraintsValid {
		return false
	}

	return true
}
