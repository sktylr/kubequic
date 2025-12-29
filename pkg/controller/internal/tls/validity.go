package tls

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"time"
)

var ErrCACertificateInvalid = errors.New("controller/tls: CA certificate is invalid")

// ValidateCACertificate determines whether a raw PEM encoded certificate is
// well-formed, within valid issuing bounds and is an actual CA certificate.
func ValidateCACertificate(raw []byte) error {
	block, _ := pem.Decode(raw)
	if block == nil {
		return ErrCACertificateInvalid
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return errors.Join(ErrCACertificateInvalid, err)
	}

	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return ErrCACertificateInvalid
	}

	if !cert.IsCA || !cert.BasicConstraintsValid {
		return ErrCACertificateInvalid
	}

	return nil
}
