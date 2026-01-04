package tls

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"time"
)

var (
	ErrCACertificateInvalid    = errors.New("controller/tls: CA certificate is invalid")
	ErrCertificateInvalid      = errors.New("controller/tls: certificate is invalid")
	errFailedToDecodePEM       = errors.New("controller/tls: failed to decode PEM")
	errCertificateDatesInvalid = errors.New("controller/tls: certificate dates invalid")
	errBasicConstraintsInvalid = errors.New("controller/tls: basic constraints invalid")
	errCertificateIsCA         = errors.New("controller/tls: expected leaf cert, got CA")
	errCertificateIsNotCA      = errors.New("controller/tls: expected CA cert, got leaf")
)

// ValidateCACertificate determines whether a raw PEM encoded certificate is
// well-formed, within valid issuing bounds and is an actual CA certificate.
func ValidateCACertificate(raw []byte) error {
	cert, err := validateCertificate(raw)
	if err == nil && !cert.IsCA {
		err = errCertificateIsNotCA
	}
	if err != nil {
		return errors.Join(ErrCACertificateInvalid, err)
	}

	return nil
}

// ValidateCertificate performs basic validation checks on the provided raw
// certificate, intended to represent a PEM encoded leaf certificate.
func ValidateCertificate(raw []byte) error {
	cert, err := validateCertificate(raw)
	if err == nil && cert.IsCA {
		err = errCertificateIsCA
	}
	if err != nil {
		return errors.Join(ErrCertificateInvalid, err)
	}

	return nil
}

// validateCertificate attempts to parse the given certificate and ensures that
// it passes basic validity checks, such as having valid basic constraints and
// being issues within valid time bounds.
func validateCertificate(raw []byte) (*x509.Certificate, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errFailedToDecodePEM
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return nil, errCertificateDatesInvalid
	}

	if !cert.BasicConstraintsValid {
		return nil, errBasicConstraintsInvalid
	}

	return cert, nil
}
