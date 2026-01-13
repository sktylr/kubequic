package tls

import (
	"crypto/x509"
	"encoding/pem"
	"errors"
	"time"
)

var (
	ErrCACertificateInvalid    = errors.New("controller/tls: CA certificate is invalid")
	ErrLeafCertificateInvalid  = errors.New("controller/tls: leaf certificate is invalid")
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
	if err == nil {
		// IsCA is only relevant if BasicConstraintsValid is already true
		if !cert.BasicConstraintsValid {
			err = errBasicConstraintsInvalid
		} else if !cert.IsCA {
			err = errCertificateIsNotCA
		}
	}
	if err != nil {
		return errors.Join(ErrCACertificateInvalid, err)
	}

	return nil
}

// ValidateLeafCertificatePair performs basic validation checks on the private
// (cert, key) pair, intended to be PEM encoded representations of the cert and
// private key for a leaf certificate. Validation does not stretch as far as
// ensuring the private key is correctly associated with the certificate.
func ValidateLeafCertificatePair(craw, kraw []byte) error {
	kblock, _ := pem.Decode(kraw)
	if kblock == nil {
		return errors.Join(ErrLeafCertificateInvalid, errFailedToDecodePEM)
	}
	cert, err := validateCertificate(craw)
	if err == nil && cert.IsCA {
		err = errCertificateIsCA
	}
	if err != nil {
		return errors.Join(ErrLeafCertificateInvalid, err)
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

	return cert, nil
}
