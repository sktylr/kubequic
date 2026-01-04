package tls

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"
)

func TestValidateCACertificate(t *testing.T) {
	now := time.Now()
	validCA := makeTestCert(true, now.Add(-time.Hour), now.Add(time.Hour))
	expiredCA := makeTestCert(true, now.Add(-2*time.Hour), now.Add(-time.Hour))
	notYetCA := makeTestCert(true, now.Add(time.Hour), now.Add(2*time.Hour))
	nonCA := makeTestCert(false, now.Add(-time.Hour), now.Add(time.Hour))

	tests := []struct {
		name    string
		raw     []byte
		wantErr error
	}{
		{
			name:    "valid CA certificate",
			raw:     validCA,
			wantErr: nil,
		},
		{
			name:    "expired CA certificate",
			raw:     expiredCA,
			wantErr: errCertificateDatesInvalid,
		},
		{
			name:    "not yet valid CA certificate",
			raw:     notYetCA,
			wantErr: errCertificateDatesInvalid,
		},
		{
			name:    "non-CA certificate",
			raw:     nonCA,
			wantErr: errCertificateIsNotCA,
		},
		{
			name:    "malformed PEM",
			raw:     []byte("this is not PEM"),
			wantErr: errFailedToDecodePEM,
		},
		{
			name:    "valid CA certificate with trailing PEM (rest non-empty)",
			raw:     append(validCA, []byte("-----BEGIN FOO-----\nabc\n-----END FOO-----\n")...),
			wantErr: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := ValidateCACertificate(tc.raw)

			if !errors.Is(err, tc.wantErr) {
				t.Errorf("ValidateCACertificate(...) = %v, wanted %v", err, tc.wantErr)
			}
			if err != nil && !errors.Is(err, ErrCACertificateInvalid) {
				t.Errorf("ValidateCACertificate(...) = %v, should always wrap %v", err, ErrCACertificateInvalid)
			}
		})
	}
}

func TestValidateCertificate(t *testing.T) {
	now := time.Now()
	validLeaf := makeTestCert(false, now.Add(-time.Hour), now.Add(time.Hour))
	expiredLeaf := makeTestCert(false, now.Add(-2*time.Hour), now.Add(-time.Hour))
	notYetLeaf := makeTestCert(false, now.Add(time.Hour), now.Add(2*time.Hour))
	leaf := makeTestCert(true, now.Add(-time.Hour), now.Add(time.Hour))

	tests := []struct {
		name    string
		raw     []byte
		wantErr error
	}{
		{
			name:    "valid leaf certificate",
			raw:     validLeaf,
			wantErr: nil,
		},
		{
			name:    "expired leaf certificate",
			raw:     expiredLeaf,
			wantErr: errCertificateDatesInvalid,
		},
		{
			name:    "not yet valid leaf certificate",
			raw:     notYetLeaf,
			wantErr: errCertificateDatesInvalid,
		},
		{
			name:    "CA certificate",
			raw:     leaf,
			wantErr: errCertificateIsCA,
		},
		{
			name:    "malformed PEM",
			raw:     []byte("this is not PEM"),
			wantErr: errFailedToDecodePEM,
		},
		{
			name:    "valid leaf certificate with trailing PEM (rest non-empty)",
			raw:     append(validLeaf, []byte("-----BEGIN FOO-----\nabc\n-----END FOO-----\n")...),
			wantErr: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := ValidateCertificate(tc.raw)

			if !errors.Is(err, tc.wantErr) {
				t.Errorf("ValidateCertificate(...) = %v, wanted %v", err, tc.wantErr)
			}
			if err != nil && !errors.Is(err, ErrCertificateInvalid) {
				t.Errorf("ValidateCertificate(...) = %v, should always wrap %v", err, ErrCertificateInvalid)
			}
		})
	}
}

func makeTestCert(isCA bool, notBefore, notAfter time.Time) []byte {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  isCA,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, _ := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)

	var buf bytes.Buffer
	pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
	return buf.Bytes()
}
