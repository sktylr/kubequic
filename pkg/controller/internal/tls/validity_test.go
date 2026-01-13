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

type MakeCertOpts struct {
	IsCA                  bool
	BasicConstraintsValid bool
}

func TestValidateCACertificate(t *testing.T) {
	now := time.Now()
	validCA, _ := makeTestCertPair(now.Add(-time.Hour), now.Add(time.Hour), MakeCertOpts{IsCA: true, BasicConstraintsValid: true})
	expiredCA, _ := makeTestCertPair(now.Add(-2*time.Hour), now.Add(-time.Hour), MakeCertOpts{IsCA: true, BasicConstraintsValid: true})
	notYetCA, _ := makeTestCertPair(now.Add(time.Hour), now.Add(2*time.Hour), MakeCertOpts{IsCA: true, BasicConstraintsValid: true})
	nonCA, _ := makeTestCertPair(now.Add(-time.Hour), now.Add(time.Hour), MakeCertOpts{IsCA: false, BasicConstraintsValid: true})
	basicConstraintsNotValid, _ := makeTestCertPair(now.Add(-time.Hour), now.Add(time.Hour), MakeCertOpts{IsCA: true, BasicConstraintsValid: false})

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
		{
			name:    `"IsCA" true but basic constraints not valid`,
			raw:     basicConstraintsNotValid,
			wantErr: errBasicConstraintsInvalid,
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

func TestValidateLeafCertificatePair(t *testing.T) {
	now := time.Now()
	validLeafCert, validLeafKey := makeTestCertPair(now.Add(-time.Hour), now.Add(time.Hour), MakeCertOpts{})
	expiredLeafCert, expiredLeafKey := makeTestCertPair(now.Add(-2*time.Hour), now.Add(-time.Hour), MakeCertOpts{})
	notYetLeafCert, notYetLeafKey := makeTestCertPair(now.Add(time.Hour), now.Add(2*time.Hour), MakeCertOpts{})
	caCert, caKey := makeTestCertPair(now.Add(-time.Hour), now.Add(time.Hour), MakeCertOpts{IsCA: true, BasicConstraintsValid: true})

	tests := []struct {
		name    string
		cert    []byte
		key     []byte
		wantErr error
	}{
		{
			name:    "valid leaf certificate",
			cert:    validLeafCert,
			key:     validLeafKey,
			wantErr: nil,
		},
		{
			name:    "expired leaf certificate",
			cert:    expiredLeafCert,
			key:     expiredLeafKey,
			wantErr: errCertificateDatesInvalid,
		},
		{
			name:    "not yet valid leaf certificate",
			cert:    notYetLeafCert,
			key:     notYetLeafKey,
			wantErr: errCertificateDatesInvalid,
		},
		{
			name:    "CA certificate",
			cert:    caCert,
			key:     caKey,
			wantErr: errCertificateIsCA,
		},
		{
			name:    "malformed PEM in cert",
			cert:    []byte("this is not PEM"),
			key:     validLeafKey,
			wantErr: errFailedToDecodePEM,
		},
		{
			name:    "malformed PEM in key",
			cert:    validLeafCert,
			key:     []byte("this is not PEM"),
			wantErr: errFailedToDecodePEM,
		},
		{
			name:    "valid leaf certificate with trailing PEM (rest non-empty)",
			cert:    append(validLeafCert, []byte("-----BEGIN FOO-----\nabc\n-----END FOO-----\n")...),
			key:     validLeafKey,
			wantErr: nil,
		},
		{
			name:    "valid leaf certificate with trailing PEM in key (rest non-empty)",
			cert:    validLeafCert,
			key:     append(validLeafCert, []byte("-----BEGIN FOO-----\nabc\n-----END FOO-----\n")...),
			wantErr: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			err := ValidateLeafCertificatePair(tc.cert, tc.key)

			if !errors.Is(err, tc.wantErr) {
				t.Errorf("ValidateLeafCertificatePair(...) = %v, wanted %v", err, tc.wantErr)
			}
			if err != nil && !errors.Is(err, ErrLeafCertificateInvalid) {
				t.Errorf("ValidateLeafCertificatePair(...) = %v, should always wrap %v", err, ErrLeafCertificateInvalid)
			}
		})
	}
}

func makeTestCertPair(notBefore, notAfter time.Time, opts MakeCertOpts) ([]byte, []byte) {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test"},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		IsCA:                  opts.IsCA,
		BasicConstraintsValid: opts.BasicConstraintsValid,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	cder, _ := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	kder, _ := x509.MarshalPKCS8PrivateKey(priv)

	var cbuf, kbuf bytes.Buffer
	pem.Encode(&cbuf, &pem.Block{Type: "CERTIFICATE", Bytes: cder})
	pem.Encode(&kbuf, &pem.Block{Type: "PRIVATE KEY", Bytes: kder})

	return cbuf.Bytes(), kbuf.Bytes()
}
