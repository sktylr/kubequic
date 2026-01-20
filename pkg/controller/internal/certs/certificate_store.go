package certs

import (
	"sync"

	"github.com/sktylr/kubequic/internal/maps"
)

// certificateStore tracks certificate information, including both leaf and CA
// certificates.
type certificateStore struct {
	mu    sync.RWMutex
	certs map[CertificateRef]certificate
}

// readonlyCertificateStore is an immutable snapshot of [certificateStore].
type readonlyCertificateStore struct {
	Certs *maps.ReadonlyMap[CertificateRef, certificate]
}

func newCertificateStore() *certificateStore {
	return &certificateStore{certs: make(map[CertificateRef]certificate)}
}

// UpsertCertificate atomically replaces the [certificate] under the given ref
// with the value provided. It returns a boolean indicating whether the
// contents were changed.
func (s *certificateStore) UpsertCertificate(ref CertificateRef, cert certificate) bool {
	ref.Normalise()

	s.mu.Lock()
	defer s.mu.Unlock()

	existing, ok := s.certs[ref]
	if ok && existing.Equal(cert) {
		return false
	}

	s.certs[ref] = cert
	return true
}

// DeleteCertificate atomically deletes the certificate under the given ref,
// returning true if the certificate existed before deletion and false
// otherwise.
func (s *certificateStore) DeleteCertificate(ref CertificateRef) bool {
	ref.Normalise()

	s.mu.Lock()
	defer s.mu.Unlock()

	_, exists := s.certs[ref]
	if !exists {
		return false
	}

	delete(s.certs, ref)
	return true
}

// GetCertificate looks up the certificate under the given ref, returning it if
// present. The boolean return value indicates the element's presence in the
// store.
func (s *certificateStore) GetCertificate(ref CertificateRef) (certificate, bool) {
	ref.Normalise()

	s.mu.RLock()
	defer s.mu.RUnlock()

	cert, exists := s.certs[ref]
	return cert, exists
}

// EnsureCertificate ensures a certificate exists in the store under the given
// ref, storing an empty certificate with the given [certificate.IsCA] property
// if not.
func (s *certificateStore) EnsureCertificate(ref CertificateRef, isCA bool) {
	ref.Normalise()

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.certs[ref]; exists {
		return
	}

	s.certs[ref] = certificate{IsCA: isCA}
}

// ReadonlyClone takes an immutable snapshot of the store's current state.
func (s *certificateStore) ReadonlyClone() readonlyCertificateStore {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return readonlyCertificateStore{Certs: maps.NewReadonlyMap(s.certs)}
}
