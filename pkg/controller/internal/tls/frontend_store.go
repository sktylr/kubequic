package tls

import (
	"bytes"
	"sync"
)

// frontendStore tracks TLS information for the client-facing portion of the
// gateway (referred to as the "frontend" in K8s documentation). It tracks
// certificates that are presented to the client when establishing a TLS
// connection.
type frontendStore struct {
	mu    sync.RWMutex
	certs map[CertificateRef]Certificate
}

func newFrontendStore() *frontendStore {
	return &frontendStore{certs: make(map[CertificateRef]Certificate)}
}

// UpsertCertificate atomically replaces the (cert, key) pair under the given
// ref with the values provided. It returns a boolean indicating whether the
// contents were changed.
func (s *frontendStore) UpsertCertificate(ref CertificateRef, certRaw, keyRaw []byte) bool {
	ref.normalise()

	s.mu.Lock()
	defer s.mu.Unlock()

	changed := true
	cert, exists := s.certs[ref]
	if !exists {
		cert = Certificate{cert: certRaw, key: keyRaw}
	} else {
		certChanged := !bytes.Equal(cert.cert, certRaw)
		keyChanged := !bytes.Equal(cert.key, keyRaw)
		if certChanged {
			cert.cert = certRaw
		}
		if keyChanged {
			cert.key = keyRaw
		}
		changed = certChanged || keyChanged
	}

	s.certs[ref] = cert
	return changed
}

// IsWatchedCertificateRef indicates whether the given ref is stored within the
// store.
func (s *frontendStore) IsWatchedCertificateRef(ref CertificateRef) bool {
	ref.normalise()

	s.mu.RLock()
	defer s.mu.RUnlock()

	_, exists := s.certs[ref]
	return exists
}

// DeleteCertificate atomically deletes the certificate under the given ref,
// returning the original certificate before the deletion took place. A boolean
// value is also returned indicating whether the deletion took place.
func (s *frontendStore) DeleteCertificate(ref CertificateRef) (Certificate, bool) {
	ref.normalise()

	s.mu.Lock()
	defer s.mu.Unlock()

	cert, exists := s.certs[ref]
	delete(s.certs, ref)
	return cert, exists
}
