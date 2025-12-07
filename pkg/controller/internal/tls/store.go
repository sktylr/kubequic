package tls

import (
	"sync"

	"github.com/sktylr/kubequic/internal/sets"
)

// CACertificateRef stores metadata about the source of a CA certificate
type CACertificateRef struct {
	Namespace string
	Name      string
	Kind      string
	Group     string
}

// BackendTLS stores metadata about a backend's TLS policy.
type BackendTLS struct {
	// The CA(s) that can be used to trust the identity of the service. When
	// empty, we assume that the service should use the system CA to verify its
	// identity, since TLS will be needed in any case.
	CACertificates *sets.Set[CACertificateRef]
	// The Server Name Indication (SNI) the Gateway should use when connecting
	// to the backend. Where no SubjectAltNames are provided, this must also
	// match the name of the server within the certificate presented by the
	// backend during TLS negotiation.
	Hostname string
	// Alternative subject names, of which at least 1 must match the provided
	// server name within the certificate presented by the backend. At most 5
	// are permitted.
	SubjectAltNames *sets.Set[string]
}

// A Certificate stores a raw PEM-encoded certificate.
type Certificate struct {
	raw []byte
}

// tlsStore stores information about how the gateway should communicate with
// backend services, including the SNI, verification host names and CA
// certificates to use.
type tlsStore struct {
	mu       sync.RWMutex
	services map[string]BackendTLS
	certs    map[CACertificateRef]*Certificate
}

// newTLSStore instantiates a new [tlsStore] object.
func newTLSStore() *tlsStore {
	return &tlsStore{
		services: make(map[string]BackendTLS),
		certs:    make(map[CACertificateRef]*Certificate),
	}
}

// UpsertBackend atomically inserts or replaces the backend under the given
// namespace and string, returning true if the contents did not exist or were
// different.
func (s *tlsStore) UpsertBackend(ns, name string, tls BackendTLS) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := ns + "/" + name
	old, exists := s.services[key]
	if exists && old.Equal(tls) {
		return false
	}

	s.services[key] = tls
	return true
}

// DeleteBackend atomically deletes a backend's entry in the store, returning
// true if the object existed within the store.
func (s *tlsStore) DeleteBackend(ns, name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := ns + "/" + name
	_, exists := s.services[key]
	if !exists {
		return false
	}

	delete(s.services, key)
	return true
}

// IsWatchedCertificateRef indicates whether the given certificate ref is being
// tracked by the store.
func (s *tlsStore) IsWatchedCertificateRef(ref CACertificateRef) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	_, exists := s.certs[ref]
	return exists
}

// GetOrCreateCertificate returns an existing [Certificate] if present,
// creating one under the given ref if not. The created certificate has no
// content. When a default is created, the second return value will be true.
func (s *tlsStore) GetOrCreateCertificate(ref CACertificateRef) (*Certificate, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cert, exists := s.certs[ref]
	if !exists {
		cert = &Certificate{}
		s.certs[ref] = cert
	}

	return cert, !exists
}

// Equal compares two [BackendTLS] objects for equality by value. A
// [BackendTLS] object is equal to another if they share the hostname, CA
// certificates and subject alternate names.
func (b BackendTLS) Equal(other BackendTLS) bool {
	return b.Hostname == other.Hostname &&
		b.CACertificates.Equal(other.CACertificates) &&
		b.SubjectAltNames.Equal(other.SubjectAltNames)
}
