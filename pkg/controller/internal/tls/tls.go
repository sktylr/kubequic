package tls

import (
	"crypto/x509"
	"encoding/pem"
	"sync"
	"time"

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

// An Adapter is used whenever an update in the store causes a change that an
// owner may be interested in.
type Adapter interface {
	// OnBackendChange is called whenever a single backend service's TLS
	// configuration is changed. This includes insertions and deletions
	// alongside content modifications.
	OnBackendChange()
}

// CACertificateStore stores information about how the gateway should
// communicate with backend services, including the SNI, verification host
// names and CA certificates to use.
type CACertificateStore struct {
	mu       sync.RWMutex
	services map[string]BackendTLS
	certs    map[CACertificateRef]*Certificate
	adapter  Adapter
}

// NewCACertificateStore instantiates a new [CACertificateStore] object.
func NewCACertificateStore(adapter Adapter) *CACertificateStore {
	return &CACertificateStore{
		services: make(map[string]BackendTLS),
		certs:    make(map[CACertificateRef]*Certificate),
		adapter:  adapter,
	}
}

// UpsertBackend atomically inserts or replaces the backend under the given
// namespace and string, invoking the callback if the contents did not exist or
// were different.
func (s *CACertificateStore) UpsertBackend(ns, name string, tls BackendTLS) {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := ns + "/" + name
	old, exists := s.services[key]
	if exists && old.Equal(tls) {
		return
	}

	s.services[key] = tls
	s.adapter.OnBackendChange()
}

// DeleteBackend atomically deletes a backend's entry in the store, invoking
// the callback if the object existed within the store.
func (s *CACertificateStore) DeleteBackend(ns, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := ns + "/" + name
	_, exists := s.services[key]
	if !exists {
		return
	}

	delete(s.services, key)
	s.adapter.OnBackendChange()
}

// IsWatchedCertificateRef indicates whether the given certificate ref is being
// tracked by the store.
func (s *CACertificateStore) IsWatchedCertificateRef(ref CACertificateRef) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	_, exists := s.certs[ref]
	return exists
}

// Equal compares two [BackendTLS] objects for equality by value. A
// [BackendTLS] object is equal to another if they share the hostname, CA
// certificates and subject alternate names.
func (b BackendTLS) Equal(other BackendTLS) bool {
	return b.Hostname == other.Hostname &&
		b.CACertificates.Equal(other.CACertificates) &&
		b.SubjectAltNames.Equal(other.SubjectAltNames)
}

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
