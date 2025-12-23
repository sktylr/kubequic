package tls

import (
	"sync"
	"time"

	"github.com/sktylr/kubequic/internal/sets"
)

type ref struct {
	Namespace string
	Name      string
	Kind      string
	Group     string
}

// CACertificateRef stores metadata about the source of a CA certificate
type CACertificateRef ref

// A TargetRef is a reference to a backend TLS target, typically a service.
type TargetRef ref

// TLSPolicy stores metadata about a backend's TLS policy.
type TLSPolicy struct {
	// The time that the policy was created at. Used to determine precedence of
	// conflicting policies.
	CreatedAt time.Time
	// The backend objects that this policy targets, typically services.
	// Currently, this is limited to just 1 object by K8s, however we support
	// multiple to prepare for when that restriction will lift.
	TargetRefs sets.Set[TargetRef]
	// The CA(s) that can be used to trust the identity of the service. When
	// empty, we assume that the service should use the system CA to verify its
	// identity, since TLS will be needed in any case.
	CACertificates sets.Set[CACertificateRef]
	// Determines whether the TLS policy should be based on the system CA
	// certificates, or should start from an empty slate.
	UseSystemCertificates bool
	// The Server Name Indication (SNI) the Gateway should use when connecting
	// to the backend. Where no SubjectAltNames are provided, this must also
	// match the name of the server within the certificate presented by the
	// backend during TLS negotiation.
	Hostname string
	// Alternative subject names, of which at least 1 must match the provided
	// server name within the certificate presented by the backend. At most 5
	// are permitted.
	SubjectAltNames sets.Set[string]
}

type namespacedName struct {
	Name      string
	Namespace string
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
	policies map[namespacedName]TLSPolicy
	certs    map[CACertificateRef]*Certificate
	services map[TargetRef]sets.Set[namespacedName]
}

// newTLSStore instantiates a new [tlsStore] object.
func newTLSStore() *tlsStore {
	return &tlsStore{
		policies: make(map[namespacedName]TLSPolicy),
		certs:    make(map[CACertificateRef]*Certificate),
		services: make(map[TargetRef]sets.Set[namespacedName]),
	}
}

// UpsertBackendPolicy atomically inserts or replaces the backend under the
// given namespace and string, returning true if the contents did not exist or
// were different.
func (s *tlsStore) UpsertBackendPolicy(ns, name string, tls TLSPolicy) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := namespacedName{Name: name, Namespace: ns}
	old, exists := s.policies[key]
	if exists && old.Equal(tls) {
		return false
	}

	s.policies[key] = tls
	s.associateServicesWithPolicies(key, tls.TargetRefs)
	return true
}

// DeleteBackendPolicy atomically deletes a backend's entry in the store,
// returning the deleted object and true if the object existed within the
// store. When the object was not deleted (due to having been already deleted),
// the return policy is a zero-value.
func (s *tlsStore) DeleteBackendPolicy(ns, name string) (TLSPolicy, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	key := namespacedName{Name: name, Namespace: ns}
	pol, exists := s.policies[key]
	if !exists {
		return pol, false
	}

	s.deleteReferencedServices(key, pol.TargetRefs)
	delete(s.policies, key)
	return pol, true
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

// Equal compares two [TLSPolicy] objects for equality by value. A
// [TLSPolicy] object is equal to another if they share the hostname, CA
// certificates and subject alternate names.
func (p TLSPolicy) Equal(other TLSPolicy) bool {
	return p.Hostname == other.Hostname &&
		p.UseSystemCertificates == other.UseSystemCertificates &&
		p.CreatedAt.Equal(other.CreatedAt) &&
		sets.Equal(p.TargetRefs, other.TargetRefs) &&
		sets.Equal(p.CACertificates, other.CACertificates) &&
		sets.Equal(p.SubjectAltNames, other.SubjectAltNames)
}

// associateServicesWithPolicies associates services (target refs) with TLS
// policies that reference them. The caller MUST have a write lock on the store
// to invoke this.
func (s *tlsStore) associateServicesWithPolicies(key namespacedName, refs sets.Set[TargetRef]) {
	if refs == nil {
		return
	}

	refs.ForEach(func(ref TargetRef) {
		srv, exists := s.services[ref]
		if !exists {
			srv = sets.NewConcurrentSet[namespacedName]()
			s.services[ref] = srv
		}
		srv.Add(key)
	})
}

// deleteReferenceServices deletes the service entries that reference the given
// TLS policy. It MUST only ever be called when the owning function has a write
// lock on the store.
func (s *tlsStore) deleteReferencedServices(key namespacedName, refs sets.Set[TargetRef]) {
	if refs == nil {
		return
	}

	refs.ForEach(func(ref TargetRef) {
		srv, exists := s.services[ref]
		if !exists {
			return
		}
		srv.Remove(key)
	})
}
