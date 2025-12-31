package tls

import (
	"bytes"
	"sync"

	"github.com/sktylr/kubequic/internal/maps"
	"github.com/sktylr/kubequic/internal/sets"
)

// tlsStore stores information about how the gateway should communicate with
// backend services, including the SNI, verification host names and CA
// certificates to use.
type tlsStore struct {
	mu       sync.RWMutex
	policies map[namespacedName]TLSPolicy
	certs    map[CACertificateRef]Certificate
	services map[TargetRef]sets.Set[namespacedName]
}

// readonlyTLSStore is a store with similar structure to the [tlsStore], except
// it does not support writes or modifications. It can be considered a snapshot
// of the store at a given point in time.
type readonlyTLSStore struct {
	policies *maps.ReadonlyMap[namespacedName, TLSPolicy]
	certs    *maps.ReadonlyMap[CACertificateRef, Certificate]
	services *maps.ReadonlyMap[TargetRef, sets.Set[namespacedName]]
}

// newTLSStore instantiates a new [tlsStore] object.
func newTLSStore() *tlsStore {
	return &tlsStore{
		policies: make(map[namespacedName]TLSPolicy),
		certs:    make(map[CACertificateRef]Certificate),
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

// UpsertCertificate atomically creates or updates a certificate with the given
// ref. If the certificate is created, or an existing certificate contains a
// different value to the one provided, the return value is true, otherwise
// false.
func (s *tlsStore) UpsertCertificate(ref CACertificateRef, raw []byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	changed := true
	cert, exists := s.certs[ref]
	if !exists {
		cert = Certificate{raw: raw}
	} else if !bytes.Equal(cert.raw, raw) {
		cert.raw = raw
	} else {
		changed = false
	}

	s.certs[ref] = cert
	return changed
}

// DeleteCertificate atomically deletes the certificate under the given ref if
// it exists. There is no ill-effect in calling this function multiple times
// with the same ref. The return value is the certificate that was deleted and
// a boolean value indicating whether it was deleted in this action or not.
// Where the boolean value is false, the certificate return value is always a
// zero-value certificate.
func (s *tlsStore) DeleteCertificate(ref CACertificateRef) (Certificate, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cert, exists := s.certs[ref]
	if !exists {
		return cert, false
	}

	delete(s.certs, ref)
	return cert, true
}

// ReadonlyClone creates an immutable copy of the [tlsStore] in its current
// state.
func (s *tlsStore) ReadonlyClone() readonlyTLSStore {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return readonlyTLSStore{
		policies: maps.NewReadonlyMap(s.policies),
		certs:    maps.NewReadonlyMap(s.certs),
		services: maps.NewReadonlyMapFunc(
			s.services,
			func(m map[TargetRef]sets.Set[namespacedName]) map[TargetRef]sets.Set[namespacedName] {
				out := make(map[TargetRef]sets.Set[namespacedName], len(m))
				for k, v := range m {
					out[k] = sets.CloneToSimple(v)
				}
				return out
			},
		),
	}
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
