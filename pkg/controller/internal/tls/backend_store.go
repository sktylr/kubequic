package tls

import (
	"bytes"
	"sync"

	"github.com/sktylr/kubequic/internal/maps"
	"github.com/sktylr/kubequic/internal/sets"
)

// backendTLSStore stores information about how the gateway should communicate
// with backend services, including the SNI, verification host names and CA
// certificates to use.
type backendTLSStore struct {
	mu       sync.RWMutex
	policies map[namespacedName]BackendTLSPolicy
	certs    map[CACertificateRef]Certificate
	services map[TargetRef]service
}

// readonlyBackendTLSStore is a store with similar structure to the
// [backendTLSStore], except it does not support writes or modifications. It
// can be considered a snapshot of the store at a given point in time.
type readonlyBackendTLSStore struct {
	policies *maps.ReadonlyMap[namespacedName, BackendTLSPolicy]
	certs    *maps.ReadonlyMap[CACertificateRef, Certificate]
	services *maps.ReadonlyMap[TargetRef, service]
}

// newBackendTLSStore instantiates a new [backendTLSStore] object.
func newBackendTLSStore() *backendTLSStore {
	return &backendTLSStore{
		policies: make(map[namespacedName]BackendTLSPolicy),
		certs:    make(map[CACertificateRef]Certificate),
		services: make(map[TargetRef]service),
	}
}

// UpsertBackendPolicy atomically inserts or replaces the backend under the
// given namespace and string, returning true if the contents did not exist or
// were different.
func (s *backendTLSStore) UpsertBackendPolicy(ns, name string, tls BackendTLSPolicy) bool {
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
func (s *backendTLSStore) DeleteBackendPolicy(ns, name string) (BackendTLSPolicy, bool) {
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
func (s *backendTLSStore) IsWatchedCertificateRef(ref CACertificateRef) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	_, exists := s.certs[ref]
	return exists
}

// UpsertCertificate atomically creates or updates a certificate with the given
// ref. If the certificate is created, or an existing certificate contains a
// different value to the one provided, the return value is true, otherwise
// false.
func (s *backendTLSStore) UpsertCertificate(ref CACertificateRef, raw []byte) bool {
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
func (s *backendTLSStore) DeleteCertificate(ref CACertificateRef) (Certificate, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cert, exists := s.certs[ref]
	if !exists {
		return cert, false
	}

	delete(s.certs, ref)
	return cert, true
}

// ReadonlyClone creates an immutable copy of the [backendTLSStore] in its
// current state.
func (s *backendTLSStore) ReadonlyClone() readonlyBackendTLSStore {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return readonlyBackendTLSStore{
		policies: maps.NewReadonlyMap(s.policies),
		certs:    maps.NewReadonlyMap(s.certs),
		services: maps.NewReadonlyMapFunc(
			s.services,
			func(m map[TargetRef]service) map[TargetRef]service {
				out := make(map[TargetRef]service, len(m))
				for k, v := range m {
					out[k] = service{
						Policies: sets.CloneToSimple(v.Policies),
						Port:     v.Port,
					}
				}
				return out
			},
		),
	}
}

// Equal compares two [BackendTLSPolicy] objects for equality by value. A
// [BackendTLSPolicy] object is equal to another if they share the hostname, CA
// certificates and subject alternate names.
func (p BackendTLSPolicy) Equal(other BackendTLSPolicy) bool {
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
func (s *backendTLSStore) associateServicesWithPolicies(key namespacedName, refs sets.Set[TargetRef]) {
	if refs == nil {
		return
	}

	refs.ForEach(func(ref TargetRef) {
		srv, exists := s.services[ref]
		if !exists {
			srv = service{
				Policies: sets.NewConcurrentSet[namespacedName](),
				Port:     0,
			}
			s.services[ref] = srv
		}
		srv.Policies.Add(key)
	})
}

// deleteReferenceServices deletes the service entries that reference the given
// TLS policy. It MUST only ever be called when the owning function has a write
// lock on the store.
func (s *backendTLSStore) deleteReferencedServices(key namespacedName, refs sets.Set[TargetRef]) {
	if refs == nil {
		return
	}

	refs.ForEach(func(ref TargetRef) {
		srv, exists := s.services[ref]
		if !exists {
			return
		}
		srv.Policies.Remove(key)
	})
}
