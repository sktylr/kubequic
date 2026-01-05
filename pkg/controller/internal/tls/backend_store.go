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
	services map[targetRef]service
}

// readonlyBackendTLSStore is a store with similar structure to the
// [backendTLSStore], except it does not support writes or modifications. It
// can be considered a snapshot of the store at a given point in time.
type readonlyBackendTLSStore struct {
	policies *maps.ReadonlyMap[namespacedName, BackendTLSPolicy]
	certs    *maps.ReadonlyMap[CACertificateRef, Certificate]
	services *maps.ReadonlyMap[targetRef, service]
}

// newBackendTLSStore instantiates a new [backendTLSStore] object.
func newBackendTLSStore() *backendTLSStore {
	return &backendTLSStore{
		policies: make(map[namespacedName]BackendTLSPolicy),
		certs:    make(map[CACertificateRef]Certificate),
		services: make(map[targetRef]service),
	}
}

// UpsertBackendPolicy atomically inserts or replaces the backend under the
// given namespace and string, returning true if the contents did not exist or
// were different.
func (s *backendTLSStore) UpsertBackendPolicy(ns, name string, tls BackendTLSPolicy) bool {
	certs := sets.NewSimpleSet[CACertificateRef]()
	if tls.CACertificates != nil && !tls.UseSystemCertificates {
		tls.CACertificates.ForEach(func(cr CACertificateRef) {
			cr.normalise()
			certs.Add(cr)
		})
	}
	tls.CACertificates = certs

	s.mu.Lock()
	defer s.mu.Unlock()

	key := namespacedName{Name: name, Namespace: ns}
	old, exists := s.policies[key]
	if exists && old.Equal(tls) {
		return false
	}

	s.policies[key] = tls

	srvsToDelete := sets.Less(old.TargetRefs, tls.TargetRefs)
	s.deleteReferencedServices(key, srvsToDelete)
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

	ref.normalise()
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

	ref.normalise()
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
			func(m map[targetRef]service) map[targetRef]service {
				out := make(map[targetRef]service, len(m))
				for k, v := range m {
					sections := make(map[string]serviceSection, len(v.Sections))
					for sectionName, section := range v.Sections {
						sections[sectionName] = serviceSection{
							Port:     section.Port,
							Policies: sets.CloneToSimple(section.Policies),
						}
					}
					out[k] = service{
						Sections:     sections,
						BasePolicies: sets.CloneToSimple(v.BasePolicies),
					}
				}
				return out
			},
		),
	}
}

// UpsertServicePorts atomically swaps the section-name<>port relationship for
// a given service, inserting the relationship if it doesn't exist. The method
// returns true whenever a change was made. Where a section already has
// policies attached, the port is replaced but the policies remain unchanged.
func (s *backendTLSStore) UpsertServicePorts(ref targetRef, ports map[string]uint16) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	srv, exists := s.services[ref]
	if !exists {
		srv = service{
			BasePolicies: sets.NewConcurrentSet[namespacedName](),
			Sections:     make(map[string]serviceSection, len(ports)),
		}
		for section, port := range ports {
			srv.Sections[section] = serviceSection{
				Port:     port,
				Policies: sets.NewConcurrentSet[namespacedName](),
			}
		}
		s.services[ref] = srv
		return true
	}

	changed := false
	old := srv.Sections
	srv.Sections = make(map[string]serviceSection, len(ports))
	for sn, port := range ports {
		section, exists := old[sn]
		if !exists {
			changed = true
			section = serviceSection{Policies: sets.NewConcurrentSet[namespacedName]()}
		}
		changed = changed || section.Port != port
		section.Port = port
		srv.Sections[sn] = section
	}

	s.services[ref] = srv
	changed = changed || len(old) != len(srv.Sections)

	return changed
}

// IsWatchedService indicates whether the provided [targetRef] is being watched
// by the store.
func (s *backendTLSStore) IsWatchedService(ref targetRef) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, exists := s.services[ref]
	return exists
}

// DeleteService deletes a service if it exists in the store. Where the element
// did exist in the store, it is returned alongside a true value, otherwise a
// zero-value service and false are returned.
func (s *backendTLSStore) DeleteService(ref targetRef) (service, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	srv, exists := s.services[ref]
	if !exists {
		return service{}, false
	}

	delete(s.services, ref)
	return srv, true
}

// AreAllPortsDefined indicates whether all tracked ports for a given service
// have non-zero values. Where the service does not exist the return value is
// false.
func (s *backendTLSStore) AreAllPortsDefined(ref targetRef) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	srv, exists := s.services[ref]
	if !exists {
		return false
	}

	for _, section := range srv.Sections {
		if section.Port == 0 {
			return false
		}
	}

	return true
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
func (s *backendTLSStore) associateServicesWithPolicies(policy namespacedName, refs sets.Set[TargetRef]) {
	if refs == nil {
		return
	}

	refs.ForEach(func(ref TargetRef) {
		key := targetRef{
			Namespace: ref.Namespace,
			Name:      ref.Name,
			Kind:      ref.Kind,
			Group:     ref.Group,
		}
		key.normalise()
		srv, exists := s.services[key]
		if !exists {
			srv = service{
				Sections:     make(map[string]serviceSection),
				BasePolicies: sets.NewConcurrentSet[namespacedName](),
			}
			s.services[key] = srv
		}
		if ref.SectionName == "" {
			srv.BasePolicies.Add(policy)
		} else {
			section, exists := srv.Sections[ref.SectionName]
			if !exists {
				section = serviceSection{
					Policies: sets.NewConcurrentSet[namespacedName](),
				}
				srv.Sections[ref.SectionName] = section
			}
			section.Policies.Add(policy)
		}
	})
}

// deleteReferenceServices deletes the service entries that reference the given
// TLS policy. It MUST only ever be called when the owning function has a write
// lock on the store.
func (s *backendTLSStore) deleteReferencedServices(policy namespacedName, refs sets.Set[TargetRef]) {
	if refs == nil {
		return
	}

	refs.ForEach(func(ref TargetRef) {
		key := targetRef{
			Namespace: ref.Namespace,
			Name:      ref.Name,
			Kind:      ref.Kind,
			Group:     ref.Group,
		}
		key.normalise()
		srv, exists := s.services[key]
		if !exists {
			return
		}
		if ref.SectionName == "" {
			srv.BasePolicies.Remove(policy)
		}
		section, exists := srv.Sections[ref.SectionName]
		if exists {
			section.Policies.Remove(policy)
			if section.Policies.Size() == 0 {
				delete(srv.Sections, ref.SectionName)
			}
		}
		if srv.BasePolicies.Size() == 0 && len(srv.Sections) == 0 {
			delete(s.services, key)
		}
	})
}
