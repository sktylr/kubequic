package tls

import (
	"sync"

	"github.com/sktylr/kubequic/internal/maps"
	"github.com/sktylr/kubequic/internal/sets"
)

// backendStore stores information about how the gateway should communicate
// with backend services, including the SNI, verification host names and CA
// certificates to use.
type backendStore struct {
	mu       sync.RWMutex
	policies map[BackendTLSPolicyName]BackendTLSPolicy
	services map[targetRef]service
	certs    map[CertificateRef]watchedCertificate
}

// readonlyBackendTLSStore is a store with similar structure to the
// [backendStore], except it does not support writes or modifications. It can
// be considered a snapshot of the store at a given point in time.
type readonlyBackendTLSStore struct {
	policies *maps.ReadonlyMap[BackendTLSPolicyName, BackendTLSPolicy]
	services *maps.ReadonlyMap[targetRef, service]
}

// newBackendStore instantiates a new [backendStore] object.
func newBackendStore() *backendStore {
	return &backendStore{
		policies: make(map[BackendTLSPolicyName]BackendTLSPolicy),
		services: make(map[targetRef]service),
		certs:    make(map[CertificateRef]watchedCertificate),
	}
}

// UpsertBackendPolicy atomically inserts or replaces the backend under the
// given namespace and name, returning true if the contents did not exist or
// were different.
func (s *backendStore) UpsertBackendPolicy(name BackendTLSPolicyName, tls BackendTLSPolicy) bool {
	certs := sets.NewSimpleSet[CertificateRef]()
	if tls.CACertificates != nil && !tls.UseSystemCertificates {
		tls.CACertificates.ForEach(func(cr CertificateRef) {
			cr.Normalise()
			certs.Add(cr)
		})
	}
	tls.CACertificates = certs

	s.mu.Lock()
	defer s.mu.Unlock()

	old, exists := s.policies[name]
	if exists && old.Equal(tls) {
		return false
	}

	s.policies[name] = tls

	srvsToDelete := sets.Less(old.TargetRefs, tls.TargetRefs)
	s.deleteReferencedServices(name, srvsToDelete)
	s.associateServicesWithPolicies(name, tls.TargetRefs)

	s.deleteReferencedCertificates(name, sets.Less(old.CACertificates, tls.CACertificates))
	tls.CACertificates.ForEach(func(cr CertificateRef) {
		cert, ok := s.certs[cr]
		if !ok {
			cert = watchedCertificate{Policies: sets.NewSimpleSet[BackendTLSPolicyName]()}
		}
		cert.Policies.Add(name)
		s.certs[cr] = cert
	})

	return true
}

// DeleteBackendPolicy atomically deletes a backend's entry in the store,
// returning the deleted object and true if the object existed within the
// store. When the object was not deleted (due to having been already deleted),
// the return policy is a zero-value.
func (s *backendStore) DeleteBackendPolicy(name BackendTLSPolicyName) (BackendTLSPolicy, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	pol, exists := s.policies[name]
	if !exists {
		return pol, false
	}

	s.deleteReferencedServices(name, pol.TargetRefs)
	s.deleteReferencedCertificates(name, pol.CACertificates)
	delete(s.policies, name)
	return pol, true
}

// ReadonlyClone creates an immutable copy of the [backendStore] in its
// current state.
func (s *backendStore) ReadonlyClone() readonlyBackendTLSStore {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return readonlyBackendTLSStore{
		policies: maps.NewReadonlyMap(s.policies),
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
func (s *backendStore) UpsertServicePorts(ref targetRef, ports map[string]uint16) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	srv, exists := s.services[ref]
	if !exists {
		srv = service{
			BasePolicies: sets.NewConcurrentSet[BackendTLSPolicyName](),
			Sections:     make(map[string]serviceSection, len(ports)),
		}
		for section, port := range ports {
			srv.Sections[section] = serviceSection{
				Port:     port,
				Policies: sets.NewConcurrentSet[BackendTLSPolicyName](),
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
			section = serviceSection{Policies: sets.NewConcurrentSet[BackendTLSPolicyName]()}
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
func (s *backendStore) IsWatchedService(ref targetRef) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, exists := s.services[ref]
	return exists
}

// DeleteService deletes a service if it exists in the store. Where the element
// did exist in the store, it is returned alongside a true value, otherwise a
// zero-value service and false are returned.
func (s *backendStore) DeleteService(ref targetRef) (service, bool) {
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
func (s *backendStore) AreAllPortsDefined(ref targetRef) bool {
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

// IsWatchedCertificate indicates whether the given certificate is referenced
// by at least 1 policy.
func (s *backendStore) IsWatchedCertificate(ref CertificateRef) bool {
	ref.Normalise()
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.certs[ref]
	return ok
}

// associateServicesWithPolicies associates services (target refs) with TLS
// policies that reference them. The caller MUST have a write lock on the store
// to invoke this.
func (s *backendStore) associateServicesWithPolicies(policy BackendTLSPolicyName, refs sets.Set[TargetRef]) {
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
				BasePolicies: sets.NewConcurrentSet[BackendTLSPolicyName](),
			}
			s.services[key] = srv
		}
		if ref.SectionName == "" {
			srv.BasePolicies.Add(policy)
		} else {
			section, exists := srv.Sections[ref.SectionName]
			if !exists {
				section = serviceSection{
					Policies: sets.NewConcurrentSet[BackendTLSPolicyName](),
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
func (s *backendStore) deleteReferencedServices(policy BackendTLSPolicyName, refs sets.Set[TargetRef]) {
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

// deleteReferencedCertificates deletes any associations between the given
// policy and certificates. If a certificate no longer references any policies,
// we delete it entirely. This method MUST be called with a write lock over the
// store.
func (s *backendStore) deleteReferencedCertificates(policy BackendTLSPolicyName, certs sets.Set[CertificateRef]) {
	certs.ForEach(func(cr CertificateRef) {
		cert, ok := s.certs[cr]
		if !ok {
			return
		}
		cert.Policies.Remove(policy)
		if cert.Policies.Size() == 0 {
			delete(s.certs, cr)
		}
	})
}
