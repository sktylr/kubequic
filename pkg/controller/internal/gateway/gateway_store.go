package gateway

import (
	"slices"
	"sync"

	"github.com/sktylr/kubequic/internal/maps"
	"github.com/sktylr/kubequic/internal/sets"
	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

// gatewayStore tracks TLS information for the client-facing portion of the
// gateway (referred to as the "frontend" in K8s documentation). It tracks
// certificates that are presented to the client when establishing a TLS
// connection.
type gatewayStore struct {
	mu       sync.RWMutex
	gateways map[GatewayRef]Gateway
	classes  map[GatewayClassRef]gatewayClass
	routes   map[RouteRef]route
	certs    map[tls.CertificateRef]watchedCertificate
}

// readonlyGatewayStore is a structural clone of [gatewayStore] whose
// components are immutable.
type readonlyGatewayStore struct {
	gateways *maps.ReadonlyMap[GatewayRef, Gateway]
	classes  *maps.ReadonlyMap[GatewayClassRef, gatewayClass]
	routes   *maps.ReadonlyMap[RouteRef, route]
}

func newGatewayStore() *gatewayStore {
	return &gatewayStore{
		gateways: make(map[GatewayRef]Gateway),
		classes:  make(map[GatewayClassRef]gatewayClass),
		routes:   make(map[RouteRef]route),
		certs:    make(map[tls.CertificateRef]watchedCertificate),
	}
}

// UpsertGateway atomically inserts or updates a [Gateway] object in the store.
// If the object was inserted or was different to the previously stored object,
// this function returns true.
func (s *gatewayStore) UpsertGateway(ref GatewayRef, gw Gateway) bool {
	gwCerts := sets.NewSimpleSet[tls.CertificateRef]()
	for lnRef, ln := range gw.Listeners {
		certs := sets.NewSimpleSet[tls.CertificateRef]()
		ln.Certificates.ForEach(func(cr tls.CertificateRef) {
			cr.Normalise()
			certs.Add(cr)
			gwCerts.Add(cr)
		})
		ln.Certificates = certs
		gw.Listeners[lnRef] = ln
	}
	if gw.InternalClientCertificate != nil {
		gw.InternalClientCertificate.Normalise()
	}
	ref.normalise()

	s.mu.Lock()
	defer s.mu.Unlock()

	old, exists := s.gateways[ref]
	if exists && old.equal(gw) {
		return false
	}

	s.gateways[ref] = gw

	if gw.Class == (GatewayClassRef("")) {
		// This technically shouldn't happen, however we want to ensure we
		// don't store it as it is a nonsensical value.
		return true
	}

	oldCerts := sets.NewSimpleSet[tls.CertificateRef]()
	for _, ln := range old.Listeners {
		ln.Certificates.ForEach(oldCerts.Add)
	}
	if !areClientCertificatesEqual(old.InternalClientCertificate, gw.InternalClientCertificate) {
		if old.InternalClientCertificate != nil {
			oldCerts.Add(*old.InternalClientCertificate)
		}
		if gw.InternalClientCertificate != nil {
			gwCerts.Add(*gw.InternalClientCertificate)
		}
	}
	s.deleteGatewayFromCertificates(ref, sets.Less(oldCerts, gwCerts))
	gwCerts.ForEach(func(cr tls.CertificateRef) {
		cert, ok := s.certs[cr]
		if !ok {
			cert = watchedCertificate{Gateways: sets.NewSimpleSet[GatewayRef]()}
		}
		cert.Gateways.Add(ref)
		s.certs[cr] = cert
	})

	if gw.Class == old.Class {
		return true
	}

	s.deleteGatewayFromClass(old.Class, ref)
	class, ok := s.classes[gw.Class]
	if !ok {
		class.Gateways = sets.NewSimpleSet[GatewayRef]()
		class.Status = GatewayClassStatusManaged
	}
	class.Gateways.Add(ref)
	s.classes[gw.Class] = class

	return true
}

// DeleteGateway deletes the [Gateway] object under the given ref, returning
// the deleted object and a boolean indicating success. Where the object has
// already been deleted from the store, a zero-value [Gateway] and false are
// returned.
func (s *gatewayStore) DeleteGateway(ref GatewayRef) (Gateway, bool) {
	ref.normalise()
	s.mu.Lock()
	defer s.mu.Unlock()

	old, exists := s.gateways[ref]
	if !exists {
		return old, exists
	}

	if old.Class != (GatewayClassRef("")) {
		s.deleteGatewayFromClass(old.Class, ref)
	}
	certs := sets.NewSimpleSet[tls.CertificateRef]()
	for _, ln := range old.Listeners {
		ln.Certificates.ForEach(certs.Add)
	}
	if old.InternalClientCertificate != nil {
		certs.Add(*old.InternalClientCertificate)
	}
	s.deleteGatewayFromCertificates(ref, certs)
	delete(s.gateways, ref)

	return old, exists
}

// IsWatchedGateway indicates whether the given gateway is stored in the store.
func (s *gatewayStore) IsWatchedGateway(ref GatewayRef) bool {
	ref.normalise()
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, exists := s.gateways[ref]
	return exists
}

// UpsertGatewayClass atomically updates or inserts the given [GatewayClass]
// into the store under the provided [GatewayClassRef]. It returns a boolean
// indicating whether the operation was meaningful.
func (s *gatewayStore) UpsertGatewayClass(ref GatewayClassRef, gwc GatewayClass, status GatewayClassStatus) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	old, exists := s.classes[ref]
	if exists && old.CreatedAt.Equal(gwc.CreatedAt) && old.Status == status {
		return false
	}
	if !exists {
		old.Gateways = sets.NewSimpleSet[GatewayRef]()
	}

	old.CreatedAt = gwc.CreatedAt
	old.Status = status
	s.classes[ref] = old

	return true
}

// DeleteGatewayClass deletes a gateway class if present and atomically deletes
// all [Gateway] objects owned by the class.
func (s *gatewayStore) DeleteGatewayClass(ref GatewayClassRef) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	old, exists := s.classes[ref]
	if !exists {
		return false
	}
	if old.Gateways != nil {
		old.Gateways.ForEach(func(gr GatewayRef) {
			delete(s.gateways, gr)
		})
	}
	delete(s.classes, ref)
	return true
}

// GetGatewayClassStatus returns the [GatewayClassStatus] for a given gateway
// class. Where the element does not exist, we return
// [GatewayClassStatusUnknown].
func (s *gatewayStore) GetGatewayClassStatus(ref GatewayClassRef) GatewayClassStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	gwc, exists := s.classes[ref]
	if !exists {
		return GatewayClassStatusUnknown
	}
	return gwc.Status
}

// UpsertRoute atomically inserts or updates the route under the given ref,
// returning false if no update was made and true otherwise.
func (s *gatewayStore) UpsertRoute(ref RouteRef, r Route) bool {
	ref.normalise()
	for i, rule := range r.Rules {
		bes := sets.NewSimpleSet[RuleBackendRef]()
		rule.BackendRefs.ForEach(func(be RuleBackendRef) {
			be.normalise()
			bes.Add(be)
		})
		rule.BackendRefs = bes
		r.Rules[i] = rule
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	route := route{
		CreatedAt: r.CreatedAt,
		Hostnames: r.Hostnames,
		Rules:     r.Rules,
		Listeners: sets.NewSimpleSet[ListenerRef](),
	}
	r.ParentRefs.ForEach(func(rpr RouteParentRef) {
		if !rpr.isGateway() {
			return
		}
		gwRef := GatewayRef{
			Name:      rpr.Name,
			Namespace: rpr.Namespace,
		}
		gwRef.normalise()
		gw, exists := s.gateways[gwRef]
		if !exists {
			return
		}
		for ref := range gw.Listeners {
			route.Listeners.Add(ref)
		}
	})

	old, exists := s.routes[ref]
	if exists {
		if old.Equal(route) {
			return false
		}
		if route.Listeners.Size() == 0 {
			delete(s.routes, ref)
			return true
		}
	} else if !exists && route.Listeners.Size() == 0 {
		return false
	}

	s.routes[ref] = route
	return true
}

// DeleteRoute atomically deletes the resource under the given ref, returning
// true if the resource existed before deletion.
func (s *gatewayStore) DeleteRoute(ref RouteRef) bool {
	ref.normalise()
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.routes[ref]; !exists {
		return false
	}

	delete(s.routes, ref)
	return true
}

// ReadonlyClone takes a snapshot of the current store and clones it into a
// [readonlyGatewayStore].
func (s *gatewayStore) ReadonlyClone() readonlyGatewayStore {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return readonlyGatewayStore{
		gateways: maps.NewReadonlyMapFunc(s.gateways, func(m map[GatewayRef]Gateway) map[GatewayRef]Gateway {
			out := make(map[GatewayRef]Gateway, len(m))
			for ref, gw := range m {
				lns := make(map[ListenerRef]Listener)
				for lnRef, ln := range gw.Listeners {
					lns[lnRef] = Listener{
						Certificates: sets.CloneToSimple(ln.Certificates),
					}
				}
				out[ref] = Gateway{
					CreatedAt:                 gw.CreatedAt,
					Class:                     gw.Class,
					Listeners:                 lns,
					InternalClientCertificate: gw.InternalClientCertificate,
				}
			}
			return out
		}),
		classes: maps.NewReadonlyMapFunc(s.classes, func(m map[GatewayClassRef]gatewayClass) map[GatewayClassRef]gatewayClass {
			out := make(map[GatewayClassRef]gatewayClass, len(m))
			for ref, gwc := range m {
				out[ref] = gatewayClass{
					CreatedAt: gwc.CreatedAt,
					Status:    gwc.Status,
					Gateways:  sets.CloneToSimple(gwc.Gateways),
				}
			}
			return out
		}),
		routes: maps.NewReadonlyMapFunc(s.routes, func(m map[RouteRef]route) map[RouteRef]route {
			out := make(map[RouteRef]route, len(m))
			for ref, r := range m {
				rules := make([]RouteRule, len(r.Rules))
				for i, rule := range r.Rules {
					rules[i] = RouteRule{
						Matches:     slices.Clone(rule.Matches),
						BackendRefs: sets.CloneToSimple(rule.BackendRefs),
					}
				}
				out[ref] = route{
					CreatedAt: r.CreatedAt,
					Hostnames: sets.CloneToSimple(r.Hostnames),
					Listeners: sets.CloneToSimple(r.Listeners),
					Rules:     rules,
				}
			}
			return out
		}),
	}
}

// IsWatchedCertificate indicates whether the given certificate is referenced
// by at least 1 gateway.
func (s *gatewayStore) IsWatchedCertificate(ref tls.CertificateRef) bool {
	ref.Normalise()
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.certs[ref]
	return ok
}

// deleteGatewayFromClass removes a gateway from its owning class, deleting the
// class if it no longer has any gateways. The calling function MUST have a
// write lock on the store.
func (s *gatewayStore) deleteGatewayFromClass(class GatewayClassRef, gw GatewayRef) {
	gwc, ok := s.classes[class]
	if !ok {
		return
	}
	gwc.Gateways.Remove(gw)
	if gwc.Gateways.Size() == 0 {
		delete(s.classes, class)
	}
}

// deleteReferencedCertificates deletes any associations between the given
// gateway and certificates. If a certificate no longer references any gateways
// we delete it entirely. This method MUST be called with a write lock over the
// store.
func (s *gatewayStore) deleteGatewayFromCertificates(ref GatewayRef, certs sets.Set[tls.CertificateRef]) {
	certs.ForEach(func(cr tls.CertificateRef) {
		cert, ok := s.certs[cr]
		if !ok {
			return
		}
		cert.Gateways.Remove(ref)
		if cert.Gateways.Size() == 0 {
			delete(s.certs, cr)
		}
	})
}
