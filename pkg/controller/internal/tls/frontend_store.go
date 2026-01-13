package tls

import (
	"bytes"
	stdmaps "maps"
	"sync"
	"time"

	"github.com/sktylr/kubequic/internal/maps"
	"github.com/sktylr/kubequic/internal/sets"
)

const (
	// The status of the class is unknown - the controller has likely not seen
	// it before.
	GatewayClassStatusUnknown GatewayClassStatus = iota
	// The controller is aware of the gateway class, but it does not manage it.
	GatewayClassStatusUnmanaged
	// The controller is aware of the class and manages it.
	GatewayClassStatusManaged
)

// frontendStore tracks TLS information for the client-facing portion of the
// gateway (referred to as the "frontend" in K8s documentation). It tracks
// certificates that are presented to the client when establishing a TLS
// connection.
type frontendStore struct {
	mu       sync.RWMutex
	certs    map[CertificateRef]Certificate
	gateways map[GatewayRef]Gateway
	classes  map[GatewayClassRef]gatewayClass
}

// readonlyFrontendStore is a structural clone of [frontendStore] whose
// components are immutable.
type readonlyFrontendStore struct {
	certs    *maps.ReadonlyMap[CertificateRef, Certificate]
	gateways *maps.ReadonlyMap[GatewayRef, Gateway]
	classes  *maps.ReadonlyMap[GatewayClassRef, gatewayClass]
}

// Hostname defines a virtual hostname that the Gateway accepts traffic on. It
// is logically equivalent to a TLS SNI or a HTTP Host header. It can either be
// an exact match (e.g, "example.com"), or a wildcard match (e.g.
// "*.example.com"), where the wildcard character may only appear once and must
// appear as the leftmost character, immediately followed by a separator (".").
// The wildcard can match any number of segments - e.g. "foo.test.example.com"
// and "test.example.com" would match "*.example.com", but "example.com" would
// not.
type Hostname string

// GatewayRef defines the name and namespace under which a [Gateway] is known.
type GatewayRef namespacedName

// GatewayClassRef defines the name under which a [GatewayClass] is known.
type GatewayClassRef string

// GatewayClass is described as the template under which [Gateway]s should be
// created. A class may have multiple gateways attached to it, and for our
// purposes we combine all gateways and classes into one single data plane.
type GatewayClass struct {
	// The time at which the class was created in Kubernetes.
	CreatedAt time.Time
	// The name of the controller the gateway class uses as an implementation.
	ControllerName string
}

// GatewayClassStatus describes the status of the gateway class as the
// controller sees it.
type GatewayClassStatus uint8

type gatewayClass struct {
	CreatedAt time.Time
	Gateways  sets.Set[GatewayRef]
	Status    GatewayClassStatus
}

// Gateway is a config that instructs the data plane how to accept traffic.
type Gateway struct {
	// CreatedAt references the time the Gateway was created in Kubernetes.
	CreatedAt time.Time
	// Listeners are the (hostname, port) pairs that the Gateway "binds" to and
	// includes listener-specific information, such as client-facing TLS
	// configs.
	Listeners map[ListenerRef]Listener
	// The class that the gateway belongs to.
	Class GatewayClassRef
}

// ListenerRef defines the (hostname, pair) that a listener binds to.
type ListenerRef struct {
	Hostname Hostname
	Port     uint16
}

// Listener contains information about how the Gateway should accept traffic on
// the specific (hostname, port) pair.
type Listener struct {
	// Certificates is the list of certificates that the server should present
	// to a client during the TLS handshake. Although Certificates is a
	// [sets.Set], behaviour is ambiguous whenever more than 1 certificate is
	// present. In such cases, the data plane will present one of the
	// certificates to the client during the handshake, but there is no control
	// over which of those are chosen.
	Certificates sets.Set[CertificateRef]
}

func newFrontendStore() *frontendStore {
	return &frontendStore{
		certs:    make(map[CertificateRef]Certificate),
		gateways: make(map[GatewayRef]Gateway),
		classes:  make(map[GatewayClassRef]gatewayClass),
	}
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

// UpsertGateway atomically inserts or updates a [Gateway] object in the store.
// If the object was inserted or was different to the previously stored object,
// this function returns true.
func (s *frontendStore) UpsertGateway(ref GatewayRef, gw Gateway) bool {
	for lnRef, ln := range gw.Listeners {
		certs := sets.NewSimpleSet[CertificateRef]()
		ln.Certificates.ForEach(func(cr CertificateRef) {
			cr.normalise()
			certs.Add(cr)
		})
		ln.Certificates = certs
		gw.Listeners[lnRef] = ln
	}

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
func (s *frontendStore) DeleteGateway(ref GatewayRef) (Gateway, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	old, exists := s.gateways[ref]
	if !exists {
		return old, exists
	}

	if old.Class != (GatewayClassRef("")) {
		s.deleteGatewayFromClass(old.Class, ref)
	}
	delete(s.gateways, ref)

	return old, exists
}

// IsWatchedGateway indicates whether the given gateway is stored in the store.
func (s *frontendStore) IsWatchedGateway(ref GatewayRef) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, exists := s.gateways[ref]
	return exists
}

// UpsertGatewayClass atomically updates or inserts the given [GatewayClass]
// into the store under the provided [GatewayClassRef]. It returns a boolean
// indicating whether the operation was meaningful.
func (s *frontendStore) UpsertGatewayClass(ref GatewayClassRef, gwc GatewayClass, status GatewayClassStatus) bool {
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
func (s *frontendStore) DeleteGatewayClass(ref GatewayClassRef) bool {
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
func (s *frontendStore) GetGatewayClassStatus(ref GatewayClassRef) GatewayClassStatus {
	s.mu.RLock()
	defer s.mu.RUnlock()
	gwc, exists := s.classes[ref]
	if !exists {
		return GatewayClassStatusUnknown
	}
	return gwc.Status
}

// ReadonlyClone takes a snapshot of the current store and clones it into a
// [readonlyFrontendStore].
func (s *frontendStore) ReadonlyClone() readonlyFrontendStore {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return readonlyFrontendStore{
		certs: maps.NewReadonlyMap(s.certs),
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
					CreatedAt: gw.CreatedAt,
					Class:     gw.Class,
					Listeners: lns,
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
	}
}

// deleteGatewayFromClass removes a gateway from its owning class, deleting the
// class if it no longer has any gateways. The calling function MUST have a
// write lock on the store.
func (s *frontendStore) deleteGatewayFromClass(class GatewayClassRef, gw GatewayRef) {
	gwc, ok := s.classes[class]
	if !ok {
		return
	}
	gwc.Gateways.Remove(gw)
	if gwc.Gateways.Size() == 0 {
		delete(s.classes, class)
	}
}

// equal compares two [Gateway] objects to determine if they are logically
// equivalent.
func (g Gateway) equal(other Gateway) bool {
	return g.CreatedAt.Equal(other.CreatedAt) &&
		stdmaps.EqualFunc(g.Listeners, other.Listeners, func(a, b Listener) bool {
			return sets.Equal(a.Certificates, b.Certificates)
		})
}
