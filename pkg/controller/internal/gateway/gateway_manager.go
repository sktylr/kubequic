package gateway

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"

	"github.com/sktylr/kubequic/internal/client"
	"github.com/sktylr/kubequic/internal/config"
	"github.com/sktylr/kubequic/internal/sets"
	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

// GatewayManager manages the state of client-facing TLS within a cluster.
type GatewayManager interface {
	// UpsertGateway atomically updates or inserts the gateway under the given
	// ref. If an insertion or meaningful update takes place, the manager's
	// [OnGatewayChangeFunc] callback is invoked.
	UpsertGateway(ref GatewayRef, gw Gateway)
	// DeleteGateway deletes the gateway under the given ref, invoking
	// the [OnGatewayChangeFunc] if a deletion occurred.
	DeleteGateway(ref GatewayRef)
	// IsWatchedGateway indicates whether the provided gateway ref is watched
	// by the manager
	IsWatchedGateway(ref GatewayRef) bool
	// UpsertGatewayClass atomically inserts or updates the gateway class under
	// the given ref. The [OnGatewayChangeFunc] callback is invoked if the
	// change made is meaningful (i.e. of interest to the data plane).
	UpsertGatewayClass(ref GatewayClassRef, gwc GatewayClass)
	// DeleteGatewayClass atomically deletes the referenced gateway class.
	// Where the deletion does take place, the [OnGatewayChangeFunc] callback
	// is invoked.
	DeleteGatewayClass(ref GatewayClassRef)
	// GetGatewayClassStatus returns the current [GatewayClassStatus] for the
	// given [GatewayClassRef] as the controller interprets it right now.
	GetGatewayClassStatus(ref GatewayClassRef) GatewayClassStatus
	// UpsertRoute atomically inserts or updates the route under the given ref,
	// invoking a callback if the route changes state. A route will be deleted
	// if its parent refs reference no known listeners.
	UpsertRoute(ref RouteRef, r Route)
	// DeleteRoute atomically deletes the route under the given ref. A callback
	// is invoked if the deletion was meaningful (i.e. the element existed
	// before deletion).
	DeleteRoute(ref RouteRef)
	// SnapshotToRequest takes a snapshot of the current state of the gateway
	// TLS and converts it into a [client.UpsertGatewayRequest] suitable for
	// propagating to the data plane.
	SnapshotToRequest() client.UpsertGatewayRequest
}

type gatewayManager struct {
	log        logr.Logger
	s          *gatewayStore
	certMgr    tls.CertificateManager
	version    atomic.Uint64
	onChangeFn OnGatewayChangeFunc
}

// OnGatewayChangeFunc is called whenever an operation on a [GatewayManager]
// results in a change in state.
type OnGatewayChangeFunc func()

func NewGatewayManager(certMgr tls.CertificateManager, log logr.Logger, onChange OnGatewayChangeFunc) GatewayManager {
	m := &gatewayManager{certMgr: certMgr, log: log, s: newGatewayStore(), onChangeFn: onChange}
	certMgr.RegisterListener(func(cce tls.CertificateChangeEvent) {
		if !m.s.IsWatchedCertificate(cce.Ref) {
			log.Info("Skipping CertificateChangeEvent as certificate is not watched", "event", cce)
			return
		}
		log.Info("Handling CertificateChangeEvent", "event", cce)
		m.onChange()
	})
	// We initialise the version with the current unix timestamp to avoid the
	// version going backwards in case of process restarts. There is a slim
	// chance due to clock skew that this could actually go backwards however
	// for now it is sufficient.
	// #nosec G115 - time.Now().UnixNano() is non-negative for the next ~300
	// years
	m.version.Store(uint64(time.Now().UnixNano()))
	return m
}

func (m *gatewayManager) UpsertGateway(ref GatewayRef, gw Gateway) {
	if !m.s.UpsertGateway(ref, gw) {
		return
	}

	certs := sets.NewSimpleSet[tls.CertificateRef]()
	for _, ln := range gw.Listeners {
		ln.Certificates.ForEach(certs.Add)
	}
	if gw.InternalClientCertificate != nil {
		certs.Add(*gw.InternalClientCertificate)
	}

	certs.ForEach(func(cr tls.CertificateRef) {
		if !cr.IsValid() {
			return
		}

		watched := m.certMgr.IsWatchedCertificate(cr)
		m.certMgr.EnsureLeafCertificate(cr)

		if !watched {
			// TODO: in the future we will want to avoid this entirely by using fan-out queries fully
			//	They currently don't cater for the situation where the fan-out executes before the reconciliation,
			//	hence why we have this. However, if we start writing back events to K8s, then another fan-out will
			//	trigger.
			m.log.Info("Attempting to fetch certificate for gateway", "cert", cr, "gw", ref)
			// TODO: should do something about context
			if err := m.certMgr.ReconcileCertificate(context.Background(), cr); err != nil {
				m.log.Error(err, "Encountered error while pre-fetching certificate", "cert", cr, "gw", ref)
			}
			// TODO: this is quite hacky but is needed currently. Once we move to entirely fan-out etc. based stuff then this won't be needed at all.
			m.certMgr.EnsureLeafCertificate(cr)
		}
	})

	m.onChange()
}

func (m *gatewayManager) DeleteGateway(ref GatewayRef) {
	if _, deleted := m.s.DeleteGateway(ref); deleted {
		m.onChange()
	}
}

func (m *gatewayManager) IsWatchedGateway(ref GatewayRef) bool {
	return m.s.IsWatchedGateway(ref)
}

func (m *gatewayManager) UpsertGatewayClass(ref GatewayClassRef, gwc GatewayClass) {
	// TODO: could be worthwhile fetching all of the gateways here in case they don't re-reconcile (e.g. we receive a GW reconciliation event before the GWC, ignore it because we don't know what the class is)
	// 	or we could handle this on the reconciler end - trigger events etc or just fetch directly when we receive a GW event.
	status := GatewayClassStatusUnmanaged
	if gwc.ControllerName == config.ControllerName {
		status = GatewayClassStatusManaged
	}
	if m.s.UpsertGatewayClass(ref, gwc, status) {
		m.onChange()
	}
}

func (m *gatewayManager) DeleteGatewayClass(ref GatewayClassRef) {
	if m.s.DeleteGatewayClass(ref) {
		// Deletion of a gateway class also deletes any referenced gateways
		// from the store. This therefore could meaningfully change the data
		// plane's TLS situation, so we want to invoke the callback.
		m.onChange()
	}
}

func (m *gatewayManager) GetGatewayClassStatus(ref GatewayClassRef) GatewayClassStatus {
	return m.s.GetGatewayClassStatus(ref)
}

func (m *gatewayManager) UpsertRoute(ref RouteRef, r Route) {
	if m.s.UpsertRoute(ref, r) {
		m.onChange()
	}
}

func (m *gatewayManager) DeleteRoute(ref RouteRef) {
	if m.s.DeleteRoute(ref) {
		m.onChange()
	}
}

func (m *gatewayManager) SnapshotToRequest() client.UpsertGatewayRequest {
	// We load the version before cloning the TLS pool. In theory, a write may
	// sneak in between these two actions, however if we take the version after
	// making the clone, there is a risk of us using a newer version with an
	// older snapshot. In such cases, we could end up rejecting the newer
	// snapshot on the dataplane when we push it later on, as the version
	// number will be equal and it will therefore be refused.
	version := m.version.Load()
	clone := m.s.ReadonlyClone()
	clonedCerts := m.certMgr.LeafCertificates()

	gws := make(map[string]client.GatewayTLS, clone.gateways.Size())
	certsToIndex := make(map[tls.CertificateRef]uint, clonedCerts.Size())
	certs := make([]client.GatewayTLSCertificate, 0, clonedCerts.Size())
	var fallback *client.GatewayTLS

	// addCert adds the certificate under the given ref to the list of
	// certificates, returning its index on success. If the cert does not
	// exist, we return false.
	addCert := func(cr tls.CertificateRef) (uint, bool) {
		cert, exists := clonedCerts.Get(cr)
		if !exists {
			// TODO: could also be marked as invalid I think
			return 0, false
		}
		index, ok := certsToIndex[cr]
		if !ok {
			index = uint(len(certs))
			certsToIndex[cr] = index
			certs = append(certs, client.GatewayTLSCertificate{
				Cert: cert.Cert,
				Key:  cert.Key,
			})
		}
		return index, true
	}

	clone.classes.ForEach(func(gwcRef GatewayClassRef, gwc gatewayClass) {
		if gwc.Status != GatewayClassStatusManaged {
			return
		}

		gwc.Gateways.ForEach(func(gwRef GatewayRef) {
			gw, ok := clone.gateways.Get(gwRef)
			if !ok {
				// TODO: might need stricter validation here
				return
			}

			var clientCert *uint
			if gw.InternalClientCertificate != nil {
				index, ok := addCert(*gw.InternalClientCertificate)
				if !ok {
					// TODO: could also be marked as invalid I think
					return
				}
				clientCert = &index
			}

			for lnRef, ln := range gw.Listeners {
				lnCerts := make([]uint, 0, ln.Certificates.Size())
				ln.Certificates.ForEach(func(cr tls.CertificateRef) {
					index, ok := addCert(cr)
					if !ok {
						// TODO: could also be marked as invalid I think
						return
					}
					lnCerts = append(lnCerts, index)
				})
				gwTLS := client.GatewayTLS{
					ServerCertificates: lnCerts,
					ClientCertificate:  clientCert,
					Routes:             make([]uint, 0, 10),
				}
				if lnRef.Hostname == Hostname("") {
					fallback = &gwTLS
				} else {
					gws[string(lnRef.Hostname)] = gwTLS
				}
			}
		})
	})

	routes := make([]client.Route, 0, clone.routes.Size())
	clone.routes.ForEach(func(ref RouteRef, r route) {
		clientRoute := client.Route{
			CreatedAt: r.CreatedAt,
			Name:      ref.Name,
			Namespace: ref.Namespace,
			Hostnames: make([]string, 0, r.Hostnames.Size()),
			Rules:     make([]client.RouteRule, len(r.Rules)),
		}

		r.Hostnames.ForEach(func(h Hostname) {
			clientRoute.Hostnames = append(clientRoute.Hostnames, string(h))
		})

		for i, rule := range r.Rules {
			refs := make([]client.RouteRuleBackendRef, 0, rule.BackendRefs.Size())
			rule.BackendRefs.ForEach(func(rbr RuleBackendRef) {
				refs = append(refs, client.RouteRuleBackendRef{
					Name:      rbr.Name,
					Namespace: rbr.Namespace,
					Port:      rbr.Port,
					Weight:    rbr.Weight,
				})
			})

			matches := make([]client.RouteRuleMatch, len(rule.Matches))
			for j, match := range rule.Matches {
				cm := client.RouteRuleMatch{}
				if match.Path.Exact != "" {
					cm.Path.Exact = match.Path.Exact
				} else if match.Path.Prefix != "" {
					cm.Path.Prefix = match.Path.Prefix
				} else if match.Path.Regex != "" {
					cm.Path.Regex = match.Path.Regex
				}
				matches[j] = cm
			}
			clientRoute.Rules[i] = client.RouteRule{
				BackendRefs: refs,
				Matches:     matches,
			}
		}

		index := uint(len(routes))
		r.Listeners.ForEach(func(lr ListenerRef) {
			ln, ok := gws[string(lr.Hostname)]
			if !ok {
				return
			}
			ln.Routes = append(ln.Routes, index)
			gws[string(lr.Hostname)] = ln
		})
		routes = append(routes, clientRoute)
	})

	return client.UpsertGatewayRequest{
		Version:      version,
		Certificates: certs,
		Gateways:     gws,
		Fallback:     fallback,
		Routes:       routes,
	}
}

// onChange increments the manager's version and then invokes the
// [OnGatewayChangeFunc] callback. When the callback executes, the manager
// will have at least the version we have incremented to, though it may be
// higher.
func (m *gatewayManager) onChange() {
	m.version.Add(1)
	m.onChangeFn()
}
