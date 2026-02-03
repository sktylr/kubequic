package tls

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"

	kclient "sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/sktylr/kubequic/internal/client"
	"github.com/sktylr/kubequic/internal/maps"
	"github.com/sktylr/kubequic/internal/sets"
)

var (
	errUnsupportedTargetRefKind = errors.New(`controller/tls: unsupported target ref "Kind"`)
	errUnassignedPort           = errors.New("controller/tls: section has unassigned port")
)

// OnBackendChangeFunc is invoked any time the [BackendManager] processes a
// change that is deemed meaningful to the data plane. This may be a
// certificate modification, or a policy creation or deletion for example.
type OnBackendChangeFunc func()

type BackendManager interface {
	// UpsertBackendPolicy atomically inserts or replaces the backend under the
	// given namespace and name, invoking necessary callbacks if the contents
	// did not exist or were different.
	UpsertBackendPolicy(name BackendTLSPolicyName, tls BackendTLSPolicy)
	// DeleteBackendPolicy atomically deletes a backend's entry in the store,
	// invoking necessary callbacks if the object existed within the store.
	DeleteBackendPolicy(name BackendTLSPolicyName)
	// UpsertServicePorts atomically replaces the existing section-name<>port
	// relationship to the provided one. Policies attached to the sections
	// remain unchanged.
	UpsertServicePorts(name ServiceName, ports map[string]uint16)
	// IsWatchedService indicates whether the service under the provided name
	// and namespace is watched by the TLS manager.
	IsWatchedService(name ServiceName) bool
	// DeleteService removes a service from tracking and from publishing within
	// snapshots. It can be called any number of times with the same arguments
	// with no ill-effect.
	DeleteService(name ServiceName)
	// SnapshotToRequest takes a snapshot of the current TLS state and
	// transfers it into a [client.UpsertTLSPoolRequest] for use in
	// control<>data plane communication.
	SnapshotToRequest() client.UpsertTLSPoolRequest
}

// A BackendManager tracks the state of TLS within the cluster, including
// tracking CA certs and their association with the signing of service tls.
type backendManager struct {
	log        logr.Logger
	client     kclient.Client
	store      *backendStore
	certMgr    CertificateManager
	version    atomic.Uint64
	onChangeFn OnBackendChangeFunc
}

// requestBuildingContext stores contextual information about the request
// building process in [backendManager.SnapshotToRequest].
type requestBuildingContext struct {
	CertsToIndex map[CertificateRef]uint
	Certs        []client.BackendTLSCertificate
	CertLookup   *maps.ReadonlyMap[CertificateRef, CACertificate]
}

// NewBackendTLSManager instantiates a new [BackendManager].
func NewBackendTLSManager(certMgr CertificateManager, c kclient.Client, log logr.Logger, onChangeFn OnBackendChangeFunc) BackendManager {
	m := &backendManager{certMgr: certMgr, client: c, log: log, store: newBackendStore(), onChangeFn: onChangeFn}
	m.certMgr.RegisterListener(func(cce CertificateChangeEvent) {
		if !m.store.IsWatchedCertificate(cce.Ref) {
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

func (m *backendManager) UpsertBackendPolicy(name BackendTLSPolicyName, tls BackendTLSPolicy) {
	if m.store.UpsertBackendPolicy(name, tls) {
		m.fetchMissingCertificates(name, tls)
		m.fetchMissingServices(name, tls)
		m.onChange()
	}
}

func (m *backendManager) DeleteBackendPolicy(name BackendTLSPolicyName) {
	_, didDelete := m.store.DeleteBackendPolicy(name)
	if !didDelete {
		return
	}
	m.onChange()
}

func (m *backendManager) UpsertServicePorts(name ServiceName, ports map[string]uint16) {
	ref := targetRef{Namespace: name.Namespace, Name: name.Name, Kind: "Service", Group: groupCore}
	if m.store.UpsertServicePorts(ref, ports) {
		m.onChange()
	}
}

func (m *backendManager) IsWatchedService(name ServiceName) bool {
	ref := targetRef{Namespace: name.Namespace, Name: name.Name, Kind: "Service", Group: groupCore}
	return m.store.IsWatchedService(ref)
}

func (m *backendManager) DeleteService(name ServiceName) {
	ref := targetRef{Namespace: name.Namespace, Name: name.Name, Kind: "Service", Group: groupCore}
	if _, deleted := m.store.DeleteService(ref); !deleted {
		return
	}
	m.onChange()
}

func (m *backendManager) SnapshotToRequest() client.UpsertTLSPoolRequest {
	// We load the version before cloning the TLS pool. In theory, a write may
	// sneak in between these two actions, however if we take the version after
	// making the clone, there is a risk of us using a newer version with an
	// older snapshot. In such cases, we could end up rejecting the newer
	// snapshot on the dataplane when we push it later on, as the version
	// number will be equal and it will therefore be refused.
	version := m.version.Load()
	clone := m.store.ReadonlyClone()
	certs := m.certMgr.CACertificates()

	ctx := &requestBuildingContext{
		CertsToIndex: make(map[CertificateRef]uint, certs.Size()),
		Certs:        make([]client.BackendTLSCertificate, 0, certs.Size()),
		CertLookup:   certs,
	}
	services := make([]client.ServiceTLS, 0, clone.services.Size())
	clone.services.ForEach(func(ref targetRef, service service) {
		policy := m.findHighestPriorityPolicy(service.BasePolicies, clone.policies)
		srvTLS := client.ServiceTLS{
			Name:      ref.Name,
			Namespace: ref.Namespace,
		}

		if policy != nil {
			srvTLS.Default = policyToRequest(*policy, ctx)
		}

		srvTLS.Ports = make(map[uint16]client.BackendTLS, len(service.Sections))
		for sn, sec := range service.Sections {
			if sec.Port == 0 {
				m.log.Error(errUnassignedPort, "Section has unassigned port, not attaching to policy", "ref", ref, "sectionName", sn)
				continue
			}
			policy := m.findHighestPriorityPolicy(sec.Policies, clone.policies)
			if policy == nil {
				// TODO: could log here!
				continue
			}

			srvTLS.Ports[sec.Port] = policyToRequest(*policy, ctx)
		}

		services = append(services, srvTLS)
	})

	return client.UpsertTLSPoolRequest{Version: version, Services: services, Certificates: ctx.Certs}
}

// findHighestPriority finds the [BackendTLSPolicy] that has the highest
// priority from the given service's policies.
func (m *backendManager) findHighestPriorityPolicy(servicePols sets.Set[BackendTLSPolicyName], policies *maps.ReadonlyMap[BackendTLSPolicyName, BackendTLSPolicy]) *BackendTLSPolicy {
	if servicePols.Size() == 0 {
		// TODO: log!
		return nil
	} else if servicePols.Size() == 1 {
		tlsPol, exists := policies.Get(servicePols.ToSlice()[0])
		if !exists {
			// TODO: will probs want to mark as invalid here
			return nil
		}
		return &tlsPol
	} else {
		var currentName BackendTLSPolicyName
		var policy BackendTLSPolicy
		servicePols.ForEach(func(policyName BackendTLSPolicyName) {
			tlsPol, exists := policies.Get(policyName)
			if !exists {
				return
			}
			if policy == (BackendTLSPolicy{}) ||
				policyHasGreaterPrecedence(policyName.Name, tlsPol, currentName.Name, policy) {
				policy = tlsPol
				currentName = policyName
			}
		})
		return &policy
	}
}

// onChange atomically increments the current version and calls the
// [OnBackendChangeFunc] callback. The callback will receive at least the
// current version, though it may be incremented across multiple go-routines in
// the meantime before it processes it.
func (m *backendManager) onChange() {
	m.version.Add(1)
	m.onChangeFn()
}

// fetchMissingCertificates makes a best effort attempt to fetch certificates
// that are referenced by the given [BackendTLSPolicy] that are not currently
// tracked by the TLS store. Where the [CertificateRef] is invalid, or the
// certificate is malformed or stored incorrectly, we will silently fail to
// abide by Kubernetes' eventual consistency model.
func (m *backendManager) fetchMissingCertificates(name BackendTLSPolicyName, tls BackendTLSPolicy) {
	if tls.UseSystemCertificates {
		return
	}
	tls.CACertificates.ForEach(func(certRef CertificateRef) {
		if !certRef.IsValid() {
			return
		}

		watched := m.certMgr.IsWatchedCertificate(certRef)
		m.certMgr.EnsureCACertificate(certRef)

		if !watched {
			// TODO: in the future we will want to avoid this entirely by using fan-out queries fully
			//	They currently don't cater for the situation where the fan-out executes before the reconciliation,
			//	hence why we have this. However, if we start writing back events to K8s, then another fan-out will
			//	trigger.
			m.log.Info("Attempting to fetch certificate for policy", "cert", certRef, "policy", name)
			// TODO: should do something about context
			if err := m.certMgr.ReconcileCertificate(context.Background(), certRef); err != nil {
				m.log.Error(err, "Encountered error while pre-fetching certificate", "cert", certRef, "policy", name)
			}
			// TODO: this is quite hacky but is needed currently. Once we move to entirely fan-out etc. based stuff then this won't be needed at all.
			m.certMgr.EnsureCACertificate(certRef)
		}
	})
}

// fetchMissingServices makes a best-effort attempt to retrieve port
// information for services defined in the [BackendTLSPolicy]. Where we fail to
// fetch or encounter a service that is already tracked, we silently fail and
// rely on asynchronous reconciliation to handle the rest.
func (m *backendManager) fetchMissingServices(name BackendTLSPolicyName, tls BackendTLSPolicy) {
	refs := sets.NewSimpleSet[targetRef]()
	tls.TargetRefs.ForEach(func(tr TargetRef) {
		ref := targetRef{Namespace: tr.Namespace, Name: tr.Name, Kind: tr.Kind, Group: tr.Group}
		ref.normalise()
		refs.Add(ref)
	})

	refs.ForEach(func(ref targetRef) {
		if m.store.AreAllPortsDefined(ref) {
			// Technically, there is a chance that the ports are all defined,
			// but incorrectly so (i.e. the service has changed since then). In
			// such cases, we rely on the service reconciler to bring the store
			// back to a consistent state.
			return
		}

		m.log.Info("Attempting to fetch service for TLS policy", "service", ref, "name", name)

		if ref.Kind != "Service" {
			m.log.Error(errUnsupportedTargetRefKind, "Unsupported kind", "ref", ref)
			return
		}

		var service corev1.Service
		nsName := types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}
		if err := m.client.Get(context.Background(), nsName, &service); err != nil {
			m.log.Error(err, "Failed to fetch Service", "service", nsName)
			return
		}

		ports := make(map[string]uint16, len(service.Spec.Ports))
		for _, port := range service.Spec.Ports {
			// #nosec G115 - UDP and TCP ports are restricted to 2^16 - 1,
			// which fits into an unsigned 16 bit integer
			ports[port.Name] = uint16(port.Port)
		}

		m.store.UpsertServicePorts(ref, ports)
	})
}

// policyToRequest converts a [BackendTLSPolicy] into a [client.BackendTLS] so
// that it can be used in a [client.UpsertTLSPoolRequest] when pushing the
// latest TLS state to the data plane.
func policyToRequest(policy BackendTLSPolicy, ctx *requestBuildingContext) client.BackendTLS {
	backend := client.BackendTLS{
		ServerName:      policy.Hostname,
		SubjectAltNames: policy.SubjectAltNames.ToSlice(),
	}

	if policy.UseSystemCertificates {
		backend.UseSystemCertificates = true
	} else {
		backend.Certificates = make([]uint, 0, policy.CACertificates.Size())
		policy.CACertificates.ForEach(func(certRef CertificateRef) {
			cert, exists := ctx.CertLookup.Get(certRef)
			if !exists || len(cert.Cert) == 0 {
				// TODO: could log this
				backend.Invalid = true
				return
			}
			index, ok := ctx.CertsToIndex[certRef]
			if !ok {
				index = uint(len(ctx.Certs))
				ctx.CertsToIndex[certRef] = index
				ctx.Certs = append(ctx.Certs, cert.Cert)
			}
			backend.Certificates = append(backend.Certificates, index)
		})
	}

	return backend
}
