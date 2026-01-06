package tls

import (
	"context"
	"encoding/base64"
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
	errUnsupportedCertificateKind = errors.New(`controller/tls: unsupported certificate "Kind"`)
	errUnsupportedTargetRefKind   = errors.New(`controller/tls: unsupported target ref "Kind"`)
	errMissingCACertKey           = errors.New(`controller/tls: missing required key "ca.crt"`)
	errFailedToFetchCertificate   = errors.New("controller/tls: failed to fetch certificate")
	errUnassignedPort             = errors.New("controller/tls: section has unassigned port")
)

// An Adapter is used whenever an update in the store causes a change that an
// owner may be interested in.
type Adapter interface {
	// OnBackendChange is called whenever a single backend service's TLS
	// configuration is changed. This includes insertions and deletions
	// alongside content modifications.
	OnBackendChange()
	// OnCertificateChange is triggered whenever one or more CA certificates
	// are modified in any way, such as creation, deletion or modification.
	OnCertificateChange()
}

type BackendManager interface {
	// UpsertBackendPolicy atomically inserts or replaces the backend under the
	// given namespace and name, invoking necessary callbacks if the contents
	// did not exist or were different.
	UpsertBackendPolicy(name BackendTLSPolicyName, tls BackendTLSPolicy)
	// DeleteBackendPolicy atomically deletes a backend's entry in the store,
	// invoking necessary callbacks if the object existed within the store.
	DeleteBackendPolicy(name BackendTLSPolicyName)
	// IsWatchedCertificateRef indicates whether the given certificate ref is
	// being tracked by the manager.
	IsWatchedCertificateRef(ref CACertificateRef) bool
	// UpsertCertificate atomically inserts or replaces the certificate under
	// the given ref. If an insert or update takes place, the necessary
	// callbacks are invoked and the version number is increased atomically.
	// The raw value is expected to be PEM encoded and will be verified before
	// being inserted.
	UpsertCertificate(ref CACertificateRef, raw []byte)
	// DeleteCertificate atomically deletes a certificate entry from the store,
	// invoking necessary callbacks if the object existed within the store.
	DeleteCertificate(ref CACertificateRef)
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
// tracking CA certs and their association with the signing of service certs.
type backendManager struct {
	log     logr.Logger
	client  kclient.Client
	store   *backendTLSStore
	adapter Adapter
	version atomic.Uint64
}

// requestBuildingContext stores contextual information about the request
// building process in [backendManager.SnapshotToRequest].
type requestBuildingContext struct {
	CertsToIndex map[CACertificateRef]uint
	Certs        []client.BackendTLSCertificate
	Clone        *readonlyBackendTLSStore
}

// NewBackendTLSManager instantiates a new [BackendManager].
func NewBackendTLSManager(c kclient.Client, log logr.Logger, adapter Adapter) BackendManager {
	m := &backendManager{client: c, log: log, store: newBackendTLSStore(), adapter: adapter}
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
		m.onBackendChange()
	}
}

func (m *backendManager) DeleteBackendPolicy(name BackendTLSPolicyName) {
	_, didDelete := m.store.DeleteBackendPolicy(name)
	if !didDelete {
		return
	}
	m.onBackendChange()
}

func (m *backendManager) IsWatchedCertificateRef(ref CACertificateRef) bool {
	return m.store.IsWatchedCertificateRef(ref)
}

func (m *backendManager) UpsertCertificate(ref CACertificateRef, raw []byte) {
	if err := ValidateCACertificate(raw); err != nil {
		m.log.Error(err, "Failed to upsert certificate", "ref", ref)
		return
	}
	b64 := make([]byte, base64.StdEncoding.EncodedLen(len(raw)))
	base64.StdEncoding.Encode(b64, raw)
	if m.store.UpsertCertificate(ref, b64) {
		m.onCertificateChange()
	}
}

func (m *backendManager) DeleteCertificate(ref CACertificateRef) {
	if _, deleted := m.store.DeleteCertificate(ref); !deleted {
		return
	}
	m.onCertificateChange()
}

func (m *backendManager) UpsertServicePorts(name ServiceName, ports map[string]uint16) {
	ref := targetRef{Namespace: name.Namespace, Name: name.Name, Kind: "Service", Group: "core"}
	if m.store.UpsertServicePorts(ref, ports) {
		m.onBackendChange()
	}
}

func (m *backendManager) IsWatchedService(name ServiceName) bool {
	ref := targetRef{Namespace: name.Namespace, Name: name.Name, Kind: "Service", Group: "core"}
	return m.store.IsWatchedService(ref)
}

func (m *backendManager) DeleteService(name ServiceName) {
	ref := targetRef{Namespace: name.Namespace, Name: name.Name, Kind: "Service", Group: "core"}
	if _, deleted := m.store.DeleteService(ref); !deleted {
		return
	}
	m.onBackendChange()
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

	ctx := &requestBuildingContext{
		CertsToIndex: make(map[CACertificateRef]uint, clone.certs.Size()),
		Certs:        make([]client.BackendTLSCertificate, 0, clone.certs.Size()),
		Clone:        &clone,
	}
	services := make([]client.ServiceTLS, 0, clone.services.Size())
	// TODO: this is currently massively dependent on the request shape and for now we only have at most 1 section per service anyway, so this only looks at the base policies.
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

// onBackendChange atomically increments the current version and calls the
// [Adapter.OnBackendChange] callback. The adapter will receive at least the
// current version, though it may be incremented across multiple go-routines in
// the meantime before it processes it.
func (m *backendManager) onBackendChange() {
	m.version.Add(1)
	m.adapter.OnBackendChange()
}

// onCertificateChange atomically increments the current version and calls the
// [Adapter.OnCertificateChange] callback. The adapter will receive at least
// the current version, though it may be incremented across multiple
// go-routines in the meantime before it processes it.
func (m *backendManager) onCertificateChange() {
	m.version.Add(1)
	m.adapter.OnCertificateChange()
}

// fetchMissingCertificates makes a best effort attempt to fetch certificates
// that are referenced by the given [BackendTLSPolicy] that are not currently
// tracked by the TLS store. Where the [CACertificateRef] is invalid, or the
// certificate is malformed or stored incorrectly, we will silently fail to
// abide by Kubernetes' eventual consistency model.
func (m *backendManager) fetchMissingCertificates(name BackendTLSPolicyName, tls BackendTLSPolicy) {
	if tls.UseSystemCertificates {
		return
	}
	tls.CACertificates.ForEach(func(certRef CACertificateRef) {
		if m.IsWatchedCertificateRef(certRef) {
			return
		}
		m.log.Info("Attempting to fetch certificate for TLS policy", "cert", certRef, "name", name)

		// Regardless of whether the certificate ref points to a valid
		// certificate, we want to make sure we store the ref. This means that
		// if we fail to fetch it now, we will respond to any changes made to
		// the object via our reconcilers later since it has been inserted into
		// the store. The only exception to this is when the ref has an invalid
		// kind.
		raw, err := m.fetchMissingCertificate(certRef)
		if errors.Is(err, errUnsupportedCertificateKind) {
			return
		}
		if err == nil {
			err = ValidateCACertificate(raw)
		}
		var toStore []byte
		if err != nil {
			m.log.Error(err, "Failed to pre-fetch certificate", "ref", certRef)
			toStore = nil
		} else {
			toStore = make([]byte, base64.StdEncoding.EncodedLen(len(raw)))
			base64.StdEncoding.Encode(toStore, raw)
		}

		// TODO: think about this more - should we check the certificate is not watched again?
		m.store.UpsertCertificate(certRef, toStore)
	})
}

// fetchMissingCertificate attempts to fetch a certificate and return its byte
// content (base64 PEM-encoded). If the certificate cannot be fetched, an error
// will be returned indicating the reason for failure.
func (m *backendManager) fetchMissingCertificate(certRef CACertificateRef) ([]byte, error) {
	nsName := types.NamespacedName{Namespace: certRef.Namespace, Name: certRef.Name}
	switch certRef.Kind {
	case "Secret":
		var secret corev1.Secret
		// TODO: could be good to thread the context through here
		if err := m.client.Get(context.Background(), nsName, &secret); err != nil {
			m.log.Error(err, "Failed to fetch secret", "secret", nsName)
			return nil, errors.Join(err, errFailedToFetchCertificate)
		}

		cert, exists := secret.Data["ca.crt"]
		if !exists {
			m.log.Info(`Secret does not contain "ca.crt" key`)
			return nil, errMissingCACertKey
		}
		return cert, nil
	case "ConfigMap":
		var cm corev1.ConfigMap
		if err := m.client.Get(context.Background(), nsName, &cm); err != nil {
			m.log.Error(err, "Failed to fetch configmap", "configmap", nsName)
			return nil, errors.Join(err, errFailedToFetchCertificate)
		}

		cert, exists := cm.Data["ca.crt"]
		if !exists {
			m.log.Info(`ConfigMap does not contain "ca.crt" key`)
			return nil, errMissingCACertKey
		}
		return []byte(cert), nil
	default:
		m.log.Info("Certificate has unsupported kind", "cert", certRef)
		return nil, errUnsupportedCertificateKind
	}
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
		policy.CACertificates.ForEach(func(certRef CACertificateRef) {
			cert, exists := ctx.Clone.certs.Get(certRef)
			if !exists {
				// TODO: we will want to mark this as invalid in the future
				return
			}
			index, ok := ctx.CertsToIndex[certRef]
			if !ok {
				index = uint(len(ctx.Certs))
				ctx.CertsToIndex[certRef] = index
				ctx.Certs = append(ctx.Certs, cert.raw)
			}
			backend.Certificates = append(backend.Certificates, index)
		})
	}

	return backend
}
