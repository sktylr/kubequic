package tls

import (
	"context"
	"encoding/base64"
	"errors"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	"github.com/sktylr/kubequic/internal/client"
	"github.com/sktylr/kubequic/internal/config"
	"github.com/sktylr/kubequic/internal/sets"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	kclient "sigs.k8s.io/controller-runtime/pkg/client"
)

var (
	errMissingTLSCertKey = errors.New(`controller/tls: missing required key "tls.crt"`)
	errMissingTLSKeyKey  = errors.New(`controller/tls: missing required key "tls.key"`)
)

// FrontendManager manages the state of client-facing TLS within a cluster.
type FrontendManager interface {
	// UpsertCertificate atomically updates or inserts the (cert, key) pair
	// under the given ref. It expects that the cert and key are PEM-encoded.
	// If the insertion or update is meaningful, [OnFrontendChangeFunc] is
	// called.
	UpsertCertificate(ref CertificateRef, cert, key []byte)
	// DeleteCertificate deletes the certificate under the given ref, invoking
	// the [OnFrontendChangeFunc] if a deletion occurred.
	DeleteCertificate(ref CertificateRef)
	// IsWatchedCertificateRef indicates whether the provided leaf certificate
	// ref is watched by the manager.
	IsWatchedCertificateRef(ref CertificateRef) bool
	// UpsertGateway atomically updates or inserts the gateway under the given
	// ref. If an insertion or meaningful update takes place, the manager's
	// [OnFrontendChangeFunc] callback is invoked.
	UpsertGateway(ref GatewayRef, gw Gateway)
	// DeleteGateway deletes the gateway under the given ref, invoking
	// the [OnFrontendChangeFunc] if a deletion occurred.
	DeleteGateway(ref GatewayRef)
	// IsWatchedGateway indicates whether the provided gateway ref is watched
	// by the manager
	IsWatchedGateway(ref GatewayRef) bool
	// UpsertGatewayClass atomically inserts or updates the gateway class under
	// the given ref. No callback is invoked regardless of the result of the
	// upsertion as the gateway class does not currently contain information
	// relevant to the data plane.
	UpsertGatewayClass(ref GatewayClassRef, gwc GatewayClass)
	// DeleteGatewayClass atomically deletes the referenced gateway class.
	// Where the deletion does take place, the [OnFrontendChangeFunc] callback
	// is invoked.
	DeleteGatewayClass(ref GatewayClassRef)
	// GetGatewayClassStatus returns the current [GatewayClassStatus] for the
	// given [GatewayClassRef] as the controller interprets it right now.
	GetGatewayClassStatus(ref GatewayClassRef) GatewayClassStatus
	// SnapshotToRequest takes a snapshot of the current state of the frontend
	// TLS and converts it into a [client.UpsertGatewayRequest] suitable for
	// propagating to the data plane.
	SnapshotToRequest() client.UpsertGatewayRequest
}

type frontendManager struct {
	log        logr.Logger
	client     kclient.Client
	s          *frontendStore
	version    atomic.Uint64
	onChangeFn OnFrontendChangeFunc
}

// OnFrontendChangeFunc is called whenever an operation on a [FrontendManager]
// results in a change in state.
type OnFrontendChangeFunc func()

func NewFrontendManager(c kclient.Client, log logr.Logger, onChange OnFrontendChangeFunc) FrontendManager {
	m := &frontendManager{client: c, log: log, s: newFrontendStore(), onChangeFn: onChange}
	// We initialise the version with the current unix timestamp to avoid the
	// version going backwards in case of process restarts. There is a slim
	// chance due to clock skew that this could actually go backwards however
	// for now it is sufficient.
	// #nosec G115 - time.Now().UnixNano() is non-negative for the next ~300
	// years
	m.version.Store(uint64(time.Now().UnixNano()))
	return m
}

func (m *frontendManager) UpsertCertificate(ref CertificateRef, cert, key []byte) {
	if err := ValidateLeafCertificatePair(cert, key); err != nil {
		m.log.Error(err, "Failed to upsert certificate", "ref", ref)
		return
	}

	certB64 := make([]byte, base64.StdEncoding.EncodedLen(len(cert)))
	base64.StdEncoding.Encode(certB64, cert)
	keyB64 := make([]byte, base64.StdEncoding.EncodedLen(len(key)))
	base64.StdEncoding.Encode(keyB64, key)

	if m.s.UpsertCertificate(ref, certB64, keyB64) {
		m.onChange()
	}
}

func (m *frontendManager) DeleteCertificate(ref CertificateRef) {
	if _, deleted := m.s.DeleteCertificate(ref); deleted {
		m.onChange()
	}
}

func (m *frontendManager) IsWatchedCertificateRef(ref CertificateRef) bool {
	return m.s.IsWatchedCertificateRef(ref)
}

func (m *frontendManager) UpsertGateway(ref GatewayRef, gw Gateway) {
	if !m.s.UpsertGateway(ref, gw) {
		return
	}

	certs := sets.NewSimpleSet[CertificateRef]()
	for _, ln := range gw.Listeners {
		ln.Certificates.ForEach(certs.Add)
	}

	certs.ForEach(func(cr CertificateRef) {
		if m.IsWatchedCertificateRef(cr) {
			return
		}

		m.log.Info("Attempting to fetch certificate for gateway", "cert", cr, "gw", ref)

		// Regardless of whether the certificate ref points to a valid
		// certificate, we want to make sure we store the ref. This means that
		// if we fail to fetch it now, we will respond to any changes made to
		// the object via our reconcilers later since it has been inserted into
		// the store. The only exception to this is when the ref has an invalid
		// kind.
		cert, key, err := m.fetchMissingCertificate(cr)
		if errors.Is(err, errUnsupportedCertificateKind) {
			return
		}
		if err == nil {
			err = ValidateLeafCertificatePair(cert, key)
		}
		var certToStore, keyToStore []byte
		if err != nil {
			m.log.Error(err, "Failed to pre-fetch certificate", "ref", cr)
			certToStore, keyToStore = nil, nil
		} else {
			certToStore = make([]byte, base64.StdEncoding.EncodedLen(len(cert)))
			base64.StdEncoding.Encode(certToStore, cert)
			keyToStore = make([]byte, base64.StdEncoding.EncodedLen(len(key)))
			base64.StdEncoding.Encode(keyToStore, key)
		}

		// TODO: think about this more - should we check the certificate is not watched again?
		m.s.UpsertCertificate(cr, certToStore, keyToStore)
	})

	m.onChange()
}

func (m *frontendManager) DeleteGateway(ref GatewayRef) {
	if _, deleted := m.s.DeleteGateway(ref); deleted {
		m.onChange()
	}
}

func (m *frontendManager) IsWatchedGateway(ref GatewayRef) bool {
	return m.s.IsWatchedGateway(ref)
}

func (m *frontendManager) UpsertGatewayClass(ref GatewayClassRef, gwc GatewayClass) {
	// TODO: could be worthwhile fetching all of the gateways here in case they don't re-reconcile (e.g. we receive a GW reconciliation event before the GWC, ignore it because we don't know what the class is)
	// 	or we could handle this on the reconciler end - trigger events etc or just fetch directly when we receive a GW event.
	status := GatewayClassStatusUnmanaged
	if gwc.ControllerName == config.ControllerName {
		status = GatewayClassStatusManaged
	}
	m.s.UpsertGatewayClass(ref, gwc, status)
}

func (m *frontendManager) DeleteGatewayClass(ref GatewayClassRef) {
	if m.s.DeleteGatewayClass(ref) {
		// Deletion of a gateway class also deletes any referenced gateways
		// from the store. This therefore could meaningfully change the data
		// plane's TLS situation, so we want to invoke the callback.
		m.onChange()
	}
}

func (m *frontendManager) GetGatewayClassStatus(ref GatewayClassRef) GatewayClassStatus {
	return m.s.GetGatewayClassStatus(ref)
}

func (m *frontendManager) SnapshotToRequest() client.UpsertGatewayRequest {
	// We load the version before cloning the TLS pool. In theory, a write may
	// sneak in between these two actions, however if we take the version after
	// making the clone, there is a risk of us using a newer version with an
	// older snapshot. In such cases, we could end up rejecting the newer
	// snapshot on the dataplane when we push it later on, as the version
	// number will be equal and it will therefore be refused.
	version := m.version.Load()
	clone := m.s.ReadonlyClone()

	gws := make(map[string]client.GatewayTLS, clone.gateways.Size())
	certsToIndex := make(map[CertificateRef]uint, clone.certs.Size())
	certs := make([]client.GatewayTLSCertificate, 0, clone.certs.Size())
	var fallback *client.GatewayTLS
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

			for lnRef, ln := range gw.Listeners {
				lnCerts := make([]uint, 0, ln.Certificates.Size())
				ln.Certificates.ForEach(func(cr CertificateRef) {
					cert, exists := clone.certs.Get(cr)
					if !exists {
						// TODO: could also be marked as invalid I think
						return
					}
					index, ok := certsToIndex[cr]
					if !ok {
						index = uint(len(certs))
						certsToIndex[cr] = index
						certs = append(certs, client.GatewayTLSCertificate{
							Cert: cert.cert,
							Key:  cert.key,
						})
					}
					lnCerts = append(lnCerts, index)
				})
				if lnRef.Hostname == Hostname("") {
					fallback = &client.GatewayTLS{Certificates: lnCerts}
				} else {
					gws[string(lnRef.Hostname)] = client.GatewayTLS{Certificates: lnCerts}
				}
			}
		})
	})

	return client.UpsertGatewayRequest{
		Version:      version,
		Certificates: certs,
		Gateways:     gws,
		Fallback:     fallback,
	}
}

// onChange increments the manager's version and then invokes the
// [OnFrontendChangeFunc] callback. When the callback executes, the manager
// will have at least the version we have incremented to, though it may be
// higher.
func (m *frontendManager) onChange() {
	m.version.Add(1)
	m.onChangeFn()
}

// fetchMissingCertificate attempts to fetch a leaf certificate and return its
// base64 PEM-encoded (cert, key) pair. If the certificate cannot be fetched,
// an error will be returned indicating the reason for failure.
func (m *frontendManager) fetchMissingCertificate(cr CertificateRef) ([]byte, []byte, error) {
	// TODO: this kind of logic between frontend and backend managers should be unified.
	certName := types.NamespacedName{Namespace: cr.Namespace, Name: cr.Name}
	switch cr.Kind {
	case "Secret":
		var secret corev1.Secret
		// TODO: could be good to thread the context through here
		if err := m.client.Get(context.Background(), certName, &secret); err != nil {
			m.log.Error(err, "Failed to fetch secret", "secret", certName)
			return nil, nil, errors.Join(err, errFailedToFetchCertificate)
		}

		cert, exists := secret.Data["tls.crt"]
		if !exists {
			m.log.Error(errMissingTLSCertKey, `Secret does not contain "tls.crt" key`)
			return nil, nil, errMissingTLSCertKey
		}
		key, exists := secret.Data["tls.key"]
		if !exists {
			m.log.Error(errMissingTLSKeyKey, `Secret does not contain "tls.key" key`)
			return nil, nil, errMissingTLSKeyKey
		}

		return cert, key, nil
	case "ConfigMap":
		var cm corev1.ConfigMap
		if err := m.client.Get(context.Background(), certName, &cm); err != nil {
			m.log.Error(err, "Failed to fetch configmap", "configmap", certName)
			return nil, nil, errors.Join(err, errFailedToFetchCertificate)
		}

		cert, exists := cm.Data["tls.crt"]
		if !exists {
			m.log.Error(errMissingTLSCertKey, `Secret does not contain "tls.crt" key`)
			return nil, nil, errMissingTLSCertKey
		}
		key, exists := cm.Data["tls.key"]
		if !exists {
			m.log.Error(errMissingTLSKeyKey, `Secret does not contain "tls.key" key`)
			return nil, nil, errMissingTLSKeyKey
		}

		return []byte(cert), []byte(key), nil
	default:
		m.log.Info("Certificate has unsupported kind", "cert", cr)
		return nil, nil, errUnsupportedCertificateKind
	}
}
