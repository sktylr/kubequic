package tls

import (
	"context"
	"encoding/base64"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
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

type Manager interface {
	// UpsertBackendPolicy atomically inserts or replaces the backend under the
	// given namespace and string, invoking necessary callbacks if the contents
	// did not exist or were different.
	UpsertBackendPolicy(ns, name string, tls TLSPolicy)
	// DeleteBackendPolicy atomically deletes a backend's entry in the store,
	// invoking necessary callbacks if the object existed within the store.
	DeleteBackendPolicy(ns, name string)
	// IsWatchedCertificateRef indicates whether the given certificate ref is
	// being tracked by the manager.
	IsWatchedCertificateRef(ref CACertificateRef) bool
	// UpsertCertificate atomically inserts or replaces the certificate under
	// the given ref. If an insert or update takes place, the necessary
	// callbacks are invoked and the version number is increased atomically.
	// The raw value is expected to be base64 encoded and will be verified
	// before being inserted.
	UpsertCertificate(ref CACertificateRef, raw []byte)
	// DeleteCertificate atomically deletes a certificate entry from the store,
	// invoking necessary callbacks if the object existed within the store.
	DeleteCertificate(ref CACertificateRef)
}

// A Manager tracks the state of TLS within the cluster, including tracking CA
// certs and their association with the signing of service certs.
type manager struct {
	log     logr.Logger
	client  client.Client
	store   *tlsStore
	adapter Adapter
	version atomic.Uint64
}

// NewTLSManager instantiates a new [Manager].
func NewTLSManager(c client.Client, log logr.Logger, adapter Adapter) Manager {
	m := &manager{client: c, log: log, store: newTLSStore(), adapter: adapter}
	// We initialise the version with the current unix timestamp to avoid the
	// version going backwards in case of process restarts. There is a slim
	// chance due to clock skew that this could actually go backwards however
	// for now it is sufficient.
	// #nosec G115 - time.Now().UnixNano() is non-negative for the next ~300
	// years
	m.version.Store(uint64(time.Now().UnixNano()))
	return m
}

func (m *manager) UpsertBackendPolicy(ns, name string, tls TLSPolicy) {
	if m.store.UpsertBackendPolicy(ns, name, tls) {
		m.fetchMissingCertificates(ns, name, tls)
		m.onBackendChange()
	}
}

func (m *manager) DeleteBackendPolicy(ns, name string) {
	_, didDelete := m.store.DeleteBackendPolicy(ns, name)
	if !didDelete {
		return
	}
	m.onBackendChange()
}

func (m *manager) IsWatchedCertificateRef(ref CACertificateRef) bool {
	return m.store.IsWatchedCertificateRef(ref)
}

func (m *manager) UpsertCertificate(ref CACertificateRef, raw []byte) {
	if !m.validateCertificate(ref, raw) {
		return
	}
	if m.store.UpsertCertificate(ref, raw) {
		m.onCertificateChange()
	}
}

func (m *manager) DeleteCertificate(ref CACertificateRef) {
	if _, deleted := m.store.DeleteCertificate(ref); !deleted {
		return
	}
	m.onCertificateChange()
}

// onBackendChange atomically increments the current version and calls the
// [Adapter.OnBackendChange] callback. The adapter will receive at least the
// current version, though it may be incremented across multiple go-routines in
// the meantime before it processes it.
func (m *manager) onBackendChange() {
	m.version.Add(1)
	m.adapter.OnBackendChange()
}

// onCertificateChange atomically increments the current version and calls the
// [Adapter.OnCertificateChange] callback. The adapter will receive at least
// the current version, though it may be incremented across multiple
// go-routines in the meantime before it processes it.
func (m *manager) onCertificateChange() {
	m.version.Add(1)
	m.adapter.OnCertificateChange()
}

// fetchMissingCertificates makes a best effort attempt to fetch certificates
// that are referenced by the given [TLSPolicy] that are not currently tracked
// by the TLS store. Where the [CACertificateRef] is invalid, or the
// certificate is malformed or stored incorrectly, we will silently fail to
// abide by Kubernetes' eventual consistency model.
func (m *manager) fetchMissingCertificates(ns, name string, tls TLSPolicy) {
	if tls.UseSystemCertificates {
		return
	}
	tls.CACertificates.ForEach(func(certRef CACertificateRef) {
		if m.IsWatchedCertificateRef(certRef) {
			return
		}
		m.log.Info("Attempting to fetch certificate for TLS policy", "cert", certRef, "namespace", ns, "name", name)

		var raw []byte
		nsName := types.NamespacedName{Namespace: certRef.Namespace, Name: certRef.Name}
		switch certRef.Kind {
		case "Secret":
			var secret corev1.Secret
			// TODO: could be good to thread the context through here
			if err := m.client.Get(context.Background(), nsName, &secret); err != nil {
				m.log.Error(err, "Failed to fetch secret", "secret", nsName)
				return
			}

			cert, exists := secret.Data["ca.crt"]
			if !exists {
				m.log.Info(`Secret does not contain "ca.crt" key`)
				return
			}
			raw = cert
		case "ConfigMap":
			var cm corev1.ConfigMap
			if err := m.client.Get(context.Background(), nsName, &cm); err != nil {
				m.log.Error(err, "Failed to fetch configmap", "configmap", nsName)
				return
			}

			cert, exists := cm.Data["ca.crt"]
			if !exists {
				m.log.Info(`ConfigMap does not contain "ca.crt" key`)
				return
			}
			raw = make([]byte, base64.StdEncoding.EncodedLen(len(cert)))
			base64.StdEncoding.Encode(raw, []byte(cert))
		default:
			m.log.Info("Certificate has unsupported kind", "cert", certRef)
			return
		}

		if !m.validateCertificate(certRef, raw) {
			return
		}

		// TODO: think about this more - should we check the certificate is not watched again?
		m.store.UpsertCertificate(certRef, raw)
	})
}

// validCertificate determines whether the given base64-encoded byte stream
// of a PEM-encoded certificate is a valid CA certificate. If any part of
// decoding fails, or if the certificate itself is not a CA certificate or is
// otherwise malformed, this method will return false.
func (m *manager) validateCertificate(ref CACertificateRef, raw []byte) bool {
	decoded := make([]byte, base64.StdEncoding.DecodedLen(len(raw)))
	if _, err := base64.StdEncoding.Decode(decoded, raw); err != nil {
		m.log.Error(err, "Failed to base64 decode certificate for validity check", "ref", ref)
		return false
	}
	if !IsCACertificateValid(decoded) {
		m.log.Info("Invalid CA certificate", "ref", ref)
		return false
	}
	return true
}
