package tls

import (
	"github.com/go-logr/logr"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// An Adapter is used whenever an update in the store causes a change that an
// owner may be interested in.
type Adapter interface {
	// OnBackendChange is called whenever a single backend service's TLS
	// configuration is changed. This includes insertions and deletions
	// alongside content modifications.
	OnBackendChange()
}

// A Manager tracks the state of TLS within the cluster, including tracking CA
// certs and their association with the signing of service certs.
type Manager struct {
	log     logr.Logger
	client  client.Client
	store   *CACertificateStore
	adapter Adapter
}

// NewTLSManager instantiates a new [Manager].
func NewTLSManager(c client.Client, log logr.Logger, adapter Adapter) *Manager {
	return &Manager{client: c, log: log, store: NewCACertificateStore(), adapter: adapter}
}

// UpsertBackend atomically inserts or replaces the backend under the given
// namespace and string, invoking necessary callbacks if the contents did not
// exist or were different.
func (m *Manager) UpsertBackend(ns, name string, tls BackendTLS) {
	if m.store.UpsertBackend(ns, name, tls) {
		m.adapter.OnBackendChange()
	}
}

// DeleteBackend atomically deletes a backend's entry in the store, invoking
// necessary callbacks if the object existed within the store.
func (m *Manager) DeleteBackend(ns, name string) {
	if m.store.DeleteBackend(ns, name) {
		m.adapter.OnBackendChange()
	}
}

// IsWatchedCertificateRef indicates whether the given certificate ref is being
// tracked by the manager.
func (m *Manager) IsWatchedCertificateRef(ref CACertificateRef) bool {
	return m.store.IsWatchedCertificateRef(ref)
}
