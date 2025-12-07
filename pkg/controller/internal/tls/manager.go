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
	store   *tlsStore
	adapter Adapter
}

// NewTLSManager instantiates a new [Manager].
func NewTLSManager(c client.Client, log logr.Logger, adapter Adapter) *Manager {
	return &Manager{client: c, log: log, store: newTLSStore(), adapter: adapter}
}

// UpsertBackendPolicy atomically inserts or replaces the backend under the
// given namespace and string, invoking necessary callbacks if the contents did
// not exist or were different.
func (m *Manager) UpsertBackendPolicy(ns, name string, tls TLSPolicy) {
	if m.store.UpsertBackendPolicy(ns, name, tls) {
		m.adapter.OnBackendChange()
	}
}

// DeleteBackendPolicy atomically deletes a backend's entry in the store,
// invoking necessary callbacks if the object existed within the store.
func (m *Manager) DeleteBackendPolicy(ns, name string) {
	_, didDelete := m.store.DeleteBackendPolicy(ns, name)
	if !didDelete {
		return
	}
	m.adapter.OnBackendChange()
}

// IsWatchedCertificateRef indicates whether the given certificate ref is being
// tracked by the manager.
func (m *Manager) IsWatchedCertificateRef(ref CACertificateRef) bool {
	return m.store.IsWatchedCertificateRef(ref)
}
