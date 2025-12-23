package tls

import (
	"sync/atomic"
	"time"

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
	version atomic.Uint64
}

// NewTLSManager instantiates a new [Manager].
func NewTLSManager(c client.Client, log logr.Logger, adapter Adapter) *Manager {
	m := &Manager{client: c, log: log, store: newTLSStore(), adapter: adapter}
	// We initialise the version with the current unix timestamp to avoid the
	// version going backwards in case of process restarts. There is a slim
	// chance due to clock skew that this could actually go backwards however
	// for now it is sufficient.
	// #nosec G115 - time.Now().UnixNano() is non-negative for the next ~300
	// years
	m.version.Store(uint64(time.Now().UnixNano()))
	return m
}

// UpsertBackendPolicy atomically inserts or replaces the backend under the
// given namespace and string, invoking necessary callbacks if the contents did
// not exist or were different.
func (m *Manager) UpsertBackendPolicy(ns, name string, tls TLSPolicy) {
	if m.store.UpsertBackendPolicy(ns, name, tls) {
		m.onBackendChange()
	}
}

// DeleteBackendPolicy atomically deletes a backend's entry in the store,
// invoking necessary callbacks if the object existed within the store.
func (m *Manager) DeleteBackendPolicy(ns, name string) {
	_, didDelete := m.store.DeleteBackendPolicy(ns, name)
	if !didDelete {
		return
	}
	m.onBackendChange()
}

// IsWatchedCertificateRef indicates whether the given certificate ref is being
// tracked by the manager.
func (m *Manager) IsWatchedCertificateRef(ref CACertificateRef) bool {
	return m.store.IsWatchedCertificateRef(ref)
}

// onBackendChange atomically increments the current version and calls the
// [Adapter.OnBackendChange] callback. The adapter will receive at least the
// current version, though it may be incremented across multiple go-routines in
// the meantime before it processes it.
func (m *Manager) onBackendChange() {
	m.version.Add(1)
	m.adapter.OnBackendChange()
}
