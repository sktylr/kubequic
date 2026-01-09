package tls

import (
	"encoding/base64"
	"sync/atomic"
	"time"

	"github.com/go-logr/logr"
	kclient "sigs.k8s.io/controller-runtime/pkg/client"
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

// onChange increments the manager's version and then invokes the
// [OnFrontendChangeFunc] callback. When the callback executes, the manager
// will have at least the version we have incremented to, though it may be
// higher.
func (m *frontendManager) onChange() {
	m.version.Add(1)
	m.onChangeFn()
}
