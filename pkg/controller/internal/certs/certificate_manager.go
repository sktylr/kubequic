package certs

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/sktylr/kubequic/internal/maps"
	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

const (
	CertificateChangeUpsert CertificateChangeAction = iota
	CertificateChangeDelete
)

var (
	ErrCertificateDeleted          = errors.New("controller/tls: certificate has already been deleted")
	ErrUnrecognisedCertificateKind = errors.New(`controller/tls: unrecognised certificate "Kind"`)
	ErrCertificateKeyMissing       = errors.New("controller/tls: certificate key is missing")
)

// CertificateChangeAction informs the subscriber what kind of operation was
// performed against the resource.
type CertificateChangeAction int8

// CertificateChangeEvent contains information about the certificate and action
// that triggered the event.
type CertificateChangeEvent struct {
	Action CertificateChangeAction
	Ref    CertificateRef
}

// OnCertificateChange is invoked whenever the manager processes a change that
// could be meaningful to the data plane (e.g. a new certificate, modified
// certificate, a deletion etc.).
type OnCertificateChangeFunc func(CertificateChangeEvent)

// CertificateManager manages and stores TLS certificates.
type CertificateManager interface {
	// RegisterListener registers another callback that is invoked whenever the
	// manager observes a meaningful change to one or more certificates.
	RegisterListener(ln OnCertificateChangeFunc)
	// IsWatchedCertificate indicates whether the given ref is watched by the
	// manager.
	IsWatchedCertificate(ref CertificateRef) bool
	// ReconcileCertificate attempts to fetch the latest version of the
	// certificate and store it in the store. The [OnCertificateChangeFunc]
	// listeners will be invoked if this is successful and the certificate has
	// meaningfully changed.
	ReconcileCertificate(ctx context.Context, ref CertificateRef) error
	// EnsureLeafCertificate ensures a certificate is present under the given
	// ref. If one does not exist, an empty leaf certificate is inserted. Note
	// that if a CA certificate exists under the ref, we do not swap it to a
	// leaf certificate.
	EnsureLeafCertificate(ref CertificateRef)
	// EnsureCACertificate ensures a certificate is present under the given
	// ref. If one does not exist, an empty CA certificate is inserted. Note
	// that if a leaf certificate exists under the ref, we do not swap it to a
	// CA certificate.
	EnsureCACertificate(ref CertificateRef)
	// LeafCertificates takes a snapshot of the current certificate state and
	// copies all leaf certificates into an immutable map.
	LeafCertificates() *maps.ReadonlyMap[CertificateRef, LeafCertificate]
	// CACertificates takes a snapshot of the current certificate state and
	// copies all CA certificates into an immutable map.
	CACertificates() *maps.ReadonlyMap[CertificateRef, CACertificate]
}

type certificateManager struct {
	log    logr.Logger
	client client.Client
	s      *certificateStore

	// mu is used for changes to [certificateManager.listeners]
	mu        sync.RWMutex
	listeners []OnCertificateChangeFunc
}

func NewCertificateManager(c client.Client, log logr.Logger) CertificateManager {
	return &certificateManager{
		client: c,
		log:    log,
		s:      newCertificateStore(),
		// In practice we only expect two listeners (1 for gateway and 1 for
		// backend TLS) to be registered, so we can pre-allocate an underlying
		// array of size 2.
		listeners: make([]OnCertificateChangeFunc, 0, 2),
	}
}

func (m *certificateManager) IsWatchedCertificate(ref CertificateRef) bool {
	_, exists := m.s.GetCertificate(ref)
	return exists
}

func (m *certificateManager) RegisterListener(ln OnCertificateChangeFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.listeners = append(m.listeners, ln)
}

func (m *certificateManager) EnsureLeafCertificate(ref CertificateRef) {
	m.s.EnsureCertificate(ref /* isCA = */, false)
}

func (m *certificateManager) EnsureCACertificate(ref CertificateRef) {
	m.s.EnsureCertificate(ref /* isCA = */, true)
}

func (m *certificateManager) LeafCertificates() *maps.ReadonlyMap[CertificateRef, LeafCertificate] {
	clone := m.s.ReadonlyClone()
	out := make(map[CertificateRef]LeafCertificate, clone.Certs.Size())
	clone.Certs.ForEach(func(ref CertificateRef, c certificate) {
		if c.IsCA {
			return
		}
		out[ref] = LeafCertificate{Cert: c.Cert, Key: c.Key}
	})
	return maps.NewReadonlyMap(out)
}

func (m *certificateManager) CACertificates() *maps.ReadonlyMap[CertificateRef, CACertificate] {
	clone := m.s.ReadonlyClone()
	out := make(map[CertificateRef]CACertificate, clone.Certs.Size())
	clone.Certs.ForEach(func(ref CertificateRef, c certificate) {
		if !c.IsCA {
			return
		}
		out[ref] = CACertificate{Cert: c.Cert}
	})
	return maps.NewReadonlyMap(out)
}

func (m *certificateManager) ReconcileCertificate(ctx context.Context, ref CertificateRef) error {
	l := m.log.WithValues("ref", ref)
	cert, exists := m.s.GetCertificate(ref)
	if !exists {
		l.Error(ErrCertificateDeleted, "Expected certificate to not be deleted")
		return ErrCertificateDeleted
	}

	nn := types.NamespacedName{Namespace: ref.Namespace, Name: ref.Name}
	var holder certificateHolder
	var err error
	switch ref.Kind {
	case "Secret":
		var secret corev1.Secret
		err = m.client.Get(ctx, nn, &secret)
		holder = secretCertificateHolder{s: secret}
	case "ConfigMap":
		var cm corev1.ConfigMap
		err = m.client.Get(ctx, nn, &cm)
		holder = configMapCertificateHolder{cm: cm}
	default:
		return ErrUnrecognisedCertificateKind
	}

	if err != nil {
		if err = client.IgnoreNotFound(err); err != nil {
			l.Error(err, "Unable to fetch certificate")
			return err
		}
		l.Info("Deleting certificate")
		if m.s.DeleteCertificate(ref) {
			m.notify(CertificateChangeEvent{Ref: ref, Action: CertificateChangeDelete})
		}
		return nil
	}

	if cert.IsCA {
		certRaw, exists := holder.GetBytes("ca.crt")
		if !exists {
			return fmt.Errorf(`%w: key="ca.crt"`, ErrCertificateKeyMissing)
		}
		m.upsertCACertificate(ref, certRaw)
	} else {
		certRaw, exists := holder.GetBytes("tls.crt")
		if !exists {
			return fmt.Errorf(`%w: key="tls.crt"`, ErrCertificateKeyMissing)
		}
		keyRaw, exists := holder.GetBytes("tls.key")
		if !exists {
			return fmt.Errorf(`%w: key="tls.key"`, ErrCertificateKeyMissing)
		}
		m.upsertLeafCertificate(ref, certRaw, keyRaw)
	}

	return nil
}

// upsertCACertificate validates the given CA certificate, encodes it to Base64
// if valid and attempts to upsert the entry in the store. If the upsertion was
// meaningful (i.e. the content changed in some way), we invoke the callback
// listeners registered to the manager.
func (m *certificateManager) upsertCACertificate(ref CertificateRef, raw []byte) {
	if err := tls.ValidateCACertificate(raw); err != nil {
		m.log.Error(err, "Failed to upsert CA certificate", "ref", ref)
		return
	}

	cert := certificate{
		IsCA: true,
		Cert: make([]byte, base64.StdEncoding.EncodedLen(len(raw))),
	}
	base64.StdEncoding.Encode(cert.Cert, raw)

	if m.s.UpsertCertificate(ref, cert) {
		m.notify(CertificateChangeEvent{Ref: ref, Action: CertificateChangeUpsert})
	}
}

// upsertLeafCertificate validates the given (cert, key) pair, encodes to
// Base64 if valid and attempts to upsert the entry in the store. If the
// upsertion was meaningful (i.e. the content changed in some way), we invoke
// the callback listeners registered to the manager.
func (m *certificateManager) upsertLeafCertificate(ref CertificateRef, certRaw, keyRaw []byte) {
	if err := tls.ValidateLeafCertificatePair(certRaw, keyRaw); err != nil {
		m.log.Error(err, "Failed to upsert leaf certificate", "ref", ref)
		return
	}

	cert := certificate{
		Cert: make([]byte, base64.StdEncoding.EncodedLen(len(certRaw))),
		Key:  make([]byte, base64.StdEncoding.EncodedLen(len(keyRaw))),
		IsCA: false,
	}
	base64.StdEncoding.Encode(cert.Cert, certRaw)
	base64.StdEncoding.Encode(cert.Key, keyRaw)

	if m.s.UpsertCertificate(ref, cert) {
		m.notify(CertificateChangeEvent{Ref: ref, Action: CertificateChangeUpsert})
	}
}

// notify invokes all of the callbacks in [certificateManager.listeners].
func (m *certificateManager) notify(e CertificateChangeEvent) {
	m.mu.RLock()
	lns := append(make([]OnCertificateChangeFunc, 0), m.listeners...)
	m.mu.RUnlock()

	for _, ln := range lns {
		ln(e)
	}
}
