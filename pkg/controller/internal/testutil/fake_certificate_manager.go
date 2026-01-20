package testutil

import (
	"context"

	"github.com/sktylr/kubequic/internal/maps"
	"github.com/sktylr/kubequic/pkg/controller/internal/certs"
)

type FakeCertificateManager struct {
	IsWatchedCertificateResponses []bool
	IsWatchedCertificateCalls     []certs.CertificateRef
	ReconcileCertificateResponses []error
	ReconcileCertificateCalls     []ReconcileCertificateArgs
	EnsureLeafCertificateCalls    []certs.CertificateRef
	EnsureCACertificateCalls      []certs.CertificateRef
	LeafCertificatesResponses     []*maps.ReadonlyMap[certs.CertificateRef, certs.LeafCertificate]
	CACertificatesResponses       []*maps.ReadonlyMap[certs.CertificateRef, certs.CACertificate]
}

type ReconcileCertificateArgs struct {
	Ctx context.Context
	Ref certs.CertificateRef
}

func NewFakeCertificateManager() *FakeCertificateManager {
	return &FakeCertificateManager{
		IsWatchedCertificateResponses: make([]bool, 0),
		IsWatchedCertificateCalls:     make([]certs.CertificateRef, 0),
		ReconcileCertificateResponses: make([]error, 0),
		ReconcileCertificateCalls:     make([]ReconcileCertificateArgs, 0),
		EnsureLeafCertificateCalls:    make([]certs.CertificateRef, 0),
		EnsureCACertificateCalls:      make([]certs.CertificateRef, 0),
		LeafCertificatesResponses:     make([]*maps.ReadonlyMap[certs.CertificateRef, certs.LeafCertificate], 0),
		CACertificatesResponses:       make([]*maps.ReadonlyMap[certs.CertificateRef, certs.CACertificate], 0),
	}
}

func (m *FakeCertificateManager) RegisterListener(ln certs.OnCertificateChangeFunc) {}

func (m *FakeCertificateManager) IsWatchedCertificateRef(ref certs.CertificateRef) bool {
	m.IsWatchedCertificateCalls = append(m.IsWatchedCertificateCalls, ref)
	if len(m.IsWatchedCertificateResponses) == 0 {
		return false
	}

	next := m.IsWatchedCertificateResponses[0]
	m.IsWatchedCertificateResponses = m.IsWatchedCertificateResponses[1:]
	return next
}

func (m *FakeCertificateManager) ReconcileCertificate(ctx context.Context, ref certs.CertificateRef) error {
	call := ReconcileCertificateArgs{
		Ctx: ctx,
		Ref: ref,
	}
	m.ReconcileCertificateCalls = append(m.ReconcileCertificateCalls, call)
	if len(m.ReconcileCertificateResponses) == 0 {
		return nil
	}

	next := m.ReconcileCertificateResponses[0]
	m.ReconcileCertificateResponses = m.ReconcileCertificateResponses[1:]
	return next
}

func (m *FakeCertificateManager) EnsureLeafCertificate(ref certs.CertificateRef) {
	m.EnsureLeafCertificateCalls = append(m.EnsureLeafCertificateCalls, ref)
}

func (m *FakeCertificateManager) EnsureCACertificate(ref certs.CertificateRef) {
	m.EnsureCACertificateCalls = append(m.EnsureCACertificateCalls, ref)
}

func (m *FakeCertificateManager) LeafCertificates() *maps.ReadonlyMap[certs.CertificateRef, certs.LeafCertificate] {
	if len(m.LeafCertificatesResponses) == 0 {
		return maps.NewReadonlyMap(map[certs.CertificateRef]certs.LeafCertificate{})
	}

	next := m.LeafCertificatesResponses[0]
	m.LeafCertificatesResponses = m.LeafCertificatesResponses[1:]
	return next
}

func (m *FakeCertificateManager) CACertificates() *maps.ReadonlyMap[certs.CertificateRef, certs.CACertificate] {
	if len(m.CACertificatesResponses) == 0 {
		return maps.NewReadonlyMap(map[certs.CertificateRef]certs.CACertificate{})
	}

	next := m.CACertificatesResponses[0]
	m.CACertificatesResponses = m.CACertificatesResponses[1:]
	return next
}
