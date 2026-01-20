package tls

import (
	"context"

	"github.com/sktylr/kubequic/internal/maps"
)

type FakeCertificateManager struct {
	IsWatchedCertificateResponses []bool
	IsWatchedCertificateCalls     []CertificateRef
	ReconcileCertificateResponses []error
	ReconcileCertificateCalls     []ReconcileCertificateArgs
	EnsureLeafCertificateCalls    []CertificateRef
	EnsureCACertificateCalls      []CertificateRef
	LeafCertificatesResponses     []*maps.ReadonlyMap[CertificateRef, LeafCertificate]
	CACertificatesResponses       []*maps.ReadonlyMap[CertificateRef, CACertificate]
}

type ReconcileCertificateArgs struct {
	Ctx context.Context
	Ref CertificateRef
}

func NewFakeCertificateManager() *FakeCertificateManager {
	return &FakeCertificateManager{
		IsWatchedCertificateResponses: make([]bool, 0),
		IsWatchedCertificateCalls:     make([]CertificateRef, 0),
		ReconcileCertificateResponses: make([]error, 0),
		ReconcileCertificateCalls:     make([]ReconcileCertificateArgs, 0),
		EnsureLeafCertificateCalls:    make([]CertificateRef, 0),
		EnsureCACertificateCalls:      make([]CertificateRef, 0),
		LeafCertificatesResponses:     make([]*maps.ReadonlyMap[CertificateRef, LeafCertificate], 0),
		CACertificatesResponses:       make([]*maps.ReadonlyMap[CertificateRef, CACertificate], 0),
	}
}

func (m *FakeCertificateManager) RegisterListener(ln OnCertificateChangeFunc) {}

func (m *FakeCertificateManager) IsWatchedCertificate(ref CertificateRef) bool {
	m.IsWatchedCertificateCalls = append(m.IsWatchedCertificateCalls, ref)
	if len(m.IsWatchedCertificateResponses) == 0 {
		return false
	}

	next := m.IsWatchedCertificateResponses[0]
	m.IsWatchedCertificateResponses = m.IsWatchedCertificateResponses[1:]
	return next
}

func (m *FakeCertificateManager) ReconcileCertificate(ctx context.Context, ref CertificateRef) error {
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

func (m *FakeCertificateManager) EnsureLeafCertificate(ref CertificateRef) {
	m.EnsureLeafCertificateCalls = append(m.EnsureLeafCertificateCalls, ref)
}

func (m *FakeCertificateManager) EnsureCACertificate(ref CertificateRef) {
	m.EnsureCACertificateCalls = append(m.EnsureCACertificateCalls, ref)
}

func (m *FakeCertificateManager) LeafCertificates() *maps.ReadonlyMap[CertificateRef, LeafCertificate] {
	if len(m.LeafCertificatesResponses) == 0 {
		return maps.NewReadonlyMap(map[CertificateRef]LeafCertificate{})
	}

	next := m.LeafCertificatesResponses[0]
	m.LeafCertificatesResponses = m.LeafCertificatesResponses[1:]
	return next
}

func (m *FakeCertificateManager) CACertificates() *maps.ReadonlyMap[CertificateRef, CACertificate] {
	if len(m.CACertificatesResponses) == 0 {
		return maps.NewReadonlyMap(map[CertificateRef]CACertificate{})
	}

	next := m.CACertificatesResponses[0]
	m.CACertificatesResponses = m.CACertificatesResponses[1:]
	return next
}
