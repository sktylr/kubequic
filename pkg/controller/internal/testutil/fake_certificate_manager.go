package testutil

import (
	"context"

	"github.com/sktylr/kubequic/internal/maps"
	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

type FakeCertificateManager struct {
	IsWatchedCertificateResponses []bool
	IsWatchedCertificateCalls     []tls.CertificateRef
	ReconcileCertificateResponses []error
	ReconcileCertificateCalls     []ReconcileCertificateArgs
	EnsureLeafCertificateCalls    []tls.CertificateRef
	EnsureCACertificateCalls      []tls.CertificateRef
	LeafCertificatesResponses     []*maps.ReadonlyMap[tls.CertificateRef, tls.LeafCertificate]
	CACertificatesResponses       []*maps.ReadonlyMap[tls.CertificateRef, tls.CACertificate]
}

type ReconcileCertificateArgs struct {
	Ctx context.Context
	Ref tls.CertificateRef
}

func NewFakeCertificateManager() *FakeCertificateManager {
	return &FakeCertificateManager{
		IsWatchedCertificateResponses: make([]bool, 0),
		IsWatchedCertificateCalls:     make([]tls.CertificateRef, 0),
		ReconcileCertificateResponses: make([]error, 0),
		ReconcileCertificateCalls:     make([]ReconcileCertificateArgs, 0),
		EnsureLeafCertificateCalls:    make([]tls.CertificateRef, 0),
		EnsureCACertificateCalls:      make([]tls.CertificateRef, 0),
		LeafCertificatesResponses:     make([]*maps.ReadonlyMap[tls.CertificateRef, tls.LeafCertificate], 0),
		CACertificatesResponses:       make([]*maps.ReadonlyMap[tls.CertificateRef, tls.CACertificate], 0),
	}
}

func (m *FakeCertificateManager) RegisterListener(ln tls.OnCertificateChangeFunc) {}

func (m *FakeCertificateManager) IsWatchedCertificateRef(ref tls.CertificateRef) bool {
	m.IsWatchedCertificateCalls = append(m.IsWatchedCertificateCalls, ref)
	if len(m.IsWatchedCertificateResponses) == 0 {
		return false
	}

	next := m.IsWatchedCertificateResponses[0]
	m.IsWatchedCertificateResponses = m.IsWatchedCertificateResponses[1:]
	return next
}

func (m *FakeCertificateManager) ReconcileCertificate(ctx context.Context, ref tls.CertificateRef) error {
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

func (m *FakeCertificateManager) EnsureLeafCertificate(ref tls.CertificateRef) {
	m.EnsureLeafCertificateCalls = append(m.EnsureLeafCertificateCalls, ref)
}

func (m *FakeCertificateManager) EnsureCACertificate(ref tls.CertificateRef) {
	m.EnsureCACertificateCalls = append(m.EnsureCACertificateCalls, ref)
}

func (m *FakeCertificateManager) LeafCertificates() *maps.ReadonlyMap[tls.CertificateRef, tls.LeafCertificate] {
	if len(m.LeafCertificatesResponses) == 0 {
		return maps.NewReadonlyMap(map[tls.CertificateRef]tls.LeafCertificate{})
	}

	next := m.LeafCertificatesResponses[0]
	m.LeafCertificatesResponses = m.LeafCertificatesResponses[1:]
	return next
}

func (m *FakeCertificateManager) CACertificates() *maps.ReadonlyMap[tls.CertificateRef, tls.CACertificate] {
	if len(m.CACertificatesResponses) == 0 {
		return maps.NewReadonlyMap(map[tls.CertificateRef]tls.CACertificate{})
	}

	next := m.CACertificatesResponses[0]
	m.CACertificatesResponses = m.CACertificatesResponses[1:]
	return next
}
