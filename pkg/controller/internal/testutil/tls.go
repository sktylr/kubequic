package testutil

import (
	"maps"

	"github.com/sktylr/kubequic/internal/client"
	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

type FakeBackendTLSManager struct {
	UpsertBackendCalls            []UpsertBackendPolicyArgs
	DeleteBackendCalls            []DeleteBackendPolicyArgs
	IsWatchedCertificateCalls     []tls.CACertificateRef
	IsWatchedCertificateResponses []bool
	UpsertCertificateCalls        []UpsertCACertificateArgs
	DeleteCertificateCalls        []tls.CACertificateRef
	UpsertServicePortsCalls       []UpsertServicePortsArgs
	DeleteServiceCalls            []DeleteServiceArgs
	IsWatchedServiceResponses     []bool
	SnapshotToRequestResponses    []client.UpsertTLSPoolRequest
}

type FakeFrontendTLSManager struct {
	UpsertCertificateArgs          []UpsertLeafCertificateArgs
	DeleteCertificateArgs          []tls.CertificateRef
	IsWatchedCertificateArgs       []tls.CertificateRef
	IsWatchedCertificateResponses  []bool
	UpsertGatewayArgs              []UpsertGatewayArgs
	DeleteGatewayArgs              []tls.GatewayRef
	IsWatchedGatewayArgs           []tls.GatewayRef
	IsWatchedGatewayResponses      []bool
	UpsertGatewayClassArgs         []UpsertGatewayClassArgs
	DeleteGatewayClassArgs         []tls.GatewayClassRef
	GetGatewayClassStatusArgs      []tls.GatewayClassRef
	GetGatewayClassStatusResponses []tls.GatewayClassStatus
	IsWatchedGatewayClassArgs      []tls.GatewayClassRef
	IsWatchedGatewayClassResponses []bool
}

type UpsertBackendPolicyArgs struct {
	Name   tls.BackendTLSPolicyName
	Policy tls.BackendTLSPolicy
}

type DeleteBackendPolicyArgs = tls.BackendTLSPolicyName

type UpsertCACertificateArgs struct {
	Ref tls.CACertificateRef
	Raw []byte
}

type DeleteServiceArgs = tls.ServiceName

type UpsertServicePortsArgs struct {
	Name  tls.ServiceName
	Ports map[string]uint16
}

type UpsertLeafCertificateArgs struct {
	Ref  tls.CertificateRef
	Cert []byte
	Key  []byte
}

type UpsertGatewayArgs struct {
	Ref     tls.GatewayRef
	Gateway tls.Gateway
}

type UpsertGatewayClassArgs struct {
	Ref          tls.GatewayClassRef
	GatewayClass tls.GatewayClass
}

// NewFakeBackendTLSManager provides an implementation of [tls.BackendManager]
// that can be used in unit tests. It exposes the arguments made in function
// calls in the order they were made. It is not natively thread-safe so should
// be used with caution in parallel tests.
func NewFakeBackendTLSManager() tls.BackendManager {
	return &FakeBackendTLSManager{
		UpsertBackendCalls:            make([]UpsertBackendPolicyArgs, 0),
		DeleteBackendCalls:            make([]DeleteBackendPolicyArgs, 0),
		IsWatchedCertificateCalls:     make([]tls.CACertificateRef, 0),
		IsWatchedCertificateResponses: make([]bool, 0),
		UpsertCertificateCalls:        make([]UpsertCACertificateArgs, 0),
		DeleteCertificateCalls:        make([]tls.CACertificateRef, 0),
		UpsertServicePortsCalls:       make([]UpsertServicePortsArgs, 0),
		DeleteServiceCalls:            make([]DeleteServiceArgs, 0),
		IsWatchedServiceResponses:     make([]bool, 0),
		SnapshotToRequestResponses:    make([]client.UpsertTLSPoolRequest, 0),
	}
}

// NewFakeFrontendTLSManager provides an implementation of
// [tls.FrontendManager] that can be used in unit tests. It exposes the
// arguments made in function calls in the order they were made. Like
// [FakeBackendTLSManager], it is not natively thread-safe so should be used
// with caution in parallel tests.
func NewFakeFrontendTLSManager() tls.FrontendManager {
	return &FakeFrontendTLSManager{
		UpsertCertificateArgs:          make([]UpsertLeafCertificateArgs, 0),
		DeleteCertificateArgs:          make([]tls.CertificateRef, 0),
		IsWatchedCertificateArgs:       make([]tls.CertificateRef, 0),
		IsWatchedCertificateResponses:  make([]bool, 0),
		UpsertGatewayArgs:              make([]UpsertGatewayArgs, 0),
		DeleteGatewayArgs:              make([]tls.GatewayRef, 0),
		IsWatchedGatewayArgs:           make([]tls.GatewayRef, 0),
		IsWatchedGatewayResponses:      make([]bool, 0),
		UpsertGatewayClassArgs:         make([]UpsertGatewayClassArgs, 0),
		DeleteGatewayClassArgs:         make([]tls.GatewayClassRef, 0),
		GetGatewayClassStatusArgs:      make([]tls.GatewayClassRef, 0),
		GetGatewayClassStatusResponses: make([]tls.GatewayClassStatus, 0),
		IsWatchedGatewayClassArgs:      make([]tls.GatewayClassRef, 0),
		IsWatchedGatewayClassResponses: make([]bool, 0),
	}
}

func (m *FakeBackendTLSManager) UpsertBackendPolicy(name tls.BackendTLSPolicyName, pol tls.BackendTLSPolicy) {
	args := UpsertBackendPolicyArgs{
		Name:   name,
		Policy: pol,
	}
	m.UpsertBackendCalls = append(m.UpsertBackendCalls, args)
}

func (m *FakeBackendTLSManager) DeleteBackendPolicy(name tls.BackendTLSPolicyName) {
	m.DeleteBackendCalls = append(m.DeleteBackendCalls, name)
}

func (m *FakeBackendTLSManager) IsWatchedCertificateRef(ref tls.CACertificateRef) bool {
	m.IsWatchedCertificateCalls = append(m.IsWatchedCertificateCalls, ref)
	if len(m.IsWatchedCertificateResponses) == 0 {
		return false
	}

	next := m.IsWatchedCertificateResponses[0]
	m.IsWatchedCertificateResponses = m.IsWatchedCertificateResponses[1:]
	return next
}

func (m *FakeBackendTLSManager) UpsertCertificate(ref tls.CACertificateRef, raw []byte) {
	args := UpsertCACertificateArgs{
		Ref: ref,
		Raw: raw,
	}
	m.UpsertCertificateCalls = append(m.UpsertCertificateCalls, args)
}

func (m *FakeBackendTLSManager) DeleteCertificate(ref tls.CACertificateRef) {
	m.DeleteCertificateCalls = append(m.DeleteCertificateCalls, ref)
}

func (m *FakeBackendTLSManager) UpsertServicePorts(name tls.ServiceName, ports map[string]uint16) {
	call := UpsertServicePortsArgs{
		Name:  name,
		Ports: maps.Clone(ports),
	}
	m.UpsertServicePortsCalls = append(m.UpsertServicePortsCalls, call)
}

func (m *FakeBackendTLSManager) IsWatchedService(name tls.ServiceName) bool {
	if len(m.IsWatchedServiceResponses) == 0 {
		return false
	}

	next := m.IsWatchedServiceResponses[0]
	m.IsWatchedServiceResponses = m.IsWatchedServiceResponses[1:]
	return next
}

func (m *FakeBackendTLSManager) DeleteService(name tls.ServiceName) {
	m.DeleteServiceCalls = append(m.DeleteServiceCalls, name)
}

func (m *FakeBackendTLSManager) SnapshotToRequest() client.UpsertTLSPoolRequest {
	if len(m.SnapshotToRequestResponses) == 0 {
		return client.UpsertTLSPoolRequest{}
	}

	next := m.SnapshotToRequestResponses[0]
	m.SnapshotToRequestResponses = m.SnapshotToRequestResponses[1:]
	return next
}

func (m *FakeFrontendTLSManager) UpsertCertificate(ref tls.CertificateRef, cert []byte, key []byte) {
	m.UpsertCertificateArgs = append(m.UpsertCertificateArgs, UpsertLeafCertificateArgs{
		Ref:  ref,
		Cert: cert,
		Key:  key,
	})
}

func (m *FakeFrontendTLSManager) DeleteCertificate(ref tls.CertificateRef) {
	m.DeleteCertificateArgs = append(m.DeleteCertificateArgs, ref)
}

func (m *FakeFrontendTLSManager) IsWatchedCertificateRef(ref tls.CertificateRef) bool {
	m.IsWatchedCertificateArgs = append(m.IsWatchedCertificateArgs, ref)
	if len(m.IsWatchedCertificateResponses) == 0 {
		return false
	}

	next := m.IsWatchedCertificateResponses[0]
	m.IsWatchedCertificateResponses = m.IsWatchedCertificateResponses[1:]
	return next
}

func (m *FakeFrontendTLSManager) UpsertGateway(ref tls.GatewayRef, gw tls.Gateway) {
	m.UpsertGatewayArgs = append(m.UpsertGatewayArgs, UpsertGatewayArgs{
		Ref:     ref,
		Gateway: gw,
	})
}

func (m *FakeFrontendTLSManager) DeleteGateway(ref tls.GatewayRef) {
	m.DeleteGatewayArgs = append(m.DeleteGatewayArgs, ref)
}

func (m *FakeFrontendTLSManager) IsWatchedGateway(ref tls.GatewayRef) bool {
	m.IsWatchedGatewayArgs = append(m.IsWatchedGatewayArgs, ref)
	if len(m.IsWatchedGatewayResponses) == 0 {
		return false
	}

	next := m.IsWatchedGatewayResponses[0]
	m.IsWatchedGatewayResponses = m.IsWatchedGatewayResponses[1:]
	return next
}

func (m *FakeFrontendTLSManager) UpsertGatewayClass(ref tls.GatewayClassRef, gwc tls.GatewayClass) {
	m.UpsertGatewayClassArgs = append(m.UpsertGatewayClassArgs, UpsertGatewayClassArgs{
		Ref:          ref,
		GatewayClass: gwc,
	})
}

func (m *FakeFrontendTLSManager) DeleteGatewayClass(ref tls.GatewayClassRef) {
	m.DeleteGatewayClassArgs = append(m.DeleteGatewayClassArgs, ref)
}

func (m *FakeFrontendTLSManager) GetGatewayClassStatus(ref tls.GatewayClassRef) tls.GatewayClassStatus {
	m.GetGatewayClassStatusArgs = append(m.GetGatewayClassStatusArgs, ref)
	if len(m.GetGatewayClassStatusResponses) == 0 {
		return tls.GatewayClassStatusUnknown
	}

	next := m.GetGatewayClassStatusResponses[0]
	m.GetGatewayClassStatusResponses = m.GetGatewayClassStatusResponses[1:]
	return next
}

func (m *FakeFrontendTLSManager) IsWatchedGatewayClass(ref tls.GatewayClassRef) bool {
	m.IsWatchedGatewayClassArgs = append(m.IsWatchedGatewayClassArgs, ref)
	if len(m.IsWatchedGatewayClassResponses) == 0 {
		return false
	}

	next := m.IsWatchedGatewayClassResponses[0]
	m.IsWatchedGatewayClassResponses = m.IsWatchedGatewayClassResponses[1:]
	return next
}
