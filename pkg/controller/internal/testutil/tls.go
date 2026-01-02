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
	UpsertCertificateCalls        []UpsertCertificateArgs
	DeleteCertificateCalls        []tls.CACertificateRef
	UpsertServicePortsCalls       []UpsertServicePortsArgs
	DeleteServiceCalls            []DeleteServiceArgs
	IsWatchedServiceResponses     []bool
	SnapshotToRequestResponses    []client.UpsertTLSPoolRequest
}

type UpsertBackendPolicyArgs struct {
	DeleteBackendPolicyArgs
	Policy tls.BackendTLSPolicy
}

type DeleteBackendPolicyArgs namespacedName

type UpsertCertificateArgs struct {
	Ref tls.CACertificateRef
	Raw []byte
}

type DeleteServiceArgs namespacedName

type UpsertServicePortsArgs struct {
	DeleteServiceArgs
	Ports map[string]uint16
}

type namespacedName struct {
	Namespace string
	Name      string
}

// NewFakeBackendTLSManager provides an implementation of [tls.BackendManager]
// that can be used in unit tests. It exposes the arguments made in function
// calls in the order they were made. It is not natively thread-safe so should
// be used within caution in parallel tests.
func NewFakeBackendTLSManager() tls.BackendManager {
	return &FakeBackendTLSManager{
		UpsertBackendCalls:            make([]UpsertBackendPolicyArgs, 0),
		DeleteBackendCalls:            make([]DeleteBackendPolicyArgs, 0),
		IsWatchedCertificateCalls:     make([]tls.CACertificateRef, 0),
		IsWatchedCertificateResponses: make([]bool, 0),
		UpsertCertificateCalls:        make([]UpsertCertificateArgs, 0),
		DeleteCertificateCalls:        make([]tls.CACertificateRef, 0),
		UpsertServicePortsCalls:       make([]UpsertServicePortsArgs, 0),
		DeleteServiceCalls:            make([]DeleteServiceArgs, 0),
		IsWatchedServiceResponses:     make([]bool, 0),
		SnapshotToRequestResponses:    make([]client.UpsertTLSPoolRequest, 0),
	}
}

func (m *FakeBackendTLSManager) UpsertBackendPolicy(ns, name string, pol tls.BackendTLSPolicy) {
	args := UpsertBackendPolicyArgs{
		DeleteBackendPolicyArgs: DeleteBackendPolicyArgs{
			Namespace: ns,
			Name:      name,
		},
		Policy: pol,
	}
	m.UpsertBackendCalls = append(m.UpsertBackendCalls, args)
}

func (m *FakeBackendTLSManager) DeleteBackendPolicy(ns, name string) {
	args := DeleteBackendPolicyArgs{
		Namespace: ns,
		Name:      name,
	}
	m.DeleteBackendCalls = append(m.DeleteBackendCalls, args)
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
	args := UpsertCertificateArgs{
		Ref: ref,
		Raw: raw,
	}
	m.UpsertCertificateCalls = append(m.UpsertCertificateCalls, args)
}

func (m *FakeBackendTLSManager) DeleteCertificate(ref tls.CACertificateRef) {
	m.DeleteCertificateCalls = append(m.DeleteCertificateCalls, ref)
}

func (m *FakeBackendTLSManager) UpsertServicePorts(ns, name string, ports map[string]uint16) {
	call := UpsertServicePortsArgs{
		DeleteServiceArgs: DeleteServiceArgs{
			Namespace: ns,
			Name:      name,
		},
		Ports: maps.Clone(ports),
	}
	m.UpsertServicePortsCalls = append(m.UpsertServicePortsCalls, call)
}

func (m *FakeBackendTLSManager) IsWatchedService(ns, name string) bool {
	if len(m.IsWatchedServiceResponses) == 0 {
		return false
	}

	next := m.IsWatchedServiceResponses[0]
	m.IsWatchedServiceResponses = m.IsWatchedServiceResponses[1:]
	return next
}

func (m *FakeBackendTLSManager) DeleteService(ns, name string) {
	call := DeleteServiceArgs{Namespace: ns, Name: name}
	m.DeleteServiceCalls = append(m.DeleteServiceCalls, call)
}

func (m *FakeBackendTLSManager) SnapshotToRequest() client.UpsertTLSPoolRequest {
	if len(m.SnapshotToRequestResponses) == 0 {
		return client.UpsertTLSPoolRequest{}
	}

	next := m.SnapshotToRequestResponses[0]
	m.SnapshotToRequestResponses = m.SnapshotToRequestResponses[1:]
	return next
}
