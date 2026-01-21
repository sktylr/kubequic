package testutil

import (
	"github.com/sktylr/kubequic/internal/client"
	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

type FakeGatewayManager struct {
	UpsertGatewayArgs              []UpsertGatewayArgs
	DeleteGatewayArgs              []tls.GatewayRef
	IsWatchedGatewayArgs           []tls.GatewayRef
	IsWatchedGatewayResponses      []bool
	UpsertGatewayClassArgs         []UpsertGatewayClassArgs
	DeleteGatewayClassArgs         []tls.GatewayClassRef
	GetGatewayClassStatusArgs      []tls.GatewayClassRef
	GetGatewayClassStatusResponses []tls.GatewayClassStatus
	SnapshotToRequestResponses     []client.UpsertGatewayRequest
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

// NewFakeGatewayManager provides an implementation of
// [tls.GatewayManager] that can be used in unit tests. It exposes the
// arguments made in function calls in the order they were made. Like
// [FakeBackendTLSManager], it is not natively thread-safe so should be used
// with caution in parallel tests.
func NewFakeGatewayManager() tls.GatewayManager {
	return &FakeGatewayManager{
		UpsertGatewayArgs:              make([]UpsertGatewayArgs, 0),
		DeleteGatewayArgs:              make([]tls.GatewayRef, 0),
		IsWatchedGatewayArgs:           make([]tls.GatewayRef, 0),
		IsWatchedGatewayResponses:      make([]bool, 0),
		UpsertGatewayClassArgs:         make([]UpsertGatewayClassArgs, 0),
		DeleteGatewayClassArgs:         make([]tls.GatewayClassRef, 0),
		GetGatewayClassStatusArgs:      make([]tls.GatewayClassRef, 0),
		GetGatewayClassStatusResponses: make([]tls.GatewayClassStatus, 0),
		SnapshotToRequestResponses:     make([]client.UpsertGatewayRequest, 0),
	}
}

func (m *FakeGatewayManager) UpsertGateway(ref tls.GatewayRef, gw tls.Gateway) {
	m.UpsertGatewayArgs = append(m.UpsertGatewayArgs, UpsertGatewayArgs{
		Ref:     ref,
		Gateway: gw,
	})
}

func (m *FakeGatewayManager) DeleteGateway(ref tls.GatewayRef) {
	m.DeleteGatewayArgs = append(m.DeleteGatewayArgs, ref)
}

func (m *FakeGatewayManager) IsWatchedGateway(ref tls.GatewayRef) bool {
	m.IsWatchedGatewayArgs = append(m.IsWatchedGatewayArgs, ref)
	if len(m.IsWatchedGatewayResponses) == 0 {
		return false
	}

	next := m.IsWatchedGatewayResponses[0]
	m.IsWatchedGatewayResponses = m.IsWatchedGatewayResponses[1:]
	return next
}

func (m *FakeGatewayManager) UpsertGatewayClass(ref tls.GatewayClassRef, gwc tls.GatewayClass) {
	m.UpsertGatewayClassArgs = append(m.UpsertGatewayClassArgs, UpsertGatewayClassArgs{
		Ref:          ref,
		GatewayClass: gwc,
	})
}

func (m *FakeGatewayManager) DeleteGatewayClass(ref tls.GatewayClassRef) {
	m.DeleteGatewayClassArgs = append(m.DeleteGatewayClassArgs, ref)
}

func (m *FakeGatewayManager) GetGatewayClassStatus(ref tls.GatewayClassRef) tls.GatewayClassStatus {
	m.GetGatewayClassStatusArgs = append(m.GetGatewayClassStatusArgs, ref)
	if len(m.GetGatewayClassStatusResponses) == 0 {
		return tls.GatewayClassStatusUnknown
	}

	next := m.GetGatewayClassStatusResponses[0]
	m.GetGatewayClassStatusResponses = m.GetGatewayClassStatusResponses[1:]
	return next
}

func (m *FakeGatewayManager) SnapshotToRequest() client.UpsertGatewayRequest {
	if len(m.SnapshotToRequestResponses) == 0 {
		return client.UpsertGatewayRequest{}
	}

	next := m.SnapshotToRequestResponses[0]
	m.SnapshotToRequestResponses = m.SnapshotToRequestResponses[1:]
	return next
}
