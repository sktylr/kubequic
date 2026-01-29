package testutil

import (
	"github.com/sktylr/kubequic/internal/client"
	"github.com/sktylr/kubequic/pkg/controller/internal/gateway"
	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

type FakeGatewayManager struct {
	UpsertGatewayArgs              []UpsertGatewayArgs
	DeleteGatewayArgs              []gateway.GatewayRef
	IsWatchedGatewayArgs           []gateway.GatewayRef
	IsWatchedGatewayResponses      []bool
	UpsertGatewayClassArgs         []UpsertGatewayClassArgs
	DeleteGatewayClassArgs         []gateway.GatewayClassRef
	GetGatewayClassStatusArgs      []gateway.GatewayClassRef
	GetGatewayClassStatusResponses []gateway.GatewayClassStatus
	UpsertRouteArgs                []UpsertRouteArgs
	DeleteRouteArgs                []gateway.RouteRef
	SnapshotToRequestResponses     []client.UpsertGatewayRequest
}

type UpsertLeafCertificateArgs struct {
	Ref  tls.CertificateRef
	Cert []byte
	Key  []byte
}

type UpsertGatewayArgs struct {
	Ref     gateway.GatewayRef
	Gateway gateway.Gateway
}

type UpsertGatewayClassArgs struct {
	Ref          gateway.GatewayClassRef
	GatewayClass gateway.GatewayClass
}

type UpsertRouteArgs struct {
	Ref   gateway.RouteRef
	Route gateway.Route
}

// NewFakeGatewayManager provides an implementation of
// [gateway.GatewayManager] that can be used in unit tests. It exposes the
// arguments made in function calls in the order they were made. Like
// [FakeBackendTLSManager], it is not natively thread-safe so should be used
// with caution in parallel tests.
func NewFakeGatewayManager() gateway.GatewayManager {
	return &FakeGatewayManager{
		UpsertGatewayArgs:              make([]UpsertGatewayArgs, 0),
		DeleteGatewayArgs:              make([]gateway.GatewayRef, 0),
		IsWatchedGatewayArgs:           make([]gateway.GatewayRef, 0),
		IsWatchedGatewayResponses:      make([]bool, 0),
		UpsertGatewayClassArgs:         make([]UpsertGatewayClassArgs, 0),
		DeleteGatewayClassArgs:         make([]gateway.GatewayClassRef, 0),
		GetGatewayClassStatusArgs:      make([]gateway.GatewayClassRef, 0),
		GetGatewayClassStatusResponses: make([]gateway.GatewayClassStatus, 0),
		UpsertRouteArgs:                make([]UpsertRouteArgs, 0),
		DeleteRouteArgs:                make([]gateway.RouteRef, 0),
		SnapshotToRequestResponses:     make([]client.UpsertGatewayRequest, 0),
	}
}

func (m *FakeGatewayManager) UpsertGateway(ref gateway.GatewayRef, gw gateway.Gateway) {
	m.UpsertGatewayArgs = append(m.UpsertGatewayArgs, UpsertGatewayArgs{
		Ref:     ref,
		Gateway: gw,
	})
}

func (m *FakeGatewayManager) DeleteGateway(ref gateway.GatewayRef) {
	m.DeleteGatewayArgs = append(m.DeleteGatewayArgs, ref)
}

func (m *FakeGatewayManager) IsWatchedGateway(ref gateway.GatewayRef) bool {
	m.IsWatchedGatewayArgs = append(m.IsWatchedGatewayArgs, ref)
	if len(m.IsWatchedGatewayResponses) == 0 {
		return false
	}

	next := m.IsWatchedGatewayResponses[0]
	m.IsWatchedGatewayResponses = m.IsWatchedGatewayResponses[1:]
	return next
}

func (m *FakeGatewayManager) UpsertGatewayClass(ref gateway.GatewayClassRef, gwc gateway.GatewayClass) {
	m.UpsertGatewayClassArgs = append(m.UpsertGatewayClassArgs, UpsertGatewayClassArgs{
		Ref:          ref,
		GatewayClass: gwc,
	})
}

func (m *FakeGatewayManager) DeleteGatewayClass(ref gateway.GatewayClassRef) {
	m.DeleteGatewayClassArgs = append(m.DeleteGatewayClassArgs, ref)
}

func (m *FakeGatewayManager) GetGatewayClassStatus(ref gateway.GatewayClassRef) gateway.GatewayClassStatus {
	m.GetGatewayClassStatusArgs = append(m.GetGatewayClassStatusArgs, ref)
	if len(m.GetGatewayClassStatusResponses) == 0 {
		return gateway.GatewayClassStatusUnknown
	}

	next := m.GetGatewayClassStatusResponses[0]
	m.GetGatewayClassStatusResponses = m.GetGatewayClassStatusResponses[1:]
	return next
}

func (m *FakeGatewayManager) UpsertRoute(ref gateway.RouteRef, r gateway.Route) {
	m.UpsertRouteArgs = append(m.UpsertRouteArgs, UpsertRouteArgs{Ref: ref, Route: r})
}

func (m *FakeGatewayManager) DeleteRoute(ref gateway.RouteRef) {
	m.DeleteRouteArgs = append(m.DeleteRouteArgs, ref)
}

func (m *FakeGatewayManager) SnapshotToRequest() client.UpsertGatewayRequest {
	if len(m.SnapshotToRequestResponses) == 0 {
		return client.UpsertGatewayRequest{}
	}

	next := m.SnapshotToRequestResponses[0]
	m.SnapshotToRequestResponses = m.SnapshotToRequestResponses[1:]
	return next
}
