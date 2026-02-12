package testutil

import "github.com/sktylr/kubequic/pkg/proxy/internal/gateway"

type fakeGatewaySnapshot struct {
	listener *gateway.Listener
	err      error
}

func NewFakeGatewaySnapshot(ln *gateway.Listener, err error) gateway.Snapshot {
	return &fakeGatewaySnapshot{listener: ln, err: err}
}

func (f *fakeGatewaySnapshot) ListenerForHost(_ string) (*gateway.Listener, error) {
	return f.listener, f.err
}

func (f *fakeGatewaySnapshot) Version() uint64 {
	return 0
}
