package context

import (
	"context"
	"errors"
	"sync/atomic"

	"github.com/sktylr/kubequic/pkg/proxy/internal/gateway"
	"github.com/sktylr/kubequic/pkg/proxy/internal/routing"
)

var (
	errConnectionStateMissing = errors.New("proxy/context: connection state is missing")

	connectionStateKey = connectionStateKeyType{}

	requestStateKey = requestStateKeyType{}
)

type connectionStateKeyType struct{}

type requestStateKeyType struct{}

// connectionState is state scoped across the entire connection.
type connectionState struct {
	// Snapshot is the state of the gateway at the time of connection
	// establishment.
	Snapshot gateway.Snapshot
	// Listener is the listener selected for the connection. It must be set
	// once and only once.
	Listener atomic.Pointer[gateway.Listener]
}

// requestState is scoped across a single HTTP request.
type requestState struct {
	Routing *routing.ResolvedRoute
	ID      string
}

// NewConnectionContext attaches gateway state to the given context to be used
// for a new connection.
func NewConnectionContext(ctx context.Context, ss gateway.Snapshot) context.Context {
	ctx = context.WithValue(ctx, connectionStateKey, &connectionState{Snapshot: ss})
	return ctx
}

// GatewaySnapshotFromContext returns the [gateway.Snapshot] attached to the
// context at connection establishment. If not present, it returns an error.
func GatewaySnapshotFromContext(ctx context.Context) (gateway.Snapshot, error) {
	state, ok := ctx.Value(connectionStateKey).(*connectionState)
	if !ok || state.Snapshot == nil {
		return nil, errConnectionStateMissing
	}
	return state.Snapshot, nil
}

// StoreSelectedListener stores the given listener under the context, returning
// the canonical listener per the connection context.
func StoreSelectedListener(ctx context.Context, ln *gateway.Listener) *gateway.Listener {
	state := ctx.Value(connectionStateKey).(*connectionState)
	if state.Listener.CompareAndSwap(nil, ln) {
		return ln
	}

	// If we didn't win the race to store, then return the currently stored
	// value.
	return state.Listener.Load()
}

// SelectedListenerFromContext extracts the [gateway.Listener] stored in the
// context.
func SelectedListenerFromContext(ctx context.Context) (*gateway.Listener, error) {
	state, ok := ctx.Value(connectionStateKey).(*connectionState)
	if !ok {
		return nil, errConnectionStateMissing
	}
	return state.Listener.Load(), nil
}

// StoreResolvedRoute stores the given routing information in the context.
func StoreResolvedRoute(ctx context.Context, r routing.ResolvedRoute) context.Context {
	req, ok := ctx.Value(requestStateKey).(*requestState)
	if !ok {
		req = &requestState{}
	}
	req.Routing = &r
	return context.WithValue(ctx, requestStateKey, req)
}

// ResolvedRouteFromContext accesses the stored routing information from the
// context.
func ResolvedRouteFromContext(ctx context.Context) *routing.ResolvedRoute {
	return ctx.Value(requestStateKey).(*requestState).Routing
}

// StoreRequestID stores the given request ID in the context, returning a new
// context containing the request ID.
func StoreRequestID(ctx context.Context, rid string) context.Context {
	req, ok := ctx.Value(requestStateKey).(*requestState)
	if !ok {
		req = &requestState{}
	}
	req.ID = rid
	return context.WithValue(ctx, requestStateKey, req)
}

// RequestIDFromContext extracts the request ID from the context.
func RequestIDFromContext(ctx context.Context) string {
	return ctx.Value(requestStateKey).(*requestState).ID
}
