package context

import (
	"context"
	"errors"
	"sync/atomic"
	"time"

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
	Routing     *routing.ResolvedRoute
	Tracing     *RequestTracing
	Identifiers RequestIdentifiers
}

// RequestTracing tracks metrics regarding a request's lifecycle within the
// reverse proxy.
type RequestTracing struct {
	Start            time.Time
	TotalDuration    time.Duration
	UpstreamStart    time.Time
	UpstreamDuration time.Duration
	UpstreamStatus   int
}

// RequestIdentifiers contains identifiers relating to the request, such as IP
// address, ID and User-Agent.
type RequestIdentifiers struct {
	ID         string
	UserAgent  string
	RemoteAddr string
	Host       string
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

// NewRequestContext initialises the context needed for a request.
func NewRequestContext(ctx context.Context, tracing *RequestTracing, ids RequestIdentifiers) context.Context {
	state := &requestState{
		Identifiers: ids,
		Tracing:     tracing,
	}
	return context.WithValue(ctx, requestStateKey, state)
}

// StoreResolvedRoute stores the given routing information in the context.
func StoreResolvedRoute(ctx context.Context, r routing.ResolvedRoute) context.Context {
	req := ctx.Value(requestStateKey).(*requestState)
	req.Routing = &r
	return context.WithValue(ctx, requestStateKey, req)
}

// ResolvedRouteFromContext accesses the stored routing information from the
// context.
func ResolvedRouteFromContext(ctx context.Context) *routing.ResolvedRoute {
	state, ok := ctx.Value(requestStateKey).(*requestState)
	if !ok {
		return nil
	}
	return state.Routing
}

// RequestIdentifiersFromContext extracts the request identifiers, such as ID
// and user agent, from the context.
func RequestIdentifiersFromContext(ctx context.Context) RequestIdentifiers {
	state, ok := ctx.Value(requestStateKey).(*requestState)
	if !ok {
		return RequestIdentifiers{}
	}
	return state.Identifiers
}

// RequestTracingFromContext returns the [RequestTracing] associated with the
// given request from the context.
func RequestTracingFromContext(ctx context.Context) *RequestTracing {
	state, ok := ctx.Value(requestStateKey).(*requestState)
	if !ok {
		return nil
	}
	return state.Tracing
}
