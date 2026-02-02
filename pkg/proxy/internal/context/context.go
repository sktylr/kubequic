package context

import (
	"context"
	"errors"

	"github.com/sktylr/kubequic/pkg/proxy/internal/gateway"
	"github.com/sktylr/kubequic/pkg/proxy/internal/routing"
)

var (
	gatewaySnapshotKey        = gatewaySnapshotKeyType{}
	errGatewaySnapshotMissing = errors.New("proxy/context: gateway is missing. This is unexpected")

	selectedListenerKey = selectedListenerKeyType{}

	routingContextKey = routingContextKeyType{}
)

type gatewaySnapshotKeyType struct{}

type selectedListenerKeyType struct{}

type routingContextKeyType struct{}

// NewConnectionContext attaches gateway state to the given context to be used
// for a new connection.
func NewConnectionContext(ctx context.Context, ss gateway.Snapshot) context.Context {
	ln := &gateway.Listener{}
	ctx = context.WithValue(ctx, gatewaySnapshotKey, ss)
	ctx = context.WithValue(ctx, selectedListenerKey, ln)
	return ctx
}

// GatewaySnapshotFromContext returns the [gateway.Snapshot] attached to the
// context at connection establishment. If not present, it returns an error.
func GatewaySnapshotFromContext(ctx context.Context) (gateway.Snapshot, error) {
	ss, ok := ctx.Value(gatewaySnapshotKey).(gateway.Snapshot)
	if !ok {
		return nil, errGatewaySnapshotMissing
	}
	return ss, nil
}

// StoreSelectedListener stores the given listener under the context.
func StoreSelectedListener(ctx context.Context, ln *gateway.Listener) {
	// We can't directly mutate the context, however by storing a pointer
	// to the listener, we can mutate the listener itself by pointer
	// re-assignment. This ensures that the listener context is persisted
	// across the entire connection.
	selectedLn := ctx.Value(selectedListenerKey).(*gateway.Listener)
	*selectedLn = *ln
}

// SelectedListenerFromContext extracts the [gateway.Listener] stored in the
// context.
func SelectedListenerFromContext(ctx context.Context) *gateway.Listener {
	return ctx.Value(selectedListenerKey).(*gateway.Listener)
}

// StoreResolvedRoute stores the given routing information in the context.
func StoreResolvedRoute(ctx context.Context, r routing.ResolvedRoute) context.Context {
	return context.WithValue(ctx, routingContextKey, &r)
}

// ResolvedRouteFromContext accesses the stored routing information from the
// context.
func ResolvedRouteFromContext(ctx context.Context) *routing.ResolvedRoute {
	return ctx.Value(routingContextKey).(*routing.ResolvedRoute)
}
