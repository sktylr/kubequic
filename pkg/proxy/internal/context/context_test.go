package context

import (
	"context"
	"testing"

	"github.com/sktylr/kubequic/pkg/proxy/internal/gateway"
	"github.com/sktylr/kubequic/pkg/proxy/internal/routing"
)

type fakeSnapshot struct{}

func (f *fakeSnapshot) ListenerForHost(_ string) (*gateway.Listener, error) {
	return nil, nil
}

func TestNewConnectionContext(t *testing.T) {
	t.Run("initializes gateway snapshot", func(t *testing.T) {
		fake := &fakeSnapshot{}
		ctx := NewConnectionContext(t.Context(), fake)

		ss, err := GatewaySnapshotFromContext(ctx)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ss != fake {
			t.Fatalf("expected fake snapshot to be stored, got = %v, wanted %v", ss, fake)
		}
	})

	t.Run("initializes selected listener", func(t *testing.T) {
		ctx := NewConnectionContext(t.Context(), &fakeSnapshot{})

		ln := SelectedListenerFromContext(ctx)
		if ln == nil {
			t.Fatal("expected listener to be non-nil")
		}
	})
}

func TestSelectedListener(t *testing.T) {
	t.Run("returns previously stored listener", func(t *testing.T) {
		ctx := NewConnectionContext(t.Context(), &fakeSnapshot{})
		initial := SelectedListenerFromContext(ctx)

		ln := &gateway.Listener{}
		StoreSelectedListener(ctx, ln)

		after := SelectedListenerFromContext(ctx)

		if initial != after {
			t.Fatal("expected same listener pointer after mutation")
		}
		if *after != *ln {
			t.Fatal("expected listener contents to be overwritten")
		}
	})

	t.Run("panics if missing", func(t *testing.T) {
		defer func() {
			if r := recover(); r == nil {
				t.Fatal("expected panic when listener is missing")
			}
		}()

		_ = SelectedListenerFromContext(context.Background())
	})
}

func TestResolvedRoute(t *testing.T) {
	t.Run("round-trip", func(t *testing.T) {
		ctx := context.Background()

		route := routing.ResolvedRoute{DestinationAddr: "this-one-please"}
		ctx = StoreResolvedRoute(ctx, route)

		got := ResolvedRouteFromContext(ctx)
		if got == nil || *got != route {
			t.Fatalf("expected %v, got %v", route, got)
		}
	})

	t.Run("panics if missing", func(t *testing.T) {
		defer func() {
			if r := recover(); r == nil {
				t.Fatal("expected panic when resolved route is missing")
			}
		}()

		_ = ResolvedRouteFromContext(context.Background())
	})
}
