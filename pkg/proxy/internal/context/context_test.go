package context

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sktylr/kubequic/pkg/proxy/internal/gateway"
	"github.com/sktylr/kubequic/pkg/proxy/internal/routing"
)

type fakeSnapshot struct{}

func (f *fakeSnapshot) ListenerForHost(_ string) (*gateway.Listener, error) {
	return nil, nil
}

func TestGatewaySnapshot(t *testing.T) {
	t.Run("round-trip", func(t *testing.T) {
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

	t.Run("missing snapshot returns error", func(t *testing.T) {
		if _, err := GatewaySnapshotFromContext(t.Context()); err == nil {
			t.Fatal("expected error when snapshot is missing")
		}
	})
}

func TestSelectedListener(t *testing.T) {
	ctx := NewConnectionContext(t.Context(), &fakeSnapshot{})

	t.Run("store listener sets canonical listener", func(t *testing.T) {
		ln := &gateway.Listener{}
		canonical := StoreSelectedListener(ctx, ln)

		got, err := SelectedListenerFromContext(ctx)
		if err != nil {
			t.Fatalf("unexpected error = %+v", err)
		}
		if got != canonical {
			t.Fatal("expected canonical listener to be returned")
		}
	})

	t.Run("losing a race returns existing canonical listener", func(t *testing.T) {
		ln1 := &gateway.Listener{}
		ln2 := &gateway.Listener{}

		canonical1 := StoreSelectedListener(ctx, ln1)
		canonical2 := StoreSelectedListener(ctx, ln2)

		if canonical2 != canonical1 {
			t.Fatal("expected second store to return first canonical listener")
		}
		got, err := SelectedListenerFromContext(ctx)
		if err != nil {
			t.Fatalf("unexpected error = %+v", err)
		}
		if got != canonical1 {
			t.Fatal("expected SelectedListenerFromContext to return first canonical listener")
		}
	})

	t.Run("returns error when context has not been initialised", func(t *testing.T) {
		ln, err := SelectedListenerFromContext(t.Context())
		if !errors.Is(err, errConnectionStateMissing) {
			t.Fatalf("err = %+v, wanted %+v", err, errConnectionStateMissing)
		}
		if ln != nil {
			t.Fatalf("ln = %+v, wanted <nil>", ln)
		}
	})
}

func TestResolvedRoute(t *testing.T) {
	t.Run("round-trip", func(t *testing.T) {
		ctx := NewRequestContext(context.Background(), nil)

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

func TestRequestID(t *testing.T) {
	t.Run("round-trip", func(t *testing.T) {
		rid := "my-request-id"
		ctx := NewRequestContext(context.Background(), &RequestTracing{ID: rid})

		got := RequestIDFromContext(ctx)
		if got != rid {
			t.Fatalf("expected %s, got %s", rid, got)
		}
	})

	t.Run("panics if missing", func(t *testing.T) {
		defer func() {
			if r := recover(); r == nil {
				t.Fatal("expected panic when request state is missing")
			}
		}()

		_ = RequestIDFromContext(context.Background())
	})
}

func TestRequestTracing(t *testing.T) {
	t.Run("round trip", func(t *testing.T) {
		tr := &RequestTracing{
			Start:            time.Now(),
			UpstreamStart:    time.Now().Add(time.Millisecond),
			UpstreamDuration: 100 * time.Millisecond,
			TotalDuration:    102 * time.Millisecond,
		}
		ctx := NewRequestContext(context.Background(), tr)

		got := RequestTracingFromContext(ctx)
		if got != tr || *got != *tr {
			t.Fatalf("got = %+v, wanted %+v", got, tr)
		}
	})
}
