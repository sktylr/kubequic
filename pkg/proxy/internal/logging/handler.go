package logging

import (
	"context"
	"log/slog"

	ctx "github.com/sktylr/kubequic/pkg/proxy/internal/context"
)

// contextHandler implements [slog.Handler] and provides a context-aware
// wrapper around another [slog.Handler].
type contextHandler struct {
	Next slog.Handler
}

func (h *contextHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.Next.Enabled(ctx, level)
}

func (h *contextHandler) Handle(c context.Context, r slog.Record) error {
	if rid := ctx.RequestIDFromContext(c); rid != "" {
		r.AddAttrs(slog.String("request_id", rid))
	}
	if route := ctx.ResolvedRouteFromContext(c); route != nil && route.DestinationAddr != "" {
		r.AddAttrs(slog.String("destination", route.DestinationAddr))
	}
	if gw, err := ctx.GatewaySnapshotFromContext(c); err == nil && gw != nil {
		r.AddAttrs(slog.Uint64("gateway_version", gw.Version()))
	}
	return h.Next.Handle(c, r)
}

func (h *contextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &contextHandler{Next: h.Next.WithAttrs(attrs)}
}

func (h *contextHandler) WithGroup(name string) slog.Handler {
	return &contextHandler{Next: h.Next.WithGroup(name)}
}
