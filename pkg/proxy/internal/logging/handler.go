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
	attrs := make([]slog.Attr, 0, 6)
	if ids := ctx.RequestIdentifiersFromContext(c); ids.RemoteAddr != "" {
		attrs = append(attrs,
			slog.String("request_id", ids.ID),
			slog.String("host", ids.Host),
			slog.String("remote_ip", ids.RemoteAddr),
			slog.String("user_agent", ids.UserAgent),
		)
	}
	if route := ctx.ResolvedRouteFromContext(c); route != nil && route.DestinationAddr != "" {
		attrs = append(attrs, slog.String("destination", route.DestinationAddr))
	}
	if gw, err := ctx.GatewaySnapshotFromContext(c); err == nil && gw != nil {
		attrs = append(attrs, slog.Uint64("gateway_version", gw.Version()))
	}
	r.AddAttrs(attrs...)
	return h.Next.Handle(c, r)
}

func (h *contextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &contextHandler{Next: h.Next.WithAttrs(attrs)}
}

func (h *contextHandler) WithGroup(name string) slog.Handler {
	return &contextHandler{Next: h.Next.WithGroup(name)}
}
