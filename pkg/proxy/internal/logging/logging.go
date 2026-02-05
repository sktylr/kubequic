package logging

import (
	"context"
	"log"
	"log/slog"
	"os"

	ctx "github.com/sktylr/kubequic/pkg/proxy/internal/context"
)

var base = slog.New(
	slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}),
)

// Logger returns the base logger to be used in the proxy.
func Logger() *slog.Logger {
	return base
}

// Named returns a logger with the given name.
func Named(name string) *slog.Logger {
	return Logger().With("component", name)
}

// StdLogger returns a [log.Logger] that is derived from [Logger] and is
// compatible with older libraries.
func StdLogger(level slog.Level) *log.Logger {
	return slog.NewLogLogger(base.Handler(), level)
}

// WithContext injects context attributes into the logger.
func WithContext(c context.Context, logger *slog.Logger) *slog.Logger {
	rid := ctx.RequestIDFromContext(c)
	if rid != "" {
		return logger.With("request_id", rid)
	}
	return logger
}
