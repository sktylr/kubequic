package transport

import (
	"context"
	stdtls "crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"time"

	ctx "github.com/sktylr/kubequic/pkg/proxy/internal/context"
	"github.com/sktylr/kubequic/pkg/proxy/internal/logging"
	"github.com/sktylr/kubequic/pkg/proxy/internal/tls"
)

var (
	_ http.RoundTripper = &Transport{}
	_ io.Closer         = &Transport{}
)

var logger = logging.Named("transport")

// Type CloseableTransport is an interface representing the ability to make a
// [http.Request] and receive a [http.Response]. It should be closed after use.
type CloseableTransport interface {
	http.RoundTripper
	io.Closer
}

type Transport struct {
	resolver transportResolver
}

// TransportConfig defines config options for the [Transport].
type TransportConfig struct {
	// BaseTLS is the TLS that all configs are drawn from. Note that the exact
	// config described here will never be used to establish a connection, as
	// it will be cloned and relevant CA, SNI and SAN fields added as necessary
	// on a per-service basis.
	BaseTLS *stdtls.Config
	// DisableCache disables transport-level caching, meaning transport objects
	// are instantiated on demand for each request. It is not recommended to
	// disable caching.
	DisableCache bool
}

// NewTransport creates a new [CloseableTransport] with the given
// [tls.Config].
func NewTransport(conf TransportConfig) *Transport {
	var resolver transportResolver
	if conf.DisableCache {
		logger.Info("Configuring transport without cache")
		resolver = newSingleUseResolver(conf.BaseTLS)
	} else {
		logger.Info("Configuring transport with cache")
		resolver = newCachedResolver(conf.BaseTLS)
	}
	return &Transport{resolver: resolver}
}

// RoundTrip performs a HTTP request.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	var host, port string
	if !strings.ContainsRune(req.URL.Host, ':') {
		host, port = req.URL.Host, ""
	} else {
		var err error
		host, port, err = net.SplitHostPort(req.URL.Host)
		if err != nil {
			logger.ErrorContext(req.Context(), "Failed to split host from port", "err", err)
			return nil, fmt.Errorf("transport: failed to get transport for request: %w", err)
		}
	}

	tr := t.resolver.TransportForRequest(host, port)
	trace := ctx.RequestTracingFromContext(req.Context())

	req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		GotFirstResponseByte: func() {
			trace.UpstreamDuration = time.Since(trace.UpstreamStart)
		},
	}))

	trace.UpstreamStart = time.Now()
	res, err := tr.RoundTrip(req)

	if res != nil {
		trace.UpstreamStatus = res.StatusCode
	}

	return res, err
}

// Close closes the connections this transport uses. A Transport is unusable
// after being closed.
func (t *Transport) Close() error {
	return t.resolver.Close()
}

// UpsertTLSPool atomically swaps the content of the TLS pool used for this
// transport. The swap will only take place if the version number supplied is
// greater than the current version the pool has, and will terminate if the
// context supplied is cancelled.
func (t *Transport) UpsertTLSPool(ctx context.Context, pool tls.Configs, version uint64) error {
	l := logger.With(slog.Uint64("version", version))
	l.InfoContext(ctx, "Upserting TLS pool")
	return t.resolver.UpsertTLSPool(ctx, pool, version)
}
