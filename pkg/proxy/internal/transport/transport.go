package transport

import (
	"context"
	stdtls "crypto/tls"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/sktylr/kubequic/internal/config"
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
	// This mutex is only for the transports map, which is dynamically
	// populated. The core transport and TLS pool are both configured at
	// initialisation time, and either manage their own mutexes in the case of
	// the TLS pool, or are intended to be immutable.
	mu         sync.RWMutex
	transports map[string]*hostTransport

	// The core transport is one that uses the base TLS config, with no host-
	// specific behaviour. In practice, it is intended to be used whenever a
	// backend does not have a specific TLS policy.
	core CloseableTransport
	tls  *tls.Pool
}

// hostTransport stores all of the transports currently in use for a given
// host. Each time a new port is used, a new [portResolution] is stored
// under that port.
type hostTransport struct {
	Default CloseableTransport
	Ports   map[string]portResolution
}

// portResolution describes the transport and TLS source for a given port on a
// given host. The transport may be [hostTransport.Default]. It is used to
// ensure we use the fast path of [Transport.transportForRequest] as much as
// possible.
type portResolution struct {
	Transport CloseableTransport
	Source    tls.ConfigSource
}

// NewTransport creates a new [CloseableTransport] with the given
// [tls.Config].
func NewTransport(base *stdtls.Config) *Transport {
	tlsConf := base.Clone()
	return &Transport{
		tls:        tls.NewPool(tlsConf),
		transports: make(map[string]*hostTransport),
		core:       newTransport(tlsConf),
	}
}

// RoundTrip performs a HTTP request.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	tr, err := t.transportForRequest(req)
	if err != nil {
		return nil, fmt.Errorf("transport: failed to get transport for request: %w", err)
	}

	trace := ctx.RequestTracingFromContext(req.Context())
	trace.UpstreamStart = time.Now()

	res, err := tr.RoundTrip(req)

	trace.UpstreamDuration = time.Since(trace.UpstreamStart)
	if res != nil {
		trace.UpstreamStatus = res.StatusCode
	}

	return res, err
}

// Close closes the connections this transport uses. A Transport is unusable
// after being closed.
func (t *Transport) Close() error {
	if err := t.core.Close(); err != nil {
		return err
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	for _, tr := range t.transports {
		if tr.Default != nil {
			if err := tr.Default.Close(); err != nil {
				return err
			}
		}
		for _, t := range tr.Ports {
			if err := t.Transport.Close(); err != nil {
				return err
			}
		}
	}

	return nil
}

// UpsertTLSPool atomically swaps the content of the TLS pool used for this
// transport. The swap will only take place if the version number supplied is
// greater than the current version the pool has, and will terminate if the
// context supplied is cancelled.
func (t *Transport) UpsertTLSPool(ctx context.Context, pool tls.Configs, version uint64) error {
	l := logger.With(slog.Uint64("version", version))
	l.InfoContext(ctx, "Upserting TLS pool")
	changed, err := t.tls.CompareAndSwapHosts(ctx, pool, version)
	if err != nil {
		return err
	}

	if changed.Size() == 0 {
		return nil
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	// TODO: this is currently a memory leak point, since we don't properly close the transports. Instead, they should be closed once they have completed all in-flight requests.
	// TODO: see if we should swap to an atomic pointer here or similar, there is a possibility (e.g. the cluster wide CA certs are rotated) that ~all of the transports need to be deleted which might become expensive to perform over a single mutex lock.
	changed.ForEach(func(host string) {
		l.DebugContext(ctx, "Evicting transport for service", "svc", host)
		delete(t.transports, host)
	})

	return nil
}

// transportForRequest determines the correct [CloseableTransport] to use for
// the given request. Where necessary, if the backend target uses a custom TLS
// config and does not currently have an entry in the transport cache, we
// create a new one and insert it. Where the backend target has an invalid TLS
// config, we return a [tlsMisconfiguredTransport].
func (t *Transport) transportForRequest(req *http.Request) (CloseableTransport, error) {
	var host, port string
	if !strings.ContainsRune(req.URL.Host, ':') {
		host, port = req.URL.Host, ""
	} else {
		var err error
		host, port, err = net.SplitHostPort(req.URL.Host)
		if err != nil {
			logger.ErrorContext(req.Context(), "Failed to split host from port", "err", err)
			return nil, err
		}
	}

	t.mu.RLock()
	hostTr, ok := t.transports[host]
	if ok {
		if tr, ok := hostTr.Ports[port]; ok {
			t.mu.RUnlock()
			return tr.Transport, nil
		}
	}
	t.mu.RUnlock()

	clientTls, source := t.tls.ConfigForHostAndPort(host, port)
	if source == tls.ConfigSourceBase {
		return t.core, nil
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	hostTr, ok = t.transports[host]
	if !ok {
		hostTr = &hostTransport{
			Ports: make(map[string]portResolution),
		}
		t.transports[host] = hostTr
	}

	// A write may have happened in between locks
	if tr, ok := hostTr.Ports[port]; ok {
		return tr.Transport, nil
	}

	switch source {
	case tls.ConfigSourceHostDefault:
		if hostTr.Default == nil {
			hostTr.Default = newTransport(clientTls)
		}
		hostTr.Ports[port] = portResolution{
			Transport: hostTr.Default,
			Source:    source,
		}
		return hostTr.Default, nil
	case tls.ConfigSourcePort:
		tr := newTransport(clientTls)
		hostTr.Ports[port] = portResolution{
			Transport: tr,
			Source:    source,
		}
		return tr, nil
	case tls.ConfigSourceInvalid:
		tr := &tlsMisconfiguredTransport{}
		hostTr.Ports[port] = portResolution{
			Transport: tr,
			Source:    source,
		}
		return tr, nil
	default:
		// Technically not needed but required to satisfy the compiler
		return t.core, nil
	}
}

// newTransport instantiates a new [CloseableTransport] with the given
// [stdtls.Config]. It uses a different HTTP variant depending on the global
// [config.TransportOption].
func newTransport(conf *stdtls.Config) CloseableTransport {
	logger.Debug("Instantiating transport for service", "transport", config.TransportOption.String())
	switch config.TransportOption {
	case config.TransportHTTP3:
		return &http3.Transport{TLSClientConfig: conf}
	case config.TransportHTTP2:
		return newHTTP2Transport(conf)
	case config.TransportHTTP2Clear:
		return newHTTP2ClearTransport()
	case config.TransportHTTP1:
		return newHTTP1Transport(conf)
	case config.TransportHTTP1Clear:
		return newHTTP1ClearTransport()
	}
	return nil
}
