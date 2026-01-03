package transport

import (
	"context"
	stdtls "crypto/tls"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"

	"github.com/quic-go/quic-go/http3"

	"github.com/sktylr/kubequic/pkg/proxy/internal/tls"
)

var (
	_ http.RoundTripper = &Transport{}
	_ io.Closer         = &Transport{}
)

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
	transports map[string]CloseableTransport

	// The core transport is one that uses the base TLS config, with no host-
	// specific behaviour. In practice, it is intended to be used whenever a
	// backend does not have a specific TLS policy.
	core CloseableTransport
	tls  *tls.Pool
}

// NewTransport creates a new [CloseableTransport] with the given
// [tls.Config].
func NewTransport(base *stdtls.Config) *Transport {
	tlsConf := base.Clone()
	return &Transport{
		tls:        tls.NewPool(tlsConf),
		transports: make(map[string]CloseableTransport),
		core:       &http3.Transport{TLSClientConfig: tlsConf},
	}
}

// RoundTrip performs a HTTP request.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	tr := t.transportForRequest(req)
	return tr.RoundTrip(req)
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
		if err := tr.Close(); err != nil {
			return err
		}
	}

	return nil
}

// UpsertTLSPool atomically swaps the content of the TLS pool used for this
// transport. The swap will only take place if the version number supplied is
// greater than the current version the pool has, and will terminate if the
// context supplied is cancelled.
func (t *Transport) UpsertTLSPool(ctx context.Context, pool tls.Configs, version uint64) error {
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
		delete(t.transports, host)
	})

	return nil
}

// transportForRequest determines the correct [http3.Transport] to use for the
// given request. Where necessary, if the backend target uses a custom TLS
// config and does not currently have an entry in the transport cache, we
// create a new one and insert it.
func (t *Transport) transportForRequest(req *http.Request) CloseableTransport {
	// We have to store transports under the entire Host:Port key since we may
	// have port-dependent TLS configs, which would be attached to individual
	// transports.
	trKey := req.URL.Host
	t.mu.RLock()
	tr, ok := t.transports[trKey]
	t.mu.RUnlock()
	if ok {
		return tr
	}

	var host, port string
	if !strings.ContainsRune(trKey, ':') {
		host, port = trKey, ""
	} else {
		var err error
		host, port, err = net.SplitHostPort(trKey)
		if err != nil {
			// TODO: might want to propagate this up the chain
			return t.core
		}
	}
	clientTls, source := t.tls.ConfigForHostAndPort(host, port)
	if source == tls.ConfigSourceBase {
		return t.core
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if tr, ok := t.transports[trKey]; ok {
		// A write may have occurred since
		return tr
	}

	tr = &http3.Transport{TLSClientConfig: clientTls}
	t.transports[trKey] = tr
	return tr
}
