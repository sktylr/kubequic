package transport

import (
	stdtls "crypto/tls"
	"io"
	"net/http"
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
	tlsConf.InsecureSkipVerify = true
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

// transportForRequest determines the correct [http3.Transport] to use for the
// given request. Where necessary, if the backend target uses a custom TLS
// config and does not currently have an entry in the transport cache, we
// create a new one and insert it.
func (t *Transport) transportForRequest(req *http.Request) CloseableTransport {
	t.mu.RLock()
	tr, ok := t.transports[req.Host]
	t.mu.RUnlock()
	if ok {
		return tr
	}

	tls, hasCustom := t.tls.ConfigForHost(req.Host)
	if !hasCustom {
		return t.core
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	if tr, ok := t.transports[req.Host]; ok {
		// A write may have occurred since
		return tr
	}

	tr = &http3.Transport{TLSClientConfig: tls}
	t.transports[req.Host] = tr
	return tr
}
