package transport

import (
	"context"
	stdtls "crypto/tls"
	"io"
	"sync"

	"github.com/quic-go/quic-go/http3"
	"github.com/sktylr/kubequic/internal/config"
	"github.com/sktylr/kubequic/pkg/proxy/internal/tls"
)

// transportResolver defines an interface that is used to resolve the
// [CloseableTransport] to be used to conduct a request.
type transportResolver interface {
	io.Closer
	// TransportForRequest returns a non-nil [CloseableTransport] given the
	// (host, port) pair. It may save the returned value for future usage.
	TransportForRequest(host, port string) CloseableTransport
	// UpsertTLSPool applies the new [tls.Configs] to the resolver's TLS
	// source.
	UpsertTLSPool(ctx context.Context, pool tls.Configs, version uint64) error
}

// cachedResolver is an implementation of [transportResolver] that caches
// transport for future use. Transports are also evicted when handling
// [transportResolver.UpsertTLSPool].
type cachedResolver struct {
	tls *tls.Pool
	// mu restricts reads and writes over transports. It is not intended for
	// use with tls.
	mu         sync.RWMutex
	transports map[string]*hostTransport
}

// singleUseResolver is a [transportResolver] implementation that does not re-
// use connections.
type singleUseResolver struct {
	tls *tls.Pool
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

// newCachedResolver instantiates a new [transportResolver] that caches
// transports for re-use.
func newCachedResolver(conf *stdtls.Config) *cachedResolver {
	return &cachedResolver{
		transports: make(map[string]*hostTransport),
		tls:        tls.NewPool(conf.Clone()),
	}
}

// newSingleUseResolver instantiates a new [transportResolver] that does not
// cache transports for future use.
func newSingleUseResolver(conf *stdtls.Config) *singleUseResolver {
	return &singleUseResolver{tls: tls.NewPool(conf.Clone())}
}

func (c *cachedResolver) TransportForRequest(host, port string) CloseableTransport {
	c.mu.RLock()
	hostTr, ok := c.transports[host]
	if ok {
		if tr, ok := hostTr.Ports[port]; ok {
			c.mu.RUnlock()
			return tr.Transport
		}
	}
	c.mu.RUnlock()

	clientTls, source := c.tls.ConfigForHostAndPort(host, port)
	if source == tls.ConfigSourceBase {
		return &tlsMisconfiguredTransport{}
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	hostTr, ok = c.transports[host]
	if !ok {
		hostTr = &hostTransport{
			Ports: make(map[string]portResolution),
		}
		c.transports[host] = hostTr
	}

	// A write may have happened in between locks
	if tr, ok := hostTr.Ports[port]; ok {
		return tr.Transport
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
		return hostTr.Default
	case tls.ConfigSourcePort:
		tr := newTransport(clientTls)
		hostTr.Ports[port] = portResolution{
			Transport: tr,
			Source:    source,
		}
		return tr
	case tls.ConfigSourceInvalid:
		tr := &tlsMisconfiguredTransport{}
		hostTr.Ports[port] = portResolution{
			Transport: tr,
			Source:    source,
		}
		return tr
	default:
		// Technically not needed but required to satisfy the compiler
		return &tlsMisconfiguredTransport{}
	}
}

func (c *cachedResolver) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()

	for _, tr := range c.transports {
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

func (c *cachedResolver) UpsertTLSPool(ctx context.Context, pool tls.Configs, version uint64) error {
	changed, err := c.tls.CompareAndSwapHosts(ctx, pool, version)
	if err != nil {
		return err
	}

	if changed.Size() == 0 {
		return nil
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	// TODO: this is currently a memory leak point, since we don't properly close the transports. Instead, they should be closed once they have completed all in-flight requests.
	// TODO: see if we should swap to an atomic pointer here or similar, there is a possibility (e.g. the cluster wide CA certs are rotated) that ~all of the transports need to be deleted which might become expensive to perform over a single mutex lock.
	changed.ForEach(func(host string) {
		delete(c.transports, host)
	})

	return nil
}

func (r *singleUseResolver) TransportForRequest(host, port string) CloseableTransport {
	clientTls, source := r.tls.ConfigForHostAndPort(host, port)

	switch source {
	case tls.ConfigSourceHostDefault, tls.ConfigSourcePort:
		return newTransport(clientTls)
	default:
		return &tlsMisconfiguredTransport{}
	}
}

func (r *singleUseResolver) Close() error {
	return nil
}

func (r *singleUseResolver) UpsertTLSPool(ctx context.Context, pool tls.Configs, version uint64) error {
	_, err := r.tls.CompareAndSwapHosts(ctx, pool, version)
	return err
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
