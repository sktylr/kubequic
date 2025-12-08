package tls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"sync/atomic"

	"github.com/sktylr/kubequic/internal/maps"
	"github.com/sktylr/kubequic/internal/sets"
)

// A Config stores the ServerName (SNI), SubjectAltNames and the CA pool used
// when connecting to a specific backend. The ServerName is always used as the
// SNI when connecting to the backend, while at least 1 of the SAN's must match
// the certificate presented by the server.
type Config struct {
	ServerName      string
	SubjectAltNames *sets.Set[string]
	CAPool          *x509.CertPool
}

type versionedHostMap struct {
	m       *maps.ReadonlyMap[string, Config]
	version uint64
}

// A Pool is a dynamic structure that stores TLS configurations for backends.
type Pool struct {
	base  *tls.Config
	hosts atomic.Pointer[versionedHostMap]
}

func NewPool(base *tls.Config) *Pool {
	pool := &Pool{base: base}
	pool.hosts.Store(&versionedHostMap{version: 0, m: maps.NewReadonlyMap(make(map[string]Config))})
	return pool
}

// ConfigForHost returns the TLS client config for a specific host. Where the
// host does not have a custom config, the base config is used, as indicated by
// the second return value being false.
func (p *Pool) ConfigForHost(host string) (*tls.Config, bool) {
	config, ok := p.hosts.Load().m.Get(host)
	if !ok {
		return p.base.Clone(), false
	}

	custom := p.base.Clone()
	custom.ServerName = config.ServerName
	custom.RootCAs = config.CAPool
	custom.InsecureSkipVerify = false
	custom.VerifyConnection = func(cs tls.ConnectionState) error {
		leaf := cs.PeerCertificates[0]
		var err error
		config.SubjectAltNames.ForEach(func(s string) {
			if err = leaf.VerifyHostname(s); err == nil {
				return
			}
		})
		return err
	}

	return custom, true
}

// CompareAndSwapHosts atomically performs a wholesale swap of the host map for
// this [Pool]. The swap will only happen if the existing stored pool has a
// version strictly less than the provided version, and will exit if the
// context expires, returning the error from [context.Context.Err].
func (p *Pool) CompareAndSwapHosts(ctx context.Context, raw map[string]Config, version uint64) error {
	next := &versionedHostMap{
		m:       maps.NewReadonlyMap(raw),
		version: version,
	}

	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}

		old := p.hosts.Load()
		if old != nil && old.version >= version {
			// Change has already been applied, or is outdated
			return nil
		}

		if p.hosts.CompareAndSwap(old, next) {
			return nil
		}
	}
}
