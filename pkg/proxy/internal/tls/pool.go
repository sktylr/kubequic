package tls

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	stdmaps "maps"
	"sync/atomic"

	"github.com/sktylr/kubequic/internal/maps"
	"github.com/sktylr/kubequic/internal/sets"
)

var ErrVersionAlreadyApplied = errors.New("tls: version has already been applied")

// A Config stores the ServerName (SNI), SubjectAltNames and the CA pool used
// when connecting to a specific backend. The ServerName is always used as the
// SNI when connecting to the backend, while at least 1 of the SAN's must match
// the certificate presented by the server.
type Config struct {
	ServerName      string
	SubjectAltNames sets.Set[string]
	CAPool          *x509.CertPool
}

type ConfigForHost map[string]Config

type versionedHostMap struct {
	m       *maps.ReadonlyMap[string, config]
	version uint64
}

// A Pool is a dynamic structure that stores TLS configurations for backends.
type Pool struct {
	base  *tls.Config
	hosts atomic.Pointer[versionedHostMap]
}

type config struct {
	ConfigForPort map[string]Config
	Default       Config
}

func NewPool(base *tls.Config) *Pool {
	pool := &Pool{base: base}
	pool.hosts.Store(&versionedHostMap{version: 0, m: maps.NewReadonlyMap(make(map[string]config))})
	return pool
}

// ConfigForHostAndPort returns the TLS client config for a specific host and
// port combination. Where the host does not have a custom config, the base
// config is used, as indicated by the second return value being false. If a
// custom config for the host exists, we then look at the port. A host may have
// custom per-port configs and may also have a global host config. We choose
// the most specific config based on the port, falling back to the base config
// if we cannot match.
func (p *Pool) ConfigForHostAndPort(host, port string) (*tls.Config, bool) {
	hostConfig, ok := p.hosts.Load().m.Get(host)
	if !ok {
		return p.base.Clone(), false
	}

	config := hostConfig.GetConfigForPort(port)

	custom := p.base.Clone()
	custom.ServerName = config.ServerName
	custom.RootCAs = config.CAPool
	// We have to ensure InsecureSkipVerify is true here to disable the default
	// verification that takes place. This does not disable VerifyConnection
	// and ensures the verification does not prematurely exit.
	custom.InsecureSkipVerify = true
	custom.VerifyConnection = func(cs tls.ConnectionState) error {
		leaf := cs.PeerCertificates[0]
		var err error
		config.SubjectAltNames.ForEachUntil(func(s string) bool {
			err = leaf.VerifyHostname(s)
			return err == nil
		})
		return err
	}

	return custom, true
}

// CompareAndSwapHosts atomically performs a wholesale swap of the host map for
// this [Pool]. The swap will only happen if the existing stored pool has a
// version strictly less than the provided version, and will exit if the
// context expires, returning the error from [context.Context.Err]. If the
// requested version is not strictly greater than the current version,
// [ErrVersionAlreadyApplied] will be returned. The return value is a
// [sets.Set] of the hosts whose TLS config was actually updated.
func (p *Pool) CompareAndSwapHosts(ctx context.Context, raw ConfigForHost, version uint64) (sets.Set[string], error) {
	perPortConf := make(map[string]config, len(raw))
	for host, conf := range raw {
		perPortConf[host] = config{
			// TODO: we currently don't actually store the port-specific information
			ConfigForPort: make(map[string]Config),
			Default:       conf,
		}
	}
	next := &versionedHostMap{
		m:       maps.NewReadonlyMap(perPortConf),
		version: version,
	}
	var changed sets.Set[string]
	var curr *versionedHostMap

	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		old := p.hosts.Load()
		if old != nil && old.version >= version {
			return nil, fmt.Errorf("%w: current version = %d, requested version = %d", ErrVersionAlreadyApplied, old.version, version)
		}

		if curr != old {
			changed = sets.NewSimpleSet[string]()
			curr = old
			seenHosts := sets.NewSimpleSet[string]()
			curr.m.ForEach(func(host string, conf config) {
				seenHosts.Add(host)
				newConf, exists := next.m.Get(host)
				if !exists || !newConf.Equal(conf) {
					changed.Add(host)
				}
			})
			next.m.ForEach(func(host string, conf config) {
				if seenHosts.Contains(host) {
					return
				}
				changed.Add(host)
			})
		}

		if p.hosts.CompareAndSwap(old, next) {
			return changed, nil
		}
	}
}

func (c config) GetConfigForPort(port string) Config {
	conf, exists := c.ConfigForPort[port]
	if !exists {
		return c.Default
	}
	return conf
}

func (c config) Equal(other config) bool {
	return c.Default.equal(other.Default) &&
		stdmaps.EqualFunc(c.ConfigForPort, other.ConfigForPort, Config.equal)
}

// Determines whether two configs are equal. This is currently slightly
// primitive, as it only checks for pointer equality with respect to the CA
// certificate pools.
func (c Config) equal(other Config) bool {
	// TODO: improve to actually check the certificate contents.
	return c.ServerName == other.ServerName && sets.Equal(c.SubjectAltNames, other.SubjectAltNames) && c.CAPool == other.CAPool
}
