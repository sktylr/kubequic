package tls

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/sktylr/kubequic/internal/maps"
	"github.com/sktylr/kubequic/internal/sets"
)

var ErrVersionAlreadyApplied = errors.New("tls: version has already been applied")

type versionedHostMap struct {
	m       *maps.ReadonlyMap[string, hostConfig]
	version uint64
}

// A Pool is a dynamic structure that stores TLS configurations for backends.
type Pool struct {
	base  *tls.Config
	hosts atomic.Pointer[versionedHostMap]
}

func NewPool(base *tls.Config) *Pool {
	pool := &Pool{base: base}
	pool.hosts.Store(&versionedHostMap{version: 0, m: maps.NewReadonlyMap(make(map[string]hostConfig))})
	return pool
}

// ConfigForHostAndPort returns the TLS client config for a specific host and
// port combination. The source of the config is given as the second return
// value. Where the host does not have a custom config, the base config is
// used. If a custom config exists for the host, it is used unless a custom
// config for the requested port on the given host exists, which takes
// precedence. In some situations, the host may not have a default config
// despite having port-specific configs, in which case we fallback to the
// base config.
func (p *Pool) ConfigForHostAndPort(host, port string) (*tls.Config, ConfigSource) {
	hostConfig, ok := p.hosts.Load().m.Get(host)
	if !ok {
		return p.base.Clone(), ConfigSourceBase
	}

	config, source := hostConfig.GetConfigForPort(port)
	if source == ConfigSourceBase {
		return p.base.Clone(), source
	}
	if config.Invalid {
		return p.base.Clone(), ConfigSourceInvalid
	}

	custom := p.base.Clone()
	custom.ServerName = config.ServerName
	custom.RootCAs = config.CAPool
	custom.InsecureSkipVerify = false
	sans := config.SubjectAltNames
	if sans == nil || sans.Size() == 0 {
		// Where a Hostname and SANs are included on a config, the hostname
		// should only be used as an SNI for connecting to the backend and at
		// least 1 of the SANs must be verified by the cert presented. Where
		// there are no SANs, the hostname is used both as the SNI and as the
		// only verification point.
		sans = sets.NewSimpleSetOf(config.ServerName)
	}
	custom.VerifyConnection = func(cs tls.ConnectionState) error {
		leaf := cs.PeerCertificates[0]
		var err error
		sans.ForEachUntil(func(s string) bool {
			err = leaf.VerifyHostname(s)
			return err == nil
		})
		return err
	}

	return custom, source
}

// CompareAndSwapHosts atomically performs a wholesale swap of the host map for
// this [Pool]. The swap will only happen if the existing stored pool has a
// version strictly less than the provided version, and will exit if the
// context expires, returning the error from [context.Context.Err]. If the
// requested version is not strictly greater than the current version,
// [ErrVersionAlreadyApplied] will be returned. The return value is a
// [sets.Set] of the hosts whose TLS config was actually updated.
func (p *Pool) CompareAndSwapHosts(ctx context.Context, raw Configs, version uint64) (sets.Set[string], error) {
	next := &versionedHostMap{
		m:       maps.NewReadonlyMap(raw.toInternalConfig()),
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
			curr.m.ForEach(func(host string, conf hostConfig) {
				seenHosts.Add(host)
				newConf, exists := next.m.Get(host)
				if !exists || !newConf.Equal(conf) {
					changed.Add(host)
				}
			})
			next.m.ForEach(func(host string, conf hostConfig) {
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
