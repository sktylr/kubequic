package tls

import (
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

// A Pool is a dynamic structure that stores TLS configurations for backends.
type Pool struct {
	base  *tls.Config
	hosts atomic.Pointer[maps.ReadonlyMap[string, Config]]
}

func NewPool(base *tls.Config) *Pool {
	return &Pool{base: base}
}

// ConfigForHost returns the TLS client config for a specific host. Where the
// host does not have a custom config, the base config is used.
func (p *Pool) ConfigForHost(host string) *tls.Config {
	config, ok := p.hosts.Load().Get(host)
	if !ok {
		return p.base.Clone()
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
	return custom
}
