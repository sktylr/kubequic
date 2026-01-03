package tls

import (
	"crypto/x509"
	"maps"

	"github.com/sktylr/kubequic/internal/sets"
)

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

type hostConfig struct {
	Ports   map[string]Config
	Default Config
}

// GetConfigForPort retrieves the most specific config for the given port. If
// an exact port matches, its config is returned, otherwise the default config
// is returned. The returned config may be a zero-value.
func (c hostConfig) GetConfigForPort(port string) Config {
	conf, exists := c.Ports[port]
	if !exists {
		return c.Default
	}
	return conf
}

// Equal compares two [hostConfig]s for equality by comparing their default and
// port-specific configs.
func (c hostConfig) Equal(other hostConfig) bool {
	return c.Default.equal(other.Default) &&
		maps.EqualFunc(c.Ports, other.Ports, Config.equal)
}

// Determines whether two configs are equal. This is currently slightly
// primitive, as it only checks for pointer equality with respect to the CA
// certificate pools.
func (c Config) equal(other Config) bool {
	// TODO: improve to actually check the certificate contents.
	return c.ServerName == other.ServerName && sets.Equal(c.SubjectAltNames, other.SubjectAltNames) && c.CAPool == other.CAPool
}
