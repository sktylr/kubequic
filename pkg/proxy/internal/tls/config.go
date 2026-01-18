package tls

import (
	"crypto/x509"
	"maps"
	"strconv"

	"github.com/sktylr/kubequic/internal/sets"
)

const (
	// The config is the base config used when no host-specific config exists.
	ConfigSourceBase ConfigSource = iota
	// The config is for a specific host, but no port-specific config exists.
	ConfigSourceHostDefault
	// The config is for a specific port on a specific host.
	ConfigSourcePort
	// The config provided by the control plane is invalid in some way -
	// typically this means that one or more provided certificates are invalid
	// or otherwise unsuitable.
	ConfigSourceInvalid
)

// ConfigSource indicates where the config came from.
type ConfigSource int8

// A Config stores the ServerName (SNI), SubjectAltNames and the CA pool used
// when connecting to a specific backend. The ServerName is always used as the
// SNI when connecting to the backend, while at least 1 of the SAN's must match
// the certificate presented by the server.
type Config struct {
	ServerName      string
	SubjectAltNames sets.Set[string]
	CAPool          *x509.CertPool
	// Invalid should be used to indicate that the given config is invalid.
	// This is typically used whenever a certificate received from the control
	// plane is invalid.
	Invalid bool
}

// HostConfig defines the TLS config for a single host. The host may have
// specific per-port configs, as well as a default config that is applied
// whenever a more specific port-specific config cannot be matched.
type HostConfig struct {
	Default Config
	Ports   map[uint16]Config
}

// Configs define the global TLS configs on a per-host and per-port basis.
type Configs map[string]HostConfig

type hostConfig struct {
	Ports   map[string]Config
	Default Config
}

// GetConfigForPort retrieves the most specific config for the given port. If
// an exact port matches, its config is returned, otherwise the default config
// is returned. The returned config may be a zero-value.
func (c hostConfig) GetConfigForPort(port string) (Config, ConfigSource) {
	conf, exists := c.Ports[port]
	if !exists {
		source := ConfigSourceHostDefault
		if c.Default.equal(Config{}) {
			source = ConfigSourceBase
		}
		return c.Default, source
	}
	return conf, ConfigSourcePort
}

// Equal compares two [hostConfig]s for equality by comparing their default and
// port-specific configs.
func (c hostConfig) Equal(other hostConfig) bool {
	return c.Default.equal(other.Default) &&
		maps.EqualFunc(c.Ports, other.Ports, Config.equal)
}

// String returns a human-readable representation of the [ConfigSource].
func (s ConfigSource) String() string {
	switch s {
	case ConfigSourceBase:
		return "config source: base"
	case ConfigSourceHostDefault:
		return "config source: host default"
	case ConfigSourcePort:
		return "config source: port"
	case ConfigSourceInvalid:
		return "config source: invalid"
	default:
		return "config source: unknown"
	}
}

// Determines whether two configs are equal. This is currently slightly
// primitive, as it only checks for pointer equality with respect to the CA
// certificate pools.
func (c Config) equal(other Config) bool {
	return c.ServerName == other.ServerName &&
		sets.Equal(c.SubjectAltNames, other.SubjectAltNames) &&
		c.CAPool.Equal(other.CAPool) &&
		c.Invalid == other.Invalid
}

// toInternalConfig converts the per-host and per-port configs into ones
// suitable for internal storage on the [Pool]. The primary conversion that
// takes place is the conversion of the port keys from uint16 to strings. This
// is done since the lookup will be done using strings, so helps to keep
// conversion less frequent.
func (c Configs) toInternalConfig() map[string]hostConfig {
	result := make(map[string]hostConfig, len(c))
	for host, conf := range c {
		hc := hostConfig{
			Ports:   make(map[string]Config, len(conf.Ports)),
			Default: conf.Default,
		}
		for port, pc := range conf.Ports {
			hc.Ports[strconv.FormatUint(uint64(port), 10)] = pc
		}
		result[host] = hc
	}
	return result
}
