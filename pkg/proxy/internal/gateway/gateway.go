package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"sync/atomic"

	"github.com/sktylr/kubequic/pkg/proxy/internal/trie"
)

var (
	ErrUnrecognisedHost      = errors.New("gateway: unrecognised host")
	ErrVersionAlreadyApplied = errors.New("gateway: version already applied")
)

// Gateway stores information about how traffic can access the data plane,
// including which certificates to present to the client depending on the SNI
// in their ClientHello message. We also support a fallback that is used in any
// situation where a more specific hostname match could not be performed.
type Gateway struct {
	certs atomic.Pointer[certificates]
}

// GatewayConfig describes the configuration for the [Gateway]. It determines
// the certificate that will be returned by [Gateway.CertificateForHost].
type GatewayConfig struct {
	// PerHostCertificates associates a single certificate with a host. The
	// host can be an exact match, or feature a wildcard prefix.
	PerHostCertificates map[string]*tls.Certificate
	// Fallback is used whenever a host cannot be matched from the entries in
	// [GatewayConfig.PerHostCertificates]. If nil, no certificate is returned
	// for the host.
	Fallback *tls.Certificate
}

type certificates struct {
	// The certificates that are stored under a hostname pattern.
	Certs trie.ReverseTrie[tls.Certificate]
	// Fallback is used when a more specific match cannot be determined using
	// [certificates.Certs]. It is not mandatory and is only used if no match
	// can be found and it is non-nil.
	Fallback *tls.Certificate
	// Version tracks the current version of the [Gateway] to ensure we can be
	// idempotent when updating the internal state.
	Version uint64
}

// NewGateway instantiates a new [Gateway] object.
func NewGateway() *Gateway {
	gw := &Gateway{}
	gw.certs.Store(&certificates{Certs: trie.NewReverseTrieBuilder[tls.Certificate]().Build()})
	return gw
}

// CertificateForHost finds the [tls.Certificate] that matches the host most
// accurately. Hosts can be matched exactly or by their suffix - exact matches
// carry higher priority and more specific suffixes also carry more weight.
func (g *Gateway) CertificateForHost(host string) (*tls.Certificate, error) {
	conf := g.certs.Load()
	cert, ok := conf.Certs.Find(host)
	if !ok {
		if conf.Fallback != nil {
			return conf.Fallback, nil
		}
		return nil, fmt.Errorf("%w: hostname=%s", ErrUnrecognisedHost, host)
	}
	return cert, nil
}

// CompareAndSwapCertificates atomically performs a wholesale swap of the of
// host->certificate association for this [Gateway]. The swap will only occur
// if the requested version exceeds that which is already stored. Additionally,
// the operation can be cancelled externally by using [context.CancelFunc].
func (g *Gateway) CompareAndSwapCertificates(ctx context.Context, conf GatewayConfig, version uint64) error {
	next := &certificates{
		Version:  version,
		Fallback: conf.Fallback,
	}
	tb := trie.NewReverseTrieBuilder[tls.Certificate]()
	for host, cert := range conf.PerHostCertificates {
		tb.Add(host, cert)
	}
	next.Certs = tb.Build()

	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		old := g.certs.Load()
		if old != nil && old.Version >= version {
			return fmt.Errorf("%w: current version = %d, requested version = %d", ErrVersionAlreadyApplied, old.Version, version)
		}

		if g.certs.CompareAndSwap(old, next) {
			return nil
		}
	}
}
