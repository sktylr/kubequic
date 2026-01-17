package gateway

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync/atomic"

	"github.com/sktylr/kubequic/pkg/proxy/internal/cmp"
	"github.com/sktylr/kubequic/pkg/proxy/internal/routing"
	"github.com/sktylr/kubequic/pkg/proxy/internal/trie"
)

var (
	ErrUnrecognisedHost      = errors.New("gateway: unrecognised host")
	ErrVersionAlreadyApplied = errors.New("gateway: version already applied")
)

var counter atomic.Int32

// Gateway stores information about how traffic can access the data plane,
// including which certificates to present to the client depending on the SNI
// in their ClientHello message. We also support a fallback that is used in any
// situation where a more specific hostname match could not be performed.
type Gateway struct {
	current atomic.Pointer[snapshot]
}

// GatewayConfig describes the configuration for the [Gateway]. It determines
// the certificate that will be returned by [Gateway.CertificateForHost].
type GatewayConfig struct {
	// PerHostListeners associates a single listener config with a host. The
	// host can be an exact match, or feature a wildcard prefix.
	PerHostListeners map[string]*Listener
	// Fallback is used whenever a host cannot be matched from the entries in
	// [GatewayConfig.PerHostListeners]. If nil, no listener is returned for
	// the host.
	Fallback *Listener
}

// Listener represents the config relating to a connection established on a
// specific hostname.
type Listener struct {
	// The certificate the gateway should present to the client.
	Certificate *tls.Certificate
	// The hostname match the listener matches against. For the purposes of
	// kubequic, we only consider the hostname when keying listeners since we
	// only support HTTPS and port information is not available on the
	// dataplane. Therefore we consider the hostname to be unique per listener.
	hostname  string
	hnMatcher cmp.StringMatcher
}

// Snapshot is a snapshot of the current [Gateway] state.
type Snapshot interface {
	// ListenerForHost find the [Listener] that matches the host most
	// accurately. Hosts can be matched exactly or by their suffix - exact
	// matches carry higher priority and more specific suffixes also carry more
	// weight.
	ListenerForHost(host string) (*Listener, error)
	// ResolveDestination applies the rules specified in this [Snapshot] to
	// identify the single destination target for the given request. If no
	// destination exists, the boolean value will return false.
	ResolveDestination(req *http.Request, ln *Listener) (routing.ResolvedRoute, bool)
}

// snapshot records the rules in the gateway.
type snapshot struct {
	// The listeners that are stored under a hostname pattern.
	Listeners trie.ReverseTrie[Listener]
	// Version tracks the current version of the [Gateway] to ensure we can be
	// idempotent when updating the internal state.
	Version uint64
}

// NewGateway instantiates a new [Gateway] object.
func NewGateway() *Gateway {
	gw := &Gateway{}
	gw.current.Store(&snapshot{Listeners: trie.NewReverseTrieBuilder[Listener]().Build()})
	return gw
}

// Snapshot returns the rules of the gateway at the current time. The result is
// immutable but any subsequent calls may produce different rules. It should be
// persisted over the entire connection, which may involve more than 1 HTTP
// request since TLS and QUIC connections can contain more than 1 HTTP request.
func (g *Gateway) Snapshot() Snapshot {
	return g.current.Load()
}

// CompareAndSwapListeners atomically performs a wholesale swap of the host->
// listener association for this [Gateway]. The swap will only occur if the
// requested version exceeds that which is already stored. Additionally, the
// operation can be cancelled externally by using [context.CancelFunc].
func (g *Gateway) CompareAndSwapListeners(ctx context.Context, conf GatewayConfig, version uint64) error {
	next := &snapshot{Version: version}
	tb := trie.NewReverseTrieBuilder[Listener]()
	for host, ln := range conf.PerHostListeners {
		if strings.HasPrefix(host, "*.") {
			ln.hnMatcher = cmp.NewSuffixMatcher(host[1:])
		} else {
			ln.hnMatcher = cmp.NewExactMatcher(host)
		}
		tb.Add(host, ln)
	}
	if conf.Fallback != nil {
		conf.Fallback.hnMatcher = cmp.NewWildcardMatcher()
		tb.AddFallback(conf.Fallback)
	}
	next.Listeners = tb.Build()

	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		old := g.current.Load()
		if old != nil && old.Version >= version {
			return fmt.Errorf("%w: current version = %d, requested version = %d", ErrVersionAlreadyApplied, old.Version, version)
		}

		if g.current.CompareAndSwap(old, next) {
			return nil
		}
	}
}

func (s *snapshot) ListenerForHost(host string) (*Listener, error) {
	ln, ok := s.Listeners.Find(host)
	if !ok {
		return nil, fmt.Errorf("%w: hostname=%s", ErrUnrecognisedHost, host)
	}
	return ln, nil
}

func (s *snapshot) ResolveDestination(req *http.Request, ln *Listener) (routing.ResolvedRoute, bool) {
	c := counter.Add(1)
	if c%2 == 0 {
		fmt.Println("Choosing to route the request")
		return routing.ResolvedRoute{DestinationAddr: "backend-service.default:8443"}, true
	}
	fmt.Println("Choosing to not route the request")
	return routing.ResolvedRoute{}, false
}

// MatchesHost indicates whether the given host matches the listener's hostname
// rule. It is intended to be used to verify that the Host header matches the
// listener after the TLS handshake.
func (l *Listener) MatchesHost(host string) bool {
	return l.hnMatcher.Matches(host)
}
