package http

import (
	"context"
	"crypto/tls"
	"log"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

type ConnPool struct {
	clients []*http.Client
	next    atomic.Uint64
	n       uint64
}

// NewConnPool instantiates a [ConnPool] with n clients, each with the given
// TLS config. The TLS config will be updated to ensure that HTTP/3 is the only
// accepted protocol during ALPN.
func NewConnPool(clientConf *tls.Config, n int, dnsOverrides []string) *ConnPool {
	clients := make([]*http.Client, n)
	clientConf = clientConf.Clone()
	clientConf.NextProtos = []string{"h3"}

	overrides := parseDNSOverrides(dnsOverrides)

	for i := range n {
		tr := &http3.Transport{
			TLSClientConfig: clientConf,
			QUICConfig: &quic.Config{
				MaxIdleTimeout:        30 * time.Second,
				KeepAlivePeriod:       10 * time.Second,
				MaxIncomingStreams:    1000,
				MaxIncomingUniStreams: 1000,
			},
			Dial: func(ctx context.Context, addr string, tlsCfg *tls.Config, cfg *quic.Config) (*quic.Conn, error) {
				if got, ok := overrides[addr]; ok {
					addr = got
				}

				udpAddr, err := net.ResolveUDPAddr("udp", addr)
				if err != nil {
					return nil, err
				}

				return quic.DialAddrEarly(ctx, udpAddr.String(), tlsCfg, cfg)
			},
		}
		clients[i] = &http.Client{
			Transport: tr,
			// Explicitly setting this to zero indicates that there is no
			// timeout. On the underlying QUIC config, we manage our own
			// timeouts.
			Timeout: 0,
		}
	}

	return &ConnPool{clients: clients, n: uint64(n)}
}

// Next returns the next available client to use. Clients are selected in a
// linear fashion with wraparound.
func (p *ConnPool) Next() *http.Client {
	next := p.next.Add(1)
	return p.clients[next%p.n]
}

// parseDNSOverrides converts a slice of strings of the form
// "<host>:<port>:<override>:<port>" into a map of DNS overrides.
func parseDNSOverrides(overrides []string) map[string]string {
	if overrides == nil {
		return make(map[string]string)
	}

	out := make(map[string]string, len(overrides))
	for _, o := range overrides {
		parts := strings.Split(o, ":")
		if len(parts) != 4 {
			log.Fatalf(`DNS override %s is not of the form "<host>:<port>:<override>:<port>"\n`, o)
		}
		host, override := parts[0]+":"+parts[1], parts[2]+":"+parts[3]
		out[host] = override
	}
	return out
}
