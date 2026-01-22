package http

import (
	"crypto/tls"
	"net/http"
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
func NewConnPool(clientConf *tls.Config, n int) *ConnPool {
	clients := make([]*http.Client, n)
	clientConf = clientConf.Clone()
	clientConf.NextProtos = []string{"h3"}

	for i := range n {
		tr := &http3.Transport{
			TLSClientConfig: clientConf,
			QUICConfig: &quic.Config{
				MaxIdleTimeout:        30 * time.Second,
				KeepAlivePeriod:       10 * time.Second,
				MaxIncomingStreams:    1000,
				MaxIncomingUniStreams: 1000,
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
