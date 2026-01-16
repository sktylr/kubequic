package proxy

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httputil"

	"github.com/quic-go/quic-go/http3"

	"github.com/sktylr/kubequic/internal/config"
	"github.com/sktylr/kubequic/pkg/proxy/internal/events"
	"github.com/sktylr/kubequic/pkg/proxy/internal/gateway"
	"github.com/sktylr/kubequic/pkg/proxy/internal/transport"
)

type Proxy struct {
	receiver *events.EventReceiver
	tr       transport.CloseableTransport
	gwTLS    *tls.Config
}

func NewProxy() *Proxy {
	baseTLS := &tls.Config{
		NextProtos: []string{http3.NextProtoH3},
		MinVersion: tls.VersionTLS13,
	}
	tr := transport.NewTransport(baseTLS)
	gw := gateway.NewGateway()
	receiver := events.NewEventReceiver(tr, gw)

	gwTLS := baseTLS.Clone()
	gwTLS.GetCertificate = func(ch *tls.ClientHelloInfo) (*tls.Certificate, error) {
		ln, err := gw.Snapshot().ListenerForHost(ch.ServerName)
		if err != nil {
			return nil, err
		}
		return ln.Certificate, err
	}

	return &Proxy{receiver: receiver, tr: tr, gwTLS: gwTLS}
}

func (p *Proxy) Serve() error {
	proxy := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			fmt.Printf("Received request: %s %s\n", req.Method, req.URL)
			req.URL.Scheme = "https"
			req.URL.Host = "backend-service.default:8443"
		},
		Transport: p.tr,
	}

	server := &http3.Server{
		Addr:      fmt.Sprintf(":%d", config.ProxyPort),
		TLSConfig: p.gwTLS,
		Handler:   proxy,
	}

	return server.ListenAndServe()
}

// Close cleans up the proxy. Once closed, the proxy can no longer forward
// requests to backends.
func (p *Proxy) Close() error {
	return p.tr.Close()
}

// Receiver returns the [events.EventReceiver] used by the proxy to handle
// events pushed by the control plane.
func (p *Proxy) Receiver() *events.EventReceiver {
	return p.receiver
}
