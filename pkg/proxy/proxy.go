package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/sktylr/kubequic/internal/config"
	"github.com/sktylr/kubequic/pkg/proxy/internal/events"
	"github.com/sktylr/kubequic/pkg/proxy/internal/gateway"
	"github.com/sktylr/kubequic/pkg/proxy/internal/transport"
)

var (
	gatewaySnapshotKey        = gatewaySnapshotKeyType{}
	errGatewaySnapshotMissing = errors.New("proxy: gateway is missing. This is unexpected")

	selectedListenerKey = selectedListenerKeyType{}
)

type Proxy struct {
	receiver   *events.EventReceiver
	clusterTR  transport.CloseableTransport
	gwTLS      *tls.Config
	externalTR *quic.Transport
	server     *http3.Server
	gw         *gateway.Gateway
}

type gatewaySnapshotKeyType struct{}

type selectedListenerKeyType struct{}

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
		ss, ok := ch.Context().Value(gatewaySnapshotKey).(gateway.Snapshot)
		if !ok {
			return nil, errGatewaySnapshotMissing
		}
		ln, err := ss.ListenerForHost(ch.ServerName)
		if err != nil {
			return nil, err
		}

		// We can't directly mutate the context, however by storing a pointer
		// to the listener, we can mutate the listener itself by pointer
		// re-assignment. This ensures that the listener context is persisted
		// across the entire connection.
		selectedLn := ch.Context().Value(selectedListenerKey).(*gateway.Listener)
		*selectedLn = *ln

		return ln.Certificate, err
	}

	return &Proxy{receiver: receiver, clusterTR: tr, gwTLS: gwTLS, gw: gw}
}

func (p *Proxy) Serve() error {
	proxy := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			fmt.Printf("Received request: %s %s\n", req.Method, req.URL)
			req.URL.Scheme = "https"
			req.URL.Host = "backend-service.default:8443"
		},
		Transport: p.clusterTR,
	}
	addr := &net.UDPAddr{IP: net.IPv4zero, Port: config.ProxyPort}

	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return err
	}

	p.externalTR = &quic.Transport{
		Conn: conn,
		// Unlike a TLS over TCP connection, ConnContext is called **before**
		// the TLS connection is established (i.e. before the handshake). This
		// is because the QUIC connection "wraps" the TLS connection. As a
		// result, we can store a snapshot context value and then later on read
		// from it when handling the ClientHello. It is imperative that this is
		// the only point in the connection lifecycle that mutates this context
		// value.
		ConnContext: func(ctx context.Context, _ *quic.ClientInfo) (context.Context, error) {
			ss := p.gw.Snapshot()
			ln := &gateway.Listener{}
			ctx = context.WithValue(ctx, gatewaySnapshotKey, ss)
			ctx = context.WithValue(ctx, selectedListenerKey, ln)
			return ctx, nil
		},
	}
	gwTLS := http3.ConfigureTLSConfig(p.gwTLS)
	quicConf := &quic.Config{Allow0RTT: true}
	ln, err := p.externalTR.ListenEarly(gwTLS, quicConf)
	if err != nil {
		return err
	}

	p.server = &http3.Server{
		Handler:    proxy,
		QUICConfig: quicConf,
	}

	return p.server.ServeListener(ln)
}

// Close cleans up the proxy. Once closed, the proxy can no longer forward
// requests to backends nor receive requests from outside the cluster.
func (p *Proxy) Close() error {
	for _, c := range []io.Closer{p.server, p.externalTR, p.clusterTR} {
		if err := c.Close(); err != nil {
			return err
		}
	}
	return nil
}

// Receiver returns the [events.EventReceiver] used by the proxy to handle
// events pushed by the control plane.
func (p *Proxy) Receiver() *events.EventReceiver {
	return p.receiver
}
