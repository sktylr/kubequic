package proxy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"strconv"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/sktylr/kubequic/internal/config"
	ctx "github.com/sktylr/kubequic/pkg/proxy/internal/context"
	"github.com/sktylr/kubequic/pkg/proxy/internal/events"
	"github.com/sktylr/kubequic/pkg/proxy/internal/gateway"
	"github.com/sktylr/kubequic/pkg/proxy/internal/logging"
	"github.com/sktylr/kubequic/pkg/proxy/internal/middleware"
	"github.com/sktylr/kubequic/pkg/proxy/internal/transport"
)

var errNoClientCertificate = errors.New("proxy: no client certificate for this listener")

// ProxyConfig defines options used to configure the [Proxy].
type ProxyConfig struct {
	// KeyLogWriter is an optional [io.Writer] that will log all keys used to
	// encrypt traffic over TLS. See the SSLKEYLOGFILE environment variable
	// option for more details. It is a security risk and should never be used
	// in production environments.
	KeyLogWriter io.Writer
	// DisableTransportCache can be set to true to avoid caching HTTP transport
	// between requests. It is generally recommended to leave caching enabled.
	DisableTransportCache bool
}

type Proxy struct {
	receiver   *events.EventReceiver
	clusterTR  transport.CloseableTransport
	gwTLS      *tls.Config
	externalTR *quic.Transport
	server     *http3.Server
	gw         *gateway.Gateway
}

// NewProxy instantiates a new [Proxy] object to receive and forward requests
// over HTTP/3.
func NewProxy(conf ProxyConfig) *Proxy {
	baseTLS := &tls.Config{
		NextProtos: []string{http3.NextProtoH3},
		MinVersion: tls.VersionTLS13,
		// Explicitly instantiating an empty pool means the TLS package won't
		// fall back to the system CA chain.
		RootCAs:      x509.NewCertPool(),
		KeyLogWriter: conf.KeyLogWriter,
	}
	gwTLS := baseTLS.Clone()
	baseTLS.GetClientCertificate = func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		ln, err := ctx.SelectedListenerFromContext(cri.Context())
		if err != nil {
			return nil, err
		}
		if ln.ClientCertificate == nil {
			return nil, errNoClientCertificate
		}
		return ln.ClientCertificate, nil
	}

	tr := transport.NewTransport(transport.TransportConfig{
		BaseTLS:      baseTLS,
		DisableCache: conf.DisableTransportCache,
	})
	gw := gateway.NewGateway()
	receiver := events.NewEventReceiver(tr, gw)

	gwTLS.GetCertificate = func(ch *tls.ClientHelloInfo) (*tls.Certificate, error) {
		ss, err := ctx.GatewaySnapshotFromContext(ch.Context())
		if err != nil {
			return nil, err
		}
		ln, err := ss.ListenerForHost(ch.ServerName)
		if err != nil {
			return nil, err
		}

		ln = ctx.StoreSelectedListener(ch.Context(), ln)

		return ln.ServerCertificate, err
	}

	return &Proxy{receiver: receiver, clusterTR: tr, gwTLS: gwTLS, gw: gw}
}

func (p *Proxy) Serve() error {
	proxy := &httputil.ReverseProxy{
		Director:       p.director,
		Transport:      p.clusterTR,
		ModifyResponse: p.modifyResponse,
		ErrorLog:       logging.StdLogger(slog.LevelError),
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
		ConnContext: func(c context.Context, _ *quic.ClientInfo) (context.Context, error) {
			ss := p.gw.Snapshot()
			return ctx.NewConnectionContext(c, ss), nil
		},
	}
	gwTLS := http3.ConfigureTLSConfig(p.gwTLS)
	quicConf := &quic.Config{Allow0RTT: true}
	ln, err := p.externalTR.ListenEarly(gwTLS, quicConf)
	if err != nil {
		return err
	}

	p.server = &http3.Server{
		Handler:    middleware.Middleware(proxy),
		QUICConfig: quicConf,
		Logger:     logging.Logger(),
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

// director mutates the request so that the reverse proxy can forward it to the
// correct destination.
func (p *Proxy) director(req *http.Request) {
	req.URL.Scheme = "https"
	switch config.TransportOption {
	case config.TransportHTTP1Clear, config.TransportHTTP2Clear:
		req.URL.Scheme = "http"
	}
	rc := ctx.ResolvedRouteFromContext(req.Context())
	req.URL.Host = rc.DestinationAddr
}

// modifyResponse is called after a successful (successful meaning no error,
// not necessarily a 2xx status code) response from the upstream. We use it to
// modify response headers before passing back to the client.
func (p *Proxy) modifyResponse(res *http.Response) error {
	trace := ctx.RequestTracingFromContext(res.Request.Context())
	if trace != nil {
		res.Header.Set(
			config.ResponseHeaderUpstreamServiceTime,
			strconv.FormatInt(trace.UpstreamDuration.Milliseconds(), 10),
		)
	}
	return nil
}
