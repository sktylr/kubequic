package proxy

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/sktylr/kubequic/internal/config"
	ctx "github.com/sktylr/kubequic/pkg/proxy/internal/context"
	"github.com/sktylr/kubequic/pkg/proxy/internal/events"
	"github.com/sktylr/kubequic/pkg/proxy/internal/gateway"
	"github.com/sktylr/kubequic/pkg/proxy/internal/transport"
)

type Proxy struct {
	receiver   *events.EventReceiver
	clusterTR  transport.CloseableTransport
	gwTLS      *tls.Config
	externalTR *quic.Transport
	server     *http3.Server
	gw         *gateway.Gateway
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
		ss, err := ctx.GatewaySnapshotFromContext(ch.Context())
		if err != nil {
			return nil, err
		}
		ln, err := ss.ListenerForHost(ch.ServerName)
		if err != nil {
			return nil, err
		}

		ln = ctx.StoreSelectedListener(ch.Context(), ln)

		return ln.Certificate, err
	}

	return &Proxy{receiver: receiver, clusterTR: tr, gwTLS: gwTLS, gw: gw}
}

func (p *Proxy) Serve() error {
	proxy := &httputil.ReverseProxy{
		Director: func(req *http.Request) {
			fmt.Printf("Received request: %s %s\n", req.Method, req.URL)
			req.URL.Scheme = "https"
			rc := ctx.ResolvedRouteFromContext(req.Context())
			req.URL.Host = rc.DestinationAddr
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
		ConnContext: func(c context.Context, _ *quic.ClientInfo) (context.Context, error) {
			ss := p.gw.Snapshot()
			return ctx.NewConnectionContext(c, ss), nil
		},
	}
	gwTLS := http3.ConfigureTLSConfig(p.gwTLS)
	quicConf := &quic.Config{Allow0RTT: false}
	ln, err := p.externalTR.ListenEarly(gwTLS, quicConf)
	if err != nil {
		return err
	}

	p.server = &http3.Server{
		Handler:    ensureListenerMiddleware(p.hostMiddleware(routingMiddleware(proxy))),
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

// ensureListenerMiddleware ensures that the context of the request has a
// [gateway.Listener] attached. Due to how the 0-RTT TLS 1.3 handshake works,
// application data may be sent in the first portion of the handshake. This
// means there is a race between the transport and application sections of the
// proxy, occasionally resulting in the middleware running before the TLS
// handshake has completed. The ultimate result of this is that the listener is
// not attached to the connection context yet. This middleware ensures the
// listener is attached and relies on [ctx.StoreSelectedListener] to be thread-
// safe.
func ensureListenerMiddleware(next http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c := r.Context()
		if ln, err := ctx.SelectedListenerFromContext(c); err != nil || ln == nil {
			ss, err := ctx.GatewaySnapshotFromContext(c)
			if err != nil {
				http.Error(w, "Service temporarily unavailable", http.StatusServiceUnavailable)
				return
			}
			ln, err := ss.ListenerForHost(r.TLS.ServerName)
			if err != nil {
				http.Error(w, "Server Name Indication not recognised", http.StatusMisdirectedRequest)
				return
			}
			ctx.StoreSelectedListener(c, ln)
		}

		next.ServeHTTP(w, r)
	}
}

// hostMiddleware returns a middleware handler that validates the requests Host
// header against the SNI used during the TLS handshake. The SNI and Host
// header are allowed to be different, however in such cases the
// [gateway.Listener] selected during the TLS handshake must also match the
// request's Host header, otherwise a HTTP 421 response is returned. Notably,
// the listener does not need to be the most specific listener match for the
// Host header, we need only verify that the listener selected during the TLS
// handshake also accepts the Host header.
func (p *Proxy) hostMiddleware(next http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// The Host header may contain port information, but we ignore it for
		// comparing with the SNI. Unlike net.SplitHostPort, this approach does
		// not return an error when the input does not contain a port. It also
		// requires the port value to be numeric.
		host := (&url.URL{Host: r.Host}).Hostname()

		if host != r.TLS.ServerName {
			// We can ignore the error here since we know it will have been
			// dealt with previously in the middleware stack.
			ln, _ := ctx.SelectedListenerFromContext(r.Context())
			if !ln.MatchesHost(host) {
				http.Error(w, "Server Name Indication does not match Host header", http.StatusMisdirectedRequest)
				return
			}
		}

		next.ServeHTTP(w, r)
	}
}

// routingMiddleware returns a piece of middleware that routes the request to
// its destination, aborting and returning a 404: Not Found response if the
// request cannot be routed. Routing context is stored in the request's context
// so that it can be propagated through the remaining pieces of middleware and
// accessed in [httputil.ReverseProxy.Director].
func routingMiddleware(next http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// We can ignore the error here since we know it will have been dealt
		// with previously in the middleware stack.
		ln, _ := ctx.SelectedListenerFromContext(r.Context())
		route, found := ln.Routing.Route(r)
		if !found {
			http.NotFound(w, r)
			return
		}

		c := ctx.StoreResolvedRoute(r.Context(), route)
		r = r.WithContext(c)

		next.ServeHTTP(w, r)
	}
}
