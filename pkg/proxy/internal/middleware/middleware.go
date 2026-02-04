package middleware

import (
	"net/http"
	"net/url"

	"github.com/google/uuid"
	ctx "github.com/sktylr/kubequic/pkg/proxy/internal/context"
)

// Middleware configures the middleware needed for the proxy.
func Middleware(handler http.Handler) http.HandlerFunc {
	middlewares := []func(http.Handler) http.HandlerFunc{
		ensureListenerMiddleware,
		requestIDMiddleware,
		hostMiddleware,
		routingMiddleware,
	}
	next := handler
	for i := len(middlewares) - 1; i >= 0; i-- {
		next = middlewares[i](next)
	}
	return next.ServeHTTP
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

// requestIDMiddleware attaches an ID to the request context and response. If
// the X-Request-Id header is populated, we take it from there, otherwise we
// generate a V7 UUID.
func requestIDMiddleware(next http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rid := r.Header.Get("X-Request-Id")
		if rid == "" {
			if id, err := uuid.NewV7(); err == nil {
				rid = id.String()
			}
		}

		c := ctx.StoreRequestID(r.Context(), rid)
		r = r.WithContext(c)

		w.Header().Set("X-Request-Id", rid)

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
func hostMiddleware(next http.Handler) http.HandlerFunc {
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
