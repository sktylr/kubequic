package middleware

import (
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/google/uuid"
	"github.com/sktylr/kubequic/internal/config"
	ctx "github.com/sktylr/kubequic/pkg/proxy/internal/context"
	"github.com/sktylr/kubequic/pkg/proxy/internal/logging"
)

// Middleware configures the middleware needed for the proxy.
func Middleware(handler http.Handler) http.HandlerFunc {
	middlewares := []func(http.Handler) http.HandlerFunc{
		traceRequestMiddleware,
		ensureListenerMiddleware,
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

// traceRequestMiddleware attaches tracing context to the request so that we
// can obtain metrics for the requests. If the request has the X-Request-Id
// header populated, we use that, otherwise the request is given a v7 UUID
// as its ID. Timing data, including entire proxy and upstream timing is also
// recorded.
func traceRequestMiddleware(next http.Handler) http.HandlerFunc {
	l := logging.Named("tracing")
	return func(w http.ResponseWriter, r *http.Request) {
		rid := r.Header.Get(config.RequestHeaderRequestID)
		if rid == "" {
			id, err := uuid.NewV7()
			if err != nil {
				l.Error("Failed to generate request ID", "err", err)
			} else {
				rid = id.String()
			}
		}

		trace := &ctx.RequestTracing{Start: time.Now()}
		ids := ctx.RequestIdentifiers{
			ID:         rid,
			UserAgent:  r.UserAgent(),
			RemoteAddr: r.RemoteAddr,
			Host:       r.Host,
		}
		c := ctx.NewRequestContext(r.Context(), trace, ids)
		r = r.WithContext(c)

		w.Header().Set(config.ResponseHeaderRequestID, rid)

		// We use a deferred function here so that if the serving of the
		// request results in a panic, we still track metrics.
		defer func() {
			trace.TotalDuration = time.Since(trace.Start)
			go l.InfoContext(
				c,
				"Handling request",
				slog.String("method", r.Method),
				slog.String("path", r.URL.Path),
				slog.Int("upstream_status", trace.UpstreamStatus),
				slog.Int64("upstream_ms", trace.UpstreamDuration.Milliseconds()),
				slog.Int64("total_ms", trace.TotalDuration.Milliseconds()),
			)
		}()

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
