package transport

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"

	"golang.org/x/net/http2"
)

type httpOverTCPTransport struct {
	tr http.RoundTripper
}

// newHTTP1Transport returns a [CloseableTransport] that performs HTTP/1.1
// requests over TLS.
func newHTTP1Transport(conf *tls.Config) CloseableTransport {
	conf = conf.Clone()
	conf.NextProtos = []string{"http/1.1"}
	tr := &http.Transport{
		TLSClientConfig:   conf,
		ForceAttemptHTTP2: false,
		TLSNextProto:      make(map[string]func(authority string, c *tls.Conn) http.RoundTripper),
	}
	return &httpOverTCPTransport{tr: tr}
}

// newHTTP1ClearTransport returns a [CloseableTransport] that performs
// plaintext HTTP/1.1 requests.
func newHTTP1ClearTransport() CloseableTransport {
	tr := &http.Transport{
		ForceAttemptHTTP2: false,
		TLSNextProto:      make(map[string]func(authority string, c *tls.Conn) http.RoundTripper),
	}
	return &httpOverTCPTransport{tr: tr}
}

// newHTTP2Transport returns a [CloseableTransport] that performs HTTP/2
// requests over TLS.
func newHTTP2Transport(conf *tls.Config) CloseableTransport {
	tr := &http.Transport{TLSClientConfig: conf}
	http2.ConfigureTransport(tr)
	// Force only H2 in TLS handshake
	tr.TLSClientConfig.NextProtos = []string{"h2"}
	return &httpOverTCPTransport{tr: tr}
}

// newHTTP2ClearTransport returns a [CloseableTransport] that performs
// cleartext HTTP/2 requests (sometimes referred to as "HTTP/2 clear" or
// "HTTP/2 prior knowledge").
func newHTTP2ClearTransport() CloseableTransport {
	tr := &http2.Transport{
		AllowHTTP: true,
		DialTLSContext: func(ctx context.Context, network, addr string, cfg *tls.Config) (net.Conn, error) {
			return net.Dial(network, addr)
		},
	}
	return &httpOverTCPTransport{tr: tr}
}

func (h2 *httpOverTCPTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return h2.tr.RoundTrip(req)
}

func (h2 *httpOverTCPTransport) Close() error {
	return nil
}
