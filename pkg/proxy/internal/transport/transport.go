package transport

import (
	"crypto/tls"
	"io"
	"net/http"

	"github.com/quic-go/quic-go/http3"
)

var (
	_ http.RoundTripper = &Transport{}
	_ io.Closer         = &Transport{}
)

type Transport struct {
	tr *http3.Transport
}

// NewTransport creates a new [Transport] with the given [tls.Config].
func NewTransport(base *tls.Config) *Transport {
	tls := base.Clone()
	tls.InsecureSkipVerify = true
	return &Transport{
		tr: &http3.Transport{
			TLSClientConfig: tls,
		},
	}
}

// RoundTrip performs a HTTP request.
func (r *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	return r.tr.RoundTrip(req)
}

// Close closes the connections this transport uses. A Transport is unusable
// after being closed.
func (r *Transport) Close() error {
	return r.tr.Close()
}
