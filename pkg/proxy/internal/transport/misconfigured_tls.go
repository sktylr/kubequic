package transport

import (
	"bytes"
	"io"
	"net/http"
)

// tlsMisconfiguredTransport should be used whenever a backend has
// misconfigured TLS. In such cases we don't attempt to contact the service and
// instead return a 503: Service Unavailable response.
type tlsMisconfiguredTransport struct{}

func (r *tlsMisconfiguredTransport) Close() error {
	return nil
}

func (r *tlsMisconfiguredTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// TODO: would be good to log this
	body := []byte("Upstream service unavailable\n")
	res := &http.Response{
		StatusCode: http.StatusServiceUnavailable,
		Status:     http.StatusText(http.StatusServiceUnavailable),
		Proto:      "HTTP/3",
		ProtoMajor: 3,
		Request:    req,
		Header: http.Header{
			"Content-Type": []string{"text/plain; charset=utf-8"},
			"Retry-After":  []string{"0"},
		},
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
	}

	return res, nil
}
