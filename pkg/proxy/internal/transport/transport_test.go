package transport

import (
	stdtls "crypto/tls"
	"errors"
	"net"
	"net/http/httptest"
	"testing"
)

func TestTransportRoundTrip(t *testing.T) {
	t.Run("returns error if host cannot be split from port", func(t *testing.T) {
		tr := NewTransport(TransportConfig{BaseTLS: &stdtls.Config{}})
		req := httptest.NewRequest("GET", "https://example.com::", nil)
		req.URL.Host = "example.com::"
		want := &net.AddrError{
			Addr: "example.com::",
			Err:  "too many colons in address",
		}

		res, err := tr.RoundTrip(req)

		if err == nil {
			t.Fatal("expected error, got none")
		}
		addrErr := &net.AddrError{}
		if ok := errors.As(err, &addrErr); !ok || *addrErr != *want {
			t.Fatalf("err = %+v, wanted %+v", err, want)
		}
		if res != nil {
			t.Fatalf("expected no response, got %+v", res)
		}
	})
}
