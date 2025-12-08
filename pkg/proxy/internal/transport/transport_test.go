package transport

import (
	stdtls "crypto/tls"
	"net/http"
	"testing"
	"time"

	"github.com/sktylr/kubequic/pkg/proxy/internal/tls"
)

func TestTransport_transportForRequest(t *testing.T) {
	baseTLS := &stdtls.Config{MinVersion: stdtls.VersionTLS13}
	buildPool := func(base *stdtls.Config, hosts map[string]tls.Config) *tls.Pool {
		t.Helper()
		p := tls.NewPool(base)
		p.CompareAndSwapHosts(t.Context(), hosts, uint64(time.Now().UnixNano()))
		return p
	}

	t.Run("core transport is returned when no custom config exists", func(t *testing.T) {
		tr := NewTransport(baseTLS)
		req, _ := http.NewRequest("GET", "https://example.com", nil)

		selected := tr.transportForRequest(req)

		if selected != tr.core {
			t.Fatalf("expected core transport, got %#v", selected)
		}
		if len(tr.transports) != 0 {
			t.Fatalf("expected no cached transports, got %d", len(tr.transports))
		}
	})

	t.Run("custom transport created on first request for host", func(t *testing.T) {
		tr := NewTransport(baseTLS)
		tr.tls = buildPool(
			baseTLS,
			map[string]tls.Config{
				"custom.example": {ServerName: "custom.example"},
			},
		)
		req, _ := http.NewRequest("GET", "https://custom.example", nil)

		selected := tr.transportForRequest(req)

		if selected == tr.core {
			t.Fatalf("expected *custom* transport, got core transport")
		}
		if len(tr.transports) != 1 {
			t.Fatalf("expected 1 cached transport, got %d", len(tr.transports))
		}
		if _, exists := tr.transports["custom.example"]; !exists {
			t.Fatalf("expected cache entry for custom.example")
		}
	})

	t.Run("custom transport cached and reused on subsequent calls", func(t *testing.T) {
		tr := NewTransport(baseTLS)
		tr.tls = buildPool(baseTLS, map[string]tls.Config{
			"reused.example": {ServerName: "reused.example"},
		})
		req, _ := http.NewRequest("GET", "https://reused.example", nil)

		first := tr.transportForRequest(req)
		second := tr.transportForRequest(req)

		if first != second {
			t.Fatalf("expected cached transport to be reused")
		}
		if len(tr.transports) != 1 {
			t.Fatalf("expected 1 cached transport, got %d", len(tr.transports))
		}
	})
}
