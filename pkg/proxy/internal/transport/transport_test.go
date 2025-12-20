package transport

import (
	"context"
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

func TestTransportUpsertTLSPool(t *testing.T) {
	tests := []struct {
		name    string
		input   map[string]tls.Config
		version uint64
		ctx     func(context.Context) context.Context
		wantErr bool
	}{
		{
			name: "empty starting pool",
			input: map[string]tls.Config{
				"foo.bar": {ServerName: "foo.bar"},
			},
			version: 1,
		},
		{
			name: "cancelled context",
			ctx: func(ctx context.Context) context.Context {
				next, cancel := context.WithCancel(ctx)
				defer cancel()
				return next
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tr := NewTransport(&stdtls.Config{})

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}
			tr.mu.RLock()
			originalSize := len(tr.transports)
			tr.mu.RUnlock()

			err := tr.UpsertTLSPool(ctx, tc.input, tc.version)

			if (err != nil) != tc.wantErr {
				t.Errorf(`err = %v, wanted?= %t`, err, tc.wantErr)
			}

			if !tc.wantErr {
				for host := range tc.input {
					_, isCustom := tr.tls.ConfigForHost(host)
					// The fact a custom TLS config is used here is used as a
					// proxy for the fact that this TLS config exists in the
					// pool, thereby indicating it has been swapped properly.
					if !isCustom {
						t.Errorf(`expected to find [%s] in pool, did not`, host)
					}
				}
			}

			wantSize := originalSize
			if tc.wantErr {
				wantSize = 0
			}
			tr.mu.Lock()
			if len(tr.transports) != originalSize {
				t.Errorf(`expected transports to have size %d, had size %d. %v`, wantSize, len(tr.transports), tr.transports)
			}
			tr.mu.Unlock()
		})
	}
}
