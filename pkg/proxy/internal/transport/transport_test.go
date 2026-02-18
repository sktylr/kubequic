package transport

import (
	"context"
	stdtls "crypto/tls"
	"errors"
	"net"
	"net/http"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/sktylr/kubequic/internal/sets"
	"github.com/sktylr/kubequic/pkg/proxy/internal/tls"
)

func TestTransport_transportForRequest(t *testing.T) {
	baseTLS := &stdtls.Config{MinVersion: stdtls.VersionTLS13}
	buildPool := func(base *stdtls.Config, hosts tls.Configs) *tls.Pool {
		t.Helper()
		p := tls.NewPool(base)
		p.CompareAndSwapHosts(t.Context(), hosts, uint64(time.Now().UnixNano()))
		return p
	}
	mustTransportForRequest := func(t *testing.T, tr *Transport, req *http.Request) CloseableTransport {
		t.Helper()
		res, err := tr.transportForRequest(req)
		if err != nil {
			t.Fatalf("Unexpected error: %+v", err)
		}
		return res
	}

	t.Run("transport selection", func(t *testing.T) {
		type wantCache struct {
			host               string
			hasDefault         bool
			ports              []string
			storeMisconfigured bool
		}
		tests := []struct {
			name              string
			url               string
			mutate            func(*http.Request)
			tlsHosts          tls.Configs
			wantMisconfigured bool
			want              wantCache
			wantErr           error
		}{
			{
				name:              "no custom config returns misconfigured transport",
				url:               "https://example.com",
				wantMisconfigured: true,
			},
			{
				name: "host default config creates default transport",
				url:  "https://custom.example:443",
				tlsHosts: tls.Configs{
					"custom.example": {
						Default: tls.Config{ServerName: "custom.example"},
					},
				},
				want: wantCache{
					host:       "custom.example",
					hasDefault: true,
					ports:      []string{"443"},
				},
			},
			{
				name: "port-specific config creates port transport",
				url:  "https://custom.example:8443",
				tlsHosts: tls.Configs{
					"custom.example": {
						Ports: map[uint16]tls.Config{
							8443: {ServerName: "custom.example"},
						},
					},
				},
				want: wantCache{
					host:  "custom.example",
					ports: []string{"8443"},
				},
			},
			{
				name: "uses misconfigured config if no port matches and no default config",
				url:  "https://custom.example:443",
				tlsHosts: tls.Configs{
					"custom.example": {
						Ports: map[uint16]tls.Config{
							8443: {ServerName: "custom.example"},
						},
					},
				},
				wantMisconfigured: true,
			},
			{
				name: "request Host header is ignored",
				url:  "https://custom.example:443",
				mutate: func(r *http.Request) {
					r.Host = "other.example"
				},
				tlsHosts: tls.Configs{
					"custom.example": {
						Default: tls.Config{ServerName: "custom.example"},
					},
				},
				want: wantCache{
					host:       "custom.example",
					hasDefault: true,
					ports:      []string{"443"},
				},
			},
			{
				name: "missing port still matches host default",
				url:  "https://custom.example",
				tlsHosts: tls.Configs{
					"custom.example": {
						Default: tls.Config{ServerName: "custom.example"},
					},
				},
				want: wantCache{
					host:       "custom.example",
					hasDefault: true,
					ports:      []string{""},
				},
			},
			{
				name: "host default reused for different ports",
				url:  "https://custom.example:8443",
				tlsHosts: tls.Configs{
					"custom.example": {
						Default: tls.Config{ServerName: "custom.example"},
					},
				},
				want: wantCache{
					host:       "custom.example",
					hasDefault: true,
					ports:      []string{"8443"},
				},
			},
			{
				name: "invalid tls config creates misconfigured transport",
				url:  "https://invalid.example:443",
				tlsHosts: tls.Configs{
					"invalid.example": {
						Default: tls.Config{Invalid: true},
					},
				},
				want: wantCache{
					host:               "invalid.example",
					ports:              []string{"443"},
					storeMisconfigured: true,
				},
			},
			{
				name: "rejects request if URL cannot be parsed",
				url:  "https://invalid.example",
				mutate: func(r *http.Request) {
					r.URL.Host = "invalid.example::"
				},
				wantErr: &net.AddrError{Err: "too many colons in address", Addr: "invalid.example::"},
			},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				tr := NewTransport(baseTLS)
				if tc.tlsHosts != nil {
					tr.tls = buildPool(baseTLS, tc.tlsHosts)
				}
				req, _ := http.NewRequest("GET", tc.url, nil)
				if tc.mutate != nil {
					tc.mutate(req)
				}

				selected, err := tr.transportForRequest(req)

				if (err == nil) != (tc.wantErr == nil) {
					t.Fatalf("err = %+v, wanted %+v", err, tc.wantErr)
				}
				if err != nil {
					if err, ok := err.(*net.AddrError); ok {
						if want, ok := tc.wantErr.(*net.AddrError); !ok || want.Addr != err.Addr || want.Err != err.Err {
							t.Fatalf("err = %+v, wanted %+v", err, tc.wantErr)
						}
					} else if !errors.Is(err, tc.wantErr) {
						t.Fatalf("err = %+v, wanted %+v", err, tc.wantErr)
					}
					return
				}
				if tc.wantMisconfigured {
					if _, ok := selected.(*tlsMisconfiguredTransport); !ok {
						t.Fatalf("expected misconfigured transport, got %#v", selected)
					}
					if len(tr.transports) != 0 {
						t.Fatalf("expected no cached transports, got %d", len(tr.transports))
					}
					return
				}
				if _, ok := selected.(*tlsMisconfiguredTransport); ok && !tc.want.storeMisconfigured {
					t.Fatalf("expected custom transport, got misconfigured")
				}
				hostTr, ok := tr.transports[tc.want.host]
				if !ok {
					t.Fatalf("expected cache entry for host %q", tc.want.host)
				}
				if tc.want.hasDefault && hostTr.Default == nil {
					t.Fatalf("expected default transport for host %q", tc.want.host)
				}
				for _, port := range tc.want.ports {
					tr, ok := hostTr.Ports[port]
					if !ok || tr.Transport == nil {
						t.Fatalf("expected port transport for %s:%s", tc.want.host, port)
					}
					if tc.want.storeMisconfigured {
						if _, ok := tr.Transport.(*tlsMisconfiguredTransport); !ok {
							t.Fatalf("expected tls misconfigured for %s:%s, got %T", tc.want.host, port, tr.Transport)
						}
					}
				}
			})
		}
	})

	t.Run("custom transport cached and reused on subsequent calls", func(t *testing.T) {
		tr := NewTransport(baseTLS)
		tr.tls = buildPool(baseTLS, tls.Configs{
			"reused.example": {Default: tls.Config{ServerName: "reused.example"}},
		})
		req, _ := http.NewRequest("GET", "https://reused.example:443", nil)

		first := mustTransportForRequest(t, tr, req)
		second := mustTransportForRequest(t, tr, req)

		if first != second {
			t.Fatalf("expected cached transport to be reused")
		}
		if len(tr.transports) != 1 {
			t.Fatalf("expected 1 cached transport, got %d", len(tr.transports))
		}
	})

	t.Run("invalid tls transport is cached and reused", func(t *testing.T) {
		tr := NewTransport(baseTLS)
		tr.tls = buildPool(baseTLS, tls.Configs{
			"invalid.example": {Default: tls.Config{Invalid: true}},
		})
		req, _ := http.NewRequest("GET", "https://invalid.example:443", nil)

		first := mustTransportForRequest(t, tr, req)
		second := mustTransportForRequest(t, tr, req)

		if first != second {
			t.Fatalf("expected invalid transport to be reused")
		}
		if _, ok := first.(*tlsMisconfiguredTransport); !ok {
			t.Fatalf("expected tlsMisconfiguredTransport, got %T", first)
		}
		hostTr := tr.transports["invalid.example"]
		if hostTr.Ports["443"].Transport != first {
			t.Fatalf("expected cached transport to match returned transport")
		}
	})

	t.Run("concurrent requests reuse same transport", func(t *testing.T) {
		baseTLS := &stdtls.Config{MinVersion: stdtls.VersionTLS13}
		tr := NewTransport(baseTLS)
		tr.tls = buildPool(baseTLS, tls.Configs{
			"concurrent.example": {
				Default: tls.Config{ServerName: "concurrent.example"},
			},
		})

		req, _ := http.NewRequest("GET", "https://concurrent.example:443", nil)

		const numGoroutines = 10
		results := make(chan CloseableTransport, numGoroutines)
		var wg sync.WaitGroup

		for range numGoroutines {
			wg.Go(func() {
				results <- mustTransportForRequest(t, tr, req)
			})
		}

		wg.Wait()
		close(results)

		var first CloseableTransport
		for tr := range results {
			if first == nil {
				first = tr
			} else if tr != first {
				t.Fatalf("expected all goroutines to receive same transport")
			}
		}

		hostTr, ok := tr.transports["concurrent.example"]
		if !ok {
			t.Fatalf("expected host entry for concurrent.example")
		}
		if hostTr.Ports["443"].Transport != first {
			t.Fatalf("expected cached port resolution to match transport")
		}
	})
}

func TestTransportUpsertTLSPool(t *testing.T) {
	tests := []struct {
		name                 string
		setup                func(*testing.T, *Transport)
		initialHosts         []string
		input                tls.Configs
		version              uint64
		ctx                  func(context.Context) context.Context
		wantErr              error
		wantCachedTransports []string
	}{
		{
			name: "empty starting pool",
			input: tls.Configs{
				"foo.bar": {Default: tls.Config{ServerName: "foo.bar"}},
			},
			version: 1,
		},
		{
			name:         "no changes for non-empty starting pool",
			initialHosts: []string{"foo.bar", "bar.baz"},
			input: tls.Configs{
				"foo.bar": {Default: tls.Config{ServerName: "foo.bar"}},
				"bar.baz": {Default: tls.Config{ServerName: "bar.baz"}},
			},
			version:              2,
			wantCachedTransports: []string{"foo.bar", "bar.baz"},
		},
		{
			name:         "populated starting pool, all deleted",
			initialHosts: []string{"bar", "baz"},
			input: tls.Configs{
				"foo.bar": {Default: tls.Config{ServerName: "foo.bar"}},
			},
			version:              2,
			wantCachedTransports: []string{},
		},
		{
			name:         "populated starting pool, 1 mutated",
			initialHosts: []string{"foo.bar", "bar.baz"},
			input: tls.Configs{
				"foo.bar": {Default: tls.Config{ServerName: "foo.bar"}},
				"bar.baz": {Default: tls.Config{ServerName: "bar.baz", SubjectAltNames: sets.NewSimpleSetOf("bar.baz", "bar.baz.local")}},
			},
			version:              2,
			wantCachedTransports: []string{"foo.bar"},
		},
		{
			name:         "populated starting pool, 1 mutated to port-specific",
			initialHosts: []string{"foo.bar", "bar.baz"},
			input: tls.Configs{
				"foo.bar": {Default: tls.Config{ServerName: "foo.bar"}},
				"bar.baz": {
					Default: tls.Config{ServerName: "bar.baz", SubjectAltNames: sets.NewSimpleSetOf("bar.baz", "bar.baz.local")},
					Ports:   map[uint16]tls.Config{443: {ServerName: "bar.baz.443"}},
				},
			},
			version:              2,
			wantCachedTransports: []string{"foo.bar"},
		},
		{
			name:         "populated starting pool, none mutated",
			initialHosts: []string{"foo.bar", "bar.baz"},
			input: tls.Configs{
				"foo.bar": {Default: tls.Config{ServerName: "foo.bar"}},
				"bar.baz": {Default: tls.Config{ServerName: "bar.baz"}},
			},
			version:              2,
			wantCachedTransports: []string{"foo.bar", "bar.baz"},
		},
		{
			name: "cancelled context",
			ctx: func(ctx context.Context) context.Context {
				next, cancel := context.WithCancel(ctx)
				defer cancel()
				return next
			},
			wantErr: context.Canceled,
		},
		{
			name:                 "requested version less than currently applied version",
			initialHosts:         []string{"foo.bar", "bar.baz"},
			input:                tls.Configs{},
			version:              0,
			wantCachedTransports: []string{"foo.bar", "bar.baz"},
			wantErr:              tls.ErrVersionAlreadyApplied,
		},
		{
			name:                 "requested version equal to currently applied version",
			initialHosts:         []string{"foo.bar", "bar.baz"},
			input:                tls.Configs{},
			version:              1,
			wantCachedTransports: []string{"foo.bar", "bar.baz"},
			wantErr:              tls.ErrVersionAlreadyApplied,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tr := NewTransport(&stdtls.Config{})
			if len(tc.initialHosts) > 0 {
				toStore := make(tls.Configs, len(tc.initialHosts))
				for _, host := range tc.initialHosts {
					toStore[host] = tls.HostConfig{Default: tls.Config{ServerName: host}}
				}
				if _, err := tr.tls.CompareAndSwapHosts(t.Context(), toStore, 1); err != nil {
					t.Fatalf("error while setting up store: %+v", err)
				}
				tr.mu.Lock()
				for _, host := range tc.initialHosts {
					tr.transports[host] = &hostTransport{}
				}
				tr.mu.Unlock()
			}

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}

			err := tr.UpsertTLSPool(ctx, tc.input, tc.version)

			if err != nil {
				if tc.wantErr == nil {
					t.Fatalf(`got error = %v when not expected`, err)
				}
				if !errors.Is(err, tc.wantErr) {
					t.Errorf("err = %v, wanted %v", err, tc.wantErr)
				}
			} else if tc.wantErr != nil {
				t.Fatal("expected error, got none")
			}

			if tc.wantErr != nil {
				for host, conf := range tc.input {
					for port := range conf.Ports {
						_, source := tr.tls.ConfigForHostAndPort(host, strconv.FormatUint(uint64(port), 10))
						if source == tls.ConfigSourceBase {
							t.Errorf(`expected to find [%s] in pool, did not`, host)
						}
					}
					if conf.Default != (tls.Config{}) {
						if _, source := tr.tls.ConfigForHostAndPort(host, ""); source == tls.ConfigSourceBase {
							t.Errorf("expected to find default custom TLS in pool for %+s", host)
						}

					}
				}
			}

			tr.mu.Lock()
			if len(tr.transports) != len(tc.wantCachedTransports) {
				t.Errorf(`expected transports to have size %d, had size %d. %v`, len(tc.wantCachedTransports), len(tr.transports), tr.transports)
			}
			for _, host := range tc.wantCachedTransports {
				if _, exists := tr.transports[host]; !exists {
					t.Errorf(`expected host [%s] to still be cached`, host)
				}
			}
			tr.mu.Unlock()
		})
	}
}
