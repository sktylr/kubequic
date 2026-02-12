package gateway

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"slices"
	"testing"

	"github.com/sktylr/kubequic/pkg/proxy/internal/trie"
)

func TestGatewaySnapshotListenerForHost(t *testing.T) {
	match := [][]byte{[]byte("match")}
	noMatch := [][]byte{[]byte("no match")}
	tests := []struct {
		name    string
		setup   func(*Gateway)
		host    string
		wantErr error
	}{
		{
			name:    "empty",
			setup:   func(g *Gateway) {},
			host:    "example.com",
			wantErr: ErrUnrecognisedHost,
		},
		{
			name: "populated but no match",
			setup: func(g *Gateway) {
				old := g.current.Load()
				old.Listeners = trie.NewReverseTrieBuilder[Listener]().
					Add("foo.example.com", &Listener{ServerCertificate: &tls.Certificate{Certificate: noMatch}}).
					Add("example.org", &Listener{ServerCertificate: &tls.Certificate{Certificate: noMatch}}).
					Add("*.example.com", &Listener{ServerCertificate: &tls.Certificate{Certificate: noMatch}}).
					Build()
				g.current.Store(old)
			},
			host:    "example.com",
			wantErr: ErrUnrecognisedHost,
		},
		{
			name: "empty with fallback",
			setup: func(g *Gateway) {
				old := g.current.Load()
				old.Listeners = trie.NewReverseTrieBuilder[Listener]().
					AddFallback(&Listener{ServerCertificate: &tls.Certificate{Certificate: match}}).
					Build()
				g.current.Store(old)
			},
			host: "foo.example.com",
		},
		{
			name: "populated with no match, but fallback present",
			setup: func(g *Gateway) {
				old := g.current.Load()
				old.Listeners = trie.NewReverseTrieBuilder[Listener]().
					Add("foo.example.com", &Listener{ServerCertificate: &tls.Certificate{Certificate: noMatch}}).
					Add("example.org", &Listener{ServerCertificate: &tls.Certificate{Certificate: noMatch}}).
					Add("*.example.com", &Listener{ServerCertificate: &tls.Certificate{Certificate: noMatch}}).
					AddFallback(&Listener{ServerCertificate: &tls.Certificate{Certificate: match}}).
					Build()
				g.current.Store(old)
			},
			host: "example.com",
		},
		{
			name: "populated with exact match",
			setup: func(g *Gateway) {
				old := g.current.Load()
				old.Listeners = trie.NewReverseTrieBuilder[Listener]().
					Add("example.com", &Listener{ServerCertificate: &tls.Certificate{Certificate: match}}).
					Build()
				g.current.Store(old)
			},
			host: "example.com",
		},
		{
			name: "populated with wildcard match",
			setup: func(g *Gateway) {
				old := g.current.Load()
				old.Listeners = trie.NewReverseTrieBuilder[Listener]().
					Add("*.com", &Listener{ServerCertificate: &tls.Certificate{Certificate: match}}).
					Build()
				g.current.Store(old)
			},
			host: "example.com",
		},
		{
			name: "prioritises exact match when present",
			setup: func(g *Gateway) {
				old := g.current.Load()
				old.Listeners = trie.NewReverseTrieBuilder[Listener]().
					Add("test.example.com", &Listener{ServerCertificate: &tls.Certificate{Certificate: match}}).
					Add("*.example.com", &Listener{ServerCertificate: &tls.Certificate{Certificate: noMatch}}).
					Add("*.com", &Listener{ServerCertificate: &tls.Certificate{Certificate: noMatch}}).
					Build()
				g.current.Store(old)
			},
			host: "test.example.com",
		},
		{
			name: "prioritises more specific wildcard match",
			setup: func(g *Gateway) {
				old := g.current.Load()
				old.Listeners = trie.NewReverseTrieBuilder[Listener]().
					Add("*.test.example.com", &Listener{ServerCertificate: &tls.Certificate{Certificate: match}}).
					Add("*.example.com", &Listener{ServerCertificate: &tls.Certificate{Certificate: noMatch}}).
					Add("*.com", &Listener{ServerCertificate: &tls.Certificate{Certificate: noMatch}}).
					Build()
				g.current.Store(old)
			},
			host: "foo.test.example.com",
		},
		{
			name: "requires whole wildcard suffix to be present to match",
			setup: func(g *Gateway) {
				old := g.current.Load()
				old.Listeners = trie.NewReverseTrieBuilder[Listener]().
					Add("*.test.example.com", &Listener{ServerCertificate: &tls.Certificate{Certificate: noMatch}}).
					Add("*.example.com", &Listener{ServerCertificate: &tls.Certificate{Certificate: match}}).
					Add("*.com", &Listener{ServerCertificate: &tls.Certificate{Certificate: noMatch}}).
					Build()
				g.current.Store(old)
			},
			host: "test.example.com",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gw := NewGateway()
			tc.setup(gw)

			ln, err := gw.Snapshot().ListenerForHost(tc.host)

			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("ListenerForHost(%s) = _, %+v, wanted %+v", tc.host, err, tc.wantErr)
			}
			if tc.wantErr == nil && !slices.EqualFunc(ln.ServerCertificate.Certificate, match, bytes.Equal) {
				t.Errorf("ListenerForHost(%s) cert = %s, wanted %s", tc.host, ln.ServerCertificate.Certificate, match)
			}
		})
	}
}

func TestGatewayCompareAndSwapListeners(t *testing.T) {
	tests := []struct {
		name        string
		initial     *snapshot
		ctx         func(context.Context) context.Context
		nextCerts   GatewayConfig
		nextVersion uint64
		wantErr     error
		wantVersion uint64
	}{
		{
			name:        "nil base",
			initial:     nil,
			nextVersion: 1,
			wantVersion: 1,
		},
		{
			name:        "same version",
			initial:     &snapshot{version: 3},
			nextVersion: 3,
			wantVersion: 3,
			wantErr:     ErrVersionAlreadyApplied,
		},
		{
			name:        "lower version",
			initial:     &snapshot{version: 3},
			nextVersion: 2,
			wantVersion: 3,
			wantErr:     ErrVersionAlreadyApplied,
		},
		{
			name:        "expired context",
			initial:     &snapshot{version: 0},
			nextVersion: 1,
			ctx: func(ctx context.Context) context.Context {
				next, cancel := context.WithCancel(ctx)
				defer cancel()
				return next
			},
			wantErr: context.Canceled,
		},
		{
			name:        "greater version",
			initial:     &snapshot{version: 5},
			nextVersion: 6,
			wantVersion: 6,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gw := NewGateway()
			gw.current.Store(tc.initial)

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}

			conf := GatewayConfig{
				PerHostListeners: map[string]*Listener{
					"example.com": {ServerCertificate: &tls.Certificate{Certificate: [][]byte{[]byte("example.com")}}},
					"foo.bar":     {ServerCertificate: &tls.Certificate{Certificate: [][]byte{[]byte("foo.bar")}}},
					"*.baz.com":   {ServerCertificate: &tls.Certificate{Certificate: [][]byte{[]byte("*.baz.com")}}},
					"*.test.org":  {ServerCertificate: &tls.Certificate{Certificate: [][]byte{[]byte("*.test.org")}}},
				},
				Fallback: &Listener{ServerCertificate: &tls.Certificate{Certificate: [][]byte{[]byte("fallback")}}},
			}
			err := gw.CompareAndSwapListeners(ctx, conf, tc.nextVersion)

			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("CompareAndSwapListeners(...) = %+v, wanted %+v", err, tc.wantErr)
			}
			version := gw.current.Load().Version()
			if version != tc.wantVersion {
				t.Errorf("Version = %d, wanted %d", version, tc.wantVersion)
			}
			if tc.wantErr == nil {
				for host, inLn := range conf.PerHostListeners {
					ln, exists := gw.current.Load().Listeners.Find(host)
					if !exists {
						t.Errorf("expected host [%s] to be present", host)
					}
					if !slices.EqualFunc(ln.ServerCertificate.Certificate, inLn.ServerCertificate.Certificate, bytes.Equal) {
						t.Errorf("cert = %s, wanted %s", ln.ServerCertificate.Certificate, inLn.ServerCertificate.Certificate)
					}
				}
				host, err := gw.Snapshot().ListenerForHost("no.match.com")
				if err != nil {
					t.Errorf(`ListenerForHost("no.match.com") = _, %+v, did not expect error`, err)
				}
				if !slices.EqualFunc(host.ServerCertificate.Certificate, [][]byte{[]byte("fallback")}, bytes.Equal) {
					t.Errorf(`Certificate = %s, wanted "fallback"`, host.ServerCertificate.Certificate)
				}
			}
		})
	}
}

func TestGatewaySnapshot(t *testing.T) {
	type update struct {
		conf    GatewayConfig
		version uint64
	}

	mustListener := func(t *testing.T, s Snapshot, host string) *Listener {
		t.Helper()
		ln, err := s.ListenerForHost(host)
		if err != nil {
			t.Fatalf("ListenerForHost(%s) = %v", host, err)
		}
		return ln
	}

	tests := []struct {
		name    string
		initial update
		next    update
		assert  func(t *testing.T, s1, s2 Snapshot)
	}{
		{
			name: "snapshot remains stable across updates",
			initial: update{
				version: 1,
				conf: GatewayConfig{
					PerHostListeners: map[string]*Listener{
						"example.com": {
							ServerCertificate: &tls.Certificate{
								Certificate: [][]byte{[]byte("v1")},
							},
						},
					},
				},
			},
			next: update{
				version: 2,
				conf: GatewayConfig{
					PerHostListeners: map[string]*Listener{
						"example.com": {
							ServerCertificate: &tls.Certificate{
								Certificate: [][]byte{[]byte("v2")},
							},
						},
					},
				},
			},
			assert: func(t *testing.T, s1, s2 Snapshot) {
				if s1 == s2 {
					t.Fatalf("expected different snapshot instances")
				}
				ln1 := mustListener(t, s1, "example.com")
				if !slices.EqualFunc(ln1.ServerCertificate.Certificate, [][]byte{[]byte("v1")}, bytes.Equal) {
					t.Errorf(`snapshot 1 cert = %s, wanted "v1"`, ln1.ServerCertificate.Certificate)
				}
				ln2 := mustListener(t, s2, "example.com")
				if !slices.EqualFunc(ln2.ServerCertificate.Certificate, [][]byte{[]byte("v2")}, bytes.Equal) {
					t.Errorf(`snapshot 2 cert = %s, wanted "v1"`, ln2.ServerCertificate.Certificate)
				}
			},
		},
		{
			name: "old snapshot survives listener removal",
			initial: update{
				version: 1,
				conf: GatewayConfig{
					PerHostListeners: map[string]*Listener{
						"example.com": {
							ServerCertificate: &tls.Certificate{
								Certificate: [][]byte{[]byte("present")},
							},
						},
					},
				},
			},
			next: update{
				version: 2,
				conf:    GatewayConfig{},
			},
			assert: func(t *testing.T, s1, s2 Snapshot) {
				ln := mustListener(t, s1, "example.com")
				if !bytes.Equal(ln.ServerCertificate.Certificate[0], []byte("present")) {
					t.Fatalf("old snapshot affected by removal")
				}
				if _, err := s2.ListenerForHost("example.com"); !errors.Is(err, ErrUnrecognisedHost) {
					t.Fatalf("current snapshot unexpectedly resolved removed host")
				}
			},
		},
		{
			name: "fallback snapshots are independent",
			initial: update{
				version: 1,
				conf: GatewayConfig{
					Fallback: &Listener{
						ServerCertificate: &tls.Certificate{
							Certificate: [][]byte{[]byte("fallback-v1")},
						},
					},
				},
			},
			next: update{
				version: 2,
				conf: GatewayConfig{
					Fallback: &Listener{
						ServerCertificate: &tls.Certificate{
							Certificate: [][]byte{[]byte("fallback-v2")},
						},
					},
				},
			},
			assert: func(t *testing.T, s1, s2 Snapshot) {
				ln1 := mustListener(t, s1, "unknown.host")
				ln2 := mustListener(t, s2, "unknown.host")
				if !bytes.Equal(ln1.ServerCertificate.Certificate[0], []byte("fallback-v1")) {
					t.Fatalf("s1 fallback mutated")
				}
				if !bytes.Equal(ln2.ServerCertificate.Certificate[0], []byte("fallback-v2")) {
					t.Fatalf("s2 fallback incorrect")
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gw := NewGateway()
			if err := gw.CompareAndSwapListeners(t.Context(), tc.initial.conf, tc.initial.version); err != nil {
				t.Fatalf("initial CAS failed: %v", err)
			}
			s1 := gw.Snapshot()

			if err := gw.CompareAndSwapListeners(t.Context(), tc.next.conf, tc.next.version); err != nil {
				t.Fatalf("next CAS failed: %v", err)
			}
			s2 := gw.Snapshot()

			tc.assert(t, s1, s2)
		})
	}
}

func TestGatewayListenerMatchesHost(t *testing.T) {
	tests := []struct {
		name string
		conf GatewayConfig
		sni  string
		host string
		want bool
	}{
		{
			name: "exact match host-specific listener with SNI==Host",
			conf: GatewayConfig{
				PerHostListeners: map[string]*Listener{
					"example.com": {ServerCertificate: &tls.Certificate{}},
				},
			},
			sni:  "example.com",
			host: "example.com",
			want: true,
		},
		{
			name: "exact match host-specific listener with SNI!=Host",
			conf: GatewayConfig{
				PerHostListeners: map[string]*Listener{
					"example.com": {ServerCertificate: &tls.Certificate{}},
				},
			},
			sni:  "example.com",
			host: "foo.example.com",
			want: false,
		},
		{
			name: "wildcard match host-specific listener with SNI==Host",
			conf: GatewayConfig{
				PerHostListeners: map[string]*Listener{
					"*.example.com": {ServerCertificate: &tls.Certificate{}},
				},
			},
			sni:  "test.example.com",
			host: "test.example.com",
			want: true,
		},
		{
			name: "wildcard match host-specific listener with SNI!=Host but matching",
			conf: GatewayConfig{
				PerHostListeners: map[string]*Listener{
					"*.example.com": {ServerCertificate: &tls.Certificate{}},
				},
			},
			sni:  "test.example.com",
			host: "other.example.com",
			want: true,
		},
		{
			name: "wildcard match host-specific listener with SNI!=Host but too short",
			conf: GatewayConfig{
				PerHostListeners: map[string]*Listener{
					"*.example.com": {ServerCertificate: &tls.Certificate{}},
				},
			},
			sni:  "test.example.com",
			host: "example.com",
			want: false,
		},
		{
			name: "wildcard match host-specific listener with SNI!=Host but suffix wrong",
			conf: GatewayConfig{
				PerHostListeners: map[string]*Listener{
					"*.example.com": {ServerCertificate: &tls.Certificate{}},
				},
			},
			sni:  "test.example.com",
			host: "other.example.org",
			want: false,
		},
		{
			name: "wildcard match host-specific listener with SNI!=Host requires same separators",
			conf: GatewayConfig{
				PerHostListeners: map[string]*Listener{
					"*.example.com": {ServerCertificate: &tls.Certificate{}},
				},
			},
			sni:  "test.example.com",
			host: "aexample.com",
			want: false,
		},
		{
			name: "fallback match matches non-empty input with SNI==Host",
			conf: GatewayConfig{
				Fallback: &Listener{ServerCertificate: &tls.Certificate{}},
			},
			sni:  "example.com",
			host: "example.com",
			want: true,
		},
		{
			name: "fallback match matches non-empty input with SNI!=Host",
			conf: GatewayConfig{
				Fallback: &Listener{ServerCertificate: &tls.Certificate{}},
			},
			sni:  "example.com",
			host: "foo.example.com",
			want: true,
		},
		{
			name: "fallback match does not matches empty input with SNI!=Host",
			conf: GatewayConfig{
				Fallback: &Listener{ServerCertificate: &tls.Certificate{}},
			},
			sni:  "example.com",
			host: "",
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gw := NewGateway()
			if err := gw.CompareAndSwapListeners(t.Context(), tc.conf, 1); err != nil {
				t.Fatalf("failed to setup listeners: %+v", err)
			}

			ln, err := gw.Snapshot().ListenerForHost(tc.sni)
			if err != nil {
				t.Fatalf("unexpected error while looking up listener: %+v", err)
			}

			got := ln.MatchesHost(tc.host)

			if got != tc.want {
				t.Errorf("MatchesHost(%+s) = %t, wanted %t", tc.host, got, tc.want)
			}
		})
	}
}
