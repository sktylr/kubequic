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

func TestGatewayCertificateForHost(t *testing.T) {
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
				old := g.certs.Load()
				old.Certs = trie.NewReverseTrieBuilder[tls.Certificate]().
					Add("foo.example.com", &tls.Certificate{Certificate: noMatch}).
					Add("example.org", &tls.Certificate{Certificate: noMatch}).
					Add("*.example.com", &tls.Certificate{Certificate: noMatch}).
					Build()
				g.certs.Store(old)
			},
			host:    "example.com",
			wantErr: ErrUnrecognisedHost,
		},
		{
			name: "empty with fallback",
			setup: func(g *Gateway) {
				old := g.certs.Load()
				old.Certs = trie.NewReverseTrieBuilder[tls.Certificate]().
					Add("*", &tls.Certificate{Certificate: match}).
					Build()
				g.certs.Store(old)
			},
			host: "foo.example.com",
		},
		{
			name: "populated with no match, but fallback present",
			setup: func(g *Gateway) {
				old := g.certs.Load()
				old.Certs = trie.NewReverseTrieBuilder[tls.Certificate]().
					Add("foo.example.com", &tls.Certificate{Certificate: noMatch}).
					Add("example.org", &tls.Certificate{Certificate: noMatch}).
					Add("*.example.com", &tls.Certificate{Certificate: noMatch}).
					// Fallback:
					Add("*", &tls.Certificate{Certificate: match}).
					Build()
				g.certs.Store(old)
			},
			host: "example.com",
		},
		{
			name: "populated with exact match",
			setup: func(g *Gateway) {
				old := g.certs.Load()
				old.Certs = trie.NewReverseTrieBuilder[tls.Certificate]().
					Add("example.com", &tls.Certificate{Certificate: match}).
					Build()
				g.certs.Store(old)
			},
			host: "example.com",
		},
		{
			name: "populated with wildcard match",
			setup: func(g *Gateway) {
				old := g.certs.Load()
				old.Certs = trie.NewReverseTrieBuilder[tls.Certificate]().
					Add("*.com", &tls.Certificate{Certificate: match}).
					Build()
				g.certs.Store(old)
			},
			host: "example.com",
		},
		{
			name: "prioritises exact match when present",
			setup: func(g *Gateway) {
				old := g.certs.Load()
				old.Certs = trie.NewReverseTrieBuilder[tls.Certificate]().
					Add("test.example.com", &tls.Certificate{Certificate: match}).
					Add("*.example.com", &tls.Certificate{Certificate: noMatch}).
					Add("*.com", &tls.Certificate{Certificate: noMatch}).
					Build()
				g.certs.Store(old)
			},
			host: "test.example.com",
		},
		{
			name: "prioritises more specific wildcard match",
			setup: func(g *Gateway) {
				old := g.certs.Load()
				old.Certs = trie.NewReverseTrieBuilder[tls.Certificate]().
					Add("*.test.example.com", &tls.Certificate{Certificate: match}).
					Add("*.example.com", &tls.Certificate{Certificate: noMatch}).
					Add("*.com", &tls.Certificate{Certificate: noMatch}).
					Build()
				g.certs.Store(old)
			},
			host: "foo.test.example.com",
		},
		{
			name: "requires whole wildcard suffix to be present to match",
			setup: func(g *Gateway) {
				old := g.certs.Load()
				old.Certs = trie.NewReverseTrieBuilder[tls.Certificate]().
					Add("*.test.example.com", &tls.Certificate{Certificate: noMatch}).
					Add("*.example.com", &tls.Certificate{Certificate: match}).
					Add("*.com", &tls.Certificate{Certificate: noMatch}).
					Build()
				g.certs.Store(old)
			},
			host: "test.example.com",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gw := NewGateway()
			tc.setup(gw)

			cert, err := gw.CertificateForHost(tc.host)

			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("CertificateForHost(%s) = _, %+v, wanted %+v", tc.host, err, tc.wantErr)
			}
			if tc.wantErr == nil && !slices.EqualFunc(cert.Certificate, match, bytes.Equal) {
				t.Errorf("CertificateForHost(%s) = %s, wanted %s", tc.host, cert.Certificate, match)
			}
		})
	}
}

func TestGatewayCompareAndSwapCertificates(t *testing.T) {
	tests := []struct {
		name        string
		initial     *certificates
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
			initial:     &certificates{Version: 3},
			nextVersion: 3,
			wantVersion: 3,
			wantErr:     ErrVersionAlreadyApplied,
		},
		{
			name:        "lower version",
			initial:     &certificates{Version: 3},
			nextVersion: 2,
			wantVersion: 3,
			wantErr:     ErrVersionAlreadyApplied,
		},
		{
			name:        "expired context",
			initial:     &certificates{Version: 0},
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
			initial:     &certificates{Version: 5},
			nextVersion: 6,
			wantVersion: 6,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gw := NewGateway()
			gw.certs.Store(tc.initial)

			ctx := t.Context()
			if tc.ctx != nil {
				ctx = tc.ctx(ctx)
			}

			conf := GatewayConfig{
				PerHostCertificates: map[string]*tls.Certificate{
					"example.com": {Certificate: [][]byte{[]byte("example.com")}},
					"foo.bar":     {Certificate: [][]byte{[]byte("foo.bar")}},
					"*.baz.com":   {Certificate: [][]byte{[]byte("*.baz.com")}},
					"*.test.org":  {Certificate: [][]byte{[]byte("*.test.org")}},
				},
				Fallback: &tls.Certificate{Certificate: [][]byte{[]byte("fallback")}},
			}
			err := gw.CompareAndSwapCertificates(ctx, conf, tc.nextVersion)

			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("CompareAndSwapCertificates(...) = %+v, wanted %+v", err, tc.wantErr)
			}
			version := gw.certs.Load().Version
			if version != tc.wantVersion {
				t.Errorf("Version = %d, wanted %d", version, tc.wantVersion)
			}
			if tc.wantErr == nil {
				for host, inCert := range conf.PerHostCertificates {
					cert, exists := gw.certs.Load().Certs.Find(host)
					if !exists {
						t.Errorf("expected host [%s] to be present", host)
					}
					if !slices.EqualFunc(cert.Certificate, inCert.Certificate, bytes.Equal) {
						t.Errorf("cert = %s, wanted %s", cert.Certificate, inCert.Certificate)
					}
				}
				host, err := gw.CertificateForHost("no.match.com")
				if err != nil {
					t.Errorf(`CertificateForHost("no.match.com") = _, %+v, did not expect error`, err)
				}
				if !slices.EqualFunc(host.Certificate, [][]byte{[]byte("fallback")}, bytes.Equal) {
					t.Errorf(`Certificate = %s, wanted "fallback"`, host.Certificate)
				}
			}
		})
	}
}
