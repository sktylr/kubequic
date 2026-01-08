package gateway

import (
	"bytes"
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
				g.certs.Certs = trie.NewReverseTrieBuilder[tls.Certificate]().
					Add("foo.example.com", &tls.Certificate{Certificate: noMatch}).
					Add("example.org", &tls.Certificate{Certificate: noMatch}).
					Add("*.example.com", &tls.Certificate{Certificate: noMatch}).
					Build()
			},
			host:    "example.com",
			wantErr: ErrUnrecognisedHost,
		},
		{
			name: "empty with fallback",
			setup: func(g *Gateway) {
				g.certs.Fallback = &tls.Certificate{Certificate: match}
			},
			host: "foo.example.com",
		},
		{
			name: "populated with no match, but fallback present",
			setup: func(g *Gateway) {
				g.certs.Certs = trie.NewReverseTrieBuilder[tls.Certificate]().
					Add("foo.example.com", &tls.Certificate{Certificate: noMatch}).
					Add("example.org", &tls.Certificate{Certificate: noMatch}).
					Add("*.example.com", &tls.Certificate{Certificate: noMatch}).
					Build()
				g.certs.Fallback = &tls.Certificate{Certificate: match}
			},
			host: "example.com",
		},
		{
			name: "populated with exact match",
			setup: func(g *Gateway) {
				g.certs.Certs = trie.NewReverseTrieBuilder[tls.Certificate]().
					Add("example.com", &tls.Certificate{Certificate: match}).
					Build()
			},
			host: "example.com",
		},
		{
			name: "populated with wildcard match",
			setup: func(g *Gateway) {
				g.certs.Certs = trie.NewReverseTrieBuilder[tls.Certificate]().
					Add("*.com", &tls.Certificate{Certificate: match}).
					Build()
			},
			host: "example.com",
		},
		{
			name: "prioritises exact match when present",
			setup: func(g *Gateway) {
				g.certs.Certs = trie.NewReverseTrieBuilder[tls.Certificate]().
					Add("test.example.com", &tls.Certificate{Certificate: match}).
					Add("*.example.com", &tls.Certificate{Certificate: noMatch}).
					Add("*.com", &tls.Certificate{Certificate: noMatch}).
					Build()
			},
			host: "test.example.com",
		},
		{
			name: "prioritises more specific wildcard match",
			setup: func(g *Gateway) {
				g.certs.Certs = trie.NewReverseTrieBuilder[tls.Certificate]().
					Add("*.test.example.com", &tls.Certificate{Certificate: match}).
					Add("*.example.com", &tls.Certificate{Certificate: noMatch}).
					Add("*.com", &tls.Certificate{Certificate: noMatch}).
					Build()
			},
			host: "foo.test.example.com",
		},
		{
			name: "requires whole wildcard suffix to be present to match",
			setup: func(g *Gateway) {
				g.certs.Certs = trie.NewReverseTrieBuilder[tls.Certificate]().
					Add("*.test.example.com", &tls.Certificate{Certificate: noMatch}).
					Add("*.example.com", &tls.Certificate{Certificate: match}).
					Add("*.com", &tls.Certificate{Certificate: noMatch}).
					Build()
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
