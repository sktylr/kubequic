package events

import (
	"context"
	_ "embed"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/sktylr/kubequic/internal/client"
	"github.com/sktylr/kubequic/pkg/proxy/internal/tls"
)

//go:embed testdata/ca.pem
var validPEMCert []byte

type mockTLSReceiver struct {
	called  bool
	hosts   map[string]tls.Config
	version uint64
	err     error
}

func (m *mockTLSReceiver) UpsertTLSPool(_ context.Context, hosts map[string]tls.Config, version uint64) error {
	m.called = true
	m.hosts = hosts
	m.version = version
	return m.err
}

func TestEventReceiverUpsertTLSPool(t *testing.T) {
	tests := []struct {
		name          string
		req           client.UpsertTLSPoolRequest
		wantErr       error
		validateHosts func(t *testing.T, hosts map[string]tls.Config)
	}{
		{
			name: "system cert pool success",
			req: client.UpsertTLSPoolRequest{
				Version: 1,
				CertificatesByBackend: []client.BackendTLS{
					{
						Name:                  "svc",
						Namespace:             "default",
						Port:                  443,
						UseSystemCertificates: true,
						ServerName:            "example.com",
						SubjectAltNames:       []string{"example.com"},
					},
				},
			},
			validateHosts: func(t *testing.T, hosts map[string]tls.Config) {
				conf, exists := hosts["svc.default:443"]
				if !exists {
					t.Fatalf(`expected "svc.default:443" to be present in %+v`, hosts)
				}
				if conf.CAPool == nil {
					t.Fatal("expected system cert pool")
				}
				if conf.ServerName != "example.com" {
					t.Errorf("ServerName mismatch")
				}
				if !conf.SubjectAltNames.Contains("example.com") {
					t.Errorf("missing SAN")
				}
			},
		},
		{
			name: "invalid custom certificate",
			req: client.UpsertTLSPoolRequest{
				CertificatesByBackend: []client.BackendTLS{
					{
						Certificates: []client.BackendTLSCertificate{[]byte("not base64")},
					},
				},
			},
			wantErr: ErrInvalidCertificate,
		},
		{
			name: "custom certificate success",
			req: client.UpsertTLSPoolRequest{
				CertificatesByBackend: []client.BackendTLS{
					{
						Name:      "svc",
						Namespace: "default",
						Port:      443,
						Certificates: []client.BackendTLSCertificate{
							client.BackendTLSCertificate(base64.StdEncoding.EncodeToString(validPEMCert))},
					},
				},
			},
			validateHosts: func(t *testing.T, hosts map[string]tls.Config) {
				cfg := hosts["svc.default:443"]
				if cfg.CAPool == nil {
					t.Fatal("expected custom cert pool")
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mock := &mockTLSReceiver{}
			r := NewEventReceiver(mock)

			err := r.UpsertTLSPool(t.Context(), tc.req)

			if tc.wantErr != nil {
				if err == nil {
					t.Fatalf("expected error")
				}
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("wrong error: %v", err)
				}
				if mock.called {
					t.Fatal("receiver should not have been called")
				}
			} else {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if !mock.called {
					t.Fatal("receiver was not called")
				}
				if tc.validateHosts != nil {
					tc.validateHosts(t, mock.hosts)
				}
			}
		})
	}
}
