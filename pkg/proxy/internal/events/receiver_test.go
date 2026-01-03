package events

import (
	"context"
	_ "embed"
	"errors"
	"testing"

	"github.com/sktylr/kubequic/internal/client"
	"github.com/sktylr/kubequic/internal/testdata"
	"github.com/sktylr/kubequic/pkg/proxy/internal/tls"
)

type mockTLSReceiver struct {
	called  bool
	hosts   tls.Configs
	version uint64
	err     error
}

func (m *mockTLSReceiver) UpsertTLSPool(_ context.Context, hosts tls.Configs, version uint64) error {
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
		validateHosts func(t *testing.T, hosts tls.Configs)
	}{
		{
			name: "system cert pool success",
			req: client.UpsertTLSPoolRequest{
				Version: 1,
				Backends: []client.BackendTLS{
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
			validateHosts: func(t *testing.T, hosts tls.Configs) {
				hostConf, exists := hosts["svc.default"]
				if !exists {
					t.Fatalf(`expected "svc.default" to be present in %+v`, hosts)
				}
				conf, exists := hostConf.Ports[443]
				if !exists {
					t.Fatalf(`expected port 443 to be present in %+v`, hostConf.Ports)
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
				Backends: []client.BackendTLS{
					{
						Certificates: []uint{0},
					},
				},
				Certificates: []client.BackendTLSCertificate{[]byte("not base64")},
			},
			wantErr: ErrInvalidCertificate,
		},
		{
			name: "certificate index out of bounds",
			req: client.UpsertTLSPoolRequest{
				Backends: []client.BackendTLS{
					{
						Certificates: []uint{0},
					},
				},
				Certificates: []client.BackendTLSCertificate{},
			},
			wantErr: ErrCertificateIndexOutOfBounds,
		},
		{
			name: "custom certificate success",
			req: client.UpsertTLSPoolRequest{
				Backends: []client.BackendTLS{
					{
						Name:         "svc",
						Namespace:    "default",
						Port:         443,
						Certificates: []uint{0},
					},
				},
				Certificates: []client.BackendTLSCertificate{
					client.BackendTLSCertificate(testdata.CACertificateBase64),
				},
			},
			validateHosts: func(t *testing.T, hosts tls.Configs) {
				hostConf, exists := hosts["svc.default"]
				if !exists {
					t.Fatalf(`expected "svc.default" to be present in %+v`, hosts)
				}
				cfg, exists := hostConf.Ports[443]
				if !exists {
					t.Fatalf(`expected port 443 to be present in %+v`, hostConf.Ports)
				}
				if cfg.CAPool == nil {
					t.Fatal("expected custom cert pool")
				}
			},
		},
		{
			name: "multiple configs on same host",
			req: client.UpsertTLSPoolRequest{
				Backends: []client.BackendTLS{
					{
						Name:         "svc",
						Namespace:    "default",
						Port:         443,
						Certificates: []uint{0},
						ServerName:   "443.svc.default",
					},
					{
						Name:         "svc",
						Namespace:    "default",
						Port:         8443,
						Certificates: []uint{0, 1},
						ServerName:   "8443.svc.default",
					},
					{
						Name:         "svc",
						Namespace:    "default",
						Port:         0,
						Certificates: []uint{2},
						ServerName:   "svc.default",
					},
				},
				Certificates: []client.BackendTLSCertificate{
					client.BackendTLSCertificate(testdata.CACertificateBase64),
					client.BackendTLSCertificate(testdata.CACertificateBase64),
					client.BackendTLSCertificate(testdata.CACertificateBase64),
				},
			},
			validateHosts: func(t *testing.T, hosts tls.Configs) {
				hostConf, exists := hosts["svc.default"]
				if !exists {
					t.Fatalf(`expected "svc.default" to be present in %+v`, hosts)
				}

				verify := func(port uint16, sn string) {
					conf, exists := hostConf.Ports[port]
					if !exists {
						t.Errorf(`expected port %d to be present in %+v`, port, hostConf.Ports)
					}
					if conf.CAPool == nil {
						t.Fatal("expected custom cert pool")
					}
					if conf.ServerName != sn {
						t.Fatalf(`ServerName = %+s, wanted %+s`, conf.ServerName, sn)
					}
				}

				verify(443, "443.svc.default")
				verify(8443, "8443.svc.default")

				if hostConf.Default.CAPool == nil {
					t.Fatal("expected custom cert pool on default")
				}
				if hostConf.Default.ServerName != "svc.default" {
					t.Fatalf(`Default.ServerName = %+s, wanted "svc.default"`, hostConf.Default.ServerName)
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
