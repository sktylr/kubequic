package events

import (
	"context"
	_ "embed"
	"errors"
	"testing"

	"github.com/sktylr/kubequic/internal/client"
	"github.com/sktylr/kubequic/internal/testdata"
	"github.com/sktylr/kubequic/internal/testutil"
	"github.com/sktylr/kubequic/pkg/proxy/internal/gateway"
	"github.com/sktylr/kubequic/pkg/proxy/internal/tls"
)

type mockTLSReceiver struct {
	called  bool
	hosts   tls.Configs
	version uint64
	err     error
}

type mockGWReceiver struct {
	called  bool
	gw      gateway.GatewayConfig
	version uint64
	err     error
}

func (m *mockTLSReceiver) UpsertTLSPool(_ context.Context, hosts tls.Configs, version uint64) error {
	m.called = true
	m.hosts = hosts
	m.version = version
	return m.err
}

func (m *mockGWReceiver) CompareAndSwapListeners(_ context.Context, gw gateway.GatewayConfig, version uint64) error {
	m.called = true
	m.gw = gw
	m.version = version
	return m.err
}

func TestEventReceiverUpsertTLSPool(t *testing.T) {
	tests := []struct {
		name          string
		req           client.UpsertTLSPoolRequest
		receiverErr   error
		validateHosts func(t *testing.T, hosts tls.Configs)
	}{
		{
			name: "system cert pool success, default",
			req: client.UpsertTLSPoolRequest{
				Version: 1,
				Services: []client.ServiceTLS{
					{
						Name:      "svc",
						Namespace: "default",
						Default: client.BackendTLS{
							UseSystemCertificates: true,
							ServerName:            "example.com",
							SubjectAltNames:       []string{"example.com"},
						},
					},
				},
			},
			validateHosts: func(t *testing.T, hosts tls.Configs) {
				hostConf, exists := hosts["svc.default"]
				if !exists {
					t.Fatalf(`expected "svc.default" to be present in %+v`, hosts)
				}
				if len(hostConf.Ports) != 0 {
					t.Errorf("Ports = %+v, wanted empty map", hostConf.Ports)
				}
				if hostConf.Default.CAPool == nil {
					t.Fatal("expected system cert pool on default")
				}
				if hostConf.Default.ServerName != "example.com" {
					t.Errorf("ServerName mismatch on default")
				}
				if !hostConf.Default.SubjectAltNames.Contains("example.com") {
					t.Errorf("missing SAN on default")
				}
			},
		},
		{
			name: "system cert pool success, port-specific no default",
			req: client.UpsertTLSPoolRequest{
				Version: 1,
				Services: []client.ServiceTLS{
					{
						Name:      "svc",
						Namespace: "default",
						Ports: map[uint16]client.BackendTLS{
							443: {
								UseSystemCertificates: true,
								ServerName:            "example.com",
								SubjectAltNames:       []string{"example.com"},
							},
						},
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
			name: "invalid custom certificate in default",
			req: client.UpsertTLSPoolRequest{
				Services: []client.ServiceTLS{
					{
						Name:      "svc",
						Namespace: "default",
						Default: client.BackendTLS{
							Certificates: []uint{0},
						},
					},
				},
				Certificates: []client.BackendTLSCertificate{[]byte("not base64")},
			},
			validateHosts: func(t *testing.T, hosts tls.Configs) {
				hostConf, exists := hosts["svc.default"]
				if !exists {
					t.Fatalf(`expected "svc.default" to be present in %+v`, hosts)
				}
				if len(hostConf.Ports) != 0 {
					t.Errorf("Ports = %+v, wanted empty map", hostConf.Ports)
				}
				if !hostConf.Default.Invalid {
					t.Fatalf("expected invalid default config")
				}
				if hostConf.Default.CAPool != nil {
					t.Fatal("did not system cert pool on default when invalid")
				}
			},
		},
		{
			name: "invalid custom certificate in ports",
			req: client.UpsertTLSPoolRequest{
				Services: []client.ServiceTLS{
					{
						Name:      "svc",
						Namespace: "default",
						Ports: map[uint16]client.BackendTLS{
							443: {
								Certificates: []uint{0},
							},
						},
					},
				},
				Certificates: []client.BackendTLSCertificate{[]byte("not base64")},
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
				if !conf.Invalid {
					t.Fatalf("expected invalid default config")
				}
				if conf.CAPool != nil {
					t.Fatal("did not expect system cert pool on invalid port-specific")
				}
			},
		},
		{
			name: "certificate index out of bounds on default",
			req: client.UpsertTLSPoolRequest{
				Services: []client.ServiceTLS{
					{
						Name:      "svc",
						Namespace: "default",
						Default: client.BackendTLS{
							Certificates: []uint{0},
						},
					},
				},
				Certificates: []client.BackendTLSCertificate{},
			},
			validateHosts: func(t *testing.T, hosts tls.Configs) {
				hostConf, exists := hosts["svc.default"]
				if !exists {
					t.Fatalf(`expected "svc.default" to be present in %+v`, hosts)
				}
				if len(hostConf.Ports) != 0 {
					t.Errorf("Ports = %+v, wanted empty map", hostConf.Ports)
				}
				if !hostConf.Default.Invalid {
					t.Fatalf("expected invalid default config")
				}
				if hostConf.Default.CAPool != nil {
					t.Fatal("did not system cert pool on default when invalid")
				}
			},
		},
		{
			name: "certificate index out of bounds on ports",
			req: client.UpsertTLSPoolRequest{
				Services: []client.ServiceTLS{
					{
						Name:      "svc",
						Namespace: "default",
						Ports: map[uint16]client.BackendTLS{
							443: {
								Certificates: []uint{0},
							},
						},
					},
				},
				Certificates: []client.BackendTLSCertificate{},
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
				if !conf.Invalid {
					t.Fatalf("expected invalid default config")
				}
				if conf.CAPool != nil {
					t.Fatal("did not expect system cert pool on invalid port-specific")
				}
			},
		},
		{
			name: "custom certificate success only default",
			req: client.UpsertTLSPoolRequest{
				Services: []client.ServiceTLS{
					{
						Name:      "svc",
						Namespace: "default",
						Default: client.BackendTLS{
							Certificates: []uint{0},
						},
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
				if len(hostConf.Ports) != 0 {
					t.Errorf("Ports = %+v, expected empty map", hostConf.Ports)
				}
				if hostConf.Default.CAPool == nil {
					t.Fatal("expected custom cert pool")
				}
			},
		},
		{
			name: "multiple configs on same host, 1 invalid",
			req: client.UpsertTLSPoolRequest{
				Services: []client.ServiceTLS{
					{
						Name:      "svc",
						Namespace: "default",
						Default: client.BackendTLS{
							Certificates: []uint{2},
							ServerName:   "svc.default",
						},
						Ports: map[uint16]client.BackendTLS{
							80: {
								Certificates: []uint{3},
								ServerName:   "invalid.com",
							},
							443: {
								Certificates: []uint{0},
								ServerName:   "443.svc.default",
							},
							8443: {
								Certificates: []uint{0, 1},
								ServerName:   "8443.svc.default",
							},
						},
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
				if c, ok := hostConf.Ports[80]; !ok || !c.Invalid {
					t.Fatalf("expected config on port 80 to be invalid: %+v", c)
				}
			},
		},
		{
			name: "client config marks as invalid on default",
			req: client.UpsertTLSPoolRequest{
				Services: []client.ServiceTLS{
					{
						Name:      "svc",
						Namespace: "default",
						Default:   client.BackendTLS{Invalid: true},
					},
				},
				Certificates: []client.BackendTLSCertificate{},
			},
			validateHosts: func(t *testing.T, hosts tls.Configs) {
				hostConf, exists := hosts["svc.default"]
				if !exists {
					t.Fatalf(`expected "svc.default" to be present in %+v`, hosts)
				}
				if len(hostConf.Ports) != 0 {
					t.Errorf("Ports = %+v, wanted empty map", hostConf.Ports)
				}
				if !hostConf.Default.Invalid {
					t.Fatalf("expected invalid default config")
				}
				if hostConf.Default.CAPool != nil {
					t.Fatal("did not system cert pool on default when invalid")
				}
			},
		},
		{
			name: "client config marks as invalid on ports",
			req: client.UpsertTLSPoolRequest{
				Services: []client.ServiceTLS{
					{
						Name:      "svc",
						Namespace: "default",
						Ports: map[uint16]client.BackendTLS{
							443: {Invalid: true},
						},
					},
				},
				Certificates: []client.BackendTLSCertificate{},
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
				if !conf.Invalid {
					t.Fatalf("expected invalid default config")
				}
				if conf.CAPool != nil {
					t.Fatal("did not expect system cert pool on invalid port-specific")
				}
			},
		},
		{
			name: "does not return error if version is already applied",
			req: client.UpsertTLSPoolRequest{
				Services: []client.ServiceTLS{
					{
						Name:      "svc",
						Namespace: "default",
						Default: client.BackendTLS{
							Certificates: []uint{0},
						},
					},
				},
				Certificates: []client.BackendTLSCertificate{
					client.BackendTLSCertificate(testdata.CACertificateBase64),
				},
			},
			receiverErr: tls.ErrVersionAlreadyApplied,
			validateHosts: func(t *testing.T, hosts tls.Configs) {
				hostConf, exists := hosts["svc.default"]
				if !exists {
					t.Fatalf(`expected "svc.default" to be present in %+v`, hosts)
				}
				if len(hostConf.Ports) != 0 {
					t.Errorf("Ports = %+v, expected empty map", hostConf.Ports)
				}
				if hostConf.Default.CAPool == nil {
					t.Fatal("expected custom cert pool")
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mock := &mockTLSReceiver{err: tc.receiverErr}
			r := NewEventReceiver(mock, &mockGWReceiver{})

			err := r.UpsertTLSPool(t.Context(), tc.req)

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !mock.called {
				t.Fatal("receiver was not called")
			}
			if tc.validateHosts != nil {
				tc.validateHosts(t, mock.hosts)
			}
		})
	}
}

func TestEventReceiverUpsertGateway(t *testing.T) {
	tests := []struct {
		name        string
		req         client.UpsertGatewayRequest
		receiverErr error
		wantErr     error
		validate    func(t *testing.T, conf gateway.GatewayConfig)
	}{
		{
			name: "single gateway success",
			req: client.UpsertGatewayRequest{
				Version: 1,
				Gateways: map[string]client.GatewayTLS{
					"example.com": {
						ServerCertificates: []uint{0},
					},
				},
				Certificates: []client.GatewayTLSCertificate{
					{
						Cert: testdata.LeafCertificateBase64,
						Key:  testdata.LeafPrivateKeyBase64,
					},
				},
			},
			validate: func(t *testing.T, conf gateway.GatewayConfig) {
				ln, ok := conf.PerHostListeners["example.com"]
				if !ok {
					t.Fatalf(`expected listener for host "example.com"`)
				}
				if ln == nil {
					t.Fatal("listener is nil")
				}
				if conf.Fallback != nil {
					t.Fatal("did not expect fallback listener")
				}
			},
		},
		{
			name: "gateway with fallback success",
			req: client.UpsertGatewayRequest{
				Version: 2,
				Gateways: map[string]client.GatewayTLS{
					"a.example.com": {
						ServerCertificates: []uint{0},
					},
				},
				Fallback: &client.GatewayTLS{
					ServerCertificates: []uint{1},
				},
				Certificates: []client.GatewayTLSCertificate{
					{
						Cert: testdata.LeafCertificateBase64,
						Key:  testdata.LeafPrivateKeyBase64,
					},
					{
						Cert: testdata.LeafCertificateBase64,
						Key:  testdata.LeafPrivateKeyBase64,
					},
				},
			},
			validate: func(t *testing.T, conf gateway.GatewayConfig) {
				if conf.Fallback == nil {
					t.Fatal("expected fallback listener")
				}
				if _, ok := conf.PerHostListeners["a.example.com"]; !ok {
					t.Fatalf(`expected listener for host "a.example.com"`)
				}
			},
		},
		{
			name: "gateway with client certificate success",
			req: client.UpsertGatewayRequest{
				Version: 1,
				Gateways: map[string]client.GatewayTLS{
					"example.com": {
						ServerCertificates: []uint{1},
						ClientCertificate:  testutil.Ptr(uint(0)),
					},
				},
				Certificates: []client.GatewayTLSCertificate{
					{
						Cert: testdata.LeafCertificateBase64,
						Key:  testdata.LeafPrivateKeyBase64,
					},
					{
						Cert: testdata.LeafCertificateBase64,
						Key:  testdata.LeafPrivateKeyBase64,
					},
				},
			},
			validate: func(t *testing.T, conf gateway.GatewayConfig) {
				ln, ok := conf.PerHostListeners["example.com"]
				if !ok {
					t.Fatalf(`expected listener for host "example.com"`)
				}
				if ln == nil {
					t.Fatal("listener is nil")
				}
				if ln.ClientCertificate == nil {
					t.Error("client cert is nil")
				}
				if conf.Fallback != nil {
					t.Fatal("did not expect fallback listener")
				}
			},
		},
		{
			name: "gateway with client certificate on fallback success",
			req: client.UpsertGatewayRequest{
				Version: 1,
				Fallback: &client.GatewayTLS{
					ServerCertificates: []uint{1},
					ClientCertificate:  testutil.Ptr(uint(0)),
				},
				Certificates: []client.GatewayTLSCertificate{
					{
						Cert: testdata.LeafCertificateBase64,
						Key:  testdata.LeafPrivateKeyBase64,
					},
					{
						Cert: testdata.LeafCertificateBase64,
						Key:  testdata.LeafPrivateKeyBase64,
					},
				},
			},
			validate: func(t *testing.T, conf gateway.GatewayConfig) {
				if len(conf.PerHostListeners) != 0 {
					t.Fatalf("got listeners = %+v, wanted none", conf.PerHostListeners)
				}
				if conf.Fallback == nil {
					t.Fatal("did not expect fallback listener")
				}
				if conf.Fallback.ClientCertificate == nil {
					t.Error("client cert is nil")
				}
			},
		},
		{
			name: "invalid certificate data",
			req: client.UpsertGatewayRequest{
				Gateways: map[string]client.GatewayTLS{
					"example.com": {
						ServerCertificates: []uint{0},
					},
				},
				Certificates: []client.GatewayTLSCertificate{
					{
						Cert: []byte("not base64"),
						Key:  []byte("also not base64"),
					},
				},
			},
			wantErr: ErrInvalidCertificate,
		},
		{
			name: "certificate index out of bounds",
			req: client.UpsertGatewayRequest{
				Gateways: map[string]client.GatewayTLS{
					"example.com": {
						ServerCertificates: []uint{0},
					},
				},
				Certificates: []client.GatewayTLSCertificate{},
			},
			wantErr: ErrCertificateIndexOutOfBounds,
		},
		{
			name: "certificate index out of bounds in fallback",
			req: client.UpsertGatewayRequest{
				Gateways: map[string]client.GatewayTLS{},
				Fallback: &client.GatewayTLS{
					ServerCertificates: []uint{0},
				},
				Certificates: []client.GatewayTLSCertificate{},
			},
			wantErr: ErrCertificateIndexOutOfBounds,
		},
		{
			name: "route index out of bounds",
			req: client.UpsertGatewayRequest{
				Gateways: map[string]client.GatewayTLS{
					"example.com": {
						Routes:             []uint{0},
						ServerCertificates: []uint{0},
					},
				},
				Routes: []client.Route{},
				Certificates: []client.GatewayTLSCertificate{
					{
						Cert: testdata.LeafCertificateBase64,
						Key:  testdata.LeafPrivateKeyBase64,
					},
				},
			},
			wantErr: ErrRouteIndexOutOfBounds,
		},
		{
			name: "route index out of bounds in fallback",
			req: client.UpsertGatewayRequest{
				Gateways: map[string]client.GatewayTLS{},
				Fallback: &client.GatewayTLS{
					Routes:             []uint{0},
					ServerCertificates: []uint{0},
				},
				Routes: []client.Route{},
				Certificates: []client.GatewayTLSCertificate{
					{
						Cert: testdata.LeafCertificateBase64,
						Key:  testdata.LeafPrivateKeyBase64,
					},
				},
			},
			wantErr: ErrRouteIndexOutOfBounds,
		},
		{
			name: "listeners with shared routes",
			req: client.UpsertGatewayRequest{
				Gateways: map[string]client.GatewayTLS{
					"*.example.com": {
						ServerCertificates: []uint{0},
						Routes:             []uint{0, 1},
					},
					"*.example.net": {
						ServerCertificates: []uint{0},
						Routes:             []uint{0, 2},
					},
				},
				Certificates: []client.GatewayTLSCertificate{
					{
						Cert: testdata.LeafCertificateBase64,
						Key:  testdata.LeafPrivateKeyBase64,
					},
				},
				Routes: []client.Route{
					{Name: "route-1"},
					{Name: "route-2"},
					{Name: "route-3"},
				},
			},
			validate: func(t *testing.T, conf gateway.GatewayConfig) {
				com, ok := conf.PerHostListeners["*.example.com"]
				if !ok {
					t.Fatal(`expected "*.example.com" to be present`)
				}
				net, ok := conf.PerHostListeners["*.example.net"]
				if !ok {
					t.Fatal(`expected "*.example.net" to be present`)
				}

				if len(*com.Routing) != 2 || len(*net.Routing) != 2 {
					t.Errorf("expected 2 rulesets each, got %+v and %+v", com.Routing, net.Routing)
				}
				if (*com.Routing)[0] != (*net.Routing)[0] {
					t.Errorf("expected %+v to equal %+v", (*com.Routing)[0], (*net.Routing)[0])
				}
				if (*com.Routing)[1] == (*net.Routing)[1] {
					t.Errorf("did not expect %+v to equal %+v", (*com.Routing)[1], (*net.Routing)[1])
				}
				if (*com.Routing)[0].Name != "route-1" || (*com.Routing)[1].Name != "route-2" {
					t.Errorf(`"*.example.com" has %+v routing rules, wanted "route-1" and "route-2"`, com.Routing)
				}
				if (*net.Routing)[1].Name != "route-3" {
					t.Errorf(`"*.example.net" has %+v routing rules, wanted "route-1" and "route-3"`, net.Routing)
				}
			},
		},
		{
			name: "host-specific and fallback listeners share route",
			req: client.UpsertGatewayRequest{
				Gateways: map[string]client.GatewayTLS{
					"foo.com": {
						ServerCertificates: []uint{0},
						Routes:             []uint{0},
					},
				},
				Fallback: &client.GatewayTLS{
					ServerCertificates: []uint{0},
					Routes:             []uint{0},
				},
				Certificates: []client.GatewayTLSCertificate{
					{
						Cert: testdata.LeafCertificateBase64,
						Key:  testdata.LeafPrivateKeyBase64,
					},
				},
				Routes: []client.Route{{Name: "route"}},
			},
			validate: func(t *testing.T, conf gateway.GatewayConfig) {
				ln, ok := conf.PerHostListeners["foo.com"]
				if !ok {
					t.Fatal(`expected host-specific config for "foo.com"`)
				}
				if len(*ln.Routing) != 1 || len(*conf.Fallback.Routing) != 1 {
					t.Errorf("expected 1 ruleset each, got %+v and %+v", ln.Routing, conf.Fallback.Routing)
				}
				if (*ln.Routing)[0] != (*conf.Fallback.Routing)[0] {
					t.Errorf(`"foo.com" = %+v, fallback = %+v, wanted same routing`, ln, conf.Fallback)
				}
				if (*ln.Routing)[0].Name != "route" {
					t.Errorf(`"foo.com" has %+v routing rules, wanted "route"`, ln.Routing)
				}
			},
		},
		{
			name: "no error returned if version is already applied",
			req: client.UpsertGatewayRequest{
				Version: 1,
				Gateways: map[string]client.GatewayTLS{
					"example.com": {
						ServerCertificates: []uint{0},
					},
				},
				Certificates: []client.GatewayTLSCertificate{
					{
						Cert: testdata.LeafCertificateBase64,
						Key:  testdata.LeafPrivateKeyBase64,
					},
				},
			},
			receiverErr: gateway.ErrVersionAlreadyApplied,
			validate: func(t *testing.T, conf gateway.GatewayConfig) {
				ln, ok := conf.PerHostListeners["example.com"]
				if !ok {
					t.Fatalf(`expected listener for host "example.com"`)
				}
				if ln == nil {
					t.Fatal("listener is nil")
				}
				if conf.Fallback != nil {
					t.Fatal("did not expect fallback listener")
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mock := &mockGWReceiver{err: tc.receiverErr}
			r := NewEventReceiver(&mockTLSReceiver{}, mock)

			err := r.UpsertGateway(context.Background(), tc.req)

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
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !mock.called {
				t.Fatal("receiver was not called")
			}
			if mock.version != tc.req.Version {
				t.Fatalf("version = %d, want %d", mock.version, tc.req.Version)
			}
			if tc.validate != nil {
				tc.validate(t, mock.gw)
			}
		})
	}
}
