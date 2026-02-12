package gateway

import (
	"bytes"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-logr/logr"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	kclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/sktylr/kubequic/internal/client"
	"github.com/sktylr/kubequic/internal/sets"
	"github.com/sktylr/kubequic/internal/testdata"
	"github.com/sktylr/kubequic/internal/testutil"
	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

type MockAdapter struct {
	Calls uint
}

func (m *MockAdapter) OnChange() {
	m.Calls++
}

func TestGatewayManagerUpsertGateway(t *testing.T) {
	ref := GatewayRef{Namespace: "default", Name: "gw"}
	gwc := GatewayClassRef("gwc")
	secretRef := tls.CertificateRef{Namespace: "default", Name: "tls", Kind: "Secret", Group: "core"}
	cmRef := tls.CertificateRef{Namespace: "default", Name: "tls", Kind: "ConfigMap", Group: "core"}
	invalidKindRef := tls.CertificateRef{Namespace: "default", Name: "tls", Kind: "foo", Group: "bar"}
	tests := []struct {
		name         string
		client       func(*fake.ClientBuilder) kclient.Client
		setup        func(m *gatewayManager)
		gw           Gateway
		wantCallback bool
		wantCerts    map[tls.CertificateRef]tls.LeafCertificate
		wantClasses  map[GatewayClassRef]gatewayClass
	}{
		{
			name:   "empty store, listener certificate fetches fail",
			client: func(cb *fake.ClientBuilder) kclient.Client { return cb.Build() },
			setup:  func(m *gatewayManager) {},
			gw: Gateway{
				CreatedAt: time.Now(),
				Listeners: map[ListenerRef]Listener{
					{Hostname: "*.example.com", Port: 443}: {
						Certificates: sets.NewSimpleSetOf(secretRef, cmRef),
					},
				},
				Class: gwc,
			},
			wantCallback: true,
			wantCerts: map[tls.CertificateRef]tls.LeafCertificate{
				secretRef: {},
				cmRef:     {},
			},
			wantClasses: map[GatewayClassRef]gatewayClass{
				gwc: {Gateways: sets.NewSimpleSetOf(ref)},
			},
		},
		{
			name:   "empty store, client certificate fetch fails",
			client: func(cb *fake.ClientBuilder) kclient.Client { return cb.Build() },
			setup:  func(m *gatewayManager) {},
			gw: Gateway{
				CreatedAt:                 time.Now(),
				InternalClientCertificate: &secretRef,
				Class:                     gwc,
			},
			wantCallback: true,
			wantCerts: map[tls.CertificateRef]tls.LeafCertificate{
				secretRef: {},
			},
			wantClasses: map[GatewayClassRef]gatewayClass{
				gwc: {Gateways: sets.NewSimpleSetOf(ref)},
			},
		},
		{
			name:   "empty store, listener certificate has invalid kind",
			client: func(cb *fake.ClientBuilder) kclient.Client { return cb.Build() },
			setup:  func(m *gatewayManager) {},
			gw: Gateway{
				CreatedAt: time.Now(),
				Listeners: map[ListenerRef]Listener{
					{Hostname: "*.example.com", Port: 443}: {
						Certificates: sets.NewSimpleSetOf(invalidKindRef),
					},
				},
				Class: gwc,
			},
			wantCallback: true,
			wantCerts:    map[tls.CertificateRef]tls.LeafCertificate{},
			wantClasses: map[GatewayClassRef]gatewayClass{
				gwc: {Gateways: sets.NewSimpleSetOf(ref)},
			},
		},
		{
			name:   "empty store, client certificate has invalid kind",
			client: func(cb *fake.ClientBuilder) kclient.Client { return cb.Build() },
			setup:  func(m *gatewayManager) {},
			gw: Gateway{
				CreatedAt:                 time.Now(),
				InternalClientCertificate: &invalidKindRef,
				Class:                     gwc,
			},
			wantCallback: true,
			wantCerts:    map[tls.CertificateRef]tls.LeafCertificate{},
			wantClasses: map[GatewayClassRef]gatewayClass{
				gwc: {Gateways: sets.NewSimpleSetOf(ref)},
			},
		},
		{
			name: "empty store, listener certificates succeed but invalid content",
			client: func(cb *fake.ClientBuilder) kclient.Client {
				secret := corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      secretRef.Name,
						Namespace: secretRef.Namespace,
					},
					Data: map[string][]byte{
						// We have the correct keys here, but the encoding is
						// wrong so it fails.
						"tls.crt": testdata.LeafCertificateBase64,
						"tls.key": testdata.LeafPrivateKeyBase64,
					},
				}
				cm := corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name:      cmRef.Name,
						Namespace: cmRef.Namespace,
					},
					Data: map[string]string{},
				}
				return cb.WithObjects(&secret, &cm).Build()
			},
			setup: func(m *gatewayManager) {},
			gw: Gateway{
				CreatedAt: time.Now(),
				Listeners: map[ListenerRef]Listener{
					{Hostname: "*.example.com", Port: 443}: {
						Certificates: sets.NewSimpleSetOf(secretRef, cmRef),
					},
				},
				Class: gwc,
			},
			wantCallback: true,
			wantCerts: map[tls.CertificateRef]tls.LeafCertificate{
				secretRef: {},
				cmRef:     {},
			},
			wantClasses: map[GatewayClassRef]gatewayClass{
				gwc: {Gateways: sets.NewSimpleSetOf(ref)},
			},
		},
		{
			name: "empty store, client certificates succeed but invalid content",
			client: func(cb *fake.ClientBuilder) kclient.Client {
				secret := corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      secretRef.Name,
						Namespace: secretRef.Namespace,
					},
					Data: map[string][]byte{
						// We have the correct keys here, but the encoding is
						// wrong so it fails.
						"tls.crt": testdata.LeafCertificateBase64,
						"tls.key": testdata.LeafPrivateKeyBase64,
					},
				}
				cm := corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name:      cmRef.Name,
						Namespace: cmRef.Namespace,
					},
					Data: map[string]string{},
				}
				return cb.WithObjects(&secret, &cm).Build()
			},
			setup: func(m *gatewayManager) {},
			gw: Gateway{
				CreatedAt:                 time.Now(),
				InternalClientCertificate: &secretRef,
				Class:                     gwc,
			},
			wantCallback: true,
			wantCerts: map[tls.CertificateRef]tls.LeafCertificate{
				secretRef: {},
			},
			wantClasses: map[GatewayClassRef]gatewayClass{
				gwc: {Gateways: sets.NewSimpleSetOf(ref)},
			},
		},
		{
			name: "empty store, certificates partially succeed",
			client: func(cb *fake.ClientBuilder) kclient.Client {
				return cb.WithObjects(&corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      secretRef.Name,
						Namespace: secretRef.Namespace,
					},
					Data: map[string][]byte{
						"tls.crt": testdata.LeafCertificatePEM,
						"tls.key": testdata.LeafPrivateKeyPEM,
					},
				}).Build()
			},
			setup: func(m *gatewayManager) {},
			gw: Gateway{
				CreatedAt: time.Now(),
				Listeners: map[ListenerRef]Listener{
					{Hostname: "*.example.com", Port: 443}: {
						Certificates: sets.NewSimpleSetOf(secretRef, cmRef),
					},
				},
				Class: gwc,
			},
			wantCallback: true,
			wantCerts: map[tls.CertificateRef]tls.LeafCertificate{
				secretRef: {
					Cert: testdata.LeafCertificateBase64,
					Key:  testdata.LeafPrivateKeyBase64,
				},
				cmRef: {},
			},
			wantClasses: map[GatewayClassRef]gatewayClass{
				gwc: {Gateways: sets.NewSimpleSetOf(ref)},
			},
		},
		{
			name: "empty store, listener certificates succeed",
			client: func(cb *fake.ClientBuilder) kclient.Client {
				secret := corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      secretRef.Name,
						Namespace: secretRef.Namespace,
					},
					Data: map[string][]byte{
						"tls.crt": testdata.LeafCertificatePEM,
						"tls.key": testdata.LeafPrivateKeyPEM,
					},
				}
				cm := corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name:      cmRef.Name,
						Namespace: cmRef.Namespace,
					},
					Data: map[string]string{
						"tls.crt": string(testdata.LeafCertificatePEM),
						"tls.key": string(testdata.LeafPrivateKeyPEM),
					},
				}
				return cb.WithObjects(&secret, &cm).Build()
			},
			setup: func(m *gatewayManager) {},
			gw: Gateway{
				CreatedAt: time.Now(),
				Listeners: map[ListenerRef]Listener{
					{Hostname: "*.example.com", Port: 443}: {
						Certificates: sets.NewSimpleSetOf(secretRef),
					},
					{Hostname: "test.example.com", Port: 443}: {
						Certificates: sets.NewSimpleSetOf(cmRef),
					},
				},
				Class: gwc,
			},
			wantCallback: true,
			wantCerts: map[tls.CertificateRef]tls.LeafCertificate{
				secretRef: {
					Cert: testdata.LeafCertificateBase64,
					Key:  testdata.LeafPrivateKeyBase64,
				},
				cmRef: {
					Cert: testdata.LeafCertificateBase64,
					Key:  testdata.LeafPrivateKeyBase64,
				},
			},
			wantClasses: map[GatewayClassRef]gatewayClass{
				gwc: {Gateways: sets.NewSimpleSetOf(ref)},
			},
		},
		{
			name: "empty store, client certificate succeeds",
			client: func(cb *fake.ClientBuilder) kclient.Client {
				return cb.WithObjects(&corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      secretRef.Name,
						Namespace: secretRef.Namespace,
					},
					Data: map[string][]byte{
						"tls.crt": testdata.LeafCertificatePEM,
						"tls.key": testdata.LeafPrivateKeyPEM,
					},
				}).Build()
			},
			setup: func(m *gatewayManager) {},
			gw: Gateway{
				CreatedAt:                 time.Now(),
				InternalClientCertificate: &secretRef,
				Class:                     gwc,
			},
			wantCallback: true,
			wantCerts: map[tls.CertificateRef]tls.LeafCertificate{
				secretRef: {
					Cert: testdata.LeafCertificateBase64,
					Key:  testdata.LeafPrivateKeyBase64,
				},
			},
			wantClasses: map[GatewayClassRef]gatewayClass{
				gwc: {Gateways: sets.NewSimpleSetOf(ref)},
			},
		},
		{
			name:   "gateway not changed",
			client: func(cb *fake.ClientBuilder) kclient.Client { return cb.Build() },
			setup: func(m *gatewayManager) {
				m.UpsertGateway(ref, Gateway{
					CreatedAt: time.Date(2026, time.January, 1, 2, 3, 4, 5, time.UTC),
					Class:     gwc,
				})
			},
			gw: Gateway{
				CreatedAt: time.Date(2026, time.January, 1, 2, 3, 4, 5, time.UTC),
				Class:     gwc,
			},
			wantCallback: false,
			wantCerts:    map[tls.CertificateRef]tls.LeafCertificate{},
			wantClasses: map[GatewayClassRef]gatewayClass{
				gwc: {Gateways: sets.NewSimpleSetOf(ref)},
			},
		},
		{
			name: "gateway changed but certificates already watched",
			client: func(cb *fake.ClientBuilder) kclient.Client {
				secret := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      secretRef.Name,
						Namespace: secretRef.Namespace,
					},
					Data: map[string][]byte{
						"tls.crt": testdata.LeafCertificatePEM,
						"tls.key": testdata.LeafPrivateKeyPEM,
					},
				}
				cm := &corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name:      cmRef.Name,
						Namespace: cmRef.Namespace,
					},
					Data: map[string]string{
						"tls.crt": string(testdata.LeafCertificatePEM),
						"tls.key": string(testdata.LeafPrivateKeyPEM),
					},
				}
				return cb.WithObjects(secret, cm).Build()
			},
			setup: func(m *gatewayManager) {
				m.UpsertGateway(ref, Gateway{
					CreatedAt: time.Date(2026, time.January, 1, 2, 3, 4, 5, time.UTC),
					Class:     gwc,
				})
			},
			gw: Gateway{
				CreatedAt: time.Date(2026, time.January, 10, 2, 3, 4, 5, time.UTC),
				Listeners: map[ListenerRef]Listener{
					{Hostname: "*.example.com", Port: 443}: {
						Certificates: sets.NewSimpleSetOf(secretRef),
					},
					{Hostname: "test.example.com", Port: 443}: {
						Certificates: sets.NewSimpleSetOf(cmRef),
					},
				},
				Class: gwc,
			},
			wantCallback: true,
			wantCerts: map[tls.CertificateRef]tls.LeafCertificate{
				secretRef: {
					Cert: testdata.LeafCertificateBase64,
					Key:  testdata.LeafPrivateKeyBase64,
				},
				cmRef: {
					Cert: testdata.LeafCertificateBase64,
					Key:  testdata.LeafPrivateKeyBase64,
				},
			},
			wantClasses: map[GatewayClassRef]gatewayClass{
				gwc: {Gateways: sets.NewSimpleSetOf(ref)},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			corev1.AddToScheme(scheme)
			cl := tc.client(fake.NewClientBuilder().WithScheme(scheme))
			adapter := &MockAdapter{}
			cm := tls.NewCertificateManager(cl, logr.Discard())
			manager := NewGatewayManager(cm, logr.Discard(), adapter.OnChange).(*gatewayManager)
			tc.setup(manager)
			adapter.Calls = 0
			manager.version.Store(0)

			manager.UpsertGateway(ref, tc.gw)

			callback := adapter.Calls > 0
			if callback != tc.wantCallback {
				t.Fatalf("UpsertGateway(...) callback invoked = %t, wanted %t", callback, tc.wantCallback)
			}
			version := manager.version.Load()
			if tc.wantCallback && version != uint64(adapter.Calls) {
				t.Errorf("version = %d, expected to be incremented to %d", version, adapter.Calls)
			} else if !tc.wantCallback && version != 0 {
				t.Errorf("version = %d, expected to be left at 0", version)
			}

			manager.s.mu.RLock()
			gw, ok := manager.s.gateways[ref]
			classes := manager.s.classes
			manager.s.mu.RUnlock()
			certs := manager.certMgr.LeafCertificates()

			if !ok {
				t.Fatal("expected gateway to exist")
			}
			if !gw.equal(tc.gw) {
				t.Fatalf("stored gateway = %+v, wanted %+v", gw, tc.gw)
			}
			if certs.Size() != uint(len(tc.wantCerts)) {
				t.Fatalf("have %d leaf certs, wanted %d", certs.Size(), len(tc.wantCerts))
			}
			for ref, want := range tc.wantCerts {
				got, ok := certs.Get(ref)
				if !ok {
					t.Fatalf("expected cert for ref %+v", ref)
				}
				if !bytes.Equal(got.Cert, want.Cert) || !bytes.Equal(got.Key, want.Key) {
					t.Errorf("cert = %+v, wanted %+v", got, want)
				}
			}
			if !maps.EqualFunc(classes, tc.wantClasses, func(a, b gatewayClass) bool {
				return a.CreatedAt.Equal(b.CreatedAt) && sets.Equal(a.Gateways, b.Gateways)
			}) {
				t.Fatalf("classes = %+v, wanted %+v", classes, tc.wantClasses)
			}
		})
	}
}

func TestGatewayManagerDeleteGateway(t *testing.T) {
	ref := GatewayRef{Namespace: "default", Name: "gw"}
	tests := []struct {
		name         string
		setup        func(m *gatewayManager)
		wantCallback bool
	}{
		{
			name:         "empty store",
			setup:        func(m *gatewayManager) {},
			wantCallback: false,
		},
		{
			name: "repeated deletion does not trigger callback",
			setup: func(m *gatewayManager) {
				m.UpsertGateway(ref, Gateway{Class: GatewayClassRef("gwc")})
				m.DeleteGateway(ref)
			},
			wantCallback: false,
		},
		{
			name: "element doesn't exist",
			setup: func(m *gatewayManager) {
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw-2"}, Gateway{})
			},
			wantCallback: false,
		},
		{
			name: "element successfully deleted",
			setup: func(m *gatewayManager) {
				m.UpsertGateway(ref, Gateway{Class: GatewayClassRef("gwc")})
			},
			wantCallback: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			adapter := &MockAdapter{}
			manager := &gatewayManager{onChangeFn: adapter.OnChange, s: newGatewayStore()}
			tc.setup(manager)
			adapter.Calls = 0
			manager.version.Store(0)

			manager.DeleteGateway(ref)

			called := adapter.Calls == 1
			if called != tc.wantCallback {
				t.Fatalf("DeleteGateway(...) callback invoked = %t, wanted %t", called, tc.wantCallback)
			}
			version := manager.version.Load()
			if tc.wantCallback && version != 1 {
				t.Errorf("version = %d, expected to be incremented to 1", version)
			} else if !tc.wantCallback && version != 0 {
				t.Errorf("version = %d, expected to be left at 0", version)
			}
			manager.s.mu.RLock()
			if _, exists := manager.s.gateways[ref]; exists {
				t.Fatal("expected gateway to be deleted from store")
			}
			manager.s.mu.RUnlock()
		})
	}
}

func TestGatewayManagerIsWatchedGateway(t *testing.T) {
	ref := GatewayRef{Namespace: "default", Name: "gw"}
	tests := []struct {
		name  string
		setup func(m *gatewayManager)
		want  bool
	}{
		{
			name:  "empty store",
			setup: func(m *gatewayManager) {},
			want:  false,
		},
		{
			name: "element present but then deleted",
			setup: func(m *gatewayManager) {
				m.UpsertGateway(ref, Gateway{Class: GatewayClassRef("gwc")})
				m.DeleteGateway(ref)
			},
			want: false,
		},
		{
			name: "element not present",
			setup: func(m *gatewayManager) {
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw-2"}, Gateway{})
			},
			want: false,
		},
		{
			name: "element exists",
			setup: func(m *gatewayManager) {
				m.UpsertGateway(ref, Gateway{Class: GatewayClassRef("gwc")})
			},
			want: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			manager := &gatewayManager{s: newGatewayStore(), onChangeFn: func() {}}
			tc.setup(manager)

			got := manager.IsWatchedGateway(ref)

			if got != tc.want {
				t.Errorf("IsWatchedGateway(...) = %t, wanted %t", got, tc.want)
			}
		})
	}
}

func TestGatewayManagerUpsertGatewayClass(t *testing.T) {
	ref := GatewayClassRef("gwc")
	now := time.Now()
	tests := []struct {
		name         string
		setup        func(m *gatewayManager)
		gwc          GatewayClass
		wantCallback bool
		want         gatewayClass
	}{
		{
			name:         "empty store with non matching controller name",
			setup:        func(m *gatewayManager) {},
			gwc:          GatewayClass{CreatedAt: now},
			wantCallback: true,
			want: gatewayClass{
				CreatedAt: now,
				Status:    GatewayClassStatusUnmanaged,
			},
		},
		{
			name:  "empty store with matching controller name",
			setup: func(m *gatewayManager) {},
			gwc: GatewayClass{
				CreatedAt:      now,
				ControllerName: "github.com/sktylr/kubequic-controller",
			},
			wantCallback: true,
			want: gatewayClass{
				CreatedAt: now,
				Status:    GatewayClassStatusManaged,
			},
		},
		{
			name: "class already exists, no change",
			setup: func(m *gatewayManager) {
				m.UpsertGatewayClass(ref, GatewayClass{CreatedAt: now})
			},
			wantCallback: false,
			gwc:          GatewayClass{CreatedAt: now},
			want: gatewayClass{
				CreatedAt: now,
				Status:    GatewayClassStatusUnmanaged,
			},
		},
		{
			name: "unmanaged class already exists, CreatedAt changed",
			setup: func(m *gatewayManager) {
				m.UpsertGatewayClass(ref, GatewayClass{CreatedAt: now.Add(-time.Hour)})
			},
			wantCallback: true,
			gwc:          GatewayClass{CreatedAt: now},
			want: gatewayClass{
				CreatedAt: now,
				Status:    GatewayClassStatusUnmanaged,
			},
		},
		{
			name: "managed class already exists, CreatedAt changed",
			setup: func(m *gatewayManager) {
				m.UpsertGatewayClass(ref, GatewayClass{
					CreatedAt:      now.Add(-time.Hour),
					ControllerName: "github.com/sktylr/kubequic-controller",
				})
			},
			wantCallback: true,
			gwc:          GatewayClass{CreatedAt: now, ControllerName: "github.com/sktylr/kubequic-controller"},
			want: gatewayClass{
				CreatedAt: now,
				Status:    GatewayClassStatusManaged,
			},
		},
		{
			name: "unmanaged class already exists, controller name changed to managed",
			setup: func(m *gatewayManager) {
				m.UpsertGatewayClass(ref, GatewayClass{
					CreatedAt:      now,
					ControllerName: "some other controller",
				})
			},
			gwc: GatewayClass{
				CreatedAt:      now,
				ControllerName: "github.com/sktylr/kubequic-controller",
			},
			wantCallback: true,
			want: gatewayClass{
				CreatedAt: now,
				Status:    GatewayClassStatusManaged,
			},
		},
		{
			name: "managed class already exists, controller name changed to unmanaged",
			setup: func(m *gatewayManager) {
				m.UpsertGatewayClass(ref, GatewayClass{
					CreatedAt:      now,
					ControllerName: "github.com/sktylr/kubequic-controller",
				})
			},
			gwc: GatewayClass{
				CreatedAt:      now,
				ControllerName: "some other controller",
			},
			wantCallback: true,
			want: gatewayClass{
				CreatedAt: now,
				Status:    GatewayClassStatusUnmanaged,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			adapter := &MockAdapter{}
			mgr := &gatewayManager{s: newGatewayStore(), onChangeFn: adapter.OnChange}
			tc.setup(mgr)
			mgr.version.Store(0)
			adapter.Calls = 0

			mgr.UpsertGatewayClass(ref, tc.gwc)

			called := adapter.Calls == 1
			if called != tc.wantCallback {
				t.Fatalf("UpsertGatewayClass(...) callback invoked = %t, wanted %t", called, tc.wantCallback)
			}
			version := mgr.version.Load()
			if tc.wantCallback && version != 1 {
				t.Errorf("version = %d, expected to be incremented to 1", version)
			} else if !tc.wantCallback && version != 0 {
				t.Errorf("version = %d, expected to be left at 0", version)
			}
			mgr.s.mu.RLock()
			gwc, ok := mgr.s.classes[ref]
			if !ok {
				t.Fatal("class was not stored")
			}
			if !gwc.CreatedAt.Equal(tc.want.CreatedAt) || gwc.Status != tc.want.Status {
				t.Errorf("got = %+v, wanted %+v", gwc, tc.want)
			}
			if gwc.Status == GatewayClassStatusUnknown {
				t.Fatal("gateway class should never have unknown status once upserted")
			}
			mgr.s.mu.RUnlock()
		})
	}
}

func TestGatewayManagerDeleteGatewayClass(t *testing.T) {
	ref := GatewayClassRef("gwc")
	tests := []struct {
		name         string
		setup        func(m *gatewayManager)
		wantCallback bool
		wantGateways map[GatewayRef]Gateway
	}{
		{
			name:         "empty store",
			setup:        func(m *gatewayManager) {},
			wantCallback: false,
		},
		{
			name: "repeated deletion does not trigger callback",
			setup: func(m *gatewayManager) {
				m.UpsertGatewayClass(ref, GatewayClass{CreatedAt: time.Now()})
				m.DeleteGatewayClass(ref)
			},
			wantCallback: false,
		},
		{
			name: "element doesn't exist",
			setup: func(m *gatewayManager) {
				m.UpsertGatewayClass(GatewayClassRef("gwc-2"), GatewayClass{})
			},
			wantCallback: false,
		},
		{
			name: "element successfully deleted",
			setup: func(m *gatewayManager) {
				m.UpsertGatewayClass(ref, GatewayClass{CreatedAt: time.Now()})
			},
			wantCallback: true,
		},
		{
			name: "element inserted by gateway upsertion and successfully deleted",
			setup: func(m *gatewayManager) {
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw"}, Gateway{Class: ref})
			},
			wantCallback: true,
		},
		{
			name: "cleans up all referenced classes",
			setup: func(m *gatewayManager) {
				other := GatewayClassRef("gwc-2")
				m.UpsertGatewayClass(ref, GatewayClass{})
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw-1"}, Gateway{Class: ref})
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw-2"}, Gateway{Class: ref})
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw-3"}, Gateway{Class: other})
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw-4"}, Gateway{Class: other})
			},
			wantCallback: true,
			wantGateways: map[GatewayRef]Gateway{
				{Namespace: "default", Name: "gw-3"}: {Class: GatewayClassRef("gwc-2")},
				{Namespace: "default", Name: "gw-4"}: {Class: GatewayClassRef("gwc-2")},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			adapter := &MockAdapter{}
			manager := &gatewayManager{onChangeFn: adapter.OnChange, s: newGatewayStore()}
			tc.setup(manager)
			adapter.Calls = 0
			manager.version.Store(0)

			manager.DeleteGatewayClass(ref)

			called := adapter.Calls == 1
			if called != tc.wantCallback {
				t.Fatalf("DeleteGatewayClass(...) callback invoked = %t, wanted %t", called, tc.wantCallback)
			}
			version := manager.version.Load()
			if tc.wantCallback && version != 1 {
				t.Errorf("version = %d, expected to be incremented to 1", version)
			} else if !tc.wantCallback && version != 0 {
				t.Errorf("version = %d, expected to be left at 0", version)
			}
			manager.s.mu.RLock()
			if _, exists := manager.s.classes[ref]; exists {
				t.Fatal("expected gateway class to be deleted from store")
			}
			if !maps.EqualFunc(manager.s.gateways, tc.wantGateways, Gateway.equal) {
				t.Errorf("gateways = %+v, wanted %+v", manager.s.gateways, tc.wantGateways)
			}
			manager.s.mu.RUnlock()
		})
	}
}

func TestGatewayManagerGetGatewayClassStatus(t *testing.T) {
	ref := GatewayClassRef("gwc")
	tests := []struct {
		name  string
		setup func(m *gatewayManager)
		want  GatewayClassStatus
	}{
		{
			name:  "empty store",
			setup: func(m *gatewayManager) {},
			want:  GatewayClassStatusUnknown,
		},
		{
			name: "element not present in store",
			setup: func(m *gatewayManager) {
				m.UpsertGatewayClass(GatewayClassRef("gwc-2"), GatewayClass{})
			},
			want: GatewayClassStatusUnknown,
		},
		{
			name: "element was present but deleted",
			setup: func(m *gatewayManager) {
				m.UpsertGatewayClass(ref, GatewayClass{
					ControllerName: "foo-bar-controller",
				})
				m.DeleteGatewayClass(ref)
			},
			want: GatewayClassStatusUnknown,
		},
		{
			name: "element managed and present through direct upsertion",
			setup: func(m *gatewayManager) {
				m.UpsertGatewayClass(ref, GatewayClass{
					ControllerName: "github.com/sktylr/kubequic-controller",
				})
			},
			want: GatewayClassStatusManaged,
		},
		{
			name: "element unmanaged and present through direct upsertion",
			setup: func(m *gatewayManager) {
				m.UpsertGatewayClass(ref, GatewayClass{
					ControllerName: "other-controller",
				})
			},
			want: GatewayClassStatusUnmanaged,
		},
		{
			name: "element present through implicit upsertion",
			setup: func(m *gatewayManager) {
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw"}, Gateway{Class: ref})
			},
			want: GatewayClassStatusManaged,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mgr := &gatewayManager{s: newGatewayStore(), onChangeFn: func() {}}
			tc.setup(mgr)

			got := mgr.GetGatewayClassStatus(ref)

			if got != tc.want {
				t.Errorf("GetGatewayClassStatus() = %d, wanted %d", got, tc.want)
			}
		})
	}
}

func TestGatewayManagerUpsertRoute(t *testing.T) {
	ref := RouteRef{Name: "route-1", Namespace: "default"}
	now := time.Now()
	tests := []struct {
		name         string
		setup        func(m *gatewayManager)
		route        Route
		wantCallback bool
		want         *route
	}{
		{
			name: "insert triggers callback if > 0 listeners attached",
			setup: func(m *gatewayManager) {
				m.UpsertGateway(GatewayRef{Name: "gw-1", Namespace: "default"}, Gateway{
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.com", Port: 123}: {Certificates: sets.NewSimpleSet[tls.CertificateRef]()},
					},
				})
			},
			route: Route{
				CreatedAt: now,
				Hostnames: sets.NewSimpleSetOf(Hostname("*.foo.com"), Hostname("bar.com")),
				ParentRefs: sets.NewSimpleSetOf(
					RouteParentRef{Name: "gw-1", Namespace: "default", Kind: "Gateway"},
					RouteParentRef{Name: "gw-2", Namespace: "default", Kind: "Gateway"},
				),
			},
			wantCallback: true,
			want: &route{
				CreatedAt: now,
				Hostnames: sets.NewSimpleSetOf(Hostname("*.foo.com"), Hostname("bar.com")),
				Listeners: sets.NewSimpleSetOf(ListenerRef{Hostname: "*.com", Port: 123}),
			},
		},
		{
			name:  "insert does not trigger callback if 0 listeners attached",
			setup: func(m *gatewayManager) {},
			route: Route{
				CreatedAt: now,
				Hostnames: sets.NewSimpleSetOf(Hostname("*.foo.com"), Hostname("bar.com")),
				ParentRefs: sets.NewSimpleSetOf(
					RouteParentRef{Name: "gw-1", Namespace: "default", Kind: "Gateway"},
					RouteParentRef{Name: "gw-2", Namespace: "default", Kind: "Gateway"},
				),
			},
			wantCallback: false,
			want:         nil,
		},
		{
			name: "update triggers callback if fields changed",
			setup: func(m *gatewayManager) {
				m.UpsertGateway(GatewayRef{Name: "gw-1", Namespace: "default"}, Gateway{
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.com", Port: 123}:     {Certificates: sets.NewSimpleSet[tls.CertificateRef]()},
						{Hostname: "*.site.net", Port: 80}: {Certificates: sets.NewSimpleSet[tls.CertificateRef]()},
					},
				})
				m.UpsertGateway(GatewayRef{Name: "gw-2", Namespace: "default"}, Gateway{
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.foo", Port: 443}: {Certificates: sets.NewSimpleSet[tls.CertificateRef]()},
					},
				})
				m.UpsertRoute(ref, Route{
					CreatedAt:  now,
					ParentRefs: sets.NewSimpleSetOf(RouteParentRef{Name: "gw-1", Namespace: "default", Kind: "Gateway"}),
				})
			},
			route: Route{
				CreatedAt: now,
				Hostnames: sets.NewSimpleSetOf(Hostname("hello.com"), Hostname("foo.site.net")),
				ParentRefs: sets.NewSimpleSetOf(
					RouteParentRef{Name: "gw-1", Namespace: "default", Kind: "Gateway"},
					RouteParentRef{Name: "gw-2", Namespace: "default", Kind: "Gateway"},
				),
			},
			wantCallback: true,
			want: &route{
				CreatedAt: now,
				Hostnames: sets.NewSimpleSetOf(Hostname("hello.com"), Hostname("foo.site.net")),
				Listeners: sets.NewSimpleSetOf(
					ListenerRef{Hostname: "*.com", Port: 123},
					ListenerRef{Hostname: "*.site.net", Port: 80},
					ListenerRef{Hostname: "*.foo", Port: 443},
				),
			},
		},
		{
			name: "update does not trigger callback if no fields changed",
			setup: func(m *gatewayManager) {
				m.UpsertGateway(GatewayRef{Name: "gw-1", Namespace: "default"}, Gateway{
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.com", Port: 123}:     {Certificates: sets.NewSimpleSet[tls.CertificateRef]()},
						{Hostname: "*.site.net", Port: 80}: {Certificates: sets.NewSimpleSet[tls.CertificateRef]()},
					},
				})
				m.UpsertRoute(ref, Route{
					CreatedAt:  now,
					Hostnames:  sets.NewSimpleSetOf(Hostname("hello.com"), Hostname("foo.site.net")),
					ParentRefs: sets.NewSimpleSetOf(RouteParentRef{Name: "gw-1", Namespace: "default", Kind: "Gateway"}),
				})
			},
			route: Route{
				CreatedAt:  now,
				Hostnames:  sets.NewSimpleSetOf(Hostname("hello.com"), Hostname("foo.site.net")),
				ParentRefs: sets.NewSimpleSetOf(RouteParentRef{Name: "gw-1", Namespace: "default", Kind: "Gateway"}),
			},
			wantCallback: false,
			want: &route{
				CreatedAt: now,
				Hostnames: sets.NewSimpleSetOf(Hostname("hello.com"), Hostname("foo.site.net")),
				Listeners: sets.NewSimpleSetOf(
					ListenerRef{Hostname: "*.com", Port: 123},
					ListenerRef{Hostname: "*.site.net", Port: 80},
				),
			},
		},
		{
			name: "update deletes route if no listeners resolve",
			setup: func(m *gatewayManager) {
				m.UpsertGateway(GatewayRef{Name: "gw-1", Namespace: "default"}, Gateway{
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.com", Port: 123}:     {Certificates: sets.NewSimpleSet[tls.CertificateRef]()},
						{Hostname: "*.site.net", Port: 80}: {Certificates: sets.NewSimpleSet[tls.CertificateRef]()},
					},
				})
				m.UpsertRoute(ref, Route{
					CreatedAt:  now,
					Hostnames:  sets.NewSimpleSetOf(Hostname("hello.com"), Hostname("foo.site.net")),
					ParentRefs: sets.NewSimpleSetOf(RouteParentRef{Name: "gw-1", Namespace: "default", Kind: "Gateway"}),
				})
			},
			route: Route{
				CreatedAt:  now,
				Hostnames:  sets.NewSimpleSetOf(Hostname("hello.com"), Hostname("foo.site.net")),
				ParentRefs: sets.NewSimpleSetOf(RouteParentRef{Name: "gw-2", Namespace: "default", Kind: "Gateway"}),
			},
			wantCallback: true,
			want:         nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			adapter := &MockAdapter{}
			mgr := &gatewayManager{s: newGatewayStore(), onChangeFn: adapter.OnChange}
			tc.setup(mgr)
			mgr.version.Store(0)
			adapter.Calls = 0

			mgr.UpsertRoute(ref, tc.route)

			called := adapter.Calls == 1
			if called != tc.wantCallback {
				t.Fatalf("UpsertRoute(...) callback invoked = %t, wanted %t", called, tc.wantCallback)
			}
			version := mgr.version.Load()
			if tc.wantCallback && version != 1 {
				t.Errorf("version = %d, expected to be incremented to 1", version)
			} else if !tc.wantCallback && version != 0 {
				t.Errorf("version = %d, expected to be left at 0", version)
			}
			mgr.s.mu.RLock()
			route, ok := mgr.s.routes[ref]
			if ok != (tc.want != nil) {
				t.Fatalf("route stored = %t, wanted %t", ok, tc.want != nil)
			}
			if tc.want != nil && !route.Equal(*tc.want) {
				t.Errorf("route = %+v, wanted %+v", route, *tc.want)
			}
			mgr.s.mu.RUnlock()
		})
	}
}

func TestGatewayManagerDeleteRoute(t *testing.T) {
	ref := RouteRef{Name: "route-1", Namespace: "default"}
	tests := []struct {
		name         string
		setup        func(m *gatewayManager)
		wantCallback bool
	}{
		{
			name:         "empty store does not trigger callback",
			setup:        func(m *gatewayManager) {},
			wantCallback: false,
		},
		{
			name: "callback triggered when element existed before deletion",
			setup: func(m *gatewayManager) {
				m.UpsertGateway(GatewayRef{Name: "gw-1", Namespace: "default"}, Gateway{
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.com", Port: 123}:     {Certificates: sets.NewSimpleSet[tls.CertificateRef]()},
						{Hostname: "*.site.net", Port: 80}: {Certificates: sets.NewSimpleSet[tls.CertificateRef]()},
					},
				})
				m.UpsertGateway(GatewayRef{Name: "gw-2", Namespace: "default"}, Gateway{
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.foo", Port: 443}: {Certificates: sets.NewSimpleSet[tls.CertificateRef]()},
					},
				})
				m.UpsertRoute(ref, Route{
					CreatedAt:  time.Now(),
					ParentRefs: sets.NewSimpleSetOf(RouteParentRef{Name: "gw-1", Namespace: "default", Kind: "Gateway"}),
				})
			},
			wantCallback: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			adapter := &MockAdapter{}
			mgr := &gatewayManager{s: newGatewayStore(), onChangeFn: adapter.OnChange}
			tc.setup(mgr)
			mgr.version.Store(0)
			adapter.Calls = 0

			mgr.DeleteRoute(ref)

			called := adapter.Calls == 1
			if called != tc.wantCallback {
				t.Fatalf("UpsertRoute(...) callback invoked = %t, wanted %t", called, tc.wantCallback)
			}
			version := mgr.version.Load()
			if tc.wantCallback && version != 1 {
				t.Errorf("version = %d, expected to be incremented to 1", version)
			} else if !tc.wantCallback && version != 0 {
				t.Errorf("version = %d, expected to be left at 0", version)
			}
			mgr.s.mu.RLock()
			if _, exists := mgr.s.routes[ref]; exists {
				t.Fatalf("expected ref %+v to be deleted, store = %+v", ref, mgr.s.routes)
			}
			mgr.s.mu.RUnlock()
		})
	}
}

func TestGatewayManagerSnapshotToRequest(t *testing.T) {
	now := time.Now()
	tests := []struct {
		name   string
		client func(*fake.ClientBuilder) kclient.Client
		setup  func(m *gatewayManager)
		want   client.UpsertGatewayRequest
	}{
		{
			name:   "empty store",
			client: func(b *fake.ClientBuilder) kclient.Client { return b.Build() },
			setup:  func(m *gatewayManager) {},
			want:   client.UpsertGatewayRequest{},
		},
		{
			name:   "does not include unmanaged classes",
			client: func(b *fake.ClientBuilder) kclient.Client { return b.Build() },
			setup: func(m *gatewayManager) {
				cr := tls.CertificateRef{Namespace: "default", Name: "gw-tls", Kind: "Secret", Group: "core"}
				m.UpsertGatewayClass(GatewayClassRef("gwc"), GatewayClass{ControllerName: "bad-controller"})
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw"}, Gateway{
					Class: GatewayClassRef("gwc"),
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.example.com", Port: 443}: {Certificates: sets.NewSimpleSetOf(cr)},
					},
				})
			},
			want: client.UpsertGatewayRequest{Version: 3},
		},
		{
			name:   "unattached routes are not included",
			client: func(b *fake.ClientBuilder) kclient.Client { return b.Build() },
			setup: func(m *gatewayManager) {
				m.UpsertRoute(RouteRef{Name: "route-1"}, Route{
					Hostnames: sets.NewSimpleSetOf(Hostname("foo.bar.com")),
					ParentRefs: sets.NewSimpleSetOf(
						RouteParentRef{Name: "gw-1", Namespace: "default", Kind: "Gateway", Group: "gateway.networking.k8s.io"},
						RouteParentRef{Name: "gw-2", Namespace: "default", Kind: "Gateway", Group: "gateway.networking.k8s.io"},
					),
				})
			},
			want: client.UpsertGatewayRequest{Version: 0},
		},
		{
			name: "single gateway with all references resolved",
			client: func(b *fake.ClientBuilder) kclient.Client {
				data := map[string][]byte{
					"tls.crt": testdata.LeafCertificatePEM,
					"tls.key": testdata.LeafPrivateKeyPEM,
				}
				secret := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "default",
						Name:      "gw-tls",
					},
					Data: data,
				}
				mtls := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "default",
						Name:      "mtls",
					},
					Data: data,
				}
				return b.WithObjects(secret, mtls).Build()
			},
			setup: func(m *gatewayManager) {
				cr := tls.CertificateRef{Namespace: "default", Name: "gw-tls", Kind: "Secret", Group: "core"}
				m.UpsertGatewayClass(GatewayClassRef("gwc"), GatewayClass{ControllerName: "github.com/sktylr/kubequic-controller"})
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw"}, Gateway{
					Class: GatewayClassRef("gwc"),
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.example.com", Port: 443}:    {Certificates: sets.NewSimpleSetOf(cr)},
						{Hostname: "test.example.com", Port: 443}: {Certificates: sets.NewSimpleSetOf(cr)},
					},
					InternalClientCertificate: &tls.CertificateRef{
						Name: "mtls", Namespace: "default", Kind: "Secret",
					},
				})
			},
			want: client.UpsertGatewayRequest{
				Version: 4,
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
				Gateways: map[string]client.GatewayTLS{
					"test.example.com": {
						ClientCertificate:  testutil.Ptr(uint(0)),
						ServerCertificates: []uint{1},
					},
					"*.example.com": {
						ClientCertificate:  testutil.Ptr(uint(0)),
						ServerCertificates: []uint{1},
					},
				},
			},
		},
		{
			name: "single gateway with routes attached",
			client: func(b *fake.ClientBuilder) kclient.Client {
				secret := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "default",
						Name:      "gw-tls",
					},
					Data: map[string][]byte{
						"tls.crt": testdata.LeafCertificatePEM,
						"tls.key": testdata.LeafPrivateKeyPEM,
					},
				}
				return b.WithObjects(secret).Build()
			},
			setup: func(m *gatewayManager) {
				cr := tls.CertificateRef{Namespace: "default", Name: "gw-tls", Kind: "Secret", Group: "core"}
				m.UpsertGatewayClass(GatewayClassRef("gwc"), GatewayClass{ControllerName: "github.com/sktylr/kubequic-controller"})
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw"}, Gateway{
					Class: GatewayClassRef("gwc"),
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.example.com", Port: 443}:    {Certificates: sets.NewSimpleSetOf(cr)},
						{Hostname: "test.example.com", Port: 443}: {Certificates: sets.NewSimpleSetOf(cr)},
					},
				})
				m.UpsertRoute(RouteRef{Name: "route-1"}, Route{
					CreatedAt: now,
					Hostnames: sets.NewSimpleSetOf(Hostname("*.example.com")),
					ParentRefs: sets.NewSimpleSetOf(
						RouteParentRef{Namespace: "default", Name: "gw", Kind: "Gateway", Group: "gateway.networking.k8s.io"},
					),
					Rules: []RouteRule{
						{
							BackendRefs: sets.NewSimpleSetOf(
								RuleBackendRef{
									Namespace: "default",
									Name:      "svc-1",
									Port:      123,
									Weight:    9,
								},
								RuleBackendRef{
									Namespace: "default",
									Name:      "svc-2",
									Port:      80,
									Weight:    1,
								},
							),
							Matches: []RuleMatch{
								{
									Path: PathRuleMatch{Prefix: "/api"},
								},
							},
						},
					},
				})
				m.UpsertRoute(RouteRef{Namespace: "default", Name: "route-2"}, Route{
					CreatedAt: now,
					Hostnames: sets.NewSimpleSet[Hostname](),
					ParentRefs: sets.NewSimpleSetOf(
						RouteParentRef{Namespace: "default", Name: "gw", Kind: "Gateway", Group: "gateway.networking.k8s.io"},
					),
					Rules: []RouteRule{
						{
							BackendRefs: sets.NewSimpleSetOf(
								RuleBackendRef{
									Namespace: "default",
									Name:      "svc-3",
									Port:      443,
									Weight:    1,
								},
							),
							Matches: []RuleMatch{
								{
									Path: PathRuleMatch{Exact: "/api/customers"},
								},
								{
									Path: PathRuleMatch{Prefix: "/api/customers/v2"},
								},
								{
									Path: PathRuleMatch{Prefix: "/admin/customers"},
								},
							},
						},
					},
				})
			},
			want: client.UpsertGatewayRequest{
				Version: 5,
				Certificates: []client.GatewayTLSCertificate{
					{
						Cert: testdata.LeafCertificateBase64,
						Key:  testdata.LeafPrivateKeyBase64,
					},
				},
				Gateways: map[string]client.GatewayTLS{
					"test.example.com": {
						ServerCertificates: []uint{0},
						Routes:             []uint{0, 1},
					},
					"*.example.com": {
						ServerCertificates: []uint{0},
						Routes:             []uint{0, 1},
					},
				},
				Routes: []client.Route{
					{
						CreatedAt: now,
						Namespace: "default",
						Name:      "route-1",
						Hostnames: []string{"*.example.com"},
						Rules: []client.RouteRule{
							{
								BackendRefs: []client.RouteRuleBackendRef{
									{
										Namespace: "default",
										Name:      "svc-1",
										Port:      123,
										Weight:    9,
									},
									{
										Namespace: "default",
										Name:      "svc-2",
										Port:      80,
										Weight:    1,
									},
								},
								Matches: []client.RouteRuleMatch{
									{
										Path: client.RouteRuleMatchPath{Prefix: "/api"},
									},
								},
							},
						},
					},
					{
						CreatedAt: now,
						Namespace: "default",
						Name:      "route-2",
						Rules: []client.RouteRule{
							{
								BackendRefs: []client.RouteRuleBackendRef{
									{
										Namespace: "default",
										Name:      "svc-3",
										Port:      443,
										Weight:    1,
									},
								},
								Matches: []client.RouteRuleMatch{
									{
										Path: client.RouteRuleMatchPath{Exact: "/api/customers"},
									},
									{
										Path: client.RouteRuleMatchPath{Prefix: "/api/customers/v2"},
									},
									{
										Path: client.RouteRuleMatchPath{Prefix: "/admin/customers"},
									},
								},
							},
						},
					},
				},
			},
		},
		{
			name: "single gateway missing references on one listener",
			client: func(b *fake.ClientBuilder) kclient.Client {
				cm := &corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "default",
						Name:      "gw-tls",
					},
					Data: map[string]string{
						"tls.crt": string(testdata.LeafCertificatePEM),
						"tls.key": string(testdata.LeafPrivateKeyPEM),
					},
				}
				return b.WithObjects(cm).Build()
			},
			setup: func(m *gatewayManager) {
				cr := tls.CertificateRef{Namespace: "default", Name: "gw-tls", Kind: "ConfigMap", Group: "core"}
				m.UpsertGatewayClass(GatewayClassRef("gwc"), GatewayClass{ControllerName: "github.com/sktylr/kubequic-controller"})
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw"}, Gateway{
					Class: GatewayClassRef("gwc"),
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.example.com", Port: 443}: {Certificates: sets.NewSimpleSetOf(cr)},
						{Hostname: "test.example.com", Port: 443}: {Certificates: sets.NewSimpleSetOf(
							tls.CertificateRef{Namespace: "default", Name: "gw-tls-2", Kind: "Secret"},
						)},
					},
				})
			},
			want: client.UpsertGatewayRequest{
				// Note: this is currently 4 since we have the slightly hacky
				// behaviour of EnsureLeafCertificate being called twice.
				Version: 4,
				Certificates: []client.GatewayTLSCertificate{
					{
						Cert: testdata.LeafCertificateBase64,
						Key:  testdata.LeafPrivateKeyBase64,
					},
					{},
				},
				Gateways: map[string]client.GatewayTLS{
					"test.example.com": {ServerCertificates: []uint{1}},
					"*.example.com":    {ServerCertificates: []uint{0}},
				},
			},
		},
		{
			name: "single gateway missing references on internal client cert",
			client: func(b *fake.ClientBuilder) kclient.Client {
				cm := &corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "default",
						Name:      "gw-tls",
					},
					Data: map[string]string{
						"tls.crt": string(testdata.LeafCertificatePEM),
						"tls.key": string(testdata.LeafPrivateKeyPEM),
					},
				}
				return b.WithObjects(cm).Build()
			},
			setup: func(m *gatewayManager) {
				cr := tls.CertificateRef{Namespace: "default", Name: "gw-tls", Kind: "ConfigMap", Group: "core"}
				m.UpsertGatewayClass(GatewayClassRef("gwc"), GatewayClass{ControllerName: "github.com/sktylr/kubequic-controller"})
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw"}, Gateway{
					Class: GatewayClassRef("gwc"),
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.example.com", Port: 443}: {Certificates: sets.NewSimpleSetOf(cr)},
					},
					InternalClientCertificate: &tls.CertificateRef{
						Name: "mtls", Namespace: "default", Kind: "Secret", Group: "core",
					},
				})
			},
			want: client.UpsertGatewayRequest{
				// Note: this is currently 4 since we have the slightly hacky
				// behaviour of EnsureLeafCertificate being called twice.
				Version: 4,
				Certificates: []client.GatewayTLSCertificate{
					{},
					{
						Cert: testdata.LeafCertificateBase64,
						Key:  testdata.LeafPrivateKeyBase64,
					},
				},
				Gateways: map[string]client.GatewayTLS{
					"*.example.com": {
						ClientCertificate:  testutil.Ptr(uint(0)),
						ServerCertificates: []uint{1},
					},
				},
			},
		},
		{
			name: "multiple gateways share same certificate",
			client: func(b *fake.ClientBuilder) kclient.Client {
				secret := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "default",
						Name:      "shared",
					},
					Data: map[string][]byte{
						"tls.crt": testdata.LeafCertificatePEM,
						"tls.key": testdata.LeafPrivateKeyPEM,
					},
				}
				return b.WithObjects(secret).Build()
			},
			setup: func(m *gatewayManager) {
				cr := tls.CertificateRef{Namespace: "default", Name: "shared", Kind: "Secret", Group: "core"}
				m.UpsertGatewayClass(GatewayClassRef("gwc"), GatewayClass{ControllerName: "github.com/sktylr/kubequic-controller"})
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw1"}, Gateway{
					Class: GatewayClassRef("gwc"),
					Listeners: map[ListenerRef]Listener{
						{Hostname: "a.example.com", Port: 443}: {Certificates: sets.NewSimpleSetOf(cr)},
					},
				})
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw2"}, Gateway{
					Class: GatewayClassRef("gwc"),
					Listeners: map[ListenerRef]Listener{
						{Hostname: "b.example.com", Port: 443}: {Certificates: sets.NewSimpleSetOf(cr)},
					},
				})
			},
			want: client.UpsertGatewayRequest{
				Version: 4,
				Certificates: []client.GatewayTLSCertificate{
					{
						Cert: testdata.LeafCertificateBase64,
						Key:  testdata.LeafPrivateKeyBase64,
					},
				},
				Gateways: map[string]client.GatewayTLS{
					"a.example.com": {ServerCertificates: []uint{0}},
					"b.example.com": {ServerCertificates: []uint{0}},
				},
			},
		},
		{
			name: "multiple gateways share routes",
			client: func(b *fake.ClientBuilder) kclient.Client {
				secret := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "default",
						Name:      "gw-tls",
					},
					Data: map[string][]byte{
						"tls.crt": testdata.LeafCertificatePEM,
						"tls.key": testdata.LeafPrivateKeyPEM,
					},
				}
				return b.WithObjects(secret).Build()
			},
			setup: func(m *gatewayManager) {
				cr := tls.CertificateRef{Namespace: "default", Name: "gw-tls", Kind: "Secret", Group: "core"}
				m.UpsertGatewayClass(GatewayClassRef("gwc"), GatewayClass{ControllerName: "github.com/sktylr/kubequic-controller"})
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw"}, Gateway{
					Class: GatewayClassRef("gwc"),
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.example.com", Port: 443}:    {Certificates: sets.NewSimpleSetOf(cr)},
						{Hostname: "test.example.com", Port: 443}: {Certificates: sets.NewSimpleSetOf(cr)},
					},
				})
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw-2"}, Gateway{
					Class: GatewayClassRef("gwc"),
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.com", Port: 443}: {Certificates: sets.NewSimpleSetOf(cr)},
					},
				})
				m.UpsertRoute(RouteRef{Name: "route-1"}, Route{
					CreatedAt: now,
					Hostnames: sets.NewSimpleSetOf(Hostname("*.example.com")),
					ParentRefs: sets.NewSimpleSetOf(
						RouteParentRef{Namespace: "default", Name: "gw", Kind: "Gateway", Group: "gateway.networking.k8s.io"},
						RouteParentRef{Namespace: "default", Name: "gw-2", Kind: "Gateway", Group: "gateway.networking.k8s.io"},
					),
					Rules: []RouteRule{
						{
							BackendRefs: sets.NewSimpleSetOf(
								RuleBackendRef{
									Namespace: "default",
									Name:      "svc-1",
									Port:      123,
									Weight:    9,
								},
								RuleBackendRef{
									Namespace: "default",
									Name:      "svc-2",
									Port:      80,
									Weight:    1,
								},
							),
							Matches: []RuleMatch{
								{
									Path: PathRuleMatch{Prefix: "/api"},
								},
							},
						},
					},
				})
			},
			want: client.UpsertGatewayRequest{
				Version: 5,
				Certificates: []client.GatewayTLSCertificate{
					{
						Cert: testdata.LeafCertificateBase64,
						Key:  testdata.LeafPrivateKeyBase64,
					},
				},
				Gateways: map[string]client.GatewayTLS{
					"test.example.com": {
						ServerCertificates: []uint{0},
						Routes:             []uint{0},
					},
					"*.example.com": {
						ServerCertificates: []uint{0},
						Routes:             []uint{0},
					},
					"*.com": {
						ServerCertificates: []uint{0},
						Routes:             []uint{0},
					},
				},
				Routes: []client.Route{
					{
						CreatedAt: now,
						Namespace: "default",
						Name:      "route-1",
						Hostnames: []string{"*.example.com"},
						Rules: []client.RouteRule{
							{
								BackendRefs: []client.RouteRuleBackendRef{
									{
										Namespace: "default",
										Name:      "svc-1",
										Port:      123,
										Weight:    9,
									},
									{
										Namespace: "default",
										Name:      "svc-2",
										Port:      80,
										Weight:    1,
									},
								},
								Matches: []client.RouteRuleMatch{
									{
										Path: client.RouteRuleMatchPath{Prefix: "/api"},
									},
								},
							},
						},
					},
				},
			},
		},
		{
			name:   "listener with no certificates",
			client: func(b *fake.ClientBuilder) kclient.Client { return b.Build() },
			setup: func(m *gatewayManager) {
				m.UpsertGatewayClass(GatewayClassRef("gwc"), GatewayClass{ControllerName: "github.com/sktylr/kubequic-controller"})
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw"}, Gateway{
					Class: GatewayClassRef("gwc"),
					Listeners: map[ListenerRef]Listener{
						{Hostname: "nocert.example.com", Port: 443}: {Certificates: sets.NewSimpleSet[tls.CertificateRef]()},
					},
				})
			},
			want: client.UpsertGatewayRequest{
				Version: 2,
				Gateways: map[string]client.GatewayTLS{
					"nocert.example.com": {ServerCertificates: []uint{}},
				},
			},
		},
		{
			name: "fallback listener only",
			client: func(b *fake.ClientBuilder) kclient.Client {
				secret := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "default",
						Name:      "fb",
					},
					Data: map[string][]byte{
						"tls.crt": testdata.LeafCertificatePEM,
						"tls.key": testdata.LeafPrivateKeyPEM,
					},
				}
				return b.WithObjects(secret).Build()
			},
			setup: func(m *gatewayManager) {
				cr := tls.CertificateRef{Namespace: "default", Name: "fb", Kind: "Secret", Group: "core"}
				m.UpsertGatewayClass(GatewayClassRef("gwc"), GatewayClass{
					ControllerName: "github.com/sktylr/kubequic-controller",
				})
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw"}, Gateway{
					Class: GatewayClassRef("gwc"),
					Listeners: map[ListenerRef]Listener{
						{Hostname: Hostname(""), Port: 443}: {Certificates: sets.NewSimpleSetOf(cr)},
					},
				})
			},
			want: client.UpsertGatewayRequest{
				Version: 3,
				Certificates: []client.GatewayTLSCertificate{
					{
						Cert: testdata.LeafCertificateBase64,
						Key:  testdata.LeafPrivateKeyBase64,
					},
				},
				Fallback: &client.GatewayTLS{ServerCertificates: []uint{0}},
			},
		},
		{
			name: "multiple managed classes aggregate gateways",
			client: func(b *fake.ClientBuilder) kclient.Client {
				secret := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: "default",
						Name:      "tls",
					},
					Data: map[string][]byte{
						"tls.crt": testdata.LeafCertificatePEM,
						"tls.key": testdata.LeafPrivateKeyPEM,
					},
				}
				return b.WithObjects(secret).Build()
			},
			setup: func(m *gatewayManager) {
				cr := tls.CertificateRef{Namespace: "default", Name: "tls", Kind: "Secret", Group: "core"}
				m.UpsertGatewayClass(GatewayClassRef("gwc1"), GatewayClass{ControllerName: "github.com/sktylr/kubequic-controller"})
				m.UpsertGatewayClass(GatewayClassRef("gwc2"), GatewayClass{ControllerName: "github.com/sktylr/kubequic-controller"})
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw1"}, Gateway{
					Class: GatewayClassRef("gwc1"),
					Listeners: map[ListenerRef]Listener{
						{Hostname: "a.example.com", Port: 443}: {Certificates: sets.NewSimpleSetOf(cr)},
					},
				})
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw2"}, Gateway{
					Class: GatewayClassRef("gwc2"),
					Listeners: map[ListenerRef]Listener{
						{Hostname: "b.example.com", Port: 443}: {Certificates: sets.NewSimpleSetOf(cr)},
					},
				})
			},
			want: client.UpsertGatewayRequest{
				Version: 5,
				Certificates: []client.GatewayTLSCertificate{
					{Cert: testdata.LeafCertificateBase64, Key: testdata.LeafPrivateKeyBase64},
				},
				Gateways: map[string]client.GatewayTLS{
					"a.example.com": {ServerCertificates: []uint{0}},
					"b.example.com": {ServerCertificates: []uint{0}},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			corev1.AddToScheme(scheme)
			cl := tc.client(fake.NewClientBuilder().WithScheme(scheme))
			mgr := NewGatewayManager(tls.NewCertificateManager(cl, logr.Discard()), logr.Discard(), func() {}).(*gatewayManager)
			mgr.version.Store(0)
			tc.setup(mgr)

			req := mgr.SnapshotToRequest()
			if req.Version != tc.want.Version {
				t.Errorf("version = %d, wanted %d", req.Version, tc.want.Version)
			}
			slices.SortFunc(req.Certificates, compareGatewayTLSCertificates)
			slices.SortFunc(tc.want.Certificates, compareGatewayTLSCertificates)
			if !slices.EqualFunc(req.Certificates, tc.want.Certificates, func(a, b client.GatewayTLSCertificate) bool {
				return bytes.Equal(a.Cert, b.Cert) && bytes.Equal(a.Key, b.Key)
			}) {
				t.Fatalf(`certificates = %v, wanted %v`, req.Certificates, tc.want.Certificates)
			}
			if !maps.EqualFunc(req.Gateways, tc.want.Gateways, func(a, b client.GatewayTLS) bool { return gatewayTLSEqual(&a, &b) }) {
				t.Fatalf(`gateways = %+v, wanted %+v`, req.Gateways, tc.want.Gateways)
			}
			if !gatewayTLSEqual(req.Fallback, tc.want.Fallback) {
				t.Errorf("fallback = %+v, wanted %+v", req.Fallback, tc.want.Fallback)
			}
			sortClientRoutes(req.Routes)
			sortClientRoutes(tc.want.Routes)
			if !slices.EqualFunc(req.Routes, tc.want.Routes, func(a, b client.Route) bool {
				slices.Sort(a.Hostnames)
				slices.Sort(b.Hostnames)
				return a.CreatedAt.Equal(b.CreatedAt) &&
					a.Name == b.Name &&
					a.Namespace == b.Namespace &&
					slices.Equal(a.Hostnames, b.Hostnames) &&
					slices.EqualFunc(a.Rules, b.Rules, func(a, b client.RouteRule) bool {
						sortClientBackendRefs(a.BackendRefs)
						sortClientBackendRefs(b.BackendRefs)
						return slices.Equal(a.Matches, b.Matches) && slices.Equal(a.BackendRefs, b.BackendRefs)
					})
			}) {
				t.Errorf("routes = %+v, wanted %+v", req.Routes, tc.want.Routes)
			}
		})
	}
}

func compareGatewayTLSCertificates(a, b client.GatewayTLSCertificate) int {
	if cmp := bytes.Compare(a.Cert, b.Cert); cmp != 0 {
		return cmp
	}
	return bytes.Compare(a.Key, b.Key)
}

func gatewayTLSEqual(a, b *client.GatewayTLS) bool {
	if a == nil || b == nil {
		return a == b
	}

	slices.Sort(a.ServerCertificates)
	slices.Sort(b.ServerCertificates)
	slices.Sort(a.Routes)
	slices.Sort(b.Routes)
	return ((a.ClientCertificate == nil && b.ClientCertificate == nil) ||
		*a.ClientCertificate == *b.ClientCertificate) &&
		slices.Equal(a.ServerCertificates, b.ServerCertificates) &&
		slices.Equal(a.Routes, b.Routes)
}

func sortClientRoutes(routes []client.Route) {
	slices.SortFunc(routes, func(a, b client.Route) int {
		if cmp := strings.Compare(a.Namespace, b.Namespace); cmp != 0 {
			return cmp
		}
		if cmp := strings.Compare(a.Name, b.Name); cmp != 0 {
			return cmp
		}
		return a.CreatedAt.Compare(b.CreatedAt)
	})
}

func sortClientBackendRefs(ref []client.RouteRuleBackendRef) {
	slices.SortFunc(ref, func(a, b client.RouteRuleBackendRef) int {
		if cmp := strings.Compare(a.Namespace, b.Namespace); cmp != 0 {
			return cmp
		}
		return strings.Compare(a.Name, b.Name)
	})
}
