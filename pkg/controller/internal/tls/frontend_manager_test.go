package tls

import (
	"bytes"
	"maps"
	"slices"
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
)

func TestFrontendManagerUpsertCertificate(t *testing.T) {
	ref := CertificateRef{Namespace: "default", Name: "tls", Kind: "Secret", Group: "core"}
	tests := []struct {
		name         string
		setup        func(m *frontendManager)
		cert         []byte
		key          []byte
		wantCallback bool
		wantStored   Certificate
	}{
		{
			name:         "empty store, valid cert and key",
			setup:        func(m *frontendManager) {},
			cert:         testdata.LeafCertificatePEM,
			key:          testdata.LeafPrivateKeyPEM,
			wantCallback: true,
			wantStored: Certificate{
				cert: testdata.LeafCertificateBase64,
				key:  testdata.LeafPrivateKeyBase64,
			},
		},
		{
			name:         "empty store, valid cert, invalid key",
			setup:        func(m *frontendManager) {},
			cert:         testdata.LeafCertificatePEM,
			key:          []byte("not PEM encoded"),
			wantCallback: false,
		},
		{
			name:         "empty store, invalid cert, valid key",
			setup:        func(m *frontendManager) {},
			cert:         testdata.CACertificatePEM,
			key:          testdata.LeafPrivateKeyPEM,
			wantCallback: false,
		},
		{
			name: "cert already stored but key is different",
			setup: func(m *frontendManager) {
				m.s.UpsertCertificate(ref, testdata.LeafCertificateBase64, []byte("change me"))
			},
			cert:         testdata.LeafCertificatePEM,
			key:          testdata.LeafPrivateKeyPEM,
			wantCallback: true,
			wantStored: Certificate{
				cert: testdata.LeafCertificateBase64,
				key:  testdata.LeafPrivateKeyBase64,
			},
		},
		{
			name: "cert already stored but cert is different",
			setup: func(m *frontendManager) {
				m.s.UpsertCertificate(ref, []byte("change me"), testdata.LeafPrivateKeyBase64)
			},
			cert:         testdata.LeafCertificatePEM,
			key:          testdata.LeafPrivateKeyPEM,
			wantCallback: true,
			wantStored: Certificate{
				cert: testdata.LeafCertificateBase64,
				key:  testdata.LeafPrivateKeyBase64,
			},
		},
		{
			name: "element present, valid cert, invalid key",
			setup: func(m *frontendManager) {
				m.UpsertCertificate(ref, testdata.LeafCertificatePEM, testdata.LeafPrivateKeyPEM)
			},
			cert:         testdata.LeafCertificatePEM,
			key:          []byte("not PEM encoded"),
			wantCallback: false,
			wantStored: Certificate{
				cert: testdata.LeafCertificateBase64,
				key:  testdata.LeafPrivateKeyBase64,
			},
		},
		{
			name: "element present, invalid cert, valid key",
			setup: func(m *frontendManager) {
				m.UpsertCertificate(ref, testdata.LeafCertificatePEM, testdata.LeafPrivateKeyPEM)
			},
			cert:         []byte("not PEM encoded"),
			key:          testdata.LeafPrivateKeyPEM,
			wantCallback: false,
			wantStored: Certificate{
				cert: testdata.LeafCertificateBase64,
				key:  testdata.LeafPrivateKeyBase64,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			adapter := &MockAdapter{}
			manager := &frontendManager{onChangeFn: adapter.OnChange, s: newFrontendStore()}
			manager.version.Store(0)
			tc.setup(manager)
			adapter.Calls = 0

			manager.UpsertCertificate(ref, tc.cert, tc.key)

			callbackInvoked := adapter.Calls == 1
			if callbackInvoked != tc.wantCallback {
				t.Fatalf("UpsertCertificate callback invoked = %v, want %v", callbackInvoked, tc.wantCallback)
			}
			manager.s.mu.RLock()
			cert := manager.s.certs[ref]
			if !bytes.Equal(cert.cert, tc.wantStored.cert) {
				t.Errorf("Stored cert = %s, wanted %s", cert.cert, tc.wantStored.cert)
			}
			if !bytes.Equal(cert.key, tc.wantStored.key) {
				t.Errorf("Stored key = %s, wanted %s", cert.key, tc.wantStored.key)
			}
			manager.s.mu.RUnlock()
		})
	}
}

func TestFrontendManagerDeleteCertificate(t *testing.T) {
	ref := CertificateRef{Name: "tls", Namespace: "default", Kind: "Secret", Group: "core"}
	tests := []struct {
		name         string
		setup        func(m *frontendManager)
		wantDeletion bool
	}{
		{
			name:         "empty store",
			setup:        func(m *frontendManager) {},
			wantDeletion: false,
		},
		{
			name: "element already deleted",
			setup: func(m *frontendManager) {
				m.UpsertCertificate(ref, testdata.LeafCertificatePEM, testdata.LeafPrivateKeyPEM)
				m.DeleteCertificate(ref)
			},
			wantDeletion: false,
		},
		{
			name: "element successfully deleted",
			setup: func(m *frontendManager) {
				m.UpsertCertificate(ref, testdata.LeafCertificatePEM, testdata.LeafPrivateKeyPEM)
			},
			wantDeletion: true,
		},
		{
			name: "normalises key",
			setup: func(m *frontendManager) {
				m.UpsertCertificate(
					CertificateRef{Name: ref.Name, Namespace: ref.Namespace, Kind: ref.Kind, Group: ""},
					testdata.LeafCertificatePEM,
					testdata.LeafPrivateKeyPEM,
				)
			},
			wantDeletion: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			adapter := &MockAdapter{}
			manager := &frontendManager{s: newFrontendStore(), onChangeFn: adapter.OnChange}
			tc.setup(manager)
			manager.version.Store(0)
			adapter.Calls = 0

			manager.DeleteCertificate(ref)

			changed := adapter.Calls == 1
			if changed != tc.wantDeletion {
				t.Errorf(`DeleteCertificate(...) = %t, wanted %t`, changed, tc.wantDeletion)
			}
			version := manager.version.Load()
			if tc.wantDeletion && version != 1 {
				t.Errorf("version = %d, expected to be incremented to 1", version)
			} else if !tc.wantDeletion && version != 0 {
				t.Errorf("version = %d, expected to be left at 0", version)
			}
			manager.s.mu.RLock()
			if _, exists := manager.s.certs[ref]; exists {
				t.Errorf(`Expected [%v] to be deleted, was still present`, ref)
			}
			manager.s.mu.RUnlock()
		})
	}
}

func TestFrontendManagerIsWatchedCertificateRef(t *testing.T) {
	ref := CertificateRef{Namespace: "ns", Name: "name", Kind: "Secret"}
	tests := []struct {
		name    string
		initial map[CertificateRef]Certificate
		want    bool
	}{
		{
			name:    "empty store",
			initial: map[CertificateRef]Certificate{},
			want:    false,
		},
		{
			name: "non-empty store but no match",
			initial: map[CertificateRef]Certificate{
				{Namespace: "ns", Name: "other-secret", Kind: "Secret"}: {
					cert: testdata.LeafCertificatePEM,
					key:  testdata.LeafPrivateKeyPEM,
				},
			},
			want: false,
		},
		{
			name: "same name and namespace but different kind",
			initial: map[CertificateRef]Certificate{
				{Namespace: ref.Namespace, Name: ref.Name, Kind: "ConfigMap"}: {
					cert: testdata.LeafCertificatePEM,
					key:  testdata.LeafPrivateKeyPEM,
				},
			},
			want: false,
		},
		{
			name: "same name, namespace and kind, but different group",
			initial: map[CertificateRef]Certificate{
				{Namespace: ref.Namespace, Name: ref.Name, Kind: ref.Kind, Group: "v2"}: {
					cert: testdata.LeafCertificatePEM,
					key:  testdata.LeafPrivateKeyPEM,
				},
			},
			want: false,
		},
		{
			name: "exists",
			initial: map[CertificateRef]Certificate{
				ref: {
					cert: testdata.LeafCertificatePEM,
					key:  testdata.LeafPrivateKeyPEM,
				},
			},
			want: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			manager := &frontendManager{s: newFrontendStore(), onChangeFn: func() {}}
			for ref, cert := range tc.initial {
				manager.UpsertCertificate(ref, cert.cert, cert.key)
			}

			got := manager.IsWatchedCertificateRef(ref)

			if got != tc.want {
				t.Errorf("IsWatchedCertificateRef(...) = %t, wanted %t", got, tc.want)
			}
		})
	}
}

func TestFrontendManagerUpsertGateway(t *testing.T) {
	ref := GatewayRef{Namespace: "default", Name: "gw"}
	gwc := GatewayClassRef("gwc")
	secretRef := CertificateRef{Namespace: "default", Name: "tls", Kind: "Secret", Group: "core"}
	cmRef := CertificateRef{Namespace: "default", Name: "tls", Kind: "ConfigMap", Group: "core"}
	invalidKindRef := CertificateRef{Namespace: "default", Name: "tls", Kind: "foo", Group: "bar"}
	tests := []struct {
		name         string
		client       func(*fake.ClientBuilder) kclient.Client
		setup        func(m *frontendManager)
		gw           Gateway
		wantCallback bool
		wantCerts    map[CertificateRef]Certificate
		wantClasses  map[GatewayClassRef]gatewayClass
	}{
		{
			name:   "empty store, certificate fetches fail",
			client: func(cb *fake.ClientBuilder) kclient.Client { return cb.Build() },
			setup:  func(m *frontendManager) {},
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
			wantCerts: map[CertificateRef]Certificate{
				secretRef: {},
				cmRef:     {},
			},
			wantClasses: map[GatewayClassRef]gatewayClass{
				gwc: {Gateways: sets.NewSimpleSetOf(ref)},
			},
		},
		{
			name:   "empty store, certificate has invalid kind",
			client: func(cb *fake.ClientBuilder) kclient.Client { return cb.Build() },
			setup:  func(m *frontendManager) {},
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
			wantCerts:    map[CertificateRef]Certificate{},
			wantClasses: map[GatewayClassRef]gatewayClass{
				gwc: {Gateways: sets.NewSimpleSetOf(ref)},
			},
		},
		{
			name: "empty store, certificates succeed but invalid content",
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
			setup: func(m *frontendManager) {},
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
			wantCerts: map[CertificateRef]Certificate{
				secretRef: {},
				cmRef:     {},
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
			setup: func(m *frontendManager) {},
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
			wantCerts: map[CertificateRef]Certificate{
				secretRef: {
					cert: testdata.LeafCertificateBase64,
					key:  testdata.LeafPrivateKeyBase64,
				},
				cmRef: {},
			},
			wantClasses: map[GatewayClassRef]gatewayClass{
				gwc: {Gateways: sets.NewSimpleSetOf(ref)},
			},
		},
		{
			name: "empty store, certificates succeed",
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
			setup: func(m *frontendManager) {},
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
			wantCerts: map[CertificateRef]Certificate{
				secretRef: {
					cert: testdata.LeafCertificateBase64,
					key:  testdata.LeafPrivateKeyBase64,
				},
				cmRef: {
					cert: testdata.LeafCertificateBase64,
					key:  testdata.LeafPrivateKeyBase64,
				},
			},
			wantClasses: map[GatewayClassRef]gatewayClass{
				gwc: {Gateways: sets.NewSimpleSetOf(ref)},
			},
		},
		{
			name:   "gateway not changed",
			client: func(cb *fake.ClientBuilder) kclient.Client { return cb.Build() },
			setup: func(m *frontendManager) {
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
			wantCerts:    map[CertificateRef]Certificate{},
			wantClasses: map[GatewayClassRef]gatewayClass{
				gwc: {Gateways: sets.NewSimpleSetOf(ref)},
			},
		},
		{
			name:   "gateway changed but certificates already watched",
			client: func(cb *fake.ClientBuilder) kclient.Client { return cb.Build() },
			setup: func(m *frontendManager) {
				m.UpsertGateway(ref, Gateway{
					CreatedAt: time.Date(2026, time.January, 1, 2, 3, 4, 5, time.UTC),
					Class:     gwc,
				})
				m.UpsertCertificate(secretRef, testdata.LeafCertificatePEM, testdata.LeafPrivateKeyPEM)
				m.UpsertCertificate(cmRef, testdata.LeafCertificatePEM, testdata.LeafPrivateKeyPEM)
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
			wantCerts: map[CertificateRef]Certificate{
				secretRef: {
					cert: testdata.LeafCertificateBase64,
					key:  testdata.LeafPrivateKeyBase64,
				},
				cmRef: {
					cert: testdata.LeafCertificateBase64,
					key:  testdata.LeafPrivateKeyBase64,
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
			manager := NewFrontendManager(cl, logr.Discard(), adapter.OnChange).(*frontendManager)
			tc.setup(manager)
			adapter.Calls = 0
			manager.version.Store(0)

			manager.UpsertGateway(ref, tc.gw)

			callback := adapter.Calls == 1
			if callback != tc.wantCallback {
				t.Fatalf("UpsertGateway(...) callback invoked = %t, wanted %t", callback, tc.wantCallback)
			}
			version := manager.version.Load()
			if tc.wantCallback && version != 1 {
				t.Errorf("version = %d, expected to be incremented to 1", version)
			} else if !tc.wantCallback && version != 0 {
				t.Errorf("version = %d, expected to be left at 0", version)
			}

			manager.s.mu.RLock()
			gw, ok := manager.s.gateways[ref]
			certs := manager.s.certs
			classes := manager.s.classes
			manager.s.mu.RUnlock()

			if !ok {
				t.Fatal("expected gateway to exist")
			}
			if !gw.equal(tc.gw) {
				t.Fatalf("stored gateway = %+v, wanted %+v", gw, tc.gw)
			}
			if !maps.EqualFunc(certs, tc.wantCerts, func(a, b Certificate) bool {
				return bytes.Equal(a.cert, b.cert) && bytes.Equal(a.key, b.key)
			}) {
				t.Fatalf("certs = %+v, wanted %+v", certs, tc.wantCerts)
			}
			if !maps.EqualFunc(classes, tc.wantClasses, func(a, b gatewayClass) bool {
				return a.CreatedAt.Equal(b.CreatedAt) && sets.Equal(a.Gateways, b.Gateways)
			}) {
				t.Fatalf("classes = %+v, wanted %+v", classes, tc.wantClasses)
			}
		})
	}
}

func TestFrontendManagerDeleteGateway(t *testing.T) {
	ref := GatewayRef{Namespace: "default", Name: "gw"}
	tests := []struct {
		name         string
		setup        func(m *frontendManager)
		wantCallback bool
	}{
		{
			name:         "empty store",
			setup:        func(m *frontendManager) {},
			wantCallback: false,
		},
		{
			name: "repeated deletion does not trigger callback",
			setup: func(m *frontendManager) {
				m.UpsertGateway(ref, Gateway{Class: GatewayClassRef("gwc")})
				m.DeleteGateway(ref)
			},
			wantCallback: false,
		},
		{
			name: "element doesn't exist",
			setup: func(m *frontendManager) {
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw-2"}, Gateway{})
			},
			wantCallback: false,
		},
		{
			name: "element successfully deleted",
			setup: func(m *frontendManager) {
				m.UpsertGateway(ref, Gateway{Class: GatewayClassRef("gwc")})
			},
			wantCallback: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			adapter := &MockAdapter{}
			manager := &frontendManager{onChangeFn: adapter.OnChange, s: newFrontendStore()}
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

func TestFrontendManagerIsWatchedGateway(t *testing.T) {
	ref := GatewayRef{Namespace: "default", Name: "gw"}
	tests := []struct {
		name  string
		setup func(m *frontendManager)
		want  bool
	}{
		{
			name:  "empty store",
			setup: func(m *frontendManager) {},
			want:  false,
		},
		{
			name: "element present but then deleted",
			setup: func(m *frontendManager) {
				m.UpsertGateway(ref, Gateway{Class: GatewayClassRef("gwc")})
				m.DeleteGateway(ref)
			},
			want: false,
		},
		{
			name: "element not present",
			setup: func(m *frontendManager) {
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw-2"}, Gateway{})
			},
			want: false,
		},
		{
			name: "element exists",
			setup: func(m *frontendManager) {
				m.UpsertGateway(ref, Gateway{Class: GatewayClassRef("gwc")})
			},
			want: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			manager := &frontendManager{s: newFrontendStore(), onChangeFn: func() {}}
			tc.setup(manager)

			got := manager.IsWatchedGateway(ref)

			if got != tc.want {
				t.Errorf("IsWatchedGateway(...) = %t, wanted %t", got, tc.want)
			}
		})
	}
}

func TestFrontendManagerUpsertGatewayClass(t *testing.T) {
	ref := GatewayClassRef("gwc")
	now := time.Now()
	tests := []struct {
		name         string
		setup        func(m *frontendManager)
		gwc          GatewayClass
		wantCallback bool
		want         gatewayClass
	}{
		{
			name:         "empty store with non matching controller name",
			setup:        func(m *frontendManager) {},
			gwc:          GatewayClass{CreatedAt: now},
			wantCallback: true,
			want: gatewayClass{
				CreatedAt: now,
				Status:    GatewayClassStatusUnmanaged,
			},
		},
		{
			name:  "empty store with matching controller name",
			setup: func(m *frontendManager) {},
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
			setup: func(m *frontendManager) {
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
			setup: func(m *frontendManager) {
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
			setup: func(m *frontendManager) {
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
			setup: func(m *frontendManager) {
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
			setup: func(m *frontendManager) {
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
			mgr := &frontendManager{s: newFrontendStore(), onChangeFn: adapter.OnChange}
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

func TestFrontendManagerDeleteGatewayClass(t *testing.T) {
	ref := GatewayClassRef("gwc")
	tests := []struct {
		name         string
		setup        func(m *frontendManager)
		wantCallback bool
		wantGateways map[GatewayRef]Gateway
	}{
		{
			name:         "empty store",
			setup:        func(m *frontendManager) {},
			wantCallback: false,
		},
		{
			name: "repeated deletion does not trigger callback",
			setup: func(m *frontendManager) {
				m.UpsertGatewayClass(ref, GatewayClass{CreatedAt: time.Now()})
				m.DeleteGatewayClass(ref)
			},
			wantCallback: false,
		},
		{
			name: "element doesn't exist",
			setup: func(m *frontendManager) {
				m.UpsertGatewayClass(GatewayClassRef("gwc-2"), GatewayClass{})
			},
			wantCallback: false,
		},
		{
			name: "element successfully deleted",
			setup: func(m *frontendManager) {
				m.UpsertGatewayClass(ref, GatewayClass{CreatedAt: time.Now()})
			},
			wantCallback: true,
		},
		{
			name: "element inserted by gateway upsertion and successfully deleted",
			setup: func(m *frontendManager) {
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw"}, Gateway{Class: ref})
			},
			wantCallback: true,
		},
		{
			name: "cleans up all referenced classes",
			setup: func(m *frontendManager) {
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
			manager := &frontendManager{onChangeFn: adapter.OnChange, s: newFrontendStore()}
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

func TestFrontendManagerGetGatewayClassStatus(t *testing.T) {
	ref := GatewayClassRef("gwc")
	tests := []struct {
		name  string
		setup func(m *frontendManager)
		want  GatewayClassStatus
	}{
		{
			name:  "empty store",
			setup: func(m *frontendManager) {},
			want:  GatewayClassStatusUnknown,
		},
		{
			name: "element not present in store",
			setup: func(m *frontendManager) {
				m.UpsertGatewayClass(GatewayClassRef("gwc-2"), GatewayClass{})
			},
			want: GatewayClassStatusUnknown,
		},
		{
			name: "element was present but deleted",
			setup: func(m *frontendManager) {
				m.UpsertGatewayClass(ref, GatewayClass{
					ControllerName: "foo-bar-controller",
				})
				m.DeleteGatewayClass(ref)
			},
			want: GatewayClassStatusUnknown,
		},
		{
			name: "element managed and present through direct upsertion",
			setup: func(m *frontendManager) {
				m.UpsertGatewayClass(ref, GatewayClass{
					ControllerName: "github.com/sktylr/kubequic-controller",
				})
			},
			want: GatewayClassStatusManaged,
		},
		{
			name: "element unmanaged and present through direct upsertion",
			setup: func(m *frontendManager) {
				m.UpsertGatewayClass(ref, GatewayClass{
					ControllerName: "other-controller",
				})
			},
			want: GatewayClassStatusUnmanaged,
		},
		{
			name: "element present through implicit upsertion",
			setup: func(m *frontendManager) {
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw"}, Gateway{Class: ref})
			},
			want: GatewayClassStatusManaged,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mgr := &frontendManager{s: newFrontendStore(), onChangeFn: func() {}}
			tc.setup(mgr)

			got := mgr.GetGatewayClassStatus(ref)

			if got != tc.want {
				t.Errorf("GetGatewayClassStatus() = %d, wanted %d", got, tc.want)
			}
		})
	}
}

func TestFrontendManagerSnapshotToRequest(t *testing.T) {
	tests := []struct {
		name  string
		setup func(m *frontendManager)
		want  client.UpsertGatewayRequest
	}{
		{
			name:  "empty store",
			setup: func(m *frontendManager) {},
			want:  client.UpsertGatewayRequest{},
		},
		{
			name: "does not include unmanaged classes",
			setup: func(m *frontendManager) {
				cr := CertificateRef{Namespace: "default", Name: "gw-tls", Kind: "Secret", Group: "core"}
				m.UpsertGatewayClass(GatewayClassRef("gwc"), GatewayClass{ControllerName: "bad-controller"})
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw"}, Gateway{
					Class: GatewayClassRef("gwc"),
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.example.com", Port: 443}: {Certificates: sets.NewSimpleSetOf(cr)},
					},
				})
				m.UpsertCertificate(cr, testdata.LeafCertificatePEM, testdata.LeafPrivateKeyPEM)
			},
			want: client.UpsertGatewayRequest{Version: 3},
		},
		{
			name: "single gateway with all references resolved",
			setup: func(m *frontendManager) {
				cr := CertificateRef{Namespace: "default", Name: "gw-tls", Kind: "Secret", Group: "core"}
				m.UpsertGatewayClass(GatewayClassRef("gwc"), GatewayClass{ControllerName: "github.com/sktylr/kubequic-controller"})
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw"}, Gateway{
					Class: GatewayClassRef("gwc"),
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.example.com", Port: 443}:    {Certificates: sets.NewSimpleSetOf(cr)},
						{Hostname: "test.example.com", Port: 443}: {Certificates: sets.NewSimpleSetOf(cr)},
					},
				})
				m.UpsertCertificate(cr, testdata.LeafCertificatePEM, testdata.LeafPrivateKeyPEM)
			},
			want: client.UpsertGatewayRequest{
				Version: 3,
				Certificates: []client.GatewayTLSCertificate{
					{
						Cert: testdata.LeafCertificateBase64,
						Key:  testdata.LeafPrivateKeyBase64,
					},
				},
				Gateways: map[string]client.GatewayTLS{
					"test.example.com": {Certificates: []uint{0}},
					"*.example.com":    {Certificates: []uint{0}},
				},
			},
		},
		{
			name: "single gateway missing references on one listener",
			setup: func(m *frontendManager) {
				cr := CertificateRef{Namespace: "default", Name: "gw-tls", Kind: "Secret", Group: "core"}
				m.UpsertGatewayClass(GatewayClassRef("gwc"), GatewayClass{ControllerName: "github.com/sktylr/kubequic-controller"})
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw"}, Gateway{
					Class: GatewayClassRef("gwc"),
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.example.com", Port: 443}: {Certificates: sets.NewSimpleSetOf(cr)},
						{Hostname: "test.example.com", Port: 443}: {Certificates: sets.NewSimpleSetOf(
							CertificateRef{Namespace: "default", Name: "gw-tls-2", Kind: "Secret"},
						)},
					},
				})
				m.UpsertCertificate(cr, testdata.LeafCertificatePEM, testdata.LeafPrivateKeyPEM)
			},
			want: client.UpsertGatewayRequest{
				Version: 3,
				Certificates: []client.GatewayTLSCertificate{
					{
						Cert: testdata.LeafCertificateBase64,
						Key:  testdata.LeafPrivateKeyBase64,
					},
					{},
				},
				Gateways: map[string]client.GatewayTLS{
					"test.example.com": {Certificates: []uint{1}},
					"*.example.com":    {Certificates: []uint{0}},
				},
			},
		},
		{
			name: "multiple gateways share same certificate",
			setup: func(m *frontendManager) {
				cr := CertificateRef{Namespace: "default", Name: "shared", Kind: "Secret", Group: "core"}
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
				m.UpsertCertificate(cr, testdata.LeafCertificatePEM, testdata.LeafPrivateKeyPEM)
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
					"a.example.com": {Certificates: []uint{0}},
					"b.example.com": {Certificates: []uint{0}},
				},
			},
		},
		{
			name: "listener with no certificates",
			setup: func(m *frontendManager) {
				m.UpsertGatewayClass(GatewayClassRef("gwc"), GatewayClass{ControllerName: "github.com/sktylr/kubequic-controller"})
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw"}, Gateway{
					Class: GatewayClassRef("gwc"),
					Listeners: map[ListenerRef]Listener{
						{Hostname: "nocert.example.com", Port: 443}: {Certificates: sets.NewSimpleSet[CertificateRef]()},
					},
				})
			},
			want: client.UpsertGatewayRequest{
				Version: 2,
				Gateways: map[string]client.GatewayTLS{
					"nocert.example.com": {Certificates: []uint{}},
				},
			},
		},
		{
			name: "fallback listener only",
			setup: func(m *frontendManager) {
				cr := CertificateRef{Namespace: "default", Name: "fb", Kind: "Secret", Group: "core"}
				m.UpsertGatewayClass(GatewayClassRef("gwc"), GatewayClass{
					ControllerName: "github.com/sktylr/kubequic-controller",
				})
				m.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw"}, Gateway{
					Class: GatewayClassRef("gwc"),
					Listeners: map[ListenerRef]Listener{
						{Hostname: Hostname(""), Port: 443}: {Certificates: sets.NewSimpleSetOf(cr)},
					},
				})
				m.UpsertCertificate(cr, testdata.LeafCertificatePEM, testdata.LeafPrivateKeyPEM)
			},
			want: client.UpsertGatewayRequest{
				Version: 3,
				Certificates: []client.GatewayTLSCertificate{
					{
						Cert: testdata.LeafCertificateBase64,
						Key:  testdata.LeafPrivateKeyBase64,
					},
				},
				Fallback: &client.GatewayTLS{Certificates: []uint{0}},
			},
		},
		{
			name: "multiple managed classes aggregate gateways",
			setup: func(m *frontendManager) {
				cr := CertificateRef{Namespace: "default", Name: "tls", Kind: "Secret", Group: "core"}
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
				m.UpsertCertificate(cr, testdata.LeafCertificatePEM, testdata.LeafPrivateKeyPEM)
			},
			want: client.UpsertGatewayRequest{
				Version: 5,
				Certificates: []client.GatewayTLSCertificate{
					{Cert: testdata.LeafCertificateBase64, Key: testdata.LeafPrivateKeyBase64},
				},
				Gateways: map[string]client.GatewayTLS{
					"a.example.com": {Certificates: []uint{0}},
					"b.example.com": {Certificates: []uint{0}},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mgr := NewFrontendManager(fake.NewFakeClient(), logr.Discard(), func() {}).(*frontendManager)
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

	slices.Sort(a.Certificates)
	slices.Sort(b.Certificates)
	return slices.Equal(a.Certificates, b.Certificates)
}
