package certs

import (
	"bytes"
	"errors"
	"testing"

	"github.com/go-logr/logr"
	"github.com/sktylr/kubequic/internal/testdata"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestCertificateManagerIsWatchedCertificate(t *testing.T) {
	ref := CertificateRef{Namespace: "foo", Name: "bar", Kind: "Secret"}
	tests := []struct {
		name  string
		setup func(m *certificateManager)
		want  bool
	}{
		{
			name:  "empty store",
			setup: func(m *certificateManager) {},
			want:  false,
		},
		{
			name: "non-empty store but element not present",
			setup: func(m *certificateManager) {
				m.s.UpsertCertificate(CertificateRef{
					Name: ref.Name, Namespace: ref.Namespace, Kind: "ConfigMap",
				}, certificate{})
			},
			want: false,
		},
		{
			name: "element present",
			setup: func(m *certificateManager) {
				m.s.UpsertCertificate(ref, certificate{})
			},
			want: true,
		},
		{
			name: "normalises input ref",
			setup: func(m *certificateManager) {
				m.s.UpsertCertificate(CertificateRef{
					Name: ref.Name, Namespace: ref.Namespace, Kind: ref.Kind, Group: "core",
				}, certificate{})
			},
			want: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := &certificateManager{s: newCertificateStore()}
			tc.setup(m)

			got := m.IsWatchedCertificate(ref)

			if got != tc.want {
				t.Errorf("IsWatchedCertificate = %t, wanted %t", got, tc.want)
			}
		})
	}
}

func TestCertificateManagerReconcileCertificate(t *testing.T) {
	secretRef := CertificateRef{Namespace: "default", Name: "secret", Kind: "Secret"}
	cmRef := CertificateRef{Namespace: secretRef.Namespace, Name: secretRef.Name, Kind: "ConfigMap"}
	om := metav1.ObjectMeta{Name: secretRef.Name, Namespace: secretRef.Namespace}
	scheme := runtime.NewScheme()
	corev1.AddToScheme(scheme)
	tests := []struct {
		name         string
		client       func(b *fake.ClientBuilder) client.Client
		setup        func(m *certificateManager)
		ref          CertificateRef
		want         certificate
		wantErr      error
		wantCallback bool
		wantAction   CertificateChangeAction
	}{
		{
			name:    "certificate does not exist in store",
			client:  func(b *fake.ClientBuilder) client.Client { return b.Build() },
			setup:   func(m *certificateManager) {},
			ref:     secretRef,
			wantErr: ErrCertificateDeleted,
		},
		{
			name:   "ref has unsupported kind",
			client: func(b *fake.ClientBuilder) client.Client { return b.Build() },
			setup: func(m *certificateManager) {
				m.s.UpsertCertificate(CertificateRef{Namespace: "ns", Name: "n", Kind: "foo"}, certificate{})
			},
			ref:     CertificateRef{Namespace: "ns", Name: "n", Kind: "foo"},
			wantErr: ErrUnrecognisedCertificateKind,
		},
		{
			name: `leaf certificate in secret stored but missing "tls.key"`,
			client: func(b *fake.ClientBuilder) client.Client {
				return b.WithObjects(&corev1.Secret{
					ObjectMeta: om,
					Data: map[string][]byte{
						"tls.crt": testdata.LeafCertificatePEM,
					},
				}).Build()
			},
			setup: func(m *certificateManager) {
				m.s.UpsertCertificate(secretRef, certificate{IsCA: false})
			},
			ref:     secretRef,
			wantErr: ErrCertificateKeyMissing,
		},
		{
			name: `leaf certificate in secret stored but missing "tls.crt"`,
			client: func(b *fake.ClientBuilder) client.Client {
				return b.WithObjects(&corev1.Secret{
					ObjectMeta: om,
					Data: map[string][]byte{
						"tls.key": testdata.LeafPrivateKeyPEM,
					},
				}).Build()
			},
			setup: func(m *certificateManager) {
				m.s.UpsertCertificate(secretRef, certificate{IsCA: false})
			},
			ref:     secretRef,
			wantErr: ErrCertificateKeyMissing,
		},
		{
			name: "leaf certificate in secret stored but cert invalid",
			client: func(b *fake.ClientBuilder) client.Client {
				return b.WithObjects(&corev1.Secret{
					ObjectMeta: om,
					Data: map[string][]byte{
						"tls.key": testdata.LeafPrivateKeyPEM,
						"tls.crt": testdata.CACertificatePEM,
					},
				}).Build()
			},
			setup: func(m *certificateManager) {
				m.s.UpsertCertificate(secretRef, certificate{IsCA: false})
			},
			ref:          secretRef,
			wantCallback: false,
		},
		{
			name: "leaf certificate in secret stored but cert malformed",
			client: func(b *fake.ClientBuilder) client.Client {
				return b.WithObjects(&corev1.Secret{
					ObjectMeta: om,
					Data: map[string][]byte{
						"tls.key": testdata.LeafPrivateKeyPEM,
						"tls.crt": []byte("not valid PEM"),
					},
				}).Build()
			},
			setup: func(m *certificateManager) {
				m.s.UpsertCertificate(secretRef, certificate{IsCA: false})
			},
			ref:          secretRef,
			wantCallback: false,
		},
		{
			name: "leaf certificate in secret unchanged",
			client: func(b *fake.ClientBuilder) client.Client {
				return b.WithObjects(&corev1.Secret{
					ObjectMeta: om,
					Data: map[string][]byte{
						"tls.key": testdata.LeafPrivateKeyPEM,
						"tls.crt": testdata.LeafCertificatePEM,
					},
				}).Build()
			},
			setup: func(m *certificateManager) {
				cert := certificate{IsCA: false, Key: testdata.LeafPrivateKeyBase64, Cert: testdata.LeafCertificateBase64}
				m.s.UpsertCertificate(secretRef, cert)
			},
			ref:          secretRef,
			want:         certificate{IsCA: false, Key: testdata.LeafPrivateKeyBase64, Cert: testdata.LeafCertificateBase64},
			wantCallback: false,
		},
		{
			name: "leaf certificate updated",
			client: func(b *fake.ClientBuilder) client.Client {
				return b.WithObjects(&corev1.Secret{
					ObjectMeta: om,
					Data: map[string][]byte{
						"tls.key": testdata.LeafPrivateKeyPEM,
						"tls.crt": testdata.LeafCertificatePEM,
					},
				}).Build()
			},
			setup: func(m *certificateManager) {
				cert := certificate{IsCA: false, Key: []byte("old-key"), Cert: []byte("old-cert")}
				m.s.UpsertCertificate(secretRef, cert)
			},
			ref:          secretRef,
			want:         certificate{IsCA: false, Key: testdata.LeafPrivateKeyBase64, Cert: testdata.LeafCertificateBase64},
			wantCallback: true,
			wantAction:   CertificateChangeUpsert,
		},
		{
			name:   "secret deleted from K8s",
			client: func(b *fake.ClientBuilder) client.Client { return b.Build() },
			setup: func(m *certificateManager) {
				m.s.UpsertCertificate(secretRef, certificate{IsCA: true, Key: testdata.CACertificateBase64})
			},
			ref:          secretRef,
			wantCallback: true,
			wantAction:   CertificateChangeDelete,
		},
		{
			name: `CA certificate in config map stored but missing "ca.crt"`,
			client: func(b *fake.ClientBuilder) client.Client {
				return b.WithObjects(&corev1.ConfigMap{
					ObjectMeta: om,
					Data:       map[string]string{},
				}).Build()
			},
			setup: func(m *certificateManager) {
				m.s.UpsertCertificate(cmRef, certificate{IsCA: true, Cert: testdata.CACertificateBase64})
			},
			ref:     cmRef,
			wantErr: ErrCertificateKeyMissing,
		},
		{
			name: "CA certificate in config map stored but cert invalid",
			client: func(b *fake.ClientBuilder) client.Client {
				return b.WithObjects(&corev1.ConfigMap{
					ObjectMeta: om,
					Data: map[string]string{
						"ca.crt": string(testdata.LeafCertificatePEM),
					},
				}).Build()
			},
			setup: func(m *certificateManager) {
				m.s.UpsertCertificate(cmRef, certificate{IsCA: true, Cert: testdata.CACertificateBase64})
			},
			ref:          cmRef,
			want:         certificate{IsCA: true, Cert: testdata.CACertificateBase64},
			wantCallback: false,
		},
		{
			name: "CA certificate in config map stored but cert malformed",
			client: func(b *fake.ClientBuilder) client.Client {
				return b.WithObjects(&corev1.ConfigMap{
					ObjectMeta: om,
					Data: map[string]string{
						"ca.crt": "this is not PEM",
					},
				}).Build()
			},
			setup: func(m *certificateManager) {
				m.s.UpsertCertificate(cmRef, certificate{IsCA: true, Cert: testdata.CACertificateBase64})
			},
			ref:          cmRef,
			want:         certificate{IsCA: true, Cert: testdata.CACertificateBase64},
			wantCallback: false,
		},
		{
			name: "CA certificate in config map unchanged",
			client: func(b *fake.ClientBuilder) client.Client {
				return b.WithObjects(&corev1.ConfigMap{
					ObjectMeta: om,
					Data: map[string]string{
						"ca.crt": string(testdata.CACertificatePEM),
					},
				}).Build()
			},
			setup: func(m *certificateManager) {
				m.s.UpsertCertificate(cmRef, certificate{IsCA: true, Cert: testdata.CACertificateBase64})
			},
			ref:          cmRef,
			want:         certificate{IsCA: true, Cert: testdata.CACertificateBase64},
			wantCallback: false,
		},
		{
			name: "CA certificate in config map changed",
			client: func(b *fake.ClientBuilder) client.Client {
				return b.WithObjects(&corev1.ConfigMap{
					ObjectMeta: om,
					Data: map[string]string{
						"ca.crt": string(testdata.CACertificatePEM),
					},
				}).Build()
			},
			setup: func(m *certificateManager) {
				m.s.UpsertCertificate(cmRef, certificate{IsCA: true, Cert: []byte("old-cert")})
			},
			ref:          cmRef,
			want:         certificate{IsCA: true, Cert: testdata.CACertificateBase64},
			wantCallback: true,
			wantAction:   CertificateChangeUpsert,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			builder := fake.NewClientBuilder().WithScheme(scheme)
			mgr := NewCertificateManager(tc.client(builder), logr.Discard()).(*certificateManager)
			tc.setup(mgr)
			callbackInvoked := false
			mgr.RegisterListener(func(e CertificateChangeEvent) {
				callbackInvoked = true
				if !tc.wantCallback {
					t.Fatalf("callback invoked, event = %+v, did not want", e)
				}
				if e.Ref.Namespace != tc.ref.Namespace ||
					e.Ref.Name != tc.ref.Name ||
					e.Ref.Kind != tc.ref.Kind ||
					(e.Ref.Group != tc.ref.Group &&
						!((e.Ref.Group == "" && tc.ref.Group == "core") ||
							(e.Ref.Group == "core" && tc.ref.Group == ""))) {
					t.Fatalf("callback invoked for %+v, wanted %+v", e.Ref, tc.ref)
				}
				if e.Action != tc.wantAction {
					t.Errorf("action = %d, wanted %d", e.Action, tc.wantAction)
				}
			})

			err := mgr.ReconcileCertificate(t.Context(), tc.ref)

			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %+v, wanted %+v", err, tc.wantErr)
			}
			if tc.wantErr != nil {
				return
			}
			if callbackInvoked != tc.wantCallback {
				t.Errorf("callback? = %t, wanted %t", callbackInvoked, tc.wantCallback)
			}
			mgr.s.mu.RLock()
			wantPresence := tc.wantAction != CertificateChangeDelete
			tc.ref.Normalise()
			got, exists := mgr.s.certs[tc.ref]
			if exists != wantPresence {
				t.Fatalf("element exists? = %t, wanted %t", exists, wantPresence)
			}
			if !got.Equal(tc.want) {
				t.Errorf("stored cert = %+v, wanted %+v", got, tc.want)
			}
			mgr.s.mu.RUnlock()
		})
	}
}

func TestCertificateManagerEnsureCertificate(t *testing.T) {
	ref := CertificateRef{Namespace: "ns", Name: "name", Kind: "Secret", Group: "core"}
	tests := []struct {
		name  string
		setup func(m *certificateManager)
		m     func(m CertificateManager, ref CertificateRef)
		want  certificate
	}{
		{
			name:  "empty store ensure leaf cert inserts empty leaf cert",
			setup: func(m *certificateManager) {},
			m:     CertificateManager.EnsureLeafCertificate,
			want:  certificate{IsCA: false},
		},
		{
			name:  "empty store ensure CA cert inserts empty CA cert",
			setup: func(m *certificateManager) {},
			m:     CertificateManager.EnsureCACertificate,
			want:  certificate{IsCA: true},
		},
		{
			name: "element present never modifies for leaf cert",
			setup: func(m *certificateManager) {
				m.s.UpsertCertificate(ref, certificate{IsCA: false, Key: []byte("key"), Cert: []byte("cert")})
			},
			m:    CertificateManager.EnsureLeafCertificate,
			want: certificate{IsCA: false, Key: []byte("key"), Cert: []byte("cert")},
		},
		{
			name: "element present never modifies for CA cert",
			setup: func(m *certificateManager) {
				m.s.UpsertCertificate(ref, certificate{IsCA: true, Cert: []byte("cert")})
			},
			m:    CertificateManager.EnsureCACertificate,
			want: certificate{IsCA: true, Cert: []byte("cert")},
		},
		{
			name: "CA element present does not switch to leaf",
			setup: func(m *certificateManager) {
				m.s.UpsertCertificate(ref, certificate{IsCA: true, Key: []byte("key")})
			},
			m:    CertificateManager.EnsureLeafCertificate,
			want: certificate{IsCA: true, Key: []byte("key")},
		},
		{
			name: "leaf element present does not switch to CA",
			setup: func(m *certificateManager) {
				m.s.UpsertCertificate(ref, certificate{IsCA: false, Key: []byte("key"), Cert: []byte("cert")})
			},
			m:    CertificateManager.EnsureCACertificate,
			want: certificate{IsCA: false, Key: []byte("key"), Cert: []byte("cert")},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mgr := &certificateManager{s: newCertificateStore()}
			tc.setup(mgr)

			tc.m(mgr, ref)

			cert, ok := mgr.s.GetCertificate(ref)
			if !ok {
				t.Fatalf("certificate should always exist after EnsureCertificate(...)")
			}
			if !cert.Equal(tc.want) {
				t.Errorf("cert = %+v, wanted %+v", cert, tc.want)
			}
		})
	}
}

func TestCertificateManagerLeafCertificates(t *testing.T) {
	tests := []struct {
		name   string
		setup  func(m *certificateManager)
		mutate func(m *certificateManager)
		want   map[CertificateRef]LeafCertificate
	}{
		{
			name:  "empty store returns empty map even after mutation",
			setup: func(m *certificateManager) {},
			mutate: func(m *certificateManager) {
				m.s.UpsertCertificate(CertificateRef{Namespace: "ns", Name: "name"}, certificate{IsCA: false})
			},
			want: map[CertificateRef]LeafCertificate{},
		},
		{
			name: "only stores leaf certificates",
			setup: func(m *certificateManager) {
				m.s.UpsertCertificate(CertificateRef{Namespace: "ns", Name: "leaf-1"}, certificate{IsCA: false, Cert: []byte("cert1"), Key: []byte("key1")})
				m.s.UpsertCertificate(CertificateRef{Namespace: "ns", Name: "leaf-2"}, certificate{IsCA: false, Cert: []byte("cert2"), Key: []byte("key2")})
				m.s.UpsertCertificate(CertificateRef{Namespace: "ns", Name: "leaf-3"}, certificate{IsCA: false, Cert: []byte("cert3"), Key: []byte("key3")})
				m.s.UpsertCertificate(CertificateRef{Namespace: "ns", Name: "ca-1"}, certificate{IsCA: true, Cert: []byte("cert4")})
				m.s.UpsertCertificate(CertificateRef{Namespace: "ns", Name: "ca-2"}, certificate{IsCA: true, Cert: []byte("cert5")})
			},
			mutate: func(m *certificateManager) {},
			want: map[CertificateRef]LeafCertificate{
				{Namespace: "ns", Name: "leaf-1"}: {Cert: []byte("cert1"), Key: []byte("key1")},
				{Namespace: "ns", Name: "leaf-2"}: {Cert: []byte("cert2"), Key: []byte("key2")},
				{Namespace: "ns", Name: "leaf-3"}: {Cert: []byte("cert3"), Key: []byte("key3")},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mgr := &certificateManager{s: newCertificateStore()}
			tc.setup(mgr)

			leaves := mgr.LeafCertificates()
			tc.mutate(mgr)

			if leaves.Size() != uint(len(tc.want)) {
				t.Fatalf("size = %d, wanted %d", leaves.Size(), len(tc.want))
			}
			for ref, cert := range tc.want {
				ref.Normalise()
				got, ok := leaves.Get(ref)
				if !ok {
					t.Fatalf("expected ref %+v to be present", ref)
				}
				if !bytes.Equal(got.Cert, cert.Cert) || !bytes.Equal(got.Key, cert.Key) {
					t.Errorf("got = %+v, wanted %+v", got, cert)
				}
			}
		})
	}
}

func TestCertificateManagerCACertificates(t *testing.T) {
	tests := []struct {
		name   string
		setup  func(m *certificateManager)
		mutate func(m *certificateManager)
		want   map[CertificateRef]CACertificate
	}{
		{
			name:  "empty store returns empty map even after mutation",
			setup: func(m *certificateManager) {},
			mutate: func(m *certificateManager) {
				m.s.UpsertCertificate(CertificateRef{Namespace: "ns", Name: "name"}, certificate{IsCA: true})
			},
			want: map[CertificateRef]CACertificate{},
		},
		{
			name: "only stores CA certificates",
			setup: func(m *certificateManager) {
				m.s.UpsertCertificate(CertificateRef{Namespace: "ns", Name: "leaf-1"}, certificate{IsCA: false, Cert: []byte("cert1"), Key: []byte("key1")})
				m.s.UpsertCertificate(CertificateRef{Namespace: "ns", Name: "leaf-2"}, certificate{IsCA: false, Cert: []byte("cert2"), Key: []byte("key2")})
				m.s.UpsertCertificate(CertificateRef{Namespace: "ns", Name: "leaf-3"}, certificate{IsCA: false, Cert: []byte("cert3"), Key: []byte("key3")})
				m.s.UpsertCertificate(CertificateRef{Namespace: "ns", Name: "ca-1"}, certificate{IsCA: true, Cert: []byte("cert4")})
				m.s.UpsertCertificate(CertificateRef{Namespace: "ns", Name: "ca-2"}, certificate{IsCA: true, Cert: []byte("cert5")})
			},
			mutate: func(m *certificateManager) {},
			want: map[CertificateRef]CACertificate{
				{Namespace: "ns", Name: "ca-1"}: {Cert: []byte("cert4")},
				{Namespace: "ns", Name: "ca-2"}: {Cert: []byte("cert5")},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mgr := &certificateManager{s: newCertificateStore()}
			tc.setup(mgr)

			certs := mgr.CACertificates()
			tc.mutate(mgr)

			if certs.Size() != uint(len(tc.want)) {
				t.Fatalf("size = %d, wanted %d", certs.Size(), len(tc.want))
			}
			for ref, cert := range tc.want {
				ref.Normalise()
				got, ok := certs.Get(ref)
				if !ok {
					t.Fatalf("expected ref %+v to be present", ref)
				}
				if !bytes.Equal(got.Cert, cert.Cert) {
					t.Errorf("got = %+v, wanted %+v", got, cert)
				}
			}
		})
	}
}
