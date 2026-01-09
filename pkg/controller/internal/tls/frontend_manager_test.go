package tls

import (
	"bytes"
	"testing"

	"github.com/sktylr/kubequic/internal/testdata"
)

type MockFrontendAdapter struct {
	Calls uint
}

func (m *MockFrontendAdapter) OnChange() {
	m.Calls++
}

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
			adapter := &MockFrontendAdapter{}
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
