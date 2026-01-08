package tls

import (
	"bytes"
	"testing"
	"time"

	"github.com/sktylr/kubequic/internal/sets"
)

func TestFrontendStoreUpsertCertificate(t *testing.T) {
	inputRef := CertificateRef{Namespace: "default", Name: "tls-secret", Kind: "Secret", Group: "core"}
	certRaw := []byte("certificate")
	keyRaw := []byte("super secret private key")
	tests := []struct {
		name        string
		initial     map[CertificateRef]Certificate
		wantChanged bool
	}{
		{
			name:        "empty store",
			initial:     map[CertificateRef]Certificate{},
			wantChanged: true,
		},
		{
			name: "store has elements, none matching ref",
			initial: map[CertificateRef]Certificate{
				{Namespace: "default", Name: "secret1", Kind: "Secret"}:       {cert: []byte("cert"), key: []byte("key")},
				{Namespace: "default", Name: "configmap1", Kind: "ConfigMap"}: {cert: []byte("cert"), key: []byte("key")},
			},
			wantChanged: true,
		},
		{
			name: "element present with different cert and key content",
			initial: map[CertificateRef]Certificate{
				inputRef: {cert: []byte("this is different"), key: []byte("this is also different")},
			},
			wantChanged: true,
		},
		{
			name: "element present with different cert content",
			initial: map[CertificateRef]Certificate{
				inputRef: {cert: []byte("this is different"), key: keyRaw},
			},
			wantChanged: true,
		},
		{
			name: "element present with different key content",
			initial: map[CertificateRef]Certificate{
				inputRef: {cert: certRaw, key: []byte("this is also different")},
			},
			wantChanged: true,
		},
		{
			name: "element present with same cert and key content",
			initial: map[CertificateRef]Certificate{
				inputRef: {cert: certRaw, key: keyRaw},
			},
			wantChanged: false,
		},
		{
			name: "normalises key before insertion",
			initial: map[CertificateRef]Certificate{
				{Name: inputRef.Name, Namespace: inputRef.Namespace, Kind: inputRef.Kind}: {cert: certRaw, key: []byte("this is also different")},
			},
			wantChanged: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newFrontendStore()
			for ref, cert := range tc.initial {
				store.UpsertCertificate(ref, cert.cert, cert.key)
			}

			changed := store.UpsertCertificate(inputRef, certRaw, keyRaw)

			store.mu.RLock()
			cert, ok := store.certs[inputRef]
			store.mu.RUnlock()

			if changed != tc.wantChanged {
				t.Errorf("UpsertCertificate = %t, wanted %t", changed, tc.wantChanged)
			}
			if !ok {
				t.Fatal("cert was not present in store")
			}
			if !bytes.Equal(cert.cert, certRaw) {
				t.Errorf("Certificate.cert = %s, wanted %s", cert.cert, certRaw)
			}
			if !bytes.Equal(cert.key, keyRaw) {
				t.Errorf("Certificate.key = %s, wanted %s", cert.key, keyRaw)
			}
		})
	}
}

func TestFrontendStoreIsWatchedCertificate(t *testing.T) {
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
				{Namespace: "ns", Name: "other-secret", Kind: "Secret"}: {cert: []byte("cert"), key: []byte("key")},
			},
			want: false,
		},
		{
			name: "same name and namespace but different kind",
			initial: map[CertificateRef]Certificate{
				{Namespace: ref.Namespace, Name: ref.Name, Kind: "ConfigMap"}: {cert: []byte("cert"), key: []byte("key")},
			},
			want: false,
		},
		{
			name: "same name, namespace and kind, but different group",
			initial: map[CertificateRef]Certificate{
				{Namespace: ref.Namespace, Name: ref.Name, Kind: ref.Kind, Group: "v2"}: {cert: []byte("cert"), key: []byte("key")},
			},
			want: false,
		},
		{
			name:    "exists",
			initial: map[CertificateRef]Certificate{ref: {cert: []byte("cert"), key: []byte("key")}},
			want:    true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newFrontendStore()
			for ref, cert := range tc.initial {
				store.UpsertCertificate(ref, cert.cert, cert.key)
			}

			got := store.IsWatchedCertificateRef(ref)

			if got != tc.want {
				t.Errorf("IsWatchedCertificate(...) = %t, wanted %t", got, tc.want)
			}
		})
	}
}

func TestFrontendStoreDeleteCertificate(t *testing.T) {
	ref := CertificateRef{Namespace: "ns", Name: "tls", Kind: "Secret"}
	tests := []struct {
		name         string
		initial      *frontendStore
		wantDeletion bool
	}{
		{
			name:         "empty store",
			initial:      newFrontendStore(),
			wantDeletion: false,
		},
		{
			name: "element already deleted",
			initial: func() *frontendStore {
				s := newFrontendStore()
				s.UpsertCertificate(ref, []byte("cert"), []byte("key"))
				s.DeleteCertificate(ref)
				return s
			}(),
			wantDeletion: false,
		},
		{
			name: "element successfully deleted",
			initial: func() *frontendStore {
				s := newFrontendStore()
				s.UpsertCertificate(ref, []byte("cert"), []byte("key"))
				return s
			}(),
			wantDeletion: true,
		},
		{
			name: "different group",
			initial: func() *frontendStore {
				s := newFrontendStore()
				r := CertificateRef{Namespace: ref.Namespace, Name: ref.Name, Kind: ref.Kind, Group: "other group"}
				s.UpsertCertificate(r, []byte("cert"), []byte("key"))
				return s
			}(),
			wantDeletion: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := tc.initial

			_, changed := store.DeleteCertificate(ref)

			if changed != tc.wantDeletion {
				t.Errorf(`DeleteCertificate(%+v) = %t, wanted %t`, ref, changed, tc.wantDeletion)
			}

			store.mu.RLock()
			if _, exists := store.certs[ref]; exists {
				t.Errorf(`Expected [%+v] to be deleted, was still present`, ref)
			}
			store.mu.RUnlock()
		})
	}
}

func TestFrontendStoreUpsertGateway(t *testing.T) {
	ref := GatewayRef{Namespace: "default", Name: "gw"}
	tests := []struct {
		name    string
		initial map[GatewayRef]Gateway
		gw      Gateway
		want    bool
	}{
		{
			name:    "empty store",
			initial: map[GatewayRef]Gateway{},
			gw: Gateway{
				CreatedAt: time.Now(),
				Listeners: map[ListenerRef]Listener{
					{Hostname: "*.example.com"}: {
						Certificates: sets.NewSimpleSetOf(
							CertificateRef{Name: "tls", Namespace: "default", Kind: "Secret", Group: "core"},
						),
					},
				},
			},
			want: true,
		},
		{
			name: "gateway already populated and no change",
			initial: map[GatewayRef]Gateway{
				ref: {
					CreatedAt: time.Date(2026, time.January, 8, 0, 0, 0, 0, time.UTC),
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.example.com", Port: 8443}: {
							Certificates: sets.NewSimpleSetOf(
								CertificateRef{Namespace: "ns", Name: "tls-1"},
							),
						},
						{Hostname: "test.example.com", Port: 8443}: {
							Certificates: sets.NewSimpleSetOf(
								CertificateRef{Namespace: "ns", Name: "tls-2"},
							),
						},
					},
				},
			},
			gw: Gateway{
				CreatedAt: time.Date(2026, time.January, 8, 0, 0, 0, 0, time.UTC),
				Listeners: map[ListenerRef]Listener{
					{Hostname: "*.example.com", Port: 8443}: {
						Certificates: sets.NewSimpleSetOf(CertificateRef{Namespace: "ns", Name: "tls-1"}),
					},
					{Hostname: "test.example.com", Port: 8443}: {
						Certificates: sets.NewSimpleSetOf(CertificateRef{Namespace: "ns", Name: "tls-2"}),
					},
				},
			},
			want: false,
		},
		{
			name: "created at changed",
			initial: map[GatewayRef]Gateway{
				ref: {
					CreatedAt: time.Date(2026, time.January, 8, 7, 6, 5, 4, time.UTC),
					Listeners: map[ListenerRef]Listener{},
				},
			},
			gw: Gateway{
				CreatedAt: time.Date(2026, time.January, 9, 8, 7, 6, 5, time.UTC),
				Listeners: map[ListenerRef]Listener{},
			},
			want: true,
		},
		{
			name: "listeners changed certificate references",
			initial: map[GatewayRef]Gateway{
				ref: {
					CreatedAt: time.Date(2026, time.January, 8, 0, 0, 0, 0, time.UTC),
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.example.com", Port: 8443}: {
							Certificates: sets.NewSimpleSetOf(
								CertificateRef{Namespace: "ns", Name: "tls-1"},
							),
						},
						{Hostname: "test.example.com", Port: 8443}: {
							Certificates: sets.NewSimpleSetOf(
								CertificateRef{Namespace: "ns", Name: "tls-2"},
							),
						},
					},
				},
			},
			gw: Gateway{
				CreatedAt: time.Date(2026, time.January, 8, 0, 0, 0, 0, time.UTC),
				Listeners: map[ListenerRef]Listener{
					{Hostname: "*.example.com", Port: 8443}: {
						Certificates: sets.NewSimpleSetOf(
							CertificateRef{Namespace: "ns", Name: "tls-2"},
						),
					},
					{Hostname: "test.example.com", Port: 8443}: {
						Certificates: sets.NewSimpleSetOf(
							CertificateRef{Namespace: "ns", Name: "tls-1"},
						),
					},
				},
			},
			want: true,
		},
		{
			name: "listener deleted",
			initial: map[GatewayRef]Gateway{
				ref: {
					CreatedAt: time.Date(2026, time.January, 8, 0, 0, 0, 0, time.UTC),
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.example.com", Port: 8443}: {
							Certificates: sets.NewSimpleSetOf(
								CertificateRef{Namespace: "ns", Name: "tls-1"},
							),
						},
						{Hostname: "test.example.com", Port: 8443}: {
							Certificates: sets.NewSimpleSetOf(
								CertificateRef{Namespace: "ns", Name: "tls-2"},
							),
						},
					},
				},
			},
			gw: Gateway{
				CreatedAt: time.Date(2026, time.January, 8, 0, 0, 0, 0, time.UTC),
				Listeners: map[ListenerRef]Listener{
					{Hostname: "*.example.com", Port: 8443}: {
						Certificates: sets.NewSimpleSetOf(
							CertificateRef{Namespace: "ns", Name: "tls-1"},
						),
					},
				},
			},
			want: true,
		},
		{
			name: "listener added",
			initial: map[GatewayRef]Gateway{
				ref: {
					CreatedAt: time.Date(2026, time.January, 8, 0, 0, 0, 0, time.UTC),
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.example.com", Port: 8443}: {
							Certificates: sets.NewSimpleSetOf(
								CertificateRef{Namespace: "ns", Name: "tls-1"},
							),
						},
					},
				},
			},
			gw: Gateway{
				CreatedAt: time.Date(2026, time.January, 8, 0, 0, 0, 0, time.UTC),
				Listeners: map[ListenerRef]Listener{
					{Hostname: "*.example.com", Port: 8443}: {
						Certificates: sets.NewSimpleSetOf(
							CertificateRef{Namespace: "ns", Name: "tls-1"},
						),
					},
					{Hostname: "test.example.com", Port: 8443}: {
						Certificates: sets.NewSimpleSetOf(
							CertificateRef{Namespace: "ns", Name: "tls-2"},
						),
					},
				},
			},
			want: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newFrontendStore()
			for ref, gw := range tc.initial {
				store.UpsertGateway(ref, gw)
			}

			got := store.UpsertGateway(ref, tc.gw)

			store.mu.RLock()
			gw := store.gateways[ref]
			store.mu.RUnlock()

			if got != tc.want {
				t.Errorf("UpsertGateway = %t, wanted %t", got, tc.want)
			}
			if !gw.equal(tc.gw) {
				t.Errorf("stored gateway = %+v, wanted %+v", gw, tc.gw)
			}
		})
	}
}

func TestFrontendStoreDeleteGateway(t *testing.T) {
	ref := GatewayRef{Namespace: "ns", Name: "gw-1"}
	tests := []struct {
		name       string
		setup      func(s *frontendStore)
		wantDelete bool
		wantGw     Gateway
	}{
		{
			name:       "empty store",
			setup:      func(s *frontendStore) {},
			wantDelete: false,
			wantGw:     Gateway{},
		},
		{
			name: "populated store but element not present",
			setup: func(s *frontendStore) {
				s.UpsertGateway(GatewayRef{Namespace: "ns", Name: "gw-2"}, Gateway{CreatedAt: time.Now()})
			},
			wantDelete: false,
			wantGw:     Gateway{},
		},
		{
			name: "element inserted but deleted already",
			setup: func(s *frontendStore) {
				s.UpsertGateway(ref, Gateway{CreatedAt: time.Now()})
				s.DeleteGateway(ref)
			},
			wantDelete: false,
			wantGw:     Gateway{},
		},
		{
			name: "successful deletion",
			setup: func(s *frontendStore) {
				s.UpsertGateway(ref, Gateway{
					CreatedAt: time.Date(2026, time.January, 1, 2, 3, 4, 5, time.UTC),
					Listeners: map[ListenerRef]Listener{
						{Hostname: "example.com", Port: 443}: {
							Certificates: sets.NewSimpleSetOf(CertificateRef{Name: "tls"}),
						},
					},
				})
			},
			wantDelete: true,
			wantGw: Gateway{
				CreatedAt: time.Date(2026, time.January, 1, 2, 3, 4, 5, time.UTC),
				Listeners: map[ListenerRef]Listener{
					{Hostname: "example.com", Port: 443}: {
						Certificates: sets.NewSimpleSetOf(CertificateRef{Name: "tls"}),
					},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newFrontendStore()
			tc.setup(store)

			gw, deleted := store.DeleteGateway(ref)

			if deleted != tc.wantDelete {
				t.Errorf("DeleteGateway(...) = %t, wanted %t", deleted, tc.wantDelete)
			}
			if !gw.equal(tc.wantGw) {
				t.Errorf("gw = %+v, wanted %+v", gw, tc.wantGw)
			}
			store.mu.RLock()
			if _, exists := store.gateways[ref]; exists {
				t.Fatal("expected gateway to be deleted")
			}
			store.mu.RUnlock()
		})
	}
}
