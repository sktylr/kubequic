package tls

import (
	"bytes"
	"maps"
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
	gwc := GatewayClassRef("gwc")
	tests := []struct {
		name        string
		initial     map[GatewayRef]Gateway
		gw          Gateway
		want        bool
		wantClasses map[GatewayClassRef]gatewayClass
	}{
		{
			name:    "empty store",
			initial: map[GatewayRef]Gateway{},
			gw: Gateway{
				CreatedAt: time.Now(),
				Class:     gwc,
				Listeners: map[ListenerRef]Listener{
					{Hostname: "*.example.com"}: {
						Certificates: sets.NewSimpleSetOf(
							CertificateRef{Name: "tls", Namespace: "default", Kind: "Secret", Group: "core"},
						),
					},
				},
			},
			want: true,
			wantClasses: map[GatewayClassRef]gatewayClass{
				gwc: {
					Gateways: sets.NewSimpleSetOf(ref),
					Status:   GatewayClassStatusManaged,
				},
			},
		},
		{
			name:    "no gateway class reference",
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
			want:        true,
			wantClasses: map[GatewayClassRef]gatewayClass{},
		},
		{
			name: "gateway already populated and no change",
			initial: map[GatewayRef]Gateway{
				ref: {
					CreatedAt: time.Date(2026, time.January, 8, 0, 0, 0, 0, time.UTC),
					Class:     gwc,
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
				Class:     gwc,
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
			wantClasses: map[GatewayClassRef]gatewayClass{
				gwc: {
					Gateways: sets.NewSimpleSetOf(ref),
					Status:   GatewayClassStatusManaged,
				},
			},
		},
		{
			name: "gateway class changed",
			initial: map[GatewayRef]Gateway{
				ref: {
					CreatedAt: time.Date(2026, time.January, 8, 7, 6, 5, 4, time.UTC),
					Class:     GatewayClassRef("gwc-2"),
					Listeners: map[ListenerRef]Listener{},
				},
			},
			gw: Gateway{
				CreatedAt: time.Date(2026, time.January, 9, 8, 7, 6, 5, time.UTC),
				Class:     gwc,
				Listeners: map[ListenerRef]Listener{},
			},
			want: true,
			wantClasses: map[GatewayClassRef]gatewayClass{
				gwc: {
					Gateways: sets.NewSimpleSetOf(ref),
					Status:   GatewayClassStatusManaged,
				},
			},
		},
		{
			name: "gateway moved from one class to another",
			initial: map[GatewayRef]Gateway{
				ref: {
					CreatedAt: time.Date(2026, time.January, 8, 7, 6, 5, 4, time.UTC),
					Class:     GatewayClassRef("gwc-2"),
					Listeners: map[ListenerRef]Listener{},
				},
				{Namespace: "default", Name: "gw-2"}: {
					CreatedAt: time.Now(),
					Class:     gwc,
					Listeners: map[ListenerRef]Listener{},
				},
			},
			gw: Gateway{
				CreatedAt: time.Date(2026, time.January, 9, 8, 7, 6, 5, time.UTC),
				Class:     gwc,
				Listeners: map[ListenerRef]Listener{},
			},
			want: true,
			wantClasses: map[GatewayClassRef]gatewayClass{
				gwc: {
					Gateways: sets.NewSimpleSetOf(ref, GatewayRef{Namespace: "default", Name: "gw-2"}),
					Status:   GatewayClassStatusManaged,
				},
			},
		},
		{
			name: "created at changed",
			initial: map[GatewayRef]Gateway{
				ref: {
					CreatedAt: time.Date(2026, time.January, 8, 7, 6, 5, 4, time.UTC),
					Class:     gwc,
					Listeners: map[ListenerRef]Listener{},
				},
			},
			gw: Gateway{
				CreatedAt: time.Date(2026, time.January, 9, 8, 7, 6, 5, time.UTC),
				Class:     gwc,
				Listeners: map[ListenerRef]Listener{},
			},
			want: true,
			wantClasses: map[GatewayClassRef]gatewayClass{
				gwc: {
					Gateways: sets.NewSimpleSetOf(ref),
					Status:   GatewayClassStatusManaged,
				},
			},
		},
		{
			name: "listeners changed certificate references",
			initial: map[GatewayRef]Gateway{
				ref: {
					CreatedAt: time.Date(2026, time.January, 8, 0, 0, 0, 0, time.UTC),
					Class:     gwc,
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
				Class:     gwc,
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
			wantClasses: map[GatewayClassRef]gatewayClass{
				gwc: {
					Gateways: sets.NewSimpleSetOf(ref),
					Status:   GatewayClassStatusManaged,
				},
			},
		},
		{
			name: "listener deleted",
			initial: map[GatewayRef]Gateway{
				ref: {
					CreatedAt: time.Date(2026, time.January, 8, 0, 0, 0, 0, time.UTC),
					Class:     gwc,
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
				Class:     gwc,
				Listeners: map[ListenerRef]Listener{
					{Hostname: "*.example.com", Port: 8443}: {
						Certificates: sets.NewSimpleSetOf(
							CertificateRef{Namespace: "ns", Name: "tls-1"},
						),
					},
				},
			},
			want: true,
			wantClasses: map[GatewayClassRef]gatewayClass{
				gwc: {
					Gateways: sets.NewSimpleSetOf(ref),
					Status:   GatewayClassStatusManaged,
				},
			},
		},
		{
			name: "listener added",
			initial: map[GatewayRef]Gateway{
				ref: {
					CreatedAt: time.Date(2026, time.January, 8, 0, 0, 0, 0, time.UTC),
					Class:     gwc,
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
				Class:     gwc,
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
			wantClasses: map[GatewayClassRef]gatewayClass{
				gwc: {
					Gateways: sets.NewSimpleSetOf(ref),
					Status:   GatewayClassStatusManaged,
				},
			},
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
			classes := store.classes
			store.mu.RUnlock()

			if got != tc.want {
				t.Errorf("UpsertGateway = %t, wanted %t", got, tc.want)
			}
			if !gw.equal(tc.gw) {
				t.Errorf("stored gateway = %+v, wanted %+v", gw, tc.gw)
			}
			if !maps.EqualFunc(classes, tc.wantClasses, func(a, b gatewayClass) bool {
				return a.CreatedAt.Equal(b.CreatedAt) && sets.Equal(a.Gateways, b.Gateways) && a.Status == b.Status
			}) {
				t.Errorf("classes = %+v, wanted %+v", classes, tc.wantClasses)
			}
		})
	}
}

func TestFrontendStoreDeleteGateway(t *testing.T) {
	ref := GatewayRef{Namespace: "ns", Name: "gw-1"}
	tests := []struct {
		name        string
		setup       func(s *frontendStore)
		wantDelete  bool
		wantGw      Gateway
		wantClasses map[GatewayClassRef]gatewayClass
	}{
		{
			name:        "empty store",
			setup:       func(s *frontendStore) {},
			wantDelete:  false,
			wantGw:      Gateway{},
			wantClasses: map[GatewayClassRef]gatewayClass{},
		},
		{
			name: "populated store but element not present",
			setup: func(s *frontendStore) {
				s.UpsertGateway(GatewayRef{Namespace: "ns", Name: "gw-2"}, Gateway{CreatedAt: time.Now()})
			},
			wantDelete:  false,
			wantGw:      Gateway{},
			wantClasses: map[GatewayClassRef]gatewayClass{},
		},
		{
			name: "element inserted but deleted already",
			setup: func(s *frontendStore) {
				s.UpsertGateway(ref, Gateway{CreatedAt: time.Now()})
				s.DeleteGateway(ref)
			},
			wantDelete:  false,
			wantGw:      Gateway{},
			wantClasses: map[GatewayClassRef]gatewayClass{},
		},
		{
			name: "successful deletion for only gateway in class",
			setup: func(s *frontendStore) {
				s.UpsertGateway(ref, Gateway{
					CreatedAt: time.Date(2026, time.January, 1, 2, 3, 4, 5, time.UTC),
					Listeners: map[ListenerRef]Listener{
						{Hostname: "example.com", Port: 443}: {
							Certificates: sets.NewSimpleSetOf(CertificateRef{Name: "tls"}),
						},
					},
					Class: GatewayClassRef("gwc"),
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
				Class: GatewayClassRef("gwc"),
			},
			wantClasses: map[GatewayClassRef]gatewayClass{},
		},
		{
			name: "successful deletion for gateway in class with multiple gateways",
			setup: func(s *frontendStore) {
				gwc := GatewayClassRef("gwc")
				s.UpsertGateway(ref, Gateway{
					CreatedAt: time.Date(2026, time.January, 1, 2, 3, 4, 5, time.UTC),
					Listeners: map[ListenerRef]Listener{
						{Hostname: "example.com", Port: 443}: {
							Certificates: sets.NewSimpleSetOf(CertificateRef{Name: "tls"}),
						},
					},
					Class: gwc,
				})
				s.UpsertGateway(GatewayRef{Name: "gw-2", Namespace: "default"}, Gateway{
					CreatedAt: time.Now(),
					Listeners: map[ListenerRef]Listener{},
					Class:     gwc,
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
				Class: GatewayClassRef("gwc"),
			},
			wantClasses: map[GatewayClassRef]gatewayClass{
				"gwc": {Gateways: sets.NewSimpleSetOf(GatewayRef{Namespace: "default", Name: "gw-2"})},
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
			if !maps.EqualFunc(store.classes, tc.wantClasses, func(a, b gatewayClass) bool {
				return a.CreatedAt.Equal(b.CreatedAt) && sets.Equal(a.Gateways, b.Gateways)
			}) {
				t.Errorf("classes = %+v, wanted %+v", store.classes, tc.wantClasses)
			}
			store.mu.RUnlock()
		})
	}
}

func TestFrontendStoreIsWatchedGateway(t *testing.T) {
	ref := GatewayRef{Namespace: "default", Name: "gw"}
	tests := []struct {
		name  string
		setup func(s *frontendStore)
		want  bool
	}{
		{
			name:  "empty store",
			setup: func(s *frontendStore) {},
			want:  false,
		},
		{
			name: "not present",
			setup: func(s *frontendStore) {
				s.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw-2"}, Gateway{})
			},
			want: false,
		},
		{
			name: "present then deleted",
			setup: func(s *frontendStore) {
				s.UpsertGateway(ref, Gateway{})
				s.DeleteGateway(ref)
			},
			want: false,
		},
		{
			name: "present",
			setup: func(s *frontendStore) {
				s.UpsertGateway(ref, Gateway{})
			},
			want: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newFrontendStore()
			tc.setup(store)

			got := store.IsWatchedGateway(ref)

			if got != tc.want {
				t.Errorf("IsWatchedGateway(...) = %t, wanted %t", got, tc.want)
			}
		})
	}
}

func TestFrontendStoreUpsertGatewayClass(t *testing.T) {
	ref := GatewayClassRef("gwc")
	now := time.Now()
	tests := []struct {
		name        string
		initial     map[GatewayClassRef]gatewayClass
		gwc         GatewayClass
		status      GatewayClassStatus
		want        bool
		wantClasses map[GatewayClassRef]gatewayClass
	}{
		{
			name:    "empty store",
			initial: map[GatewayClassRef]gatewayClass{},
			gwc:     GatewayClass{CreatedAt: now},
			status:  GatewayClassStatusManaged,
			want:    true,
			wantClasses: map[GatewayClassRef]gatewayClass{
				ref: {
					CreatedAt: now,
					Status:    GatewayClassStatusManaged,
				},
			},
		},
		{
			name: "non-empty store but element is new",
			initial: map[GatewayClassRef]gatewayClass{
				"other": {
					CreatedAt: now.Add(time.Hour),
					Status:    GatewayClassStatusUnmanaged,
				},
			},
			gwc:    GatewayClass{CreatedAt: now},
			status: GatewayClassStatusManaged,
			want:   true,
			wantClasses: map[GatewayClassRef]gatewayClass{
				ref: {
					CreatedAt: now,
					Status:    GatewayClassStatusManaged,
				},
				"other": {
					CreatedAt: now.Add(time.Hour),
					Status:    GatewayClassStatusUnmanaged,
				},
			},
		},
		{
			name: "element exists and is unchanged",
			initial: map[GatewayClassRef]gatewayClass{
				ref: {
					CreatedAt: now.Add(time.Hour),
					Status:    GatewayClassStatusManaged,
				},
			},
			gwc:    GatewayClass{CreatedAt: now.Add(time.Hour)},
			status: GatewayClassStatusManaged,
			want:   false,
			wantClasses: map[GatewayClassRef]gatewayClass{
				ref: {
					CreatedAt: now.Add(time.Hour),
					Status:    GatewayClassStatusManaged,
				},
			},
		},
		{
			name: "element exists and created at changed",
			initial: map[GatewayClassRef]gatewayClass{
				ref: {
					CreatedAt: now,
					Status:    GatewayClassStatusManaged,
				},
			},
			gwc:    GatewayClass{CreatedAt: now.Add(time.Hour)},
			status: GatewayClassStatusManaged,
			want:   true,
			wantClasses: map[GatewayClassRef]gatewayClass{
				ref: {
					CreatedAt: now.Add(time.Hour),
					Status:    GatewayClassStatusManaged,
				},
			},
		},
		{
			name: "element exists and status changed",
			initial: map[GatewayClassRef]gatewayClass{
				ref: {
					CreatedAt: now,
					Status:    GatewayClassStatusUnmanaged,
				},
			},
			gwc:    GatewayClass{CreatedAt: now},
			status: GatewayClassStatusManaged,
			want:   true,
			wantClasses: map[GatewayClassRef]gatewayClass{
				ref: {
					CreatedAt: now,
					Status:    GatewayClassStatusManaged,
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newFrontendStore()
			for ref, gwc := range tc.initial {
				next := GatewayClass{CreatedAt: gwc.CreatedAt}
				store.UpsertGatewayClass(ref, next, gwc.Status)
			}

			got := store.UpsertGatewayClass(ref, tc.gwc, tc.status)

			if got != tc.want {
				t.Errorf("UpsertGatewayClass(...) = %t, wanted %t", got, tc.want)
			}
			store.mu.RLock()
			if !maps.EqualFunc(store.classes, tc.wantClasses, func(a, b gatewayClass) bool {
				return a.CreatedAt.Equal(b.CreatedAt) && sets.Equal(a.Gateways, b.Gateways)
			}) {
				t.Errorf("classes = %+v, wanted %+v", store.classes, tc.wantClasses)
			}
			store.mu.RUnlock()
		})
	}
}

func TestFrontendStoreDeleteGatewayClass(t *testing.T) {
	ref := GatewayClassRef("gwc")
	tests := []struct {
		name         string
		setup        func(s *frontendStore)
		wantDeletion bool
		wantClasses  map[GatewayClassRef]gatewayClass
		wantGws      map[GatewayRef]Gateway
	}{
		{
			name:         "empty store",
			setup:        func(s *frontendStore) {},
			wantDeletion: false,
			wantClasses:  map[GatewayClassRef]gatewayClass{},
			wantGws:      map[GatewayRef]Gateway{},
		},
		{
			name: "successful deletion with no referenced gateways",
			setup: func(s *frontendStore) {
				s.UpsertGatewayClass(ref, GatewayClass{CreatedAt: time.Now()}, GatewayClassStatusManaged)
			},
			wantDeletion: true,
			wantClasses:  map[GatewayClassRef]gatewayClass{},
			wantGws:      map[GatewayRef]Gateway{},
		},
		{
			name: "successful deletion with referenced gateways",
			setup: func(s *frontendStore) {
				s.UpsertGatewayClass(ref, GatewayClass{CreatedAt: time.Now()}, GatewayClassStatusManaged)
				s.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw-1"}, Gateway{Class: ref})
				s.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw-2"}, Gateway{Class: ref})
			},
			wantDeletion: true,
			wantClasses:  map[GatewayClassRef]gatewayClass{},
			wantGws:      map[GatewayRef]Gateway{},
		},
		{
			name: "successful deletion only deletes referenced gateways",
			setup: func(s *frontendStore) {
				s.UpsertGatewayClass(ref, GatewayClass{CreatedAt: time.Now()}, GatewayClassStatusManaged)
				s.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw-1"}, Gateway{Class: ref})
				s.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw-2"}, Gateway{
					Class: GatewayClassRef("gwc-2")},
				)
			},
			wantDeletion: true,
			wantClasses: map[GatewayClassRef]gatewayClass{
				"gwc-2": {
					Gateways: sets.NewSimpleSetOf(GatewayRef{Namespace: "default", Name: "gw-2"}),
				},
			},
			wantGws: map[GatewayRef]Gateway{
				{Namespace: "default", Name: "gw-2"}: {Class: GatewayClassRef("gwc-2")},
			},
		},
		{
			name: "successful deletion only deletes referenced class",
			setup: func(s *frontendStore) {
				ref2 := GatewayClassRef("gwc-2")
				s.UpsertGatewayClass(ref, GatewayClass{CreatedAt: time.Now()}, GatewayClassStatusManaged)
				s.UpsertGatewayClass(ref2, GatewayClass{CreatedAt: time.Date(2026, time.January, 1, 2, 3, 4, 5, time.UTC)}, GatewayClassStatusManaged)
				s.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw-1"}, Gateway{Class: ref})
				s.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw-2"}, Gateway{Class: ref2})
				s.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw-3"}, Gateway{Class: ref})
			},
			wantDeletion: true,
			wantClasses: map[GatewayClassRef]gatewayClass{
				"gwc-2": {
					CreatedAt: time.Date(2026, time.January, 1, 2, 3, 4, 5, time.UTC),
					Gateways:  sets.NewSimpleSetOf(GatewayRef{Namespace: "default", Name: "gw-2"}),
				},
			},
			wantGws: map[GatewayRef]Gateway{
				{Namespace: "default", Name: "gw-2"}: {Class: GatewayClassRef("gwc-2")},
			},
		},
		{
			name: "repeated deletion has no effect",
			setup: func(s *frontendStore) {
				s.UpsertGatewayClass(ref, GatewayClass{CreatedAt: time.Now()}, GatewayClassStatusManaged)
				s.DeleteGatewayClass(ref)
			},
			wantDeletion: false,
			wantClasses:  map[GatewayClassRef]gatewayClass{},
			wantGws:      map[GatewayRef]Gateway{},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newFrontendStore()
			tc.setup(store)

			got := store.DeleteGatewayClass(ref)

			if got != tc.wantDeletion {
				t.Errorf("DeleteGatewayClass(...) = %t, wanted %t", got, tc.wantDeletion)
			}
			store.mu.RLock()
			if !maps.EqualFunc(store.classes, tc.wantClasses, func(a, b gatewayClass) bool {
				return a.CreatedAt.Equal(b.CreatedAt) && sets.Equal(a.Gateways, b.Gateways)
			}) {
				t.Errorf("classes = %+v, wanted %+v", store.classes, tc.wantClasses)
			}
			if !maps.EqualFunc(store.gateways, tc.wantGws, Gateway.equal) {
				t.Errorf("gateways = %+v, wanted %+v", store.gateways, tc.wantGws)
			}
			store.mu.RUnlock()
		})
	}
}

func TestFrontendStoreIsWatchedGatewayClass(t *testing.T) {
	ref := GatewayClassRef("gwc")
	tests := []struct {
		name  string
		setup func(s *frontendStore)
		want  bool
	}{
		{
			name:  "empty store",
			setup: func(s *frontendStore) {},
			want:  false,
		},
		{
			name: "element not present in store",
			setup: func(s *frontendStore) {
				s.UpsertGatewayClass(GatewayClassRef("gwc-2"), GatewayClass{}, GatewayClassStatusManaged)
			},
			want: false,
		},
		{
			name: "element was present but deleted",
			setup: func(s *frontendStore) {
				s.UpsertGatewayClass(ref, GatewayClass{}, GatewayClassStatusManaged)
				s.DeleteGatewayClass(ref)
			},
			want: false,
		},
		{
			name: "element present through direct upsertion",
			setup: func(s *frontendStore) {
				s.UpsertGatewayClass(ref, GatewayClass{}, GatewayClassStatusManaged)
			},
			want: true,
		},
		{
			name: "element present through implicit upsertion",
			setup: func(s *frontendStore) {
				s.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw"}, Gateway{Class: ref})
			},
			want: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newFrontendStore()
			tc.setup(store)

			got := store.IsWatchedGatewayClass(ref)

			if got != tc.want {
				t.Errorf("IsWatchedGatewayClass() = %t, wanted %t", got, tc.want)
			}
		})
	}
}

func TestFrontendStoreGetGatewayClassStatus(t *testing.T) {
	ref := GatewayClassRef("gwc")
	tests := []struct {
		name  string
		setup func(s *frontendStore)
		want  GatewayClassStatus
	}{
		{
			name:  "empty store",
			setup: func(s *frontendStore) {},
			want:  GatewayClassStatusUnknown,
		},
		{
			name: "element not present in store",
			setup: func(s *frontendStore) {
				s.UpsertGatewayClass(GatewayClassRef("gwc-2"), GatewayClass{}, GatewayClassStatusManaged)
			},
			want: GatewayClassStatusUnknown,
		},
		{
			name: "element was present but deleted",
			setup: func(s *frontendStore) {
				s.UpsertGatewayClass(ref, GatewayClass{}, GatewayClassStatusManaged)
				s.DeleteGatewayClass(ref)
			},
			want: GatewayClassStatusUnknown,
		},
		{
			name: "element present through direct upsertion",
			setup: func(s *frontendStore) {
				s.UpsertGatewayClass(ref, GatewayClass{}, GatewayClassStatusManaged)
			},
			want: GatewayClassStatusManaged,
		},
		{
			name: "element present through implicit upsertion",
			setup: func(s *frontendStore) {
				s.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw"}, Gateway{Class: ref})
			},
			want: GatewayClassStatusManaged,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newFrontendStore()
			tc.setup(store)

			got := store.GetGatewayClassStatus(ref)

			if got != tc.want {
				t.Errorf("GetGatewayClassStatus() = %d, wanted %d", got, tc.want)
			}
		})
	}
}
