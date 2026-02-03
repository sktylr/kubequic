package gateway

import (
	stdmaps "maps"
	"testing"
	"time"

	"github.com/sktylr/kubequic/internal/maps"
	"github.com/sktylr/kubequic/internal/sets"
	"github.com/sktylr/kubequic/pkg/controller/internal/tls"
)

func TestGatewayStoreUpsertGateway(t *testing.T) {
	ref := GatewayRef{Namespace: "default", Name: "gw"}
	gwc := GatewayClassRef("gwc")
	tests := []struct {
		name        string
		initial     map[GatewayRef]Gateway
		gw          Gateway
		want        bool
		wantClasses map[GatewayClassRef]gatewayClass
		wantCerts   map[tls.CertificateRef]watchedCertificate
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
							tls.CertificateRef{Name: "tls", Namespace: "default", Kind: "Secret", Group: "core"},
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
			wantCerts: map[tls.CertificateRef]watchedCertificate{
				{Namespace: "default", Name: "tls", Kind: "Secret", Group: "core"}: {
					Gateways: sets.NewSimpleSetOf(ref),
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
							tls.CertificateRef{Name: "tls", Namespace: "default", Kind: "Secret", Group: "core"},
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
								tls.CertificateRef{Namespace: "ns", Name: "tls-1"},
							),
						},
						{Hostname: "test.example.com", Port: 8443}: {
							Certificates: sets.NewSimpleSetOf(
								tls.CertificateRef{Namespace: "ns", Name: "tls-2"},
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
						Certificates: sets.NewSimpleSetOf(tls.CertificateRef{Namespace: "ns", Name: "tls-1"}),
					},
					{Hostname: "test.example.com", Port: 8443}: {
						Certificates: sets.NewSimpleSetOf(tls.CertificateRef{Namespace: "ns", Name: "tls-2"}),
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
			wantCerts: map[tls.CertificateRef]watchedCertificate{
				{Namespace: "ns", Name: "tls-1", Group: "core"}: {
					Gateways: sets.NewSimpleSetOf(ref),
				},
				{Namespace: "ns", Name: "tls-2", Group: "core"}: {
					Gateways: sets.NewSimpleSetOf(ref),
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
			name: "client certificate changed",
			initial: map[GatewayRef]Gateway{
				ref: {
					CreatedAt: time.Date(2026, time.January, 8, 7, 6, 5, 4, time.UTC),
					Class:     gwc,
					Listeners: map[ListenerRef]Listener{},
					InternalClientCertificate: &tls.CertificateRef{
						Name: "tls-1", Namespace: "default", Kind: "Secret",
					},
				},
			},
			gw: Gateway{
				CreatedAt: time.Date(2026, time.January, 8, 7, 6, 5, 4, time.UTC),
				Class:     gwc,
				Listeners: map[ListenerRef]Listener{},
				InternalClientCertificate: &tls.CertificateRef{
					Name: "tls-2", Namespace: "default", Kind: "Secret",
				},
			},
			want: true,
			wantClasses: map[GatewayClassRef]gatewayClass{
				gwc: {
					Gateways: sets.NewSimpleSetOf(ref),
					Status:   GatewayClassStatusManaged,
				},
			},
			wantCerts: map[tls.CertificateRef]watchedCertificate{
				{Name: "tls-2", Namespace: "default", Kind: "Secret", Group: "core"}: {
					Gateways: sets.NewSimpleSetOf(ref),
				},
			},
		},
		{
			name: "client certificate removed",
			initial: map[GatewayRef]Gateway{
				ref: {
					CreatedAt: time.Date(2026, time.January, 8, 7, 6, 5, 4, time.UTC),
					Class:     gwc,
					Listeners: map[ListenerRef]Listener{},
					InternalClientCertificate: &tls.CertificateRef{
						Name: "tls-1", Namespace: "default", Kind: "Secret",
					},
				},
			},
			gw: Gateway{
				CreatedAt:                 time.Date(2026, time.January, 8, 7, 6, 5, 4, time.UTC),
				Class:                     gwc,
				Listeners:                 map[ListenerRef]Listener{},
				InternalClientCertificate: nil,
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
								tls.CertificateRef{Namespace: "ns", Name: "tls-1"},
							),
						},
						{Hostname: "test.example.com", Port: 8443}: {
							Certificates: sets.NewSimpleSetOf(
								tls.CertificateRef{Namespace: "ns", Name: "tls-2"},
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
							tls.CertificateRef{Namespace: "ns", Name: "tls-2"},
						),
					},
					{Hostname: "test.example.com", Port: 8443}: {
						Certificates: sets.NewSimpleSetOf(
							tls.CertificateRef{Namespace: "ns", Name: "tls-3"},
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
			wantCerts: map[tls.CertificateRef]watchedCertificate{
				{Namespace: "ns", Name: "tls-2", Group: "core"}: {
					Gateways: sets.NewSimpleSetOf(ref),
				},
				{Namespace: "ns", Name: "tls-3", Group: "core"}: {
					Gateways: sets.NewSimpleSetOf(ref),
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
								tls.CertificateRef{Namespace: "ns", Name: "tls-1"},
							),
						},
						{Hostname: "test.example.com", Port: 8443}: {
							Certificates: sets.NewSimpleSetOf(
								tls.CertificateRef{Namespace: "ns", Name: "tls-2"},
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
							tls.CertificateRef{Namespace: "ns", Name: "tls-1"},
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
			wantCerts: map[tls.CertificateRef]watchedCertificate{
				{Namespace: "ns", Name: "tls-1", Group: "core"}: {
					Gateways: sets.NewSimpleSetOf(ref),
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
								tls.CertificateRef{Namespace: "ns", Name: "tls-1"},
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
							tls.CertificateRef{Namespace: "ns", Name: "tls-1"},
						),
					},
					{Hostname: "test.example.com", Port: 8443}: {
						Certificates: sets.NewSimpleSetOf(
							tls.CertificateRef{Namespace: "ns", Name: "tls-2"},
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
			wantCerts: map[tls.CertificateRef]watchedCertificate{
				{Namespace: "ns", Name: "tls-1", Group: "core"}: {
					Gateways: sets.NewSimpleSetOf(ref),
				},
				{Namespace: "ns", Name: "tls-2", Group: "core"}: {
					Gateways: sets.NewSimpleSetOf(ref),
				},
			},
		},
		{
			name: "listener certificate deleted",
			initial: map[GatewayRef]Gateway{
				ref: {
					CreatedAt: time.Date(2026, time.January, 8, 0, 0, 0, 0, time.UTC),
					Class:     gwc,
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.example.com", Port: 8443}: {
							Certificates: sets.NewSimpleSetOf(
								tls.CertificateRef{Namespace: "ns", Name: "tls-1"},
								tls.CertificateRef{Namespace: "ns", Name: "tls-2"},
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
							tls.CertificateRef{Namespace: "ns", Name: "tls-1"},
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
			wantCerts: map[tls.CertificateRef]watchedCertificate{
				{Namespace: "ns", Name: "tls-1", Group: "core"}: {
					Gateways: sets.NewSimpleSetOf(ref),
				},
			},
		},
		{
			name: "normalises ref",
			initial: map[GatewayRef]Gateway{
				{Name: ref.Name}: {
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
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newGatewayStore()
			for ref, gw := range tc.initial {
				store.UpsertGateway(ref, gw)
			}

			got := store.UpsertGateway(ref, tc.gw)

			store.mu.RLock()
			gw := store.gateways[ref]
			classes := store.classes
			if got != tc.want {
				t.Errorf("UpsertGateway = %t, wanted %t", got, tc.want)
			}
			if !gw.equal(tc.gw) {
				t.Errorf("stored gateway = %+v, wanted %+v", gw, tc.gw)
			}
			if !stdmaps.EqualFunc(classes, tc.wantClasses, func(a, b gatewayClass) bool {
				return a.CreatedAt.Equal(b.CreatedAt) && sets.Equal(a.Gateways, b.Gateways) && a.Status == b.Status
			}) {
				t.Errorf("classes = %+v, wanted %+v", classes, tc.wantClasses)
			}
			if !stdmaps.EqualFunc(store.certs, tc.wantCerts, func(a, b watchedCertificate) bool {
				return sets.Equal(a.Gateways, b.Gateways)
			}) {
				t.Errorf("certs = %+v, wanted %+v", store.certs, tc.wantCerts)
			}
			store.mu.RUnlock()
		})
	}
}

func TestGatewayStoreDeleteGateway(t *testing.T) {
	ref := GatewayRef{Namespace: "default", Name: "gw-1"}
	tests := []struct {
		name        string
		setup       func(s *gatewayStore)
		wantDelete  bool
		wantGw      Gateway
		wantClasses map[GatewayClassRef]gatewayClass
		wantCerts   map[tls.CertificateRef]watchedCertificate
	}{
		{
			name:        "empty store",
			setup:       func(s *gatewayStore) {},
			wantDelete:  false,
			wantGw:      Gateway{},
			wantClasses: map[GatewayClassRef]gatewayClass{},
		},
		{
			name: "populated store but element not present",
			setup: func(s *gatewayStore) {
				s.UpsertGateway(GatewayRef{Namespace: "ns", Name: "gw-2"}, Gateway{CreatedAt: time.Now()})
			},
			wantDelete:  false,
			wantGw:      Gateway{},
			wantClasses: map[GatewayClassRef]gatewayClass{},
		},
		{
			name: "element inserted but deleted already",
			setup: func(s *gatewayStore) {
				s.UpsertGateway(ref, Gateway{CreatedAt: time.Now()})
				s.DeleteGateway(ref)
			},
			wantDelete:  false,
			wantGw:      Gateway{},
			wantClasses: map[GatewayClassRef]gatewayClass{},
		},
		{
			name: "successful deletion for only gateway in class",
			setup: func(s *gatewayStore) {
				s.UpsertGateway(ref, Gateway{
					CreatedAt: time.Date(2026, time.January, 1, 2, 3, 4, 5, time.UTC),
					Listeners: map[ListenerRef]Listener{
						{Hostname: "example.com", Port: 443}: {
							Certificates: sets.NewSimpleSetOf(tls.CertificateRef{Name: "tls"}),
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
						Certificates: sets.NewSimpleSetOf(tls.CertificateRef{Name: "tls", Group: "core"}),
					},
				},
				Class: GatewayClassRef("gwc"),
			},
			wantClasses: map[GatewayClassRef]gatewayClass{},
		},
		{
			name: "successful deletion for gateway in class with multiple gateways",
			setup: func(s *gatewayStore) {
				gwc := GatewayClassRef("gwc")
				s.UpsertGateway(ref, Gateway{
					CreatedAt: time.Date(2026, time.January, 1, 2, 3, 4, 5, time.UTC),
					Listeners: map[ListenerRef]Listener{
						{Hostname: "example.com", Port: 443}: {
							Certificates: sets.NewSimpleSetOf(tls.CertificateRef{Name: "tls"}),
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
						Certificates: sets.NewSimpleSetOf(tls.CertificateRef{Name: "tls", Group: "core"}),
					},
				},
				Class: GatewayClassRef("gwc"),
			},
			wantClasses: map[GatewayClassRef]gatewayClass{
				"gwc": {Gateways: sets.NewSimpleSetOf(GatewayRef{Namespace: "default", Name: "gw-2"})},
			},
		},
		{
			name: "normalises ref",
			setup: func(s *gatewayStore) {
				s.UpsertGateway(GatewayRef{Name: ref.Name}, Gateway{
					CreatedAt: time.Date(2026, time.January, 1, 2, 3, 4, 5, time.UTC),
					Listeners: map[ListenerRef]Listener{
						{Hostname: "example.com", Port: 443}: {
							Certificates: sets.NewSimpleSetOf(tls.CertificateRef{Name: "tls"}),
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
						Certificates: sets.NewSimpleSetOf(tls.CertificateRef{Name: "tls", Group: "core"}),
					},
				},
				Class: GatewayClassRef("gwc"),
			},
			wantClasses: map[GatewayClassRef]gatewayClass{},
		},
		{
			name: "does not delete certs referenced by other gateways",
			setup: func(s *gatewayStore) {
				cert1 := tls.CertificateRef{Name: "tls-1", Namespace: "default", Kind: "Secret"}
				cert2 := tls.CertificateRef{Name: "tls-2", Namespace: "default", Kind: "Secret"}
				s.UpsertGateway(ref, Gateway{
					CreatedAt: time.Date(2026, time.January, 1, 2, 3, 4, 5, time.UTC),
					Listeners: map[ListenerRef]Listener{
						{Hostname: "example.com", Port: 443}: {
							Certificates: sets.NewSimpleSetOf(cert1),
						},
					},
					InternalClientCertificate: &cert2,
					Class:                     GatewayClassRef("gwc"),
				})
				s.UpsertGateway(GatewayRef{Name: "gw-2", Namespace: "ns"}, Gateway{
					Listeners: map[ListenerRef]Listener{
						{Hostname: "foo.bar.com", Port: 8080}: {
							Certificates: sets.NewSimpleSetOf(cert1),
						},
					},
					Class: GatewayClassRef("gwc"),
				})
				s.UpsertGateway(GatewayRef{Name: "gw-3", Namespace: "ns"}, Gateway{
					Listeners: map[ListenerRef]Listener{
						{Hostname: "example.net", Port: 443}: {
							Certificates: sets.NewSimpleSetOf(cert2),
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
						Certificates: sets.NewSimpleSetOf(
							tls.CertificateRef{Name: "tls-1", Namespace: "default", Kind: "Secret", Group: "core"},
						),
					},
				},
				InternalClientCertificate: &tls.CertificateRef{
					Name: "tls-2", Namespace: "default", Kind: "Secret", Group: "core",
				},
				Class: GatewayClassRef("gwc"),
			},
			wantClasses: map[GatewayClassRef]gatewayClass{
				"gwc": {
					Gateways: sets.NewSimpleSetOf(
						GatewayRef{Name: "gw-2", Namespace: "ns"},
						GatewayRef{Name: "gw-3", Namespace: "ns"},
					),
					Status: GatewayClassStatusManaged,
				},
			},
			wantCerts: map[tls.CertificateRef]watchedCertificate{
				{Name: "tls-1", Namespace: "default", Kind: "Secret", Group: "core"}: {
					Gateways: sets.NewSimpleSetOf(GatewayRef{Name: "gw-2", Namespace: "ns"}),
				},
				{Name: "tls-2", Namespace: "default", Kind: "Secret", Group: "core"}: {
					Gateways: sets.NewSimpleSetOf(GatewayRef{Name: "gw-3", Namespace: "ns"}),
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newGatewayStore()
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
			if !stdmaps.EqualFunc(store.classes, tc.wantClasses, func(a, b gatewayClass) bool {
				return a.CreatedAt.Equal(b.CreatedAt) && sets.Equal(a.Gateways, b.Gateways)
			}) {
				t.Errorf("classes = %+v, wanted %+v", store.classes, tc.wantClasses)
			}
			if !stdmaps.EqualFunc(store.certs, tc.wantCerts, func(a, b watchedCertificate) bool {
				return sets.Equal(a.Gateways, b.Gateways)
			}) {
				t.Errorf("certs = %+v, wanted %+v", store.certs, tc.wantCerts)
			}
			store.mu.RUnlock()
		})
	}
}

func TestGatewayStoreIsWatchedGateway(t *testing.T) {
	ref := GatewayRef{Namespace: "default", Name: "gw"}
	tests := []struct {
		name  string
		setup func(s *gatewayStore)
		want  bool
	}{
		{
			name:  "empty store",
			setup: func(s *gatewayStore) {},
			want:  false,
		},
		{
			name: "not present",
			setup: func(s *gatewayStore) {
				s.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw-2"}, Gateway{})
			},
			want: false,
		},
		{
			name: "present then deleted",
			setup: func(s *gatewayStore) {
				s.UpsertGateway(ref, Gateway{})
				s.DeleteGateway(ref)
			},
			want: false,
		},
		{
			name: "present",
			setup: func(s *gatewayStore) {
				s.UpsertGateway(ref, Gateway{})
			},
			want: true,
		},
		{
			name: "normalises ref",
			setup: func(s *gatewayStore) {
				s.UpsertGateway(GatewayRef{Name: ref.Name}, Gateway{})
			},
			want: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newGatewayStore()
			tc.setup(store)

			got := store.IsWatchedGateway(ref)

			if got != tc.want {
				t.Errorf("IsWatchedGateway(...) = %t, wanted %t", got, tc.want)
			}
		})
	}
}

func TestGatewayStoreUpsertGatewayClass(t *testing.T) {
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
			store := newGatewayStore()
			for ref, gwc := range tc.initial {
				next := GatewayClass{CreatedAt: gwc.CreatedAt}
				store.UpsertGatewayClass(ref, next, gwc.Status)
			}

			got := store.UpsertGatewayClass(ref, tc.gwc, tc.status)

			if got != tc.want {
				t.Errorf("UpsertGatewayClass(...) = %t, wanted %t", got, tc.want)
			}
			store.mu.RLock()
			if !stdmaps.EqualFunc(store.classes, tc.wantClasses, func(a, b gatewayClass) bool {
				return a.CreatedAt.Equal(b.CreatedAt) && sets.Equal(a.Gateways, b.Gateways)
			}) {
				t.Errorf("classes = %+v, wanted %+v", store.classes, tc.wantClasses)
			}
			store.mu.RUnlock()
		})
	}
}

func TestGatewayStoreDeleteGatewayClass(t *testing.T) {
	ref := GatewayClassRef("gwc")
	tests := []struct {
		name         string
		setup        func(s *gatewayStore)
		wantDeletion bool
		wantClasses  map[GatewayClassRef]gatewayClass
		wantGws      map[GatewayRef]Gateway
	}{
		{
			name:         "empty store",
			setup:        func(s *gatewayStore) {},
			wantDeletion: false,
			wantClasses:  map[GatewayClassRef]gatewayClass{},
			wantGws:      map[GatewayRef]Gateway{},
		},
		{
			name: "successful deletion with no referenced gateways",
			setup: func(s *gatewayStore) {
				s.UpsertGatewayClass(ref, GatewayClass{CreatedAt: time.Now()}, GatewayClassStatusManaged)
			},
			wantDeletion: true,
			wantClasses:  map[GatewayClassRef]gatewayClass{},
			wantGws:      map[GatewayRef]Gateway{},
		},
		{
			name: "successful deletion with referenced gateways",
			setup: func(s *gatewayStore) {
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
			setup: func(s *gatewayStore) {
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
			setup: func(s *gatewayStore) {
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
			setup: func(s *gatewayStore) {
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
			store := newGatewayStore()
			tc.setup(store)

			got := store.DeleteGatewayClass(ref)

			if got != tc.wantDeletion {
				t.Errorf("DeleteGatewayClass(...) = %t, wanted %t", got, tc.wantDeletion)
			}
			store.mu.RLock()
			if !stdmaps.EqualFunc(store.classes, tc.wantClasses, func(a, b gatewayClass) bool {
				return a.CreatedAt.Equal(b.CreatedAt) && sets.Equal(a.Gateways, b.Gateways)
			}) {
				t.Errorf("classes = %+v, wanted %+v", store.classes, tc.wantClasses)
			}
			if !stdmaps.EqualFunc(store.gateways, tc.wantGws, Gateway.equal) {
				t.Errorf("gateways = %+v, wanted %+v", store.gateways, tc.wantGws)
			}
			store.mu.RUnlock()
		})
	}
}

func TestGatewayStoreGetGatewayClassStatus(t *testing.T) {
	ref := GatewayClassRef("gwc")
	tests := []struct {
		name  string
		setup func(s *gatewayStore)
		want  GatewayClassStatus
	}{
		{
			name:  "empty store",
			setup: func(s *gatewayStore) {},
			want:  GatewayClassStatusUnknown,
		},
		{
			name: "element not present in store",
			setup: func(s *gatewayStore) {
				s.UpsertGatewayClass(GatewayClassRef("gwc-2"), GatewayClass{}, GatewayClassStatusManaged)
			},
			want: GatewayClassStatusUnknown,
		},
		{
			name: "element was present but deleted",
			setup: func(s *gatewayStore) {
				s.UpsertGatewayClass(ref, GatewayClass{}, GatewayClassStatusManaged)
				s.DeleteGatewayClass(ref)
			},
			want: GatewayClassStatusUnknown,
		},
		{
			name: "element present through direct upsertion",
			setup: func(s *gatewayStore) {
				s.UpsertGatewayClass(ref, GatewayClass{}, GatewayClassStatusManaged)
			},
			want: GatewayClassStatusManaged,
		},
		{
			name: "element present through implicit upsertion",
			setup: func(s *gatewayStore) {
				s.UpsertGateway(GatewayRef{Namespace: "default", Name: "gw"}, Gateway{Class: ref})
			},
			want: GatewayClassStatusManaged,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newGatewayStore()
			tc.setup(store)

			got := store.GetGatewayClassStatus(ref)

			if got != tc.want {
				t.Errorf("GetGatewayClassStatus() = %d, wanted %d", got, tc.want)
			}
		})
	}
}

func TestGatewayStoreUpsertRoute(t *testing.T) {
	ref := RouteRef{Name: "route-1", Namespace: "default"}
	now := time.Now()
	tests := []struct {
		name       string
		setup      func(s *gatewayStore)
		r          Route
		want       bool
		wantRoutes map[RouteRef]route
	}{
		{
			name:       "empty store does not insert route without listeners",
			setup:      func(s *gatewayStore) {},
			r:          Route{CreatedAt: now, ParentRefs: sets.NewSimpleSet[RouteParentRef]()},
			want:       false,
			wantRoutes: map[RouteRef]route{},
		},
		{
			name: "does not insert route if parent refs resolve to no listeners",
			setup: func(s *gatewayStore) {
				s.UpsertGateway(GatewayRef{Name: "gw-1", Namespace: "default"}, Gateway{})
			},
			r: Route{
				CreatedAt:  now,
				ParentRefs: sets.NewSimpleSetOf(RouteParentRef{Name: "gw-1", Namespace: "default", Kind: "Gateway"}),
			},
			want:       false,
			wantRoutes: map[RouteRef]route{},
		},
		{
			name: "store with gateways inserts route with listeners when parent refs supplied",
			setup: func(s *gatewayStore) {
				s.UpsertGateway(GatewayRef{Name: "gw-1", Namespace: "default"}, Gateway{
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.example.com", Port: 123}: {Certificates: sets.NewSimpleSet[tls.CertificateRef]()},
						{Hostname: "*.bar.com", Port: 123}:     {Certificates: sets.NewSimpleSet[tls.CertificateRef]()},
					},
				})
				s.UpsertGateway(GatewayRef{Name: "gw-3", Namespace: "default"}, Gateway{
					Listeners: map[ListenerRef]Listener{
						{Hostname: "other.com", Port: 443}: {Certificates: sets.NewSimpleSet[tls.CertificateRef]()},
					},
				})
			},
			r: Route{
				CreatedAt: now,
				ParentRefs: sets.NewSimpleSetOf(
					RouteParentRef{Name: "gw-1", Namespace: "default", Kind: "Gateway"},
					RouteParentRef{Name: "gw-2", Namespace: "default", Kind: "Gateway"},
					// The following two entries reference a gateway we have
					// stored, however we use the incorrect Kind and/or Group,
					// meaning we do not attach them.
					RouteParentRef{Name: "gw-3", Namespace: "default"},
					RouteParentRef{Name: "gw-3", Namespace: "default", Kind: "Gateway", Group: "non-core"},
				),
			},
			want: true,
			wantRoutes: map[RouteRef]route{
				ref: {
					CreatedAt: now,
					Listeners: sets.NewSimpleSetOf(
						ListenerRef{Hostname: "*.example.com", Port: 123},
						ListenerRef{Hostname: "*.bar.com", Port: 123},
					),
				},
			},
		},
		{
			name: "no change when element exists and is unchanged",
			setup: func(s *gatewayStore) {
				gwRef := GatewayRef{Name: "gw-1", Namespace: "default"}
				s.UpsertGateway(gwRef, Gateway{
					Listeners: map[ListenerRef]Listener{
						{Hostname: "web.example.com", Port: 80}: {Certificates: sets.NewSimpleSet[tls.CertificateRef]()},
					},
				})
				s.UpsertRoute(ref, Route{
					CreatedAt: now,
					Hostnames: sets.NewSimpleSetOf(Hostname("*.example.com"), Hostname("web.example.com")),
					Rules: []RouteRule{
						{
							Matches: []RuleMatch{
								{Path: PathRuleMatch{Exact: "/foo"}},
							},
							BackendRefs: sets.NewSimpleSetOf(RuleBackendRef{Name: "svc-1", Namespace: "ns"}),
						},
					},
					ParentRefs: sets.NewSimpleSetOf(RouteParentRef{Name: gwRef.Name, Namespace: gwRef.Namespace, Kind: "Gateway"}),
				})
			},
			r: Route{
				CreatedAt: now,
				Hostnames: sets.NewSimpleSetOf(Hostname("*.example.com"), Hostname("web.example.com")),
				Rules: []RouteRule{
					{
						Matches: []RuleMatch{
							{Path: PathRuleMatch{Exact: "/foo"}},
						},
						BackendRefs: sets.NewSimpleSetOf(RuleBackendRef{Name: "svc-1", Namespace: "ns"}),
					},
				},
				ParentRefs: sets.NewSimpleSetOf(RouteParentRef{Name: "gw-1", Namespace: "default", Kind: "Gateway"}),
			},
			want: false,
			wantRoutes: map[RouteRef]route{
				ref: {
					CreatedAt: now,
					Hostnames: sets.NewSimpleSetOf(Hostname("*.example.com"), Hostname("web.example.com")),
					Rules: []RouteRule{
						{
							Matches: []RuleMatch{
								{Path: PathRuleMatch{Exact: "/foo"}},
							},
							BackendRefs: sets.NewSimpleSetOf(RuleBackendRef{Name: "svc-1", Namespace: "ns"}),
						},
					},
					Listeners: sets.NewSimpleSetOf(ListenerRef{Hostname: "web.example.com", Port: 80}),
				},
			},
		},
		{
			name: "route deleted if resolved listeners now empty",
			setup: func(s *gatewayStore) {
				gwRef := GatewayRef{Name: "gw-1", Namespace: "default"}
				s.UpsertGateway(gwRef, Gateway{
					Listeners: map[ListenerRef]Listener{
						{Hostname: "web.example.com", Port: 80}: {Certificates: sets.NewSimpleSet[tls.CertificateRef]()},
					},
				})
				s.UpsertRoute(ref, Route{
					CreatedAt: now,
					Hostnames: sets.NewSimpleSetOf(Hostname("*.example.com"), Hostname("web.example.com")),
					Rules: []RouteRule{
						{
							Matches: []RuleMatch{
								{Path: PathRuleMatch{Exact: "/foo"}},
							},
							BackendRefs: sets.NewSimpleSetOf(RuleBackendRef{Name: "svc-1", Namespace: "ns"}),
						},
					},
					ParentRefs: sets.NewSimpleSetOf(RouteParentRef{Name: gwRef.Name, Namespace: gwRef.Namespace, Kind: "Gateway"}),
				})
			},
			r: Route{
				CreatedAt: now,
				Hostnames: sets.NewSimpleSetOf(Hostname("*.example.com"), Hostname("web.example.com")),
				Rules: []RouteRule{
					{
						Matches: []RuleMatch{
							{Path: PathRuleMatch{Exact: "/foo"}},
						},
						BackendRefs: sets.NewSimpleSetOf(RuleBackendRef{Name: "svc-1", Namespace: "ns"}),
					},
				},
				ParentRefs: sets.NewSimpleSetOf(RouteParentRef{Name: "gw-2", Namespace: "default", Kind: "Gateway"}),
			},
			want:       true,
			wantRoutes: map[RouteRef]route{},
		},
		{
			name: "different order of rules triggers change",
			setup: func(s *gatewayStore) {
				s.UpsertGateway(GatewayRef{Name: "gw-1", Namespace: "default"}, Gateway{
					Listeners: map[ListenerRef]Listener{
						{Hostname: "host.com", Port: 213}: {Certificates: sets.NewSimpleSet[tls.CertificateRef]()},
					},
				})
				s.UpsertRoute(ref, Route{
					CreatedAt: now,
					Hostnames: sets.NewSimpleSetOf(Hostname("*.example.com"), Hostname("web.example.com")),
					Rules: []RouteRule{
						{
							Matches: []RuleMatch{
								{Path: PathRuleMatch{Exact: "/foo"}},
							},
							BackendRefs: sets.NewSimpleSetOf(RuleBackendRef{Name: "svc-1", Namespace: "ns"}),
						},
						{
							Matches: []RuleMatch{
								{Path: PathRuleMatch{Prefix: "/foo/bar"}},
							},
							BackendRefs: sets.NewSimpleSetOf(RuleBackendRef{Name: "svc-2", Namespace: "ns"}),
						},
					},
					ParentRefs: sets.NewSimpleSetOf(RouteParentRef{Name: "gw-1", Namespace: "default", Kind: "Gateway"}),
				})
			},
			r: Route{
				CreatedAt: now,
				Hostnames: sets.NewSimpleSetOf(Hostname("*.example.com"), Hostname("web.example.com")),
				Rules: []RouteRule{
					{
						Matches: []RuleMatch{
							{Path: PathRuleMatch{Prefix: "/foo/bar"}},
						},
						BackendRefs: sets.NewSimpleSetOf(RuleBackendRef{Name: "svc-2", Namespace: "ns"}),
					},
					{
						Matches: []RuleMatch{
							{Path: PathRuleMatch{Exact: "/foo"}},
						},
						BackendRefs: sets.NewSimpleSetOf(RuleBackendRef{Name: "svc-1", Namespace: "ns"}),
					},
				},
				ParentRefs: sets.NewSimpleSetOf(RouteParentRef{Name: "gw-1", Namespace: "default", Kind: "Gateway"}),
			},
			want: true,
			wantRoutes: map[RouteRef]route{
				ref: {
					CreatedAt: now,
					Hostnames: sets.NewSimpleSetOf(Hostname("*.example.com"), Hostname("web.example.com")),
					Rules: []RouteRule{
						{
							Matches: []RuleMatch{
								{Path: PathRuleMatch{Prefix: "/foo/bar"}},
							},
							BackendRefs: sets.NewSimpleSetOf(RuleBackendRef{Name: "svc-2", Namespace: "ns"}),
						},
						{
							Matches: []RuleMatch{
								{Path: PathRuleMatch{Exact: "/foo"}},
							},
							BackendRefs: sets.NewSimpleSetOf(RuleBackendRef{Name: "svc-1", Namespace: "ns"}),
						},
					},
					Listeners: sets.NewSimpleSetOf(ListenerRef{Hostname: "host.com", Port: 213}),
				},
			},
		},
		{
			name: "normalises backend refs before insert",
			setup: func(s *gatewayStore) {
				s.UpsertGateway(GatewayRef{Name: "gw-1", Namespace: "default"}, Gateway{
					Listeners: map[ListenerRef]Listener{
						{Hostname: "host.com", Port: 213}: {Certificates: sets.NewSimpleSet[tls.CertificateRef]()},
					},
				})
			},
			r: Route{
				CreatedAt: now,
				Rules: []RouteRule{
					{
						BackendRefs: sets.NewSimpleSetOf(RuleBackendRef{Name: "svc-1"}, RuleBackendRef{Name: "svc-2"}),
					},
					{
						BackendRefs: sets.NewSimpleSetOf(RuleBackendRef{Name: "svc-3", Namespace: "ns"}),
					},
					{
						BackendRefs: sets.NewSimpleSetOf(RuleBackendRef{Name: "svc-4", Namespace: "default"}, RuleBackendRef{Name: "svc-5"}),
					},
				},
				ParentRefs: sets.NewSimpleSetOf(RouteParentRef{Name: "gw-1", Namespace: "default", Kind: "Gateway"}),
			},
			want: true,
			wantRoutes: map[RouteRef]route{
				ref: {
					CreatedAt: now,
					Rules: []RouteRule{
						{
							BackendRefs: sets.NewSimpleSetOf(
								RuleBackendRef{Name: "svc-1", Namespace: "default"},
								RuleBackendRef{Name: "svc-2", Namespace: "default"},
							),
						},
						{
							BackendRefs: sets.NewSimpleSetOf(RuleBackendRef{Name: "svc-3", Namespace: "ns"}),
						},
						{
							BackendRefs: sets.NewSimpleSetOf(
								RuleBackendRef{Name: "svc-4", Namespace: "default"},
								RuleBackendRef{Name: "svc-5", Namespace: "default"},
							),
						},
					},
					Listeners: sets.NewSimpleSetOf(ListenerRef{Hostname: "host.com", Port: 213}),
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newGatewayStore()
			tc.setup(store)

			got := store.UpsertRoute(ref, tc.r)

			if got != tc.want {
				t.Errorf("UpsertRoute(...) = %t, wanted %t", got, tc.want)
			}
			store.mu.RLock()
			if !stdmaps.EqualFunc(store.routes, tc.wantRoutes, route.Equal) {
				t.Errorf("stored routes = %+v, wanted %+v", store.routes, tc.wantRoutes)
			}
			store.mu.RUnlock()
		})
	}
}

func TestGatewayStoreDeleteRoute(t *testing.T) {
	gwRef := GatewayRef{Name: "gw-1", Namespace: "default"}
	ref := RouteRef{Namespace: "default", Name: "route-1"}
	tests := []struct {
		name    string
		initial map[RouteRef]Route
		want    bool
	}{
		{
			name:    "empty store returns false",
			initial: map[RouteRef]Route{},
			want:    false,
		},
		{
			name: "ref previously present returns true",
			initial: map[RouteRef]Route{
				ref: {
					CreatedAt:  time.Now(),
					ParentRefs: sets.NewSimpleSetOf(RouteParentRef{Name: gwRef.Name, Namespace: gwRef.Namespace, Kind: "Gateway"}),
				},
			},
			want: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newGatewayStore()
			s.UpsertGateway(gwRef, Gateway{
				Listeners: map[ListenerRef]Listener{
					{Hostname: "host", Port: 123}: {Certificates: sets.NewSimpleSet[tls.CertificateRef]()},
				},
			})
			for ref, r := range tc.initial {
				s.UpsertRoute(ref, r)
			}

			got := s.DeleteRoute(ref)

			if got != tc.want {
				t.Errorf("DeleteRoute(...) = %t, wanted %t", got, tc.want)
			}
			s.mu.RLock()
			if _, exists := s.routes[ref]; exists {
				t.Fatal("route existed after deletion")
			}
			s.mu.RUnlock()
		})
	}
}

func TestGatewayStoreReadonlyClone(t *testing.T) {
	tests := []struct {
		name   string
		setup  func(s *gatewayStore)
		mutate func(s *gatewayStore)
		want   readonlyGatewayStore
	}{
		{
			name:  "empty store",
			setup: func(s *gatewayStore) {},
			mutate: func(s *gatewayStore) {
				s.UpsertGateway(
					GatewayRef{Namespace: "default", Name: "gw"},
					Gateway{
						Class: GatewayClassRef("class1"),
						Listeners: map[ListenerRef]Listener{
							{Hostname: "*.example.com", Port: 443}: {
								Certificates: sets.NewSimpleSetOf(tls.CertificateRef{Namespace: "default", Name: "cert"}),
							},
						},
					},
				)
			},
			want: readonlyGatewayStore{
				classes:  maps.NewReadonlyMap(map[GatewayClassRef]gatewayClass{}),
				gateways: maps.NewReadonlyMap(map[GatewayRef]Gateway{}),
				routes:   maps.NewReadonlyMap(map[RouteRef]route{}),
			},
		},
		{
			name: "gateway deletion after clone does not affect clone",
			setup: func(s *gatewayStore) {
				s.UpsertGateway(
					GatewayRef{Namespace: "default", Name: "gw"},
					Gateway{
						Class: GatewayClassRef("class1"),
						Listeners: map[ListenerRef]Listener{
							{Hostname: "*.example.com", Port: 443}: {
								Certificates: sets.NewSimpleSetOf(tls.CertificateRef{Namespace: "default", Name: "cert"}),
							},
						},
						InternalClientCertificate: &tls.CertificateRef{
							Name: "name", Namespace: "namespace", Kind: "Secret",
						},
					},
				)
			},
			mutate: func(s *gatewayStore) {
				s.DeleteGateway(GatewayRef{Namespace: "default", Name: "gw"})
			},
			want: readonlyGatewayStore{
				classes: maps.NewReadonlyMap(map[GatewayClassRef]gatewayClass{
					"class1": {
						Status:   GatewayClassStatusManaged,
						Gateways: sets.NewSimpleSetOf(GatewayRef{Namespace: "default", Name: "gw"}),
					},
				}),
				gateways: maps.NewReadonlyMap(map[GatewayRef]Gateway{
					{Namespace: "default", Name: "gw"}: {
						Class: GatewayClassRef("class1"),
						Listeners: map[ListenerRef]Listener{
							{Hostname: "*.example.com", Port: 443}: {
								Certificates: sets.NewSimpleSetOf(tls.CertificateRef{Namespace: "default", Name: "cert", Group: "core"}),
							},
						},
						InternalClientCertificate: &tls.CertificateRef{
							Name: "name", Namespace: "namespace", Kind: "Secret", Group: "core",
						},
					},
				}),
				routes: maps.NewReadonlyMap(map[RouteRef]route{}),
			},
		},
		{
			name: "mixed mutations do not affect clone",
			setup: func(s *gatewayStore) {
				s.UpsertGateway(
					GatewayRef{Namespace: "default", Name: "gw"},
					Gateway{},
				)
				s.UpsertGatewayClass(
					GatewayClassRef("class"),
					GatewayClass{},
					GatewayClassStatusManaged,
				)
			},
			mutate: func(s *gatewayStore) {
				s.DeleteGateway(GatewayRef{Namespace: "default", Name: "gw"})
				s.DeleteGatewayClass(GatewayClassRef("class"))
			},
			want: readonlyGatewayStore{
				gateways: maps.NewReadonlyMap(map[GatewayRef]Gateway{
					{Namespace: "default", Name: "gw"}: {},
				}),
				classes: maps.NewReadonlyMap(map[GatewayClassRef]gatewayClass{
					GatewayClassRef("class"): {
						Status: GatewayClassStatusManaged,
					},
				}),
				routes: maps.NewReadonlyMap(map[RouteRef]route{}),
			},
		},
		{
			name: "route modification after clone does not affect clone",
			setup: func(s *gatewayStore) {
				s.UpsertGateway(GatewayRef{Name: "gw-1", Namespace: "default"}, Gateway{
					Listeners: map[ListenerRef]Listener{
						{Hostname: "foo.example.com", Port: 123}: {Certificates: sets.NewSimpleSet[tls.CertificateRef]()},
					},
				})
				s.UpsertRoute(RouteRef{Name: "route-1"}, Route{
					Hostnames: sets.NewSimpleSetOf(Hostname("*.example.com")),
					ParentRefs: sets.NewSimpleSetOf(RouteParentRef{
						Name: "gw-1", Namespace: "default", Kind: "Gateway", Group: "gateway.networking.k8s.io",
					}),
					Rules: []RouteRule{
						{
							Matches: []RuleMatch{
								{Path: PathRuleMatch{Exact: "/foo/bar"}},
								{Path: PathRuleMatch{Exact: "/foo/bar/bar/qux"}},
							},
							BackendRefs: sets.NewSimpleSetOf(
								RuleBackendRef{Name: "svc-1", Port: 1234, Weight: 1},
								RuleBackendRef{Name: "svc-2", Port: 456, Weight: 2},
							),
						},
					},
				})
			},
			mutate: func(s *gatewayStore) {
				s.DeleteRoute(RouteRef{Name: "route-1"})
			},
			want: readonlyGatewayStore{
				routes: maps.NewReadonlyMap(map[RouteRef]route{
					{Name: "route-1", Namespace: "default"}: {
						Hostnames: sets.NewSimpleSetOf(Hostname("*.example.com")),
						Listeners: sets.NewSimpleSetOf(ListenerRef{Hostname: "foo.example.com", Port: 123}),
						Rules: []RouteRule{
							{
								Matches: []RuleMatch{
									{Path: PathRuleMatch{Exact: "/foo/bar"}},
									{Path: PathRuleMatch{Exact: "/foo/bar/bar/qux"}},
								},
								BackendRefs: sets.NewSimpleSetOf(
									RuleBackendRef{Name: "svc-1", Namespace: "default", Port: 1234, Weight: 1},
									RuleBackendRef{Name: "svc-2", Namespace: "default", Port: 456, Weight: 2},
								),
							},
						},
					},
				}),
				classes: maps.NewReadonlyMap(map[GatewayClassRef]gatewayClass{}),
				gateways: maps.NewReadonlyMap(map[GatewayRef]Gateway{
					{Name: "gw-1", Namespace: "default"}: {
						Listeners: map[ListenerRef]Listener{
							{Hostname: "foo.example.com", Port: 123}: {Certificates: sets.NewSimpleSet[tls.CertificateRef]()},
						},
					},
				}),
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newGatewayStore()
			tc.setup(store)

			clone := store.ReadonlyClone()
			tc.mutate(store)

			if clone.classes.Size() != tc.want.classes.Size() ||
				clone.gateways.Size() != tc.want.gateways.Size() ||
				clone.routes.Size() != tc.want.routes.Size() {
				t.Fatalf("clone = %+v, wanted %+v", clone, tc.want)
			}
			tc.want.classes.ForEach(func(ref GatewayClassRef, gwc gatewayClass) {
				other, exists := clone.classes.Get(ref)
				if !exists {
					t.Fatalf("expected key %+v to be present", ref)
				}
				if !other.CreatedAt.Equal(gwc.CreatedAt) ||
					other.Status != gwc.Status ||
					!sets.Equal(other.Gateways, gwc.Gateways) {
					t.Errorf("class = %+v, wanted %+v", other, gwc)
				}
			})
			tc.want.gateways.ForEach(func(ref GatewayRef, gw Gateway) {
				other, exists := clone.gateways.Get(ref)
				if !exists {
					t.Fatalf("expected key %+v to be present", ref)
				}
				if !other.equal(gw) {
					t.Errorf("gateway = %+v, wanted %+v", other, gw)
				}
			})
			tc.want.routes.ForEach(func(ref RouteRef, r route) {
				other, exists := clone.routes.Get(ref)
				if !exists {
					t.Fatalf("expected key %+v to be present", ref)
				}
				if !other.Equal(r) {
					t.Errorf("route = %+v, wanted %+v", other, r)
				}
			})
		})
	}
}

func TestGatewayStoreIsWatchedCertificate(t *testing.T) {
	ref := tls.CertificateRef{Namespace: "ns", Name: "ca-1", Kind: "Secret", Group: "core"}
	tests := []struct {
		name  string
		setup func(s *gatewayStore)
		want  bool
	}{
		{
			name:  "empty store returns false",
			setup: func(s *gatewayStore) {},
			want:  false,
		},
		{
			name: "certificate referenced by gateway returns true",
			setup: func(s *gatewayStore) {
				s.UpsertGateway(GatewayRef{Name: "gw-1", Namespace: "default"}, Gateway{
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.com", Port: 443}: {Certificates: sets.NewSimpleSetOf(ref)},
					},
					Class: GatewayClassRef("gwc"),
				})
			},
			want: true,
		},
		{
			name: "client certificate referenced by gateway returns true",
			setup: func(s *gatewayStore) {
				s.UpsertGateway(GatewayRef{Name: "gw-1", Namespace: "default"}, Gateway{
					InternalClientCertificate: &ref,
					Class:                     GatewayClassRef("gwc"),
				})
			},
			want: true,
		},
		{
			name: "certificate referenced by multiple gateways returns true",
			setup: func(s *gatewayStore) {
				s.UpsertGateway(GatewayRef{Name: "gw-1", Namespace: "default"}, Gateway{
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.com", Port: 443}: {Certificates: sets.NewSimpleSetOf(ref)},
					},
					Class: GatewayClassRef("gwc"),
				})
				s.UpsertGateway(GatewayRef{Name: "gw-2", Namespace: "default"}, Gateway{
					Listeners: map[ListenerRef]Listener{
						{Hostname: "foo.com", Port: 8443}: {Certificates: sets.NewSimpleSetOf(ref)},
					},
					Class: GatewayClassRef("gwc"),
				})
			},
			want: true,
		},
		{
			name: "certificate referenced by gateway listeners and client cert returns true",
			setup: func(s *gatewayStore) {
				s.UpsertGateway(GatewayRef{Name: "gw-1", Namespace: "default"}, Gateway{
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.com", Port: 443}: {Certificates: sets.NewSimpleSetOf(ref)},
					},
					Class: GatewayClassRef("gwc"),
				})
				s.UpsertGateway(GatewayRef{Name: "gw-2", Namespace: "default"}, Gateway{
					InternalClientCertificate: &ref,
					Class:                     GatewayClassRef("gwc"),
				})
			},
			want: true,
		},
		{
			name: "certificate referenced by multiple gateways, one deleted, returns true",
			setup: func(s *gatewayStore) {
				s.UpsertGateway(GatewayRef{Name: "gw-1", Namespace: "default"}, Gateway{
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.com", Port: 443}: {Certificates: sets.NewSimpleSetOf(ref)},
					},
					Class: GatewayClassRef("gwc"),
				})
				s.UpsertGateway(GatewayRef{Name: "gw-2", Namespace: "default"}, Gateway{
					Listeners: map[ListenerRef]Listener{
						{Hostname: "foo.com", Port: 8443}: {Certificates: sets.NewSimpleSetOf(ref)},
					},
					Class: GatewayClassRef("gwc"),
				})
				s.DeleteGateway(GatewayRef{Name: "gw-1", Namespace: "default"})
			},
			want: true,
		},
		{
			name: "certificate previously referenced by gateway listener returns false",
			setup: func(s *gatewayStore) {
				s.UpsertGateway(GatewayRef{Name: "gw-1", Namespace: "default"}, Gateway{
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.com", Port: 443}: {Certificates: sets.NewSimpleSetOf(ref)},
					},
					Class: GatewayClassRef("gwc"),
				})
				s.UpsertGateway(GatewayRef{Name: "gw-1", Namespace: "default"}, Gateway{
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.com", Port: 443}: {Certificates: sets.NewSimpleSetOf(
							tls.CertificateRef{Name: "new-tls", Kind: "Secret", Namespace: "default"},
						)},
					},
					Class: GatewayClassRef("gwc"),
				})
			},
			want: false,
		},
		{
			name: "certificate previously referenced by gateway for client returns false",
			setup: func(s *gatewayStore) {
				s.UpsertGateway(GatewayRef{Name: "gw-1", Namespace: "default"}, Gateway{
					InternalClientCertificate: &ref,
					Class:                     GatewayClassRef("gwc"),
				})
				s.UpsertGateway(GatewayRef{Name: "gw-1", Namespace: "default"}, Gateway{
					InternalClientCertificate: &tls.CertificateRef{
						Name: "new-tls", Kind: "Secret", Namespace: "default",
					},
					Class: GatewayClassRef("gwc"),
				})
			},
			want: false,
		},
		{
			name: "certificate previously referenced by deleted gateway listener returns false",
			setup: func(s *gatewayStore) {
				s.UpsertGateway(GatewayRef{Name: "gw-1", Namespace: "default"}, Gateway{
					Listeners: map[ListenerRef]Listener{
						{Hostname: "*.com", Port: 443}: {Certificates: sets.NewSimpleSetOf(ref)},
					},
					Class: GatewayClassRef("gwc"),
				})
				s.DeleteGateway(GatewayRef{Name: "gw-1", Namespace: "default"})
			},
			want: false,
		},
		{
			name: "certificate previously referenced by deleted gateway client returns false",
			setup: func(s *gatewayStore) {
				s.UpsertGateway(GatewayRef{Name: "gw-1", Namespace: "default"}, Gateway{
					InternalClientCertificate: &ref,
					Class:                     GatewayClassRef("gwc"),
				})
				s.DeleteGateway(GatewayRef{Name: "gw-1", Namespace: "default"})
			},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newGatewayStore()
			tc.setup(s)

			got := s.IsWatchedCertificate(ref)

			if got != tc.want {
				t.Errorf("IsWatchedCertificate(...) = %t, wanted %t", got, tc.want)
			}
		})
	}
}
