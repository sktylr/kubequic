package tls

import (
	"bytes"
	"maps"
	stdmaps "maps"
	"testing"
	"time"

	"github.com/sktylr/kubequic/internal/sets"
)

func TestBackendStoreUpsertBackendPolicy(t *testing.T) {
	refA := CACertificateRef{Namespace: "ns1", Name: "caA", Kind: "Secret", Group: "core"}
	refB := CACertificateRef{Namespace: "ns1", Name: "caB", Kind: "ConfigMap", Group: "core"}
	tests := []struct {
		name         string
		initial      map[BackendTLSPolicyName]BackendTLSPolicy
		key          BackendTLSPolicyName
		newValue     BackendTLSPolicy
		wantChanged  bool
		wantFinalVal BackendTLSPolicy
	}{
		{
			name:         "insert new backend",
			initial:      map[BackendTLSPolicyName]BackendTLSPolicy{},
			key:          BackendTLSPolicyName{Namespace: "default", Name: "svc1"},
			newValue:     BackendTLSPolicy{Hostname: "example.com"},
			wantChanged:  true,
			wantFinalVal: BackendTLSPolicy{Hostname: "example.com"},
		},
		{
			name:    "insert new backend with sectioned target ref",
			initial: map[BackendTLSPolicyName]BackendTLSPolicy{},
			key:     BackendTLSPolicyName{Namespace: "default", Name: "policy1"},
			newValue: BackendTLSPolicy{
				TargetRefs: sets.NewSimpleSetOf(TargetRef{
					Namespace:   "default",
					Name:        "svc1",
					Group:       "core",
					Kind:        "Service",
					SectionName: "https",
				}),
			},
			wantChanged: true,
			wantFinalVal: BackendTLSPolicy{
				TargetRefs: sets.NewSimpleSetOf(TargetRef{
					Namespace:   "default",
					Name:        "svc1",
					Group:       "core",
					Kind:        "Service",
					SectionName: "https",
				}),
			},
		},
		{
			name: "no change when all fields identical",
			initial: map[BackendTLSPolicyName]BackendTLSPolicy{
				{Namespace: "default", Name: "svc1"}: {
					Hostname:        "example.com",
					SubjectAltNames: sets.NewSimpleSetOf("a.example.com", "b.example.com"),
					CACertificates:  sets.NewSimpleSetOf(refA),
				},
			},
			key: BackendTLSPolicyName{Namespace: "default", Name: "svc1"},
			newValue: BackendTLSPolicy{
				Hostname:        "example.com",
				SubjectAltNames: sets.NewSimpleSetOf("a.example.com", "b.example.com"),
				CACertificates:  sets.NewSimpleSetOf(refA),
			},
			wantChanged: false,
			wantFinalVal: BackendTLSPolicy{
				Hostname:        "example.com",
				SubjectAltNames: sets.NewSimpleSetOf("a.example.com", "b.example.com"),
				CACertificates:  sets.NewSimpleSetOf(refA),
			},
		},
		{
			name: "hostname differs",
			initial: map[BackendTLSPolicyName]BackendTLSPolicy{
				{Namespace: "default", Name: "svc1"}: {Hostname: "old.example.com"},
			},
			key:          BackendTLSPolicyName{Namespace: "default", Name: "svc1"},
			newValue:     BackendTLSPolicy{Hostname: "new.example.com"},
			wantChanged:  true,
			wantFinalVal: BackendTLSPolicy{Hostname: "new.example.com"},
		},
		{
			name: "subjectAltNames grows by 1 element",
			initial: map[BackendTLSPolicyName]BackendTLSPolicy{
				{Namespace: "default", Name: "svc1"}: {SubjectAltNames: sets.NewSimpleSetOf("a.example.com")},
			},
			key: BackendTLSPolicyName{Namespace: "default", Name: "svc1"},
			newValue: BackendTLSPolicy{
				SubjectAltNames: sets.NewSimpleSetOf("a.example.com", "b.example.com"),
			},
			wantChanged:  true,
			wantFinalVal: BackendTLSPolicy{SubjectAltNames: sets.NewSimpleSetOf("a.example.com", "b.example.com")},
		},
		{
			name: "CA certificates change changed",
			initial: map[BackendTLSPolicyName]BackendTLSPolicy{
				{Namespace: "default", Name: "svc1"}: {CACertificates: sets.NewSimpleSetOf(refA)},
			},
			key:          BackendTLSPolicyName{Namespace: "default", Name: "svc1"},
			newValue:     BackendTLSPolicy{CACertificates: sets.NewSimpleSetOf(refA, refB)},
			wantChanged:  true,
			wantFinalVal: BackendTLSPolicy{CACertificates: sets.NewSimpleSetOf(refA, refB)},
		},
		{
			name: "target refs changed",
			initial: map[BackendTLSPolicyName]BackendTLSPolicy{
				{Namespace: "default", Name: "svc1"}: {
					TargetRefs: sets.NewSimpleSetOf(
						TargetRef{Namespace: "default", Name: "target", Kind: "Service", Group: "core"},
						TargetRef{Namespace: "ns", Name: "keepMe", Kind: "Service", Group: "core"},
					),
				},
			},
			key: BackendTLSPolicyName{Namespace: "default", Name: "svc1"},
			newValue: BackendTLSPolicy{
				TargetRefs: sets.NewSimpleSetOf(
					TargetRef{Namespace: "ns", Name: "keepMe", Kind: "Service", Group: "core"},
					TargetRef{Namespace: "ns", Name: "target-2", Kind: "Service", Group: "core"},
					TargetRef{Namespace: "ns", Name: "target-3", Kind: "Service", Group: "core"},
				),
			},
			wantChanged: true,
			wantFinalVal: BackendTLSPolicy{
				TargetRefs: sets.NewSimpleSetOf(
					TargetRef{Namespace: "ns", Name: "keepMe", Kind: "Service", Group: "core"},
					TargetRef{Namespace: "ns", Name: "target-2", Kind: "Service", Group: "core"},
					TargetRef{Namespace: "ns", Name: "target-3", Kind: "Service", Group: "core"},
				),
			},
		},
		{
			name: "created at changed",
			initial: map[BackendTLSPolicyName]BackendTLSPolicy{
				{Namespace: "default", Name: "svc1"}: {CreatedAt: time.Date(2025, time.December, 7, 18, 42, 0, 0, time.UTC)},
			},
			key:          BackendTLSPolicyName{Namespace: "default", Name: "svc1"},
			newValue:     BackendTLSPolicy{CreatedAt: time.Date(2025, time.December, 7, 18, 43, 0, 0, time.UTC)},
			wantChanged:  true,
			wantFinalVal: BackendTLSPolicy{CreatedAt: time.Date(2025, time.December, 7, 18, 43, 0, 0, time.UTC)},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newBackendStore()
			targetRefs := tc.newValue.TargetRefs
			if targetRefs == nil {
				targetRefs = sets.NewSimpleSet[TargetRef]()
			}
			for name, pol := range tc.initial {
				store.UpsertBackendPolicy(name, pol)
			}

			changed := store.UpsertBackendPolicy(tc.key, tc.newValue)

			if changed != tc.wantChanged {
				t.Fatalf("UpsertBackend made change = %v, want %v", changed, tc.wantChanged)
			}

			store.mu.RLock()
			got, ok := store.policies[tc.key]
			services := store.services
			store.mu.RUnlock()

			if !ok {
				t.Fatalf("expected backend to exist at key %q", tc.key)
			}
			if !got.Equal(tc.wantFinalVal) {
				t.Fatalf("stored backend = %+v, want %+v", got, tc.wantFinalVal)
			}
			targetRefs.ForEach(func(ref TargetRef) {
				key := targetRef{
					Namespace: ref.Namespace,
					Name:      ref.Name,
					Kind:      ref.Kind,
					Group:     ref.Group,
				}
				srv, exists := services[key]
				if !exists {
					t.Fatalf(`expected service with target ref %v to exist`, ref)
				}
				policies := srv.BasePolicies
				if ref.SectionName != "" {
					section, exists := srv.Sections[ref.SectionName]
					if !exists {
						t.Fatalf("expected %+s to exist as section", ref.SectionName)
					}
					policies = section.Policies
				}
				if !policies.Contains(tc.key) {
					t.Errorf(`expected [%v] to be present for ref %v`, tc.key, ref)
				}
			})
			if targetRefs.Size() != uint(len(services)) {
				t.Errorf("TargetRefs = %+v, services = %+v, expected equivalence", targetRefs, services)
			}
		})
	}
}

func TestBackendStoreDeleteBackendPolicy(t *testing.T) {
	tests := []struct {
		name         string
		key          BackendTLSPolicyName
		initial      *backendStore
		wantDeletion bool
		wantServices map[targetRef]service
	}{
		{
			name:         "empty store",
			key:          BackendTLSPolicyName{Namespace: "ns", Name: "foo"},
			initial:      newBackendStore(),
			wantDeletion: false,
		},
		{
			name: "element already deleted",
			key:  BackendTLSPolicyName{Namespace: "ns", Name: "foo"},
			initial: func() *backendStore {
				s := newBackendStore()
				s.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "ns", Name: "foo"}, BackendTLSPolicy{})
				s.DeleteBackendPolicy(BackendTLSPolicyName{Namespace: "ns", Name: "foo"})
				return s
			}(),
			wantDeletion: false,
		},
		{
			name: "element successfully deleted",
			key:  BackendTLSPolicyName{Namespace: "ns", Name: "foo"},
			initial: func() *backendStore {
				s := newBackendStore()
				s.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "ns", Name: "foo"}, BackendTLSPolicy{})
				return s
			}(),
			wantDeletion: true,
		},
		{
			name: "cleans up service associations",
			key:  BackendTLSPolicyName{Namespace: "ns", Name: "foo"},
			initial: func() *backendStore {
				s := newBackendStore()
				s.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "ns", Name: "foo"}, BackendTLSPolicy{
					TargetRefs: sets.NewSimpleSetOf(TargetRef{Namespace: "ns", Group: "core", Kind: "Service", Name: "svc"}),
				})
				return s
			}(),
			wantDeletion: true,
		},
		{
			name: "cleans up sectioned service associations",
			key:  BackendTLSPolicyName{Namespace: "ns", Name: "foo"},
			initial: func() *backendStore {
				s := newBackendStore()
				s.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "ns", Name: "foo"}, BackendTLSPolicy{
					TargetRefs: sets.NewSimpleSetOf(TargetRef{
						Namespace: "ns", Group: "core", Kind: "Service", SectionName: "https", Name: "svc",
					}),
				})
				return s
			}(),
			wantDeletion: true,
		},
		{
			name: "does not delete service if still referenced",
			key:  BackendTLSPolicyName{Namespace: "ns", Name: "pol1"},
			initial: func() *backendStore {
				s := newBackendStore()
				ref := TargetRef{Namespace: "ns", Group: "core", Kind: "Service", Name: "svc"}
				pol := BackendTLSPolicy{TargetRefs: sets.NewSimpleSetOf(ref)}
				s.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "ns", Name: "pol1"}, pol)
				s.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "ns", Name: "pol2"}, pol)
				return s
			}(),
			wantDeletion: true,
			wantServices: map[targetRef]service{
				{Namespace: "ns", Group: "core", Kind: "Service", Name: "svc"}: {
					BasePolicies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Name: "pol2", Namespace: "ns"}),
				},
			},
		},
		{
			name: "does not delete services if still referenced in base and sectioned refs",
			key:  BackendTLSPolicyName{Namespace: "ns", Name: "pol1"},
			initial: func() *backendStore {
				s := newBackendStore()
				portRef := TargetRef{Namespace: "ns", Group: "core", Kind: "Service", Name: "svc", SectionName: "https"}
				srvRef := portRef
				srvRef.SectionName = ""
				pol := BackendTLSPolicy{TargetRefs: sets.NewSimpleSetOf(portRef, srvRef)}
				s.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "ns", Name: "pol1"}, pol)
				s.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "ns", Name: "pol2"}, pol)
				return s
			}(),
			wantDeletion: true,
			wantServices: map[targetRef]service{
				{Namespace: "ns", Group: "core", Kind: "Service", Name: "svc"}: {
					BasePolicies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Name: "pol2", Namespace: "ns"}),
					Sections: map[string]serviceSection{
						"https": {Policies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Name: "pol2", Namespace: "ns"})},
					},
				},
			},
		},
		{
			name: "does not delete services if still sectioned refs",
			key:  BackendTLSPolicyName{Namespace: "ns", Name: "pol1"},
			initial: func() *backendStore {
				s := newBackendStore()
				ref := TargetRef{Namespace: "ns", Group: "core", Kind: "Service", Name: "svc", SectionName: "https"}
				pol := BackendTLSPolicy{TargetRefs: sets.NewSimpleSetOf(ref)}
				s.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "ns", Name: "pol1"}, pol)
				s.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "ns", Name: "pol2"}, pol)
				return s
			}(),
			wantDeletion: true,
			wantServices: map[targetRef]service{
				{Namespace: "ns", Group: "core", Kind: "Service", Name: "svc"}: {
					Sections: map[string]serviceSection{
						"https": {Policies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Name: "pol2", Namespace: "ns"})},
					},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := tc.initial

			_, changed := store.DeleteBackendPolicy(tc.key)

			if changed != tc.wantDeletion {
				t.Errorf(`DeleteBackend(%+v) = %t, wanted %t`, tc.key, changed, tc.wantDeletion)
			}

			store.mu.RLock()
			if _, exists := store.policies[tc.key]; exists {
				t.Errorf(`Expected [%v] to be deleted, was still present`, tc.key)
			}
			for _, val := range store.services {
				if val.BasePolicies.Contains(tc.key) {
					t.Fatalf(`Found [%v] in services when was not expected`, tc.key)
				}
				for sn, section := range val.Sections {
					if section.Policies.Contains(tc.key) {
						t.Fatalf(`Found [%v] in section %+s of services when not expected`, tc.key, sn)
					}
				}
				if val.BasePolicies.Size() == 0 && len(val.Sections) == 0 {
					t.Fatalf(`expected services for %s to be removed`, tc.key)
				}
			}
			if !maps.EqualFunc(tc.wantServices, store.services, func(a, b service) bool {
				return sets.Equal(a.BasePolicies, b.BasePolicies) &&
					maps.EqualFunc(a.Sections, b.Sections, func(a, b serviceSection) bool {
						return a.Port == b.Port && sets.Equal(a.Policies, b.Policies)
					})
			}) {
				t.Fatalf("services = %+v, wanted %+v", store.services, tc.wantServices)
			}
			store.mu.RUnlock()
		})
	}
}

func TestBackendStoreIsWatchedCertificateRef(t *testing.T) {
	tests := []struct {
		name  string
		state map[CACertificateRef]CACertificate
		ref   CACertificateRef
		want  bool
	}{
		{
			name: "empty cert store",
			ref:  CACertificateRef{Namespace: "default", Name: "secret", Kind: "Secret", Group: "core"},
			want: false,
		},
		{
			name: "single element in cert store, matches",
			state: map[CACertificateRef]CACertificate{
				{Namespace: "default", Name: "secret", Kind: "Secret"}: {raw: []byte("my-secret")},
			},
			ref:  CACertificateRef{Namespace: "default", Name: "secret", Kind: "Secret", Group: "core"},
			want: true,
		},
		{
			name: "single element in cert store, no match",
			state: map[CACertificateRef]CACertificate{
				{Namespace: "default", Name: "secret", Kind: "Secret"}: {raw: []byte("my-secret")},
			},
			ref:  CACertificateRef{Namespace: "default", Name: "other-secret", Kind: "Secret", Group: "core"},
			want: false,
		},
		{
			name: "multiple elements in cert store, matches",
			state: map[CACertificateRef]CACertificate{
				{Namespace: "default", Name: "secret", Kind: "Secret"}:   {raw: []byte("my-secret")},
				{Namespace: "default", Name: "secret-2", Kind: "Secret"}: {raw: []byte("my-second-secret")},
			},
			ref:  CACertificateRef{Namespace: "default", Name: "secret", Kind: "Secret", Group: "core"},
			want: true,
		},
		{
			name: "multiple elements in cert store, no match",
			state: map[CACertificateRef]CACertificate{
				{Namespace: "default", Name: "secret", Kind: "Secret"}:   {raw: []byte("my-secret")},
				{Namespace: "default", Name: "secret-2", Kind: "Secret"}: {raw: []byte("my-second-secret")},
			},
			ref:  CACertificateRef{Namespace: "default", Name: "other-secret", Kind: "Secret", Group: "core"},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newBackendStore()
			for ref, cert := range tc.state {
				store.UpsertCertificate(ref, cert.raw)
			}

			got := store.IsWatchedCertificateRef(tc.ref)

			if got != tc.want {
				t.Errorf(`IsWatchedCertificate(...) = %t, wanted %t`, got, tc.want)
			}
		})
	}
}

func TestBackendStoreUpsertCertificate(t *testing.T) {
	tests := []struct {
		name        string
		initial     map[CACertificateRef]CACertificate
		raw         []byte
		wantChanged bool
	}{
		{
			name:        "empty store",
			raw:         []byte("hello"),
			initial:     map[CACertificateRef]CACertificate{},
			wantChanged: true,
		},
		{
			name: "single element, match",
			raw:  []byte("hello"),
			initial: map[CACertificateRef]CACertificate{
				{Namespace: "default", Name: "ca-secret", Kind: "Secret", Group: "core"}: {raw: []byte("hello")},
			},
			wantChanged: false,
		},
		{
			name: "single element, no match",
			raw:  []byte("new"),
			initial: map[CACertificateRef]CACertificate{
				{Namespace: "custom", Name: "ca-secret", Kind: "Secret", Group: "core"}: {raw: []byte("hello")},
			},
			wantChanged: true,
		},
		{
			name: "multiple elements, 1 match",
			raw:  []byte("hello"),
			initial: map[CACertificateRef]CACertificate{
				{Namespace: "default", Name: "ca-secret", Kind: "Secret", Group: "core"}:  {raw: []byte("hello")},
				{Namespace: "custom", Name: "ca-secret-2", Kind: "Secret", Group: "core"}: {raw: []byte("other")},
			},
			wantChanged: false,
		},
		{
			name: "multiple elements, 1 match with different value",
			raw:  []byte("new value"),
			initial: map[CACertificateRef]CACertificate{
				{Namespace: "default", Name: "ca-secret", Kind: "Secret", Group: "core"}:  {raw: []byte("hello")},
				{Namespace: "custom", Name: "ca-secret-2", Kind: "Secret", Group: "core"}: {raw: []byte("other")},
			},
			wantChanged: true,
		},
		{
			name: "multiple elements, no match",
			initial: map[CACertificateRef]CACertificate{
				{Namespace: "custom", Name: "ca-secret", Kind: "Secret", Group: "core"}:   {raw: []byte("hello")},
				{Namespace: "custom", Name: "ca-secret-2", Kind: "Secret", Group: "core"}: {raw: []byte("other")},
			},
			wantChanged: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newBackendStore()
			s.mu.Lock()
			stdmaps.Copy(s.certs, tc.initial)
			s.mu.Unlock()

			ref := CACertificateRef{Namespace: "default", Name: "ca-secret", Kind: "Secret", Group: "core"}
			changed := s.UpsertCertificate(ref, tc.raw)

			s.mu.RLock()
			cert, ok := s.certs[ref]
			s.mu.RUnlock()

			if !ok {
				t.Fatal("cert was not inserted into map")
			}
			if changed != tc.wantChanged {
				t.Errorf(`changed = %t, wanted %t`, changed, tc.wantChanged)
			}
			if !bytes.Equal(cert.raw, tc.raw) {
				t.Errorf(`cert contents = %v, wanted %v`, cert.raw, tc.raw)
			}
		})
	}
}

func TestBackendStoreDeleteCertificate(t *testing.T) {
	tests := []struct {
		name         string
		ref          CACertificateRef
		initial      *backendStore
		wantDeletion bool
	}{
		{
			name:         "empty store",
			ref:          CACertificateRef{Namespace: "ns", Name: "foo"},
			initial:      newBackendStore(),
			wantDeletion: false,
		},
		{
			name: "element already deleted",
			ref:  CACertificateRef{Namespace: "ns", Name: "foo"},
			initial: func() *backendStore {
				s := newBackendStore()
				s.UpsertCertificate(CACertificateRef{Namespace: "ns", Name: "foo"}, []byte("raw"))
				s.DeleteCertificate(CACertificateRef{Namespace: "ns", Name: "foo"})
				return s
			}(),
			wantDeletion: false,
		},
		{
			name: "element successfully deleted",
			ref:  CACertificateRef{Namespace: "ns", Name: "foo"},
			initial: func() *backendStore {
				s := newBackendStore()
				s.UpsertCertificate(CACertificateRef{Namespace: "ns", Name: "foo"}, []byte("raw"))
				return s
			}(),
			wantDeletion: true,
		},
		{
			name: "normalised input",
			ref:  CACertificateRef{Namespace: "ns", Name: "foo", Group: "core"},
			initial: func() *backendStore {
				s := newBackendStore()
				s.UpsertCertificate(CACertificateRef{Namespace: "ns", Name: "foo"}, []byte("certificate"))
				return s
			}(),
			wantDeletion: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := tc.initial

			_, changed := store.DeleteCertificate(tc.ref)

			if changed != tc.wantDeletion {
				t.Errorf(`DeleteCertificate(%+v) = %t, wanted %t`, tc.ref, changed, tc.wantDeletion)
			}

			store.mu.RLock()
			if _, exists := store.certs[tc.ref]; exists {
				t.Errorf(`Expected [%+v] to be deleted, was still present`, tc.ref)
			}
			store.mu.RUnlock()
		})
	}
}

func TestBackendStoreReadonlyClone(t *testing.T) {
	tests := []struct {
		name   string
		setup  func(*backendStore)
		mutate func(*backendStore)
		assert func(t *testing.T, clone readonlyBackendTLSStore)
	}{
		{
			name:  "empty store remains empty after mutation",
			setup: func(s *backendStore) {},
			mutate: func(s *backendStore) {
				s.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "ns", Name: "a"}, BackendTLSPolicy{})
			},
			assert: func(t *testing.T, clone readonlyBackendTLSStore) {
				if keys := clone.policies.Keys(); keys.Size() != 0 {
					t.Fatalf("expected empty policies clone, got %v", keys)
				}
			},
		},
		{
			name: "single policy snapshot is immutable",
			setup: func(s *backendStore) {
				s.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "default", Name: "backend"}, BackendTLSPolicy{
					CreatedAt: time.Unix(100, 0),
					Hostname:  "example.com",
				})
			},
			mutate: func(s *backendStore) {
				s.DeleteBackendPolicy(BackendTLSPolicyName{Namespace: "default", Name: "backend"})
				s.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "default", Name: "other"}, BackendTLSPolicy{Hostname: "mutated.com"})
			},
			assert: func(t *testing.T, clone readonlyBackendTLSStore) {
				keys := clone.policies.Keys()
				want := []BackendTLSPolicyName{{Name: "backend", Namespace: "default"}}
				if keys.Size() != uint(len(want)) {
					t.Fatalf(`unexpected clone: got %+v, wanted %+v`, keys, want)
				}
				for _, key := range want {
					if !keys.Contains(key) {
						t.Fatalf(`expected key %s to be present`, key)
					}
				}

				p, ok := clone.policies.Get(want[0])
				if !ok {
					t.Fatal("expected policy to exist in clone")
				}
				if p.Hostname != "example.com" {
					t.Fatalf("clone was mutated: hostname = %q", p.Hostname)
				}
			},
		},
		{
			name: "services map is independently cloned",
			setup: func(s *backendStore) {
				tr := TargetRef{Namespace: "default", Name: "svc", Kind: "Service"}
				s.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "default", Name: "backend"}, BackendTLSPolicy{Hostname: "hostname.com", TargetRefs: sets.NewSimpleSetOf(tr)})
			},
			mutate: func(s *backendStore) {
				tr := TargetRef{Namespace: "default", Name: "svc", Kind: "Service"}
				s.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "default", Name: "another-backend"}, BackendTLSPolicy{TargetRefs: sets.NewSimpleSetOf(tr)})
			},
			assert: func(t *testing.T, clone readonlyBackendTLSStore) {
				keys := clone.services.Keys()
				ref := targetRef{Namespace: "default", Name: "svc", Kind: "Service", Group: "core"}
				vals, exists := clone.services.Get(ref)
				if !exists || keys.Size() != 1 || !keys.Contains(ref) {
					t.Fatalf("services clone mutated: %v", keys)
				}
				if vals.BasePolicies.Size() != 1 || !vals.BasePolicies.Contains(BackendTLSPolicyName{Name: "backend", Namespace: "default"}) {
					t.Fatalf(`values = %+v, wanted {Name: "backend", Namespace: "default"}`, vals.BasePolicies)
				}
			},
		},
		{
			name: "services map with sections",
			setup: func(s *backendStore) {
				tr := TargetRef{Namespace: "default", Name: "svc", Kind: "Service", Group: "core"}
				s.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "default", Name: "backend1"}, BackendTLSPolicy{Hostname: "hostname.com", TargetRefs: sets.NewSimpleSetOf(tr)})
				tr.SectionName = "section"
				s.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "default", Name: "backend2"}, BackendTLSPolicy{Hostname: "hostname.com", TargetRefs: sets.NewSimpleSetOf(tr)})
			},
			mutate: func(s *backendStore) {
				tr := TargetRef{Namespace: "default", Name: "svc", Kind: "Service", Group: "core"}
				s.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "default", Name: "another"}, BackendTLSPolicy{Hostname: "hostname.com", TargetRefs: sets.NewSimpleSetOf(tr)})
			},
			assert: func(t *testing.T, clone readonlyBackendTLSStore) {
				keys := clone.services.Keys()
				ref := targetRef{Namespace: "default", Name: "svc", Kind: "Service", Group: "core"}
				service, exists := clone.services.Get(ref)
				if !exists || keys.Size() != 1 {
					t.Fatalf("expected only %+v to exist in %+v", ref, keys)
				}
				if service.BasePolicies.Size() != 1 || !service.BasePolicies.Contains(BackendTLSPolicyName{Name: "backend1", Namespace: "default"}) {
					t.Fatalf(`base policies = %+v, wanted {Name: "backend", Namespace: "default"}`, service.BasePolicies)
				}
				section, exists := service.Sections["section"]
				if !exists {
					t.Fatalf(`expected section "section" to be present in %+v`, service.Sections)
				}
				if section.Policies.Size() != 1 || !section.Policies.Contains(BackendTLSPolicyName{Namespace: "default", Name: "backend2"}) {
					t.Fatalf(`policies for "section" = %+v, wanted {Name: "backend2", Namespace: "default"} to be present`, section.Policies)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newBackendStore()
			tc.setup(store)
			clone := store.ReadonlyClone()
			tc.mutate(store)
			tc.assert(t, clone)
		})
	}
}

func TestBackendStoreUpsertServicePorts(t *testing.T) {
	inputRef := targetRef{
		Namespace: "default",
		Name:      "svc",
		Kind:      "Service",
		Group:     "core",
	}
	tests := []struct {
		name         string
		setup        func(s *backendStore)
		in           map[string]uint16
		wantChanged  bool
		wantServices map[targetRef]service
	}{
		{
			name:        "completely new insertion",
			setup:       func(s *backendStore) {},
			in:          map[string]uint16{"https": 443},
			wantChanged: true,
			wantServices: map[targetRef]service{
				inputRef: {
					BasePolicies: sets.NewConcurrentSet[BackendTLSPolicyName](),
					Sections: map[string]serviceSection{
						"https": {
							Policies: sets.NewConcurrentSet[BackendTLSPolicyName](),
							Port:     443,
						},
					},
				},
			},
		},
		{
			name: "no change",
			setup: func(s *backendStore) {
				s.services = map[targetRef]service{
					inputRef: {
						BasePolicies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Name: "pol1", Namespace: "default"}),
						Sections: map[string]serviceSection{
							"https": {
								Policies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Name: "pol2", Namespace: "default"}),
								Port:     443,
							},
						},
					},
				}
			},
			in:          map[string]uint16{"https": 443},
			wantChanged: false,
			wantServices: map[targetRef]service{
				inputRef: {
					BasePolicies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Name: "pol1", Namespace: "default"}),
					Sections: map[string]serviceSection{
						"https": {
							Policies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Name: "pol2", Namespace: "default"}),
							Port:     443,
						},
					},
				},
			},
		},
		{
			name: "1 port added",
			setup: func(s *backendStore) {
				s.services = map[targetRef]service{
					inputRef: {
						BasePolicies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Name: "pol1", Namespace: "default"}),
						Sections: map[string]serviceSection{
							"https": {
								Policies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Name: "pol2", Namespace: "default"}),
								Port:     443,
							},
						},
					},
				}
			},
			in:          map[string]uint16{"https": 443, "tls": 8443},
			wantChanged: true,
			wantServices: map[targetRef]service{
				inputRef: {
					BasePolicies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Name: "pol1", Namespace: "default"}),
					Sections: map[string]serviceSection{
						"https": {
							Policies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Name: "pol2", Namespace: "default"}),
							Port:     443,
						},
						"tls": {
							Policies: sets.NewConcurrentSet[BackendTLSPolicyName](),
							Port:     8443,
						},
					},
				},
			},
		},
		{
			name: "1 port removed",
			setup: func(s *backendStore) {
				s.services = map[targetRef]service{
					inputRef: {
						BasePolicies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Name: "pol1", Namespace: "default"}),
						Sections: map[string]serviceSection{
							"https": {
								Policies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Name: "pol2", Namespace: "default"}),
								Port:     443,
							},
							"tls": {
								Policies: sets.NewConcurrentSet[BackendTLSPolicyName](),
								Port:     8443,
							},
						},
					},
				}
			},
			in:          map[string]uint16{"https": 443},
			wantChanged: true,
			wantServices: map[targetRef]service{
				inputRef: {
					BasePolicies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Name: "pol1", Namespace: "default"}),
					Sections: map[string]serviceSection{
						"https": {
							Policies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Name: "pol2", Namespace: "default"}),
							Port:     443,
						},
					},
				},
			},
		},
		{
			name: "1 port modified",
			setup: func(s *backendStore) {
				s.services = map[targetRef]service{
					inputRef: {
						BasePolicies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Name: "pol1", Namespace: "default"}),
						Sections: map[string]serviceSection{
							"https": {
								Policies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Name: "pol2", Namespace: "default"}),
								Port:     8443,
							},
						},
					},
				}
			},
			in:          map[string]uint16{"https": 443},
			wantChanged: true,
			wantServices: map[targetRef]service{
				inputRef: {
					BasePolicies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Name: "pol1", Namespace: "default"}),
					Sections: map[string]serviceSection{
						"https": {
							Policies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Name: "pol2", Namespace: "default"}),
							Port:     443,
						},
					},
				},
			},
		},
		{
			name: "empty input clears ports",
			setup: func(s *backendStore) {
				s.services = map[targetRef]service{
					inputRef: {
						BasePolicies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Name: "pol1", Namespace: "default"}),
						Sections: map[string]serviceSection{
							"https": {
								Policies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Name: "pol2", Namespace: "default"}),
								Port:     443,
							},
							"tls": {
								Policies: sets.NewConcurrentSet[BackendTLSPolicyName](),
								Port:     8443,
							},
						},
					},
				}
			},
			in:          map[string]uint16{},
			wantChanged: true,
			wantServices: map[targetRef]service{
				inputRef: {
					BasePolicies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Name: "pol1", Namespace: "default"}),
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newBackendStore()
			store.mu.Lock()
			tc.setup(store)
			store.mu.Unlock()

			changed := store.UpsertServicePorts(inputRef, tc.in)

			if changed != tc.wantChanged {
				t.Errorf(`changed = %t, wanted %t`, changed, tc.wantChanged)
			}
			store.mu.RLock()
			if !stdmaps.EqualFunc(store.services, tc.wantServices, func(a, b service) bool {
				return sets.Equal(a.BasePolicies, b.BasePolicies) &&
					stdmaps.EqualFunc(a.Sections, b.Sections, func(a, b serviceSection) bool {
						return a.Port == b.Port && sets.Equal(a.Policies, b.Policies)
					})
			}) {
				t.Fatalf(`services = %+v, wanted %+v`, store.services, tc.wantServices)
			}
			store.mu.RUnlock()
		})
	}
}

func TestBackendStoreIsWatchedService(t *testing.T) {
	inputRef := targetRef{Namespace: "default", Name: "svc", Kind: "Service", Group: "core"}
	tests := []struct {
		name string
		refs []targetRef
		want bool
	}{
		{
			name: "no refs watched",
			refs: make([]targetRef, 0),
			want: false,
		},
		{
			name: "watched",
			refs: []targetRef{inputRef},
			want: true,
		},
		{
			name: "same name different kind",
			refs: []targetRef{{Namespace: inputRef.Namespace, Name: inputRef.Name, Group: inputRef.Group, Kind: "foo"}},
			want: false,
		},
		{
			name: "multiple watched, no match",
			refs: []targetRef{
				{Namespace: inputRef.Namespace, Name: "svc1", Group: inputRef.Group, Kind: inputRef.Kind},
				{Namespace: inputRef.Namespace, Name: "svc2", Group: inputRef.Group, Kind: inputRef.Kind},
				{Namespace: inputRef.Namespace, Name: "sVC", Group: inputRef.Group, Kind: inputRef.Kind},
				{Namespace: inputRef.Namespace, Name: "SVc", Group: inputRef.Group, Kind: inputRef.Kind},
			},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newBackendStore()
			for _, ref := range tc.refs {
				store.UpsertServicePorts(ref, map[string]uint16{"https": 443})
			}

			watched := store.IsWatchedService(inputRef)

			if watched != tc.want {
				t.Errorf(`IsWatchedService() = %t, wanted %t`, watched, tc.want)
			}
		})
	}
}

func TestBackendStoreDeleteService(t *testing.T) {
	ref := targetRef{Namespace: "default", Name: "svc", Group: "core", Kind: "Service"}
	tests := []struct {
		name        string
		setup       func(s *backendStore)
		wantService service
		wantDelete  bool
	}{
		{
			name:        "non-existent",
			setup:       func(s *backendStore) {},
			wantService: service{},
			wantDelete:  false,
		},
		{
			name: "successful deletion",
			setup: func(s *backendStore) {
				s.UpsertServicePorts(ref, map[string]uint16{"https": 8080})
			},
			wantService: service{
				BasePolicies: sets.NewConcurrentSet[BackendTLSPolicyName](),
				Sections: map[string]serviceSection{
					"https": {
						Port:     8080,
						Policies: sets.NewConcurrentSet[BackendTLSPolicyName](),
					},
				},
			},
			wantDelete: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newBackendStore()
			tc.setup(store)

			service, deleted := store.DeleteService(ref)

			if deleted != tc.wantDelete {
				t.Errorf("DeleteService() = %t, wanted %t", deleted, tc.wantDelete)
			}
			if !sets.Equal(service.BasePolicies, tc.wantService.BasePolicies) {
				t.Errorf("BasePolicies = %+v, wanted %+v", service.BasePolicies, tc.wantService.BasePolicies)
			}
			if len(service.Sections) != len(tc.wantService.Sections) {
				t.Errorf("len(Sections) = %d, wanted %d", len(service.Sections), len(tc.wantService.Sections))
			}
			for sn, sec := range service.Sections {
				want, exists := tc.wantService.Sections[sn]
				if !exists {
					t.Errorf("Expected %+s to be present in sections", sn)
				}
				if sec.Port != want.Port {
					t.Errorf("[%s].Port = %d, wanted %d", sn, sec.Port, want.Port)
				}
				if !sets.Equal(sec.Policies, want.Policies) {
					t.Errorf("[%s].Policies = %+v, wanted %+v", sn, sec.Policies, want.Policies)
				}
			}
			if store.IsWatchedService(ref) {
				t.Fatal("expected service to be removed")
			}
		})
	}
}

func TestBackendStoreAreAllPortsDefined(t *testing.T) {
	inputRef := targetRef{Namespace: "ns", Name: "svc", Group: "core", Kind: "Service"}
	tests := []struct {
		name  string
		setup func(s *backendStore)
		want  bool
	}{
		{
			name:  "empty store",
			setup: func(s *backendStore) {},
			want:  false,
		},
		{
			name: "no sections",
			setup: func(s *backendStore) {
				s.UpsertServicePorts(inputRef, map[string]uint16{})
			},
			want: true,
		},
		{
			name: "sections all have ports",
			setup: func(s *backendStore) {
				s.UpsertServicePorts(inputRef, map[string]uint16{
					"https": 443,
					"http":  80,
					"dns":   53,
				})
			},
			want: true,
		},
		{
			name: "1 section without ports",
			setup: func(s *backendStore) {
				s.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "ns", Name: "pol1"}, BackendTLSPolicy{
					TargetRefs: sets.NewSimpleSetOf(
						TargetRef{Namespace: inputRef.Namespace, Name: inputRef.Name, Group: inputRef.Group, Kind: inputRef.Kind, SectionName: "https"},
					),
				})
			},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newBackendStore()
			tc.setup(store)

			got := store.AreAllPortsDefined(inputRef)

			if got != tc.want {
				t.Errorf("AreAllPortsDefined() = %t, wanted %t", got, tc.want)
			}
		})
	}
}
