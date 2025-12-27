package tls

import (
	"bytes"
	stdmaps "maps"
	"testing"
	"time"

	"github.com/sktylr/kubequic/internal/sets"
)

func TestStoreUpsertBackendPolicy(t *testing.T) {
	refA := CACertificateRef{Namespace: "ns1", Name: "caA"}
	refB := CACertificateRef{Namespace: "ns1", Name: "caB"}
	tests := []struct {
		name         string
		initial      map[namespacedName]TLSPolicy
		key          namespacedName
		newValue     TLSPolicy
		wantChanged  bool
		wantFinalVal TLSPolicy
	}{
		{
			name:         "insert new backend",
			initial:      map[namespacedName]TLSPolicy{},
			key:          namespacedName{Namespace: "default", Name: "svc1"},
			newValue:     TLSPolicy{Hostname: "example.com"},
			wantChanged:  true,
			wantFinalVal: TLSPolicy{Hostname: "example.com"},
		},
		{
			name: "no change when all fields identical",
			initial: map[namespacedName]TLSPolicy{
				{Namespace: "default", Name: "svc1"}: {
					Hostname:        "example.com",
					SubjectAltNames: sets.NewSimpleSetOf("a.example.com", "b.example.com"),
					CACertificates:  sets.NewSimpleSetOf(refA),
				},
			},
			key: namespacedName{Namespace: "default", Name: "svc1"},
			newValue: TLSPolicy{
				Hostname:        "example.com",
				SubjectAltNames: sets.NewSimpleSetOf("a.example.com", "b.example.com"),
				CACertificates:  sets.NewSimpleSetOf(refA),
			},
			wantChanged: false,
			wantFinalVal: TLSPolicy{
				Hostname:        "example.com",
				SubjectAltNames: sets.NewSimpleSetOf("a.example.com", "b.example.com"),
				CACertificates:  sets.NewSimpleSetOf(refA),
			},
		},
		{
			name: "hostname differs",
			initial: map[namespacedName]TLSPolicy{
				{Namespace: "default", Name: "svc1"}: {Hostname: "old.example.com"},
			},
			key:          namespacedName{Namespace: "default", Name: "svc1"},
			newValue:     TLSPolicy{Hostname: "new.example.com"},
			wantChanged:  true,
			wantFinalVal: TLSPolicy{Hostname: "new.example.com"},
		},
		{
			name: "subjectAltNames grows by 1 element",
			initial: map[namespacedName]TLSPolicy{
				{Namespace: "default", Name: "svc1"}: {SubjectAltNames: sets.NewSimpleSetOf("a.example.com")},
			},
			key: namespacedName{Namespace: "default", Name: "svc1"},
			newValue: TLSPolicy{
				SubjectAltNames: sets.NewSimpleSetOf("a.example.com", "b.example.com"),
			},
			wantChanged:  true,
			wantFinalVal: TLSPolicy{SubjectAltNames: sets.NewSimpleSetOf("a.example.com", "b.example.com")},
		},
		{
			name: "CA certificates change changed",
			initial: map[namespacedName]TLSPolicy{
				{Namespace: "default", Name: "svc1"}: {CACertificates: sets.NewSimpleSetOf(refA)},
			},
			key:          namespacedName{Namespace: "default", Name: "svc1"},
			newValue:     TLSPolicy{CACertificates: sets.NewSimpleSetOf(refA, refB)},
			wantChanged:  true,
			wantFinalVal: TLSPolicy{CACertificates: sets.NewSimpleSetOf(refA, refB)},
		},
		{
			name: "target refs changed",
			initial: map[namespacedName]TLSPolicy{
				{Namespace: "default", Name: "svc1"}: {TargetRefs: sets.NewSimpleSetOf(TargetRef{Namespace: "default", Name: "target"})},
			},
			key:          namespacedName{Namespace: "default", Name: "svc1"},
			newValue:     TLSPolicy{TargetRefs: sets.NewSimpleSetOf(TargetRef{Namespace: "default", Name: "target-2"})},
			wantChanged:  true,
			wantFinalVal: TLSPolicy{TargetRefs: sets.NewSimpleSetOf(TargetRef{Namespace: "default", Name: "target-2"})},
		},
		{
			name: "created at changed",
			initial: map[namespacedName]TLSPolicy{
				{Namespace: "default", Name: "svc1"}: {CreatedAt: time.Date(2025, time.December, 7, 18, 42, 0, 0, time.UTC)},
			},
			key:          namespacedName{Namespace: "default", Name: "svc1"},
			newValue:     TLSPolicy{CreatedAt: time.Date(2025, time.December, 7, 18, 43, 0, 0, time.UTC)},
			wantChanged:  true,
			wantFinalVal: TLSPolicy{CreatedAt: time.Date(2025, time.December, 7, 18, 43, 0, 0, time.UTC)},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newTLSStore()
			targetRefs := tc.newValue.TargetRefs
			if targetRefs == nil {
				targetRefs = sets.NewSimpleSet[TargetRef]()
			}

			store.mu.Lock()
			stdmaps.Copy(store.policies, tc.initial)
			store.mu.Unlock()

			changed := store.UpsertBackendPolicy(tc.key.Namespace, tc.key.Name, tc.newValue)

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
			if got.Hostname != tc.wantFinalVal.Hostname ||
				(got.CACertificates != nil && !sets.Equal(got.CACertificates, tc.wantFinalVal.CACertificates)) ||
				(got.SubjectAltNames != nil && !sets.Equal(got.SubjectAltNames, tc.wantFinalVal.SubjectAltNames)) {
				t.Fatalf("stored backend = %+v, want %+v", got, tc.wantFinalVal)
			}
			targetRefs.ForEach(func(ref TargetRef) {
				srv, exists := services[ref]
				if !exists {
					t.Fatalf(`expected service with target ref %v to exist`, ref)
				}
				if !srv.Contains(tc.key) {
					t.Errorf(`expected [%v] to be present for ref %v`, tc.key, ref)
				}
			})
		})
	}
}

func TestStoreDeleteBackendPolicy(t *testing.T) {
	tests := []struct {
		name         string
		key          namespacedName
		initial      *tlsStore
		wantDeletion bool
	}{
		{
			name:         "empty store",
			key:          namespacedName{Namespace: "ns", Name: "foo"},
			initial:      newTLSStore(),
			wantDeletion: false,
		},
		{
			name: "element already deleted",
			key:  namespacedName{Namespace: "ns", Name: "foo"},
			initial: func() *tlsStore {
				s := newTLSStore()
				s.UpsertBackendPolicy("ns", "foo", TLSPolicy{})
				s.DeleteBackendPolicy("ns", "foo")
				return s
			}(),
			wantDeletion: false,
		},
		{
			name: "element successfully deleted",
			key:  namespacedName{Namespace: "ns", Name: "foo"},
			initial: func() *tlsStore {
				s := newTLSStore()
				s.UpsertBackendPolicy("ns", "foo", TLSPolicy{})
				return s
			}(),
			wantDeletion: true,
		},
		{
			name: "cleans up service associations",
			key:  namespacedName{Namespace: "ns", Name: "foo"},
			initial: func() *tlsStore {
				s := newTLSStore()
				s.UpsertBackendPolicy("ns", "foo", TLSPolicy{
					TargetRefs: sets.NewSimpleSetOf(TargetRef{Namespace: "ns", Group: "core", Kind: "Service", Name: "svc"}),
				})
				return s
			}(),
			wantDeletion: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := tc.initial

			_, changed := store.DeleteBackendPolicy(tc.key.Namespace, tc.key.Name)

			if changed != tc.wantDeletion {
				t.Errorf(`DeleteBackend(%s, %s) = %t, wanted %t`, tc.key.Namespace, tc.key.Name, changed, tc.wantDeletion)
			}

			store.mu.RLock()
			if _, exists := store.policies[tc.key]; exists {
				t.Errorf(`Expected [%v] to be deleted, was still present`, tc.key)
			}
			for _, val := range store.services {
				if val.Contains(tc.key) {
					t.Errorf(`Found [%v] in services when was not expected`, tc.key)
				}
			}
			store.mu.RUnlock()
		})
	}
}

func TestStoreIsWatchedCertificateRef(t *testing.T) {
	tests := []struct {
		name  string
		state map[CACertificateRef]Certificate
		ref   CACertificateRef
		want  bool
	}{
		{
			name: "empty cert store",
			ref:  CACertificateRef{Namespace: "default", Name: "secret", Kind: "Secret"},
			want: false,
		},
		{
			name: "single element in cert store, matches",
			state: map[CACertificateRef]Certificate{
				{Namespace: "default", Name: "secret", Kind: "Secret"}: {raw: []byte("my-secret")},
			},
			ref:  CACertificateRef{Namespace: "default", Name: "secret", Kind: "Secret"},
			want: true,
		},
		{
			name: "single element in cert store, no match",
			state: map[CACertificateRef]Certificate{
				{Namespace: "default", Name: "secret", Kind: "Secret"}: {raw: []byte("my-secret")},
			},
			ref:  CACertificateRef{Namespace: "default", Name: "other-secret", Kind: "Secret"},
			want: false,
		},
		{
			name: "multiple elements in cert store, matches",
			state: map[CACertificateRef]Certificate{
				{Namespace: "default", Name: "secret", Kind: "Secret"}:   {raw: []byte("my-secret")},
				{Namespace: "default", Name: "secret-2", Kind: "Secret"}: {raw: []byte("my-second-secret")},
			},
			ref:  CACertificateRef{Namespace: "default", Name: "secret", Kind: "Secret"},
			want: true,
		},
		{
			name: "multiple elements in cert store, no match",
			state: map[CACertificateRef]Certificate{
				{Namespace: "default", Name: "secret", Kind: "Secret"}:   {raw: []byte("my-secret")},
				{Namespace: "default", Name: "secret-2", Kind: "Secret"}: {raw: []byte("my-second-secret")},
			},
			ref:  CACertificateRef{Namespace: "default", Name: "other-secret", Kind: "Secret"},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newTLSStore()
			store.mu.Lock()
			stdmaps.Copy(store.certs, tc.state)
			store.mu.Unlock()

			got := store.IsWatchedCertificateRef(tc.ref)

			if got != tc.want {
				t.Errorf(`IsWatchedCertificate(...) = %t, wanted %t`, got, tc.want)
			}
		})
	}
}

func TestStoreUpsertCertificate(t *testing.T) {
	tests := []struct {
		name        string
		initial     map[CACertificateRef]Certificate
		raw         []byte
		wantChanged bool
	}{
		{
			name:        "empty store",
			raw:         []byte("hello"),
			initial:     map[CACertificateRef]Certificate{},
			wantChanged: true,
		},
		{
			name: "single element, match",
			raw:  []byte("hello"),
			initial: map[CACertificateRef]Certificate{
				{Namespace: "default", Name: "ca-secret", Kind: "Secret", Group: "core"}: {raw: []byte("hello")},
			},
			wantChanged: false,
		},
		{
			name: "single element, no match",
			raw:  []byte("new"),
			initial: map[CACertificateRef]Certificate{
				{Namespace: "custom", Name: "ca-secret", Kind: "Secret", Group: "core"}: {raw: []byte("hello")},
			},
			wantChanged: true,
		},
		{
			name: "multiple elements, 1 match",
			raw:  []byte("hello"),
			initial: map[CACertificateRef]Certificate{
				{Namespace: "default", Name: "ca-secret", Kind: "Secret", Group: "core"}:  {raw: []byte("hello")},
				{Namespace: "custom", Name: "ca-secret-2", Kind: "Secret", Group: "core"}: {raw: []byte("other")},
			},
			wantChanged: false,
		},
		{
			name: "multiple elements, 1 match with different value",
			raw:  []byte("new value"),
			initial: map[CACertificateRef]Certificate{
				{Namespace: "default", Name: "ca-secret", Kind: "Secret", Group: "core"}:  {raw: []byte("hello")},
				{Namespace: "custom", Name: "ca-secret-2", Kind: "Secret", Group: "core"}: {raw: []byte("other")},
			},
			wantChanged: true,
		},
		{
			name: "multiple elements, no match",
			initial: map[CACertificateRef]Certificate{
				{Namespace: "custom", Name: "ca-secret", Kind: "Secret", Group: "core"}:   {raw: []byte("hello")},
				{Namespace: "custom", Name: "ca-secret-2", Kind: "Secret", Group: "core"}: {raw: []byte("other")},
			},
			wantChanged: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newTLSStore()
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

func TestStoreDeleteCertificate(t *testing.T) {
	tests := []struct {
		name         string
		ref          CACertificateRef
		initial      *tlsStore
		wantDeletion bool
	}{
		{
			name:         "empty store",
			ref:          CACertificateRef{Namespace: "ns", Name: "foo"},
			initial:      newTLSStore(),
			wantDeletion: false,
		},
		{
			name: "element already deleted",
			ref:  CACertificateRef{Namespace: "ns", Name: "foo"},
			initial: func() *tlsStore {
				s := newTLSStore()
				s.UpsertCertificate(CACertificateRef{Namespace: "ns", Name: "foo"}, []byte("raw"))
				s.DeleteCertificate(CACertificateRef{Namespace: "ns", Name: "foo"})
				return s
			}(),
			wantDeletion: false,
		},
		{
			name: "element successfully deleted",
			ref:  CACertificateRef{Namespace: "ns", Name: "foo"},
			initial: func() *tlsStore {
				s := newTLSStore()
				s.UpsertCertificate(CACertificateRef{Namespace: "ns", Name: "foo"}, []byte("raw"))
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

func TestStoreReadonlyClone(t *testing.T) {
	tests := []struct {
		name   string
		setup  func(*tlsStore)
		mutate func(*tlsStore)
		assert func(t *testing.T, clone readonlyTLSStore)
	}{
		{
			name:  "empty store remains empty after mutation",
			setup: func(s *tlsStore) {},
			mutate: func(s *tlsStore) {
				s.mu.Lock()
				s.policies[namespacedName{Name: "a", Namespace: "ns"}] = TLSPolicy{}
				s.mu.Unlock()
			},
			assert: func(t *testing.T, clone readonlyTLSStore) {
				if keys := clone.policies.Keys(); keys.Size() != 0 {
					t.Fatalf("expected empty policies clone, got %v", keys)
				}
			},
		},
		{
			name: "single policy snapshot is immutable",
			setup: func(s *tlsStore) {
				s.mu.Lock()
				s.policies[namespacedName{Name: "backend", Namespace: "default"}] = TLSPolicy{
					CreatedAt: time.Unix(100, 0),
					Hostname:  "example.com",
				}
				s.mu.Unlock()
			},
			mutate: func(s *tlsStore) {
				s.mu.Lock()
				delete(s.policies, namespacedName{Name: "backend", Namespace: "default"})
				s.policies[namespacedName{Name: "other", Namespace: "default"}] = TLSPolicy{
					Hostname: "mutated.com",
				}
				s.mu.Unlock()
			},
			assert: func(t *testing.T, clone readonlyTLSStore) {
				keys := clone.policies.Keys()
				want := []namespacedName{{Name: "backend", Namespace: "default"}}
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
			setup: func(s *tlsStore) {
				s.mu.Lock()
				tr := TargetRef{Namespace: "default", Name: "svc", Kind: "Service"}
				s.services[tr] = sets.NewSimpleSetOf(
					namespacedName{Name: "backend", Namespace: "default"},
				)
				s.mu.Unlock()
			},
			mutate: func(s *tlsStore) {
				s.mu.Lock()
				tr := TargetRef{Namespace: "default", Name: "svc", Kind: "Service"}
				delete(s.services, tr)
				s.services[TargetRef{Name: "other"}] = sets.NewSimpleSet[namespacedName]()
				s.mu.Unlock()
			},
			assert: func(t *testing.T, clone readonlyTLSStore) {
				keys := clone.services.Keys()
				ref := TargetRef{Namespace: "default", Name: "svc", Kind: "Service"}
				if keys.Size() != 1 || !keys.Contains(ref) {
					t.Fatalf("services clone mutated: %v", keys)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := newTLSStore()
			tc.setup(store)
			clone := store.ReadonlyClone()
			tc.mutate(store)
			tc.assert(t, clone)
		})
	}
}
