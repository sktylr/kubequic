package tls

import (
	"bytes"
	_ "embed"
	"encoding/base64"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"

	"github.com/go-logr/logr"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	kclient "sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"github.com/sktylr/kubequic/internal/client"
	"github.com/sktylr/kubequic/internal/sets"
	"github.com/sktylr/kubequic/internal/testdata"
)

type MockAdapter struct {
	OnBackendChangeCalled     uint
	OnCertificateChangeCalled uint
}

func (m *MockAdapter) OnBackendChange() {
	m.OnBackendChangeCalled++
}

func (m *MockAdapter) OnCertificateChange() {
	m.OnCertificateChangeCalled++
}

func TestManagerUpsertBackendPolicy(t *testing.T) {
	secretRef := CACertificateRef{Namespace: "ns1", Name: "caA", Kind: "Secret"}
	configMapRef := CACertificateRef{Namespace: "ns1", Name: "caB", Kind: "ConfigMap"}
	invalidRef := CACertificateRef{Namespace: "ns1", Name: "caC", Kind: "foo"}
	tests := []struct {
		name         string
		setup        func(*manager)
		key          namespacedName
		newValue     TLSPolicy
		client       func(*fake.ClientBuilder) kclient.Client
		wantChanged  bool
		wantFinalVal TLSPolicy
		wantCerts    map[CACertificateRef]Certificate
	}{
		{
			name:     "insert new backend with valid certificate fetch from secrets",
			setup:    func(m *manager) {},
			key:      namespacedName{Namespace: "default", Name: "svc1"},
			newValue: TLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(secretRef)},
			client: func(cb *fake.ClientBuilder) kclient.Client {
				return cb.WithObjects(&corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "caA",
						Namespace: "ns1",
					},
					Data: map[string][]byte{
						"ca.crt": testdata.CACertificatePEM,
					},
				}).Build()
			},
			wantChanged:  true,
			wantFinalVal: TLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(secretRef)},
			wantCerts: map[CACertificateRef]Certificate{
				secretRef: {raw: testdata.CACertificateBase64},
			},
		},
		{
			name:     "insert new backend with valid certificate fetch from configmap",
			setup:    func(m *manager) {},
			key:      namespacedName{Namespace: "default", Name: "svc1"},
			newValue: TLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(configMapRef)},
			client: func(cb *fake.ClientBuilder) kclient.Client {
				return cb.WithObjects(&corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "caB",
						Namespace: "ns1",
					},
					Data: map[string]string{
						"ca.crt": string(testdata.CACertificatePEM),
					},
				}).Build()
			},
			wantChanged:  true,
			wantFinalVal: TLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(configMapRef)},
			wantCerts: map[CACertificateRef]Certificate{
				configMapRef: {raw: testdata.CACertificateBase64},
			},
		},
		{
			name:         "insert new backend with certificate fetch from invalid kind",
			setup:        func(m *manager) {},
			key:          namespacedName{Namespace: "default", Name: "svc1"},
			newValue:     TLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(invalidRef)},
			client:       func(cb *fake.ClientBuilder) kclient.Client { return cb.Build() },
			wantChanged:  true,
			wantFinalVal: TLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(invalidRef)},
		},
		{
			name:         "insert new backend with certificate fetch for secret not found",
			setup:        func(m *manager) {},
			key:          namespacedName{Namespace: "default", Name: "svc1"},
			newValue:     TLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(secretRef)},
			client:       func(cb *fake.ClientBuilder) kclient.Client { return cb.Build() },
			wantChanged:  true,
			wantFinalVal: TLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(secretRef)},
			wantCerts: map[CACertificateRef]Certificate{
				secretRef: {raw: []byte{}},
			},
		},
		{
			name:         "insert new backend with certificate fetch for configmap not found",
			setup:        func(m *manager) {},
			key:          namespacedName{Namespace: "default", Name: "svc1"},
			newValue:     TLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(configMapRef)},
			client:       func(cb *fake.ClientBuilder) kclient.Client { return cb.Build() },
			wantChanged:  true,
			wantFinalVal: TLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(configMapRef)},
			wantCerts: map[CACertificateRef]Certificate{
				configMapRef: {raw: []byte{}},
			},
		},
		{
			name:         "insert new backend with system certificates",
			setup:        func(m *manager) {},
			key:          namespacedName{Namespace: "default", Name: "svc1"},
			newValue:     TLSPolicy{Hostname: "example.com", UseSystemCertificates: true},
			client:       func(cb *fake.ClientBuilder) kclient.Client { return cb.Build() },
			wantChanged:  true,
			wantFinalVal: TLSPolicy{Hostname: "example.com", UseSystemCertificates: true},
		},
		{
			name:     `insert new backend with certificate fetch from secrets, missing "ca.crt" key`,
			setup:    func(m *manager) {},
			key:      namespacedName{Namespace: "default", Name: "svc1"},
			newValue: TLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(secretRef)},
			client: func(cb *fake.ClientBuilder) kclient.Client {
				return cb.WithObjects(&corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "caA",
						Namespace: "ns1",
					},
				}).Build()
			},
			wantChanged:  true,
			wantFinalVal: TLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(secretRef)},
			wantCerts: map[CACertificateRef]Certificate{
				secretRef: {raw: []byte{}},
			},
		},
		{
			name:     `insert new backend with certificate fetch from configmap, missing "ca.crt" key`,
			setup:    func(m *manager) {},
			key:      namespacedName{Namespace: "default", Name: "svc1"},
			newValue: TLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(configMapRef)},
			client: func(cb *fake.ClientBuilder) kclient.Client {
				return cb.WithObjects(&corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "caB",
						Namespace: "ns1",
					},
				}).Build()
			},
			wantChanged:  true,
			wantFinalVal: TLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(configMapRef)},
			wantCerts: map[CACertificateRef]Certificate{
				configMapRef: {raw: []byte{}},
			},
		},
		{
			name:     "insert new backend with certificate fetch from secrets, invalid certificate (not CA)",
			setup:    func(m *manager) {},
			key:      namespacedName{Namespace: "default", Name: "svc1"},
			newValue: TLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(secretRef)},
			client: func(cb *fake.ClientBuilder) kclient.Client {
				return cb.WithObjects(&corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "caA",
						Namespace: "ns1",
					},
					Data: map[string][]byte{
						"ca.crt": []byte(base64.StdEncoding.EncodeToString([]byte("-----BEGIN FOO-----\nabc\n-----END FOO-----\n"))),
					},
				}).Build()
			},
			wantChanged:  true,
			wantFinalVal: TLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(secretRef)},
			wantCerts: map[CACertificateRef]Certificate{
				secretRef: {raw: []byte{}},
			},
		},
		{
			name:     "insert new backend with certificate fetch from secrets, invalid certificate (not base64 encoded)",
			setup:    func(m *manager) {},
			key:      namespacedName{Namespace: "default", Name: "svc1"},
			newValue: TLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(secretRef)},
			client: func(cb *fake.ClientBuilder) kclient.Client {
				return cb.WithObjects(&corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "caA",
						Namespace: "ns1",
					},
					Data: map[string][]byte{
						"ca.crt": []byte("-----BEGIN FOO-----\nabc\n-----END FOO-----\n"),
					},
				}).Build()
			},
			wantChanged:  true,
			wantFinalVal: TLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(secretRef)},
			wantCerts: map[CACertificateRef]Certificate{
				secretRef: {raw: []byte{}},
			},
		},
		{
			name:     "insert new backend with certificate fetch from configmap, invalid certificate",
			setup:    func(m *manager) {},
			key:      namespacedName{Namespace: "default", Name: "svc1"},
			newValue: TLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(configMapRef)},
			client: func(cb *fake.ClientBuilder) kclient.Client {
				return cb.WithObjects(&corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "caB",
						Namespace: "ns1",
					},
					Data: map[string]string{
						"ca.crt": "-----BEGIN FOO-----\nabc\n-----END FOO-----\n",
					},
				}).Build()
			},
			wantChanged:  true,
			wantFinalVal: TLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(configMapRef)},
			wantCerts: map[CACertificateRef]Certificate{
				configMapRef: {raw: []byte{}},
			},
		},
		{
			name: "no change when all fields identical",
			setup: func(m *manager) {
				m.store.mu.Lock()
				maps.Copy(m.store.policies, map[namespacedName]TLSPolicy{
					{Namespace: "default", Name: "svc1"}: {
						Hostname:        "example.com",
						SubjectAltNames: sets.NewSimpleSetOf("a.example.com", "b.example.com"),
						CACertificates:  sets.NewSimpleSetOf(secretRef),
					},
				})
				m.store.mu.Unlock()
			},
			key: namespacedName{Namespace: "default", Name: "svc1"},
			newValue: TLSPolicy{
				Hostname:        "example.com",
				SubjectAltNames: sets.NewSimpleSetOf("a.example.com", "b.example.com"),
				CACertificates:  sets.NewSimpleSetOf(secretRef),
			},
			client:      func(cb *fake.ClientBuilder) kclient.Client { return cb.Build() },
			wantChanged: false,
			wantFinalVal: TLSPolicy{
				Hostname:        "example.com",
				SubjectAltNames: sets.NewSimpleSetOf("a.example.com", "b.example.com"),
				CACertificates:  sets.NewSimpleSetOf(secretRef),
			},
		},
		{
			name: "modification but certificates already watched",
			setup: func(m *manager) {
				m.store.mu.Lock()
				maps.Copy(m.store.policies, map[namespacedName]TLSPolicy{
					{Namespace: "default", Name: "svc1"}: {
						Hostname:        "old.example.com",
						SubjectAltNames: sets.NewSimpleSetOf("a.example.com", "b.example.com"),
						CACertificates:  sets.NewSimpleSetOf(secretRef),
					},
				})
				m.store.certs[secretRef] = Certificate{raw: testdata.CACertificatePEM}
				m.store.mu.Unlock()
			},
			key: namespacedName{Namespace: "default", Name: "svc1"},
			newValue: TLSPolicy{
				Hostname:        "example.com",
				SubjectAltNames: sets.NewSimpleSetOf("a.example.com", "b.example.com"),
				CACertificates:  sets.NewSimpleSetOf(secretRef),
			},
			client:      func(cb *fake.ClientBuilder) kclient.Client { return cb.Build() },
			wantChanged: true,
			wantFinalVal: TLSPolicy{
				Hostname:        "example.com",
				SubjectAltNames: sets.NewSimpleSetOf("a.example.com", "b.example.com"),
				CACertificates:  sets.NewSimpleSetOf(secretRef),
			},
			wantCerts: map[CACertificateRef]Certificate{secretRef: {raw: testdata.CACertificatePEM}},
		},
		{
			name: "hostname differs",
			setup: func(m *manager) {
				m.store.mu.Lock()
				maps.Copy(m.store.policies, map[namespacedName]TLSPolicy{
					{Namespace: "default", Name: "svc1"}: {Hostname: "old.example.com"},
				})
				m.store.mu.Unlock()
			},
			key:         namespacedName{Namespace: "default", Name: "svc1"},
			newValue:    TLSPolicy{Hostname: "new.example.com", CACertificates: sets.NewSimpleSet[CACertificateRef]()},
			client:      func(cb *fake.ClientBuilder) kclient.Client { return cb.Build() },
			wantChanged: true,
			wantFinalVal: TLSPolicy{
				Hostname:       "new.example.com",
				CACertificates: sets.NewSimpleSet[CACertificateRef](),
			},
		},
		{
			name: "subjectAltNames grows by 1 element",
			setup: func(m *manager) {
				m.store.mu.Lock()
				maps.Copy(m.store.policies, map[namespacedName]TLSPolicy{
					{Namespace: "default", Name: "svc1"}: {SubjectAltNames: sets.NewSimpleSetOf("a.example.com")},
				})
				m.store.mu.Unlock()
			},
			key: namespacedName{Namespace: "default", Name: "svc1"},
			newValue: TLSPolicy{
				SubjectAltNames: sets.NewSimpleSetOf("a.example.com", "b.example.com"),
				CACertificates:  sets.NewSimpleSet[CACertificateRef](),
			},
			client:      func(cb *fake.ClientBuilder) kclient.Client { return cb.Build() },
			wantChanged: true,
			wantFinalVal: TLSPolicy{
				SubjectAltNames: sets.NewSimpleSetOf("a.example.com", "b.example.com"),
				CACertificates:  sets.NewSimpleSet[CACertificateRef](),
			},
		},
		{
			name: "CA certificates changed",
			setup: func(m *manager) {
				m.store.mu.Lock()
				maps.Copy(m.store.policies, map[namespacedName]TLSPolicy{
					{Namespace: "default", Name: "svc1"}: {CACertificates: sets.NewSimpleSetOf(secretRef)},
				})
				m.store.mu.Unlock()
			},
			key:      namespacedName{Namespace: "default", Name: "svc1"},
			newValue: TLSPolicy{CACertificates: sets.NewSimpleSetOf(secretRef, configMapRef)},
			client: func(cb *fake.ClientBuilder) kclient.Client {
				secret := corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "caA",
						Namespace: "ns1",
					},
					Data: map[string][]byte{
						"ca.crt": testdata.CACertificatePEM,
					},
				}
				cm := corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "caB",
						Namespace: "ns1",
					},
					Data: map[string]string{
						"ca.crt": string(testdata.CACertificatePEM),
					},
				}
				return cb.WithObjects(&secret, &cm).Build()
			},
			wantChanged: true,
			wantFinalVal: TLSPolicy{
				CACertificates: sets.NewSimpleSetOf(secretRef, configMapRef),
			},
			wantCerts: map[CACertificateRef]Certificate{
				secretRef:    {raw: testdata.CACertificateBase64},
				configMapRef: {raw: testdata.CACertificateBase64},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			scheme := runtime.NewScheme()
			corev1.AddToScheme(scheme)
			cl := tc.client(fake.NewClientBuilder().WithScheme(scheme))
			adapter := &MockAdapter{}
			manager := NewTLSManager(cl, logr.Discard(), adapter).(*manager)
			manager.version.Store(0)
			tc.setup(manager)

			manager.UpsertBackendPolicy(tc.key.Namespace, tc.key.Name, tc.newValue)

			callbackInvoked := adapter.OnBackendChangeCalled == 1
			if callbackInvoked != tc.wantChanged {
				t.Fatalf("UpsertBackend callback invoked = %v, want %v", callbackInvoked, tc.wantChanged)
			}
			version := manager.version.Load()
			if tc.wantChanged && version != 1 {
				t.Errorf("version = %d, expected to be incremented to 1", version)
			} else if !tc.wantChanged && version != 0 {
				t.Errorf("version = %d, expected to be left at 0", version)
			}

			manager.store.mu.RLock()
			got, ok := manager.store.policies[tc.key]
			certs := make(map[CACertificateRef]Certificate, len(manager.store.certs))
			maps.Copy(certs, manager.store.certs)
			manager.store.mu.RUnlock()

			if !ok {
				t.Fatalf("expected backend to exist at key %q", tc.key)
			}
			if got.Hostname != tc.wantFinalVal.Hostname ||
				(got.CACertificates != nil && !sets.Equal(got.CACertificates, tc.wantFinalVal.CACertificates)) ||
				(got.SubjectAltNames != nil && !sets.Equal(got.SubjectAltNames, tc.wantFinalVal.SubjectAltNames)) {
				t.Fatalf("stored backend = %+v, want %+v", got, tc.wantFinalVal)
			}
			if !maps.EqualFunc(certs, tc.wantCerts, func(a, b Certificate) bool {
				return bytes.Equal(a.raw, b.raw)
			}) {
				t.Fatalf("expected %s to equal %s", certs, tc.wantCerts)
			}
		})
	}
}

func TestManagerDeleteBackendPolicy(t *testing.T) {
	tests := []struct {
		name         string
		key          namespacedName
		initial      func(m *MockAdapter) *manager
		wantDeletion bool
	}{
		{
			name: "empty store",
			key:  namespacedName{Namespace: "ns", Name: "foo"},
			initial: func(m *MockAdapter) *manager {
				return &manager{adapter: m, store: newTLSStore()}
			},
			wantDeletion: false,
		},
		{
			name: "element already deleted",
			key:  namespacedName{Namespace: "ns", Name: "foo"},
			initial: func(m *MockAdapter) *manager {
				s := newTLSStore()
				s.UpsertBackendPolicy("ns", "foo", TLSPolicy{})
				s.DeleteBackendPolicy("ns", "foo")
				return &manager{adapter: m, store: s}
			},
			wantDeletion: false,
		},
		{
			name: "element successfully deleted",
			key:  namespacedName{Namespace: "ns", Name: "foo"},
			initial: func(m *MockAdapter) *manager {
				s := newTLSStore()
				s.UpsertBackendPolicy("ns", "foo", TLSPolicy{})
				return &manager{adapter: m, store: s}
			},
			wantDeletion: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			adapter := &MockAdapter{}
			manager := tc.initial(adapter)
			manager.version.Store(0)
			store := manager.store
			callsBefore := adapter.OnBackendChangeCalled

			manager.DeleteBackendPolicy(tc.key.Namespace, tc.key.Name)

			changed := adapter.OnBackendChangeCalled == callsBefore+1
			if changed != tc.wantDeletion {
				t.Errorf(`DeleteBackend(%s, %s) = %t, wanted %t`, tc.key.Namespace, tc.key.Name, changed, tc.wantDeletion)
			}
			version := manager.version.Load()
			if tc.wantDeletion && version != 1 {
				t.Errorf("version = %d, expected to be incremented to 1", version)
			} else if !tc.wantDeletion && version != 0 {
				t.Errorf("version = %d, expected to be left at 0", version)
			}

			store.mu.RLock()
			if _, exists := store.policies[tc.key]; exists {
				t.Errorf(`Expected [%v] to be deleted, was still present`, tc.key)
			}
			store.mu.RUnlock()
		})
	}
}

func TestManagerIsWatchedCertificateRef(t *testing.T) {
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
			manager := &manager{adapter: &MockAdapter{}, store: newTLSStore()}
			manager.store.mu.Lock()
			maps.Copy(manager.store.certs, tc.state)
			manager.store.mu.Unlock()

			got := manager.IsWatchedCertificateRef(tc.ref)

			if got != tc.want {
				t.Errorf(`IsWatchedCertificate(...) = %t, wanted %t`, got, tc.want)
			}
		})
	}
}

func TestManagerUpsertCertificate(t *testing.T) {
	tests := []struct {
		name        string
		initial     map[CACertificateRef]Certificate
		ref         CACertificateRef
		newValue    []byte
		wantChanged bool
		wantExists  bool
	}{
		{
			name:        "empty starting state, valid CA certificate",
			initial:     map[CACertificateRef]Certificate{},
			ref:         CACertificateRef{Name: "ca-secret", Namespace: "default"},
			newValue:    testdata.CACertificatePEM,
			wantChanged: true,
			wantExists:  true,
		},
		{
			name:        "empty starting state, invalid CA certificate",
			initial:     map[CACertificateRef]Certificate{},
			ref:         CACertificateRef{Name: "ca-secret", Namespace: "default"},
			newValue:    []byte("invalid-cert"),
			wantChanged: false,
			wantExists:  false,
		},
		{
			name: "singleton starting state with overwrite, valid CA certificate",
			initial: map[CACertificateRef]Certificate{
				{Name: "ca-secret", Namespace: "default"}: {raw: []byte("hello")},
			},
			ref:         CACertificateRef{Name: "ca-secret", Namespace: "default"},
			newValue:    testdata.CACertificatePEM,
			wantChanged: true,
			wantExists:  true,
		},
		{
			name: "singleton starting state with overwrite, invalid CA certificate",
			initial: map[CACertificateRef]Certificate{
				{Name: "ca-secret", Namespace: "default"}: {raw: []byte("hello")},
			},
			ref:         CACertificateRef{Name: "ca-secret", Namespace: "default"},
			newValue:    []byte("invalid-cert"),
			wantChanged: false,
			wantExists:  true,
		},
		{
			name: "singleton starting state with insertion, valid CA certificate",
			initial: map[CACertificateRef]Certificate{
				{Name: "ca-secret", Namespace: "default"}: {raw: []byte("hello")},
			},
			ref:         CACertificateRef{Name: "ca-secret-2", Namespace: "default"},
			newValue:    testdata.CACertificatePEM,
			wantChanged: true,
			wantExists:  true,
		},
		{
			name: "singleton starting state with insertion, invalid CA certificate",
			initial: map[CACertificateRef]Certificate{
				{Name: "ca-secret", Namespace: "default"}: {raw: []byte("hello")},
			},
			ref:         CACertificateRef{Name: "ca-secret-2", Namespace: "default"},
			newValue:    []byte("invalid-cert"),
			wantChanged: false,
			wantExists:  false,
		},
		{
			name: "multi-value starting state with overwrite, valid CA certificate",
			initial: map[CACertificateRef]Certificate{
				{Name: "ca-secret", Namespace: "default"}:    {raw: []byte("hello")},
				{Name: "other-secret", Namespace: "default"}: {raw: []byte("other-secret")},
			},
			ref:         CACertificateRef{Name: "ca-secret", Namespace: "default"},
			newValue:    testdata.CACertificatePEM,
			wantChanged: true,
			wantExists:  true,
		},
		{
			name: "multi-value starting state with overwrite, invalid CA certificate",
			initial: map[CACertificateRef]Certificate{
				{Name: "ca-secret", Namespace: "default"}:    {raw: []byte("hello")},
				{Name: "other-secret", Namespace: "default"}: {raw: []byte("other-secret")},
			},
			ref:         CACertificateRef{Name: "ca-secret", Namespace: "default"},
			newValue:    []byte("invalid-cert"),
			wantChanged: false,
			wantExists:  true,
		},
		{
			name: "multi-value starting state with insertion, valid CA certificate",
			initial: map[CACertificateRef]Certificate{
				{Name: "ca-secret", Namespace: "default"}:    {raw: []byte("hello")},
				{Name: "other-secret", Namespace: "default"}: {raw: []byte("other-secret")},
			},
			ref:         CACertificateRef{Name: "ca-secret-2", Namespace: "default"},
			newValue:    testdata.CACertificatePEM,
			wantChanged: true,
			wantExists:  true,
		},
		{
			name: "multi-value starting state with insertion, invalid CA certificate",
			initial: map[CACertificateRef]Certificate{
				{Name: "ca-secret", Namespace: "default"}:    {raw: []byte("hello")},
				{Name: "other-secret", Namespace: "default"}: {raw: []byte("other-secret")},
			},
			ref:         CACertificateRef{Name: "ca-secret-2", Namespace: "default"},
			newValue:    []byte("invalid-cert"),
			wantChanged: false,
			wantExists:  false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			adapter := &MockAdapter{}
			manager := &manager{adapter: adapter, store: newTLSStore()}
			manager.version.Store(0)

			manager.store.mu.Lock()
			maps.Copy(manager.store.certs, tc.initial)
			original := tc.initial[tc.ref]
			manager.store.mu.Unlock()

			manager.UpsertCertificate(tc.ref, tc.newValue)

			callbackInvoked := adapter.OnCertificateChangeCalled == 1
			if callbackInvoked != tc.wantChanged {
				t.Fatalf("UpsertBackend callback invoked = %v, want %v", callbackInvoked, tc.wantChanged)
			}
			version := manager.version.Load()
			if tc.wantChanged && version != 1 {
				t.Errorf("version = %d, expected to be incremented to 1", version)
			} else if !tc.wantChanged && version != 0 {
				t.Errorf("version = %d, expected to be left at 0", version)
			}

			manager.store.mu.RLock()
			got, ok := manager.store.certs[tc.ref]
			manager.store.mu.RUnlock()

			if !ok && !tc.wantExists {
				return
			}
			if !ok {
				t.Fatalf("expected certificate to exist at key %q", tc.ref)
			}
			want := []byte(base64.StdEncoding.EncodeToString(tc.newValue))
			if !tc.wantChanged {
				want = original.raw
			}
			if !bytes.Equal(got.raw, want) {
				t.Errorf(`got = %s, wanted %s`, got.raw, want)
			}
		})
	}
}

func TestManagerDeleteCertificate(t *testing.T) {
	tests := []struct {
		name         string
		ref          CACertificateRef
		initial      func(m *MockAdapter) *manager
		wantDeletion bool
	}{
		{
			name: "empty store",
			ref:  CACertificateRef{Namespace: "ns", Name: "foo"},
			initial: func(m *MockAdapter) *manager {
				return &manager{adapter: m, store: newTLSStore()}
			},
			wantDeletion: false,
		},
		{
			name: "element already deleted",
			ref:  CACertificateRef{Namespace: "ns", Name: "foo"},
			initial: func(m *MockAdapter) *manager {
				s := newTLSStore()
				s.UpsertCertificate(CACertificateRef{Namespace: "ns", Name: "foo"}, []byte("certificate"))
				s.DeleteCertificate(CACertificateRef{Namespace: "ns", Name: "foo"})
				return &manager{adapter: m, store: s}
			},
			wantDeletion: false,
		},
		{
			name: "element successfully deleted",
			ref:  CACertificateRef{Namespace: "ns", Name: "foo"},
			initial: func(m *MockAdapter) *manager {
				s := newTLSStore()
				s.UpsertCertificate(CACertificateRef{Namespace: "ns", Name: "foo"}, []byte("certificate"))
				return &manager{adapter: m, store: s}
			},
			wantDeletion: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			adapter := &MockAdapter{}
			manager := tc.initial(adapter)
			manager.version.Store(0)
			store := manager.store
			callsBefore := adapter.OnCertificateChangeCalled

			manager.DeleteCertificate(tc.ref)

			changed := adapter.OnCertificateChangeCalled == callsBefore+1
			if changed != tc.wantDeletion {
				t.Errorf(`DeleteCertificate(%+v) = %t, wanted %t`, tc.ref, changed, tc.wantDeletion)
			}
			version := manager.version.Load()
			if tc.wantDeletion && version != 1 {
				t.Errorf("version = %d, expected to be incremented to 1", version)
			} else if !tc.wantDeletion && version != 0 {
				t.Errorf("version = %d, expected to be left at 0", version)
			}

			store.mu.RLock()
			if _, exists := store.certs[tc.ref]; exists {
				t.Errorf(`Expected [%v] to be deleted, was still present`, tc.ref)
			}
			store.mu.RUnlock()
		})
	}
}

func TestManagerSnapshotToRequest(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*manager)
		want  client.UpsertTLSPoolRequest
	}{
		{
			name:  "empty store",
			setup: func(m *manager) {},
			want:  client.UpsertTLSPoolRequest{Version: 0, Backends: []client.BackendTLS{}},
		},
		{
			name: "simple single server",
			setup: func(m *manager) {
				m.version.Store(100)
				certRef := CACertificateRef{Namespace: "default", Name: "ca-secret", Kind: "Secret", Group: "core"}
				m.UpsertBackendPolicy("default", "tlspol1", TLSPolicy{
					CreatedAt:       time.Now(),
					TargetRefs:      sets.NewSimpleSetOf(TargetRef{Namespace: "default", Name: "svc1", Kind: "Service", Group: "core"}),
					CACertificates:  sets.NewSimpleSetOf(certRef),
					Hostname:        "svc1.default",
					SubjectAltNames: sets.NewSimpleSetOf("svc1.default", "svc1.default.local"),
				})
				m.UpsertCertificate(certRef, testdata.CACertificatePEM)
			},
			want: client.UpsertTLSPoolRequest{
				Version: 102,
				Backends: []client.BackendTLS{
					{
						Name:                  "svc1",
						Namespace:             "default",
						Port:                  8443,
						Certificates:          []uint{0},
						UseSystemCertificates: false,
						ServerName:            "svc1.default",
						SubjectAltNames:       []string{"svc1.default", "svc1.default.local"},
					},
				},
				Certificates: []client.BackendTLSCertificate{testdata.CACertificateBase64},
			},
		},
		{
			name: "multiple services, no conflicts",
			setup: func(m *manager) {
				certRef := CACertificateRef{Namespace: "default", Name: "ca-secret", Kind: "Secret", Group: "core"}
				m.UpsertBackendPolicy("default", "tlspol1", TLSPolicy{
					CreatedAt:       time.Now(),
					TargetRefs:      sets.NewSimpleSetOf(TargetRef{Namespace: "default", Name: "svc1", Kind: "Service", Group: "core"}),
					CACertificates:  sets.NewSimpleSetOf(certRef),
					Hostname:        "svc1.default",
					SubjectAltNames: sets.NewSimpleSet[string](),
				})
				m.UpsertBackendPolicy("default", "tlspol2", TLSPolicy{
					CreatedAt:             time.Now(),
					TargetRefs:            sets.NewSimpleSetOf(TargetRef{Namespace: "default", Name: "svc2", Kind: "Service", Group: "core"}),
					UseSystemCertificates: true,
					Hostname:              "svc2.default",
					SubjectAltNames:       sets.NewSimpleSetOf("svc2.default", "svc2.default.local"),
				})
				m.UpsertCertificate(certRef, testdata.CACertificatePEM)
			},
			want: client.UpsertTLSPoolRequest{
				Version: 3,
				Backends: []client.BackendTLS{
					{
						Name:                  "svc1",
						Namespace:             "default",
						Port:                  8443,
						Certificates:          []uint{0},
						UseSystemCertificates: false,
						ServerName:            "svc1.default",
						SubjectAltNames:       []string{},
					},
					{
						Name:                  "svc2",
						Namespace:             "default",
						Port:                  8443,
						Certificates:          []uint{},
						UseSystemCertificates: true,
						ServerName:            "svc2.default",
						SubjectAltNames:       []string{"svc2.default", "svc2.default.local"},
					},
				},
				Certificates: []client.BackendTLSCertificate{testdata.CACertificateBase64},
			},
		},
		{
			name: "policy with missing CA certificate",
			setup: func(m *manager) {
				validRef := CACertificateRef{Namespace: "default", Name: "valid", Kind: "Secret", Group: "core"}
				missingRef := CACertificateRef{Namespace: "default", Name: "missing", Kind: "Secret", Group: "core"}
				m.UpsertBackendPolicy("default", "tlspol", TLSPolicy{
					CreatedAt:       time.Now(),
					TargetRefs:      sets.NewSimpleSetOf(TargetRef{Namespace: "default", Name: "svc", Kind: "Service", Group: "core"}),
					CACertificates:  sets.NewSimpleSetOf(validRef, missingRef),
					Hostname:        "svc.default",
					SubjectAltNames: sets.NewSimpleSet[string](),
				})
				m.UpsertCertificate(validRef, testdata.CACertificatePEM)
			},
			want: client.UpsertTLSPoolRequest{
				Version: 2,
				Backends: []client.BackendTLS{
					{
						Name:         "svc",
						Namespace:    "default",
						Port:         8443,
						ServerName:   "svc.default",
						Certificates: []uint{0, 1},
					},
				},
				Certificates: []client.BackendTLSCertificate{testdata.CACertificateBase64, {}},
			},
		},
		{
			name: "single service with conflicts",
			setup: func(m *manager) {
				certRef := CACertificateRef{Namespace: "default", Name: "ca-secret", Kind: "Secret", Group: "core"}
				serviceRef := TargetRef{Namespace: "default", Name: "svc", Kind: "Service", Group: "core"}
				m.UpsertBackendPolicy("default", "policy1", TLSPolicy{
					CreatedAt:       time.Date(2025, time.December, 12, 13, 14, 15, 16, time.UTC),
					TargetRefs:      sets.NewSimpleSetOf(serviceRef),
					CACertificates:  sets.NewSimpleSetOf(certRef),
					Hostname:        "dont.pick.this",
					SubjectAltNames: sets.NewSimpleSetOf("dont.pick.this"),
				})
				// This second policy has a "later" name but an earlier
				// creation time so will be chosen for the given service.
				m.UpsertBackendPolicy("default", "policy2", TLSPolicy{
					CreatedAt:             time.Date(2025, time.December, 12, 13, 14, 15, 15, time.UTC),
					UseSystemCertificates: true,
					TargetRefs:            sets.NewSimpleSetOf(serviceRef),
					Hostname:              "pick.this",
					SubjectAltNames:       sets.NewSimpleSetOf("pick.this"),
				})
				m.UpsertCertificate(certRef, testdata.CACertificatePEM)
			},
			want: client.UpsertTLSPoolRequest{
				Version: 3,
				Backends: []client.BackendTLS{
					{
						Name:                  "svc",
						Namespace:             "default",
						Port:                  8443,
						Certificates:          []uint{},
						UseSystemCertificates: true,
						ServerName:            "pick.this",
						SubjectAltNames:       []string{"pick.this"},
					},
				},
			},
		},
		{
			name: "multiple services each with conflicting policies",
			setup: func(m *manager) {
				svc1 := TargetRef{Namespace: "default", Name: "svc1", Kind: "Service", Group: "core"}
				svc2 := TargetRef{Namespace: "default", Name: "svc2", Kind: "Service", Group: "core"}
				m.UpsertBackendPolicy("default", "p1", TLSPolicy{
					CreatedAt:             time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC),
					TargetRefs:            sets.NewSimpleSetOf(svc1),
					UseSystemCertificates: true,
					SubjectAltNames:       sets.NewSimpleSet[string](),
					Hostname:              "svc1.old",
				})
				m.UpsertBackendPolicy("default", "p2", TLSPolicy{
					CreatedAt:             time.Date(2025, time.January, 2, 0, 0, 0, 0, time.UTC),
					TargetRefs:            sets.NewSimpleSetOf(svc1),
					UseSystemCertificates: true,
					SubjectAltNames:       sets.NewSimpleSet[string](),
					Hostname:              "svc1.new",
				})
				m.UpsertBackendPolicy("default", "p3", TLSPolicy{
					CreatedAt:             time.Date(2025, time.January, 3, 0, 0, 0, 0, time.UTC),
					TargetRefs:            sets.NewSimpleSetOf(svc2),
					UseSystemCertificates: true,
					SubjectAltNames:       sets.NewSimpleSet[string](),
					Hostname:              "svc2.only",
				})
			},
			want: client.UpsertTLSPoolRequest{
				Version: 3,
				Backends: []client.BackendTLS{
					{
						Name:                  "svc1",
						Namespace:             "default",
						Port:                  8443,
						ServerName:            "svc1.old",
						UseSystemCertificates: true,
					},
					{
						Name:                  "svc2",
						Namespace:             "default",
						Port:                  8443,
						ServerName:            "svc2.only",
						UseSystemCertificates: true,
					},
				},
			},
		},
		{
			name: "certs shared across multiple services",
			setup: func(m *manager) {
				certRef := CACertificateRef{Namespace: "default", Name: "ca-secret", Kind: "Secret", Group: "core"}
				m.UpsertCertificate(certRef, testdata.CACertificatePEM)
				m.UpsertBackendPolicy("default", "p1", TLSPolicy{
					TargetRefs:      sets.NewSimpleSetOf(TargetRef{Namespace: "default", Name: "svc1", Kind: "Service", Group: "core"}),
					SubjectAltNames: sets.NewSimpleSet[string](),
					CACertificates:  sets.NewSimpleSetOf(certRef),
					Hostname:        "svc1.default",
				})
				m.UpsertBackendPolicy("default", "p2", TLSPolicy{
					TargetRefs:      sets.NewSimpleSetOf(TargetRef{Namespace: "default", Name: "svc2", Kind: "Service", Group: "core"}),
					SubjectAltNames: sets.NewSimpleSet[string](),
					CACertificates:  sets.NewSimpleSetOf(certRef),
					Hostname:        "svc2.default",
				})
			},
			want: client.UpsertTLSPoolRequest{
				Version:      3,
				Certificates: []client.BackendTLSCertificate{testdata.CACertificateBase64},
				Backends: []client.BackendTLS{
					{
						Name:         "svc1",
						Namespace:    "default",
						Port:         8443,
						ServerName:   "svc1.default",
						Certificates: []uint{0},
					},
					{
						Name:         "svc2",
						Namespace:    "default",
						Port:         8443,
						ServerName:   "svc2.default",
						Certificates: []uint{0},
					},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mgr := NewTLSManager(fake.NewFakeClient(), logr.Discard(), &MockAdapter{}).(*manager)
			mgr.version.Store(0)
			tc.setup(mgr)

			req := mgr.SnapshotToRequest()

			if req.Version != tc.want.Version {
				t.Errorf("version = %d, wanted %d", req.Version, tc.want.Version)
			}
			sortBackendTLS(req.Backends)
			sortBackendTLS(tc.want.Backends)
			slices.SortFunc(req.Certificates, func(a, b client.BackendTLSCertificate) int { return bytes.Compare(a, b) })
			slices.SortFunc(tc.want.Certificates, func(a, b client.BackendTLSCertificate) int { return bytes.Compare(a, b) })
			if !slices.EqualFunc(req.Backends, tc.want.Backends, backendTLSEqual) {
				t.Fatalf(`backends = %+v, wanted %+v`, req.Backends, tc.want.Backends)
			}
			if !slices.EqualFunc(req.Certificates, tc.want.Certificates, func(a, b client.BackendTLSCertificate) bool {
				return bytes.Equal(a, b)
			}) {
				t.Fatalf(`certificates = %v, wanted %v`, req.Certificates, tc.want.Certificates)
			}
		})
	}
}

func sortBackendTLS(backends []client.BackendTLS) {
	slices.SortFunc(backends, func(a, b client.BackendTLS) int {
		if a.Namespace != b.Namespace {
			return strings.Compare(a.Namespace, b.Namespace)
		}
		return strings.Compare(a.Name, b.Name)
	})
}

func backendTLSEqual(a, b client.BackendTLS) bool {
	return a.Name == b.Name &&
		a.Namespace == b.Namespace &&
		a.Port == b.Port &&
		a.UseSystemCertificates == b.UseSystemCertificates &&
		a.ServerName == b.ServerName &&
		sets.Equal(sets.NewSimpleSetOf(a.Certificates...), sets.NewSimpleSetOf(b.Certificates...)) &&
		sets.Equal(sets.NewSimpleSetOf(a.SubjectAltNames...), sets.NewSimpleSetOf(b.SubjectAltNames...))
}
