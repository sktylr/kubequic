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

func TestBackendManagerUpsertBackendPolicy(t *testing.T) {
	secretRef := CACertificateRef{Namespace: "ns1", Name: "caA", Kind: "Secret", Group: "core"}
	configMapRef := CACertificateRef{Namespace: "ns1", Name: "caB", Kind: "ConfigMap", Group: "core"}
	invalidRef := CACertificateRef{Namespace: "ns1", Name: "caC", Kind: "foo", Group: "bar"}
	tests := []struct {
		name         string
		setup        func(*backendManager)
		key          BackendTLSPolicyName
		newValue     BackendTLSPolicy
		client       func(*fake.ClientBuilder) kclient.Client
		wantChanged  bool
		wantFinalVal BackendTLSPolicy
		wantCerts    map[CACertificateRef]CACertificate
		wantServices map[targetRef]service
	}{
		{
			name:     "insert new backend with valid certificate fetch from secrets",
			setup:    func(m *backendManager) {},
			key:      BackendTLSPolicyName{Namespace: "default", Name: "svc1"},
			newValue: BackendTLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(secretRef)},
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
			wantFinalVal: BackendTLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(secretRef)},
			wantCerts: map[CACertificateRef]CACertificate{
				secretRef: {raw: testdata.CACertificateBase64},
			},
		},
		{
			name:     "insert new backend with valid certificate fetch from configmap",
			setup:    func(m *backendManager) {},
			key:      BackendTLSPolicyName{Namespace: "default", Name: "svc1"},
			newValue: BackendTLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(configMapRef)},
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
			wantFinalVal: BackendTLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(configMapRef)},
			wantCerts: map[CACertificateRef]CACertificate{
				configMapRef: {raw: testdata.CACertificateBase64},
			},
		},
		{
			name:  "insert new backend with valid certificate fetch from secrets and service",
			setup: func(m *backendManager) {},
			key:   BackendTLSPolicyName{Namespace: "default", Name: "pol1"},
			newValue: BackendTLSPolicy{
				Hostname:       "example.com",
				CACertificates: sets.NewSimpleSetOf(secretRef),
				TargetRefs: sets.NewSimpleSetOf(
					TargetRef{Namespace: "default", Name: "svc1", Kind: "Service", Group: "core", SectionName: ""},
					TargetRef{Namespace: "default", Name: "svc1", Kind: "Service", Group: "core", SectionName: "https"},
					TargetRef{Namespace: "default", Name: "svc2", Kind: "Service", Group: "core", SectionName: "https"},
				),
			},
			client: func(cb *fake.ClientBuilder) kclient.Client {
				secret := &corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "caA",
						Namespace: "ns1",
					},
					Data: map[string][]byte{
						"ca.crt": testdata.CACertificatePEM,
					},
				}
				svc1 := &corev1.Service{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "svc1",
						Namespace: "default",
					},
					Spec: corev1.ServiceSpec{
						Ports: []corev1.ServicePort{
							{
								Name: "https",
								Port: 443,
							},
							{
								Name: "http",
								Port: 80,
							},
						},
					},
				}
				svc2 := svc1.DeepCopy()
				svc2.Name = "svc2"
				svc2.Spec.Ports = []corev1.ServicePort{{Name: "https", Port: 8443}}
				return cb.WithObjects(secret, svc1, svc2).Build()
			},
			wantChanged: true,
			wantFinalVal: BackendTLSPolicy{
				Hostname:       "example.com",
				CACertificates: sets.NewSimpleSetOf(secretRef),
				TargetRefs: sets.NewSimpleSetOf(
					TargetRef{Namespace: "default", Name: "svc1", Kind: "Service", Group: "core", SectionName: ""},
					TargetRef{Namespace: "default", Name: "svc1", Kind: "Service", Group: "core", SectionName: "https"},
					TargetRef{Namespace: "default", Name: "svc2", Kind: "Service", Group: "core", SectionName: "https"},
				),
			},
			wantCerts: map[CACertificateRef]CACertificate{
				secretRef: {raw: testdata.CACertificateBase64},
			},
			wantServices: map[targetRef]service{
				{Namespace: "default", Name: "svc1", Kind: "Service", Group: "core"}: {
					BasePolicies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Namespace: "default", Name: "pol1"}),
					Sections: map[string]serviceSection{
						"https": {
							Port:     443,
							Policies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Namespace: "default", Name: "pol1"}),
						},
						"http": {
							Port: 80,
						},
					},
				},
				{Namespace: "default", Name: "svc2", Kind: "Service", Group: "core"}: {
					Sections: map[string]serviceSection{
						"https": {
							Port:     8443,
							Policies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Namespace: "default", Name: "pol1"}),
						},
					},
				},
			},
		},
		{
			name:  "insert new backend with failed service fetch",
			setup: func(m *backendManager) {},
			key:   BackendTLSPolicyName{Namespace: "default", Name: "pol1"},
			newValue: BackendTLSPolicy{
				Hostname:       "example.com",
				CACertificates: sets.NewSimpleSet[CACertificateRef](),
				TargetRefs: sets.NewSimpleSetOf(
					TargetRef{Namespace: "default", Name: "svc1", Kind: "Service", Group: "core", SectionName: ""},
					TargetRef{Namespace: "default", Name: "svc1", Kind: "Service", Group: "core", SectionName: "https"},
					TargetRef{Namespace: "default", Name: "svc2", Kind: "Service", Group: "core", SectionName: "https"},
				),
			},
			client:      func(cb *fake.ClientBuilder) kclient.Client { return cb.Build() },
			wantChanged: true,
			wantFinalVal: BackendTLSPolicy{
				Hostname:       "example.com",
				CACertificates: sets.NewSimpleSet[CACertificateRef](),
				TargetRefs: sets.NewSimpleSetOf(
					TargetRef{Namespace: "default", Name: "svc1", Kind: "Service", Group: "core", SectionName: ""},
					TargetRef{Namespace: "default", Name: "svc1", Kind: "Service", Group: "core", SectionName: "https"},
					TargetRef{Namespace: "default", Name: "svc2", Kind: "Service", Group: "core", SectionName: "https"},
				),
			},
			wantCerts: map[CACertificateRef]CACertificate{},
			wantServices: map[targetRef]service{
				{Namespace: "default", Name: "svc1", Kind: "Service", Group: "core"}: {
					BasePolicies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Namespace: "default", Name: "pol1"}),
					Sections: map[string]serviceSection{
						"https": {
							Port:     0,
							Policies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Namespace: "default", Name: "pol1"}),
						},
					},
				},
				{Namespace: "default", Name: "svc2", Kind: "Service", Group: "core"}: {
					Sections: map[string]serviceSection{
						"https": {
							Port:     0,
							Policies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Namespace: "default", Name: "pol1"}),
						},
					},
				},
			},
		},
		{
			name:  `insert new backend with invalid TargetRef "Kind"`,
			setup: func(m *backendManager) {},
			key:   BackendTLSPolicyName{Namespace: "default", Name: "pol1"},
			newValue: BackendTLSPolicy{
				Hostname:       "example.com",
				CACertificates: sets.NewSimpleSet[CACertificateRef](),
				TargetRefs:     sets.NewSimpleSetOf(TargetRef{Namespace: "default", Name: "svc1", Kind: "Foo", Group: "core"}),
			},
			client:      func(cb *fake.ClientBuilder) kclient.Client { return cb.Build() },
			wantChanged: true,
			wantFinalVal: BackendTLSPolicy{
				Hostname:       "example.com",
				CACertificates: sets.NewSimpleSet[CACertificateRef](),
				TargetRefs:     sets.NewSimpleSetOf(TargetRef{Namespace: "default", Name: "svc1", Kind: "Foo", Group: "core"}),
			},
			wantCerts: map[CACertificateRef]CACertificate{},
			wantServices: map[targetRef]service{
				{Namespace: "default", Name: "svc1", Kind: "Foo", Group: "core"}: {
					BasePolicies: sets.NewConcurrentSetOf(BackendTLSPolicyName{Namespace: "default", Name: "pol1"}),
				},
			},
		},
		{
			name:         "insert new backend with certificate fetch from invalid kind",
			setup:        func(m *backendManager) {},
			key:          BackendTLSPolicyName{Namespace: "default", Name: "svc1"},
			newValue:     BackendTLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(invalidRef)},
			client:       func(cb *fake.ClientBuilder) kclient.Client { return cb.Build() },
			wantChanged:  true,
			wantFinalVal: BackendTLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(invalidRef)},
		},
		{
			name:         "insert new backend with certificate fetch for secret not found",
			setup:        func(m *backendManager) {},
			key:          BackendTLSPolicyName{Namespace: "default", Name: "svc1"},
			newValue:     BackendTLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(secretRef)},
			client:       func(cb *fake.ClientBuilder) kclient.Client { return cb.Build() },
			wantChanged:  true,
			wantFinalVal: BackendTLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(secretRef)},
			wantCerts: map[CACertificateRef]CACertificate{
				secretRef: {raw: []byte{}},
			},
		},
		{
			name:         "insert new backend with certificate fetch for configmap not found",
			setup:        func(m *backendManager) {},
			key:          BackendTLSPolicyName{Namespace: "default", Name: "svc1"},
			newValue:     BackendTLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(configMapRef)},
			client:       func(cb *fake.ClientBuilder) kclient.Client { return cb.Build() },
			wantChanged:  true,
			wantFinalVal: BackendTLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(configMapRef)},
			wantCerts: map[CACertificateRef]CACertificate{
				configMapRef: {raw: []byte{}},
			},
		},
		{
			name:         "insert new backend with system certificates",
			setup:        func(m *backendManager) {},
			key:          BackendTLSPolicyName{Namespace: "default", Name: "svc1"},
			newValue:     BackendTLSPolicy{Hostname: "example.com", UseSystemCertificates: true},
			client:       func(cb *fake.ClientBuilder) kclient.Client { return cb.Build() },
			wantChanged:  true,
			wantFinalVal: BackendTLSPolicy{Hostname: "example.com", UseSystemCertificates: true},
		},
		{
			name:     `insert new backend with certificate fetch from secrets, missing "ca.crt" key`,
			setup:    func(m *backendManager) {},
			key:      BackendTLSPolicyName{Namespace: "default", Name: "svc1"},
			newValue: BackendTLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(secretRef)},
			client: func(cb *fake.ClientBuilder) kclient.Client {
				return cb.WithObjects(&corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "caA",
						Namespace: "ns1",
					},
				}).Build()
			},
			wantChanged:  true,
			wantFinalVal: BackendTLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(secretRef)},
			wantCerts: map[CACertificateRef]CACertificate{
				secretRef: {raw: []byte{}},
			},
		},
		{
			name:     `insert new backend with certificate fetch from configmap, missing "ca.crt" key`,
			setup:    func(m *backendManager) {},
			key:      BackendTLSPolicyName{Namespace: "default", Name: "svc1"},
			newValue: BackendTLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(configMapRef)},
			client: func(cb *fake.ClientBuilder) kclient.Client {
				return cb.WithObjects(&corev1.ConfigMap{
					ObjectMeta: metav1.ObjectMeta{
						Name:      "caB",
						Namespace: "ns1",
					},
				}).Build()
			},
			wantChanged:  true,
			wantFinalVal: BackendTLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(configMapRef)},
			wantCerts: map[CACertificateRef]CACertificate{
				configMapRef: {raw: []byte{}},
			},
		},
		{
			name:     "insert new backend with certificate fetch from secrets, invalid certificate (not CA)",
			setup:    func(m *backendManager) {},
			key:      BackendTLSPolicyName{Namespace: "default", Name: "svc1"},
			newValue: BackendTLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(secretRef)},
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
			wantFinalVal: BackendTLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(secretRef)},
			wantCerts: map[CACertificateRef]CACertificate{
				secretRef: {raw: []byte{}},
			},
		},
		{
			name:     "insert new backend with certificate fetch from secrets, invalid certificate (not base64 encoded)",
			setup:    func(m *backendManager) {},
			key:      BackendTLSPolicyName{Namespace: "default", Name: "svc1"},
			newValue: BackendTLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(secretRef)},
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
			wantFinalVal: BackendTLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(secretRef)},
			wantCerts: map[CACertificateRef]CACertificate{
				secretRef: {raw: []byte{}},
			},
		},
		{
			name:     "insert new backend with certificate fetch from configmap, invalid certificate",
			setup:    func(m *backendManager) {},
			key:      BackendTLSPolicyName{Namespace: "default", Name: "svc1"},
			newValue: BackendTLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(configMapRef)},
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
			wantFinalVal: BackendTLSPolicy{Hostname: "example.com", CACertificates: sets.NewSimpleSetOf(configMapRef)},
			wantCerts: map[CACertificateRef]CACertificate{
				configMapRef: {raw: []byte{}},
			},
		},
		{
			name: "no change when all fields identical",
			setup: func(m *backendManager) {
				m.store.mu.Lock()
				maps.Copy(m.store.policies, map[BackendTLSPolicyName]BackendTLSPolicy{
					{Namespace: "default", Name: "svc1"}: {
						Hostname:        "example.com",
						SubjectAltNames: sets.NewSimpleSetOf("a.example.com", "b.example.com"),
						CACertificates:  sets.NewSimpleSetOf(secretRef),
					},
				})
				m.store.mu.Unlock()
			},
			key: BackendTLSPolicyName{Namespace: "default", Name: "svc1"},
			newValue: BackendTLSPolicy{
				Hostname:        "example.com",
				SubjectAltNames: sets.NewSimpleSetOf("a.example.com", "b.example.com"),
				CACertificates:  sets.NewSimpleSetOf(secretRef),
			},
			client:      func(cb *fake.ClientBuilder) kclient.Client { return cb.Build() },
			wantChanged: false,
			wantFinalVal: BackendTLSPolicy{
				Hostname:        "example.com",
				SubjectAltNames: sets.NewSimpleSetOf("a.example.com", "b.example.com"),
				CACertificates:  sets.NewSimpleSetOf(secretRef),
			},
		},
		{
			name: "modification but certificates already watched",
			setup: func(m *backendManager) {
				m.store.mu.Lock()
				maps.Copy(m.store.policies, map[BackendTLSPolicyName]BackendTLSPolicy{
					{Namespace: "default", Name: "svc1"}: {
						Hostname:        "old.example.com",
						SubjectAltNames: sets.NewSimpleSetOf("a.example.com", "b.example.com"),
						CACertificates:  sets.NewSimpleSetOf(secretRef),
					},
				})
				m.store.certs[secretRef] = CACertificate{raw: testdata.CACertificatePEM}
				m.store.mu.Unlock()
			},
			key: BackendTLSPolicyName{Namespace: "default", Name: "svc1"},
			newValue: BackendTLSPolicy{
				Hostname:        "example.com",
				SubjectAltNames: sets.NewSimpleSetOf("a.example.com", "b.example.com"),
				CACertificates:  sets.NewSimpleSetOf(secretRef),
			},
			client:      func(cb *fake.ClientBuilder) kclient.Client { return cb.Build() },
			wantChanged: true,
			wantFinalVal: BackendTLSPolicy{
				Hostname:        "example.com",
				SubjectAltNames: sets.NewSimpleSetOf("a.example.com", "b.example.com"),
				CACertificates:  sets.NewSimpleSetOf(secretRef),
			},
			wantCerts: map[CACertificateRef]CACertificate{secretRef: {raw: testdata.CACertificatePEM}},
		},
		{
			name: "hostname differs",
			setup: func(m *backendManager) {
				m.store.mu.Lock()
				maps.Copy(m.store.policies, map[BackendTLSPolicyName]BackendTLSPolicy{
					{Namespace: "default", Name: "svc1"}: {Hostname: "old.example.com"},
				})
				m.store.mu.Unlock()
			},
			key:         BackendTLSPolicyName{Namespace: "default", Name: "svc1"},
			newValue:    BackendTLSPolicy{Hostname: "new.example.com", CACertificates: sets.NewSimpleSet[CACertificateRef]()},
			client:      func(cb *fake.ClientBuilder) kclient.Client { return cb.Build() },
			wantChanged: true,
			wantFinalVal: BackendTLSPolicy{
				Hostname:       "new.example.com",
				CACertificates: sets.NewSimpleSet[CACertificateRef](),
			},
		},
		{
			name: "subjectAltNames grows by 1 element",
			setup: func(m *backendManager) {
				m.store.mu.Lock()
				maps.Copy(m.store.policies, map[BackendTLSPolicyName]BackendTLSPolicy{
					{Namespace: "default", Name: "svc1"}: {SubjectAltNames: sets.NewSimpleSetOf("a.example.com")},
				})
				m.store.mu.Unlock()
			},
			key: BackendTLSPolicyName{Namespace: "default", Name: "svc1"},
			newValue: BackendTLSPolicy{
				SubjectAltNames: sets.NewSimpleSetOf("a.example.com", "b.example.com"),
				CACertificates:  sets.NewSimpleSet[CACertificateRef](),
			},
			client:      func(cb *fake.ClientBuilder) kclient.Client { return cb.Build() },
			wantChanged: true,
			wantFinalVal: BackendTLSPolicy{
				SubjectAltNames: sets.NewSimpleSetOf("a.example.com", "b.example.com"),
				CACertificates:  sets.NewSimpleSet[CACertificateRef](),
			},
		},
		{
			name: "CA certificates changed",
			setup: func(m *backendManager) {
				m.store.mu.Lock()
				maps.Copy(m.store.policies, map[BackendTLSPolicyName]BackendTLSPolicy{
					{Namespace: "default", Name: "svc1"}: {CACertificates: sets.NewSimpleSetOf(secretRef)},
				})
				m.store.mu.Unlock()
			},
			key:      BackendTLSPolicyName{Namespace: "default", Name: "svc1"},
			newValue: BackendTLSPolicy{CACertificates: sets.NewSimpleSetOf(secretRef, configMapRef)},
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
			wantFinalVal: BackendTLSPolicy{
				CACertificates: sets.NewSimpleSetOf(secretRef, configMapRef),
			},
			wantCerts: map[CACertificateRef]CACertificate{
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
			manager := NewBackendTLSManager(cl, logr.Discard(), adapter).(*backendManager)
			manager.version.Store(0)
			tc.setup(manager)
			if tc.newValue.TargetRefs == nil {
				tc.newValue.TargetRefs = sets.NewSimpleSet[TargetRef]()
			}

			manager.UpsertBackendPolicy(tc.key, tc.newValue)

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
			certs := maps.Clone(manager.store.certs)
			services := maps.Clone(manager.store.services)
			manager.store.mu.RUnlock()

			if !ok {
				t.Fatalf("expected backend to exist at key %q", tc.key)
			}
			if got.Hostname != tc.wantFinalVal.Hostname ||
				!sets.Equal(got.CACertificates, tc.wantFinalVal.CACertificates) ||
				!sets.Equal(got.SubjectAltNames, tc.wantFinalVal.SubjectAltNames) ||
				!sets.Equal(got.TargetRefs, tc.wantFinalVal.TargetRefs) {
				t.Fatalf("stored backend = %+v, want %+v", got, tc.wantFinalVal)
			}
			if !maps.EqualFunc(certs, tc.wantCerts, func(a, b CACertificate) bool {
				return bytes.Equal(a.raw, b.raw)
			}) {
				t.Fatalf("expected %s to equal %s", certs, tc.wantCerts)
			}
			if !maps.EqualFunc(services, tc.wantServices, func(a, b service) bool {
				return sets.Equal(a.BasePolicies, b.BasePolicies) &&
					maps.EqualFunc(a.Sections, b.Sections, func(a, b serviceSection) bool {
						return a.Port == b.Port && sets.Equal(a.Policies, b.Policies)
					})
			}) {
				t.Fatalf("services = %+v, wanted %+v", services, tc.wantServices)
			}
		})
	}
}

func TestBackendManagerDeleteBackendPolicy(t *testing.T) {
	tests := []struct {
		name         string
		key          BackendTLSPolicyName
		initial      func(m *MockAdapter) *backendManager
		wantDeletion bool
	}{
		{
			name: "empty store",
			key:  BackendTLSPolicyName{Namespace: "ns", Name: "foo"},
			initial: func(m *MockAdapter) *backendManager {
				return &backendManager{adapter: m, store: newBackendStore()}
			},
			wantDeletion: false,
		},
		{
			name: "element already deleted",
			key:  BackendTLSPolicyName{Namespace: "ns", Name: "foo"},
			initial: func(m *MockAdapter) *backendManager {
				s := newBackendStore()
				s.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "ns", Name: "foo"}, BackendTLSPolicy{})
				s.DeleteBackendPolicy(BackendTLSPolicyName{Namespace: "ns", Name: "foo"})
				return &backendManager{adapter: m, store: s}
			},
			wantDeletion: false,
		},
		{
			name: "element successfully deleted",
			key:  BackendTLSPolicyName{Namespace: "ns", Name: "foo"},
			initial: func(m *MockAdapter) *backendManager {
				s := newBackendStore()
				s.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "ns", Name: "foo"}, BackendTLSPolicy{})
				return &backendManager{adapter: m, store: s}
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

			manager.DeleteBackendPolicy(tc.key)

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

func TestBackendManagerIsWatchedCertificateRef(t *testing.T) {
	tests := []struct {
		name  string
		state map[CACertificateRef]CACertificate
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
			state: map[CACertificateRef]CACertificate{
				{Namespace: "default", Name: "secret", Kind: "Secret"}: {raw: []byte("my-secret")},
			},
			ref:  CACertificateRef{Namespace: "default", Name: "secret", Kind: "Secret"},
			want: true,
		},
		{
			name: "normalises input",
			state: map[CACertificateRef]CACertificate{
				{Namespace: "default", Name: "secret", Kind: "Secret", Group: "core"}: {raw: []byte("my-secret")},
			},
			ref:  CACertificateRef{Namespace: "default", Name: "secret", Kind: "Secret"},
			want: true,
		},
		{
			name: "single element in cert store, no match",
			state: map[CACertificateRef]CACertificate{
				{Namespace: "default", Name: "secret", Kind: "Secret"}: {raw: []byte("my-secret")},
			},
			ref:  CACertificateRef{Namespace: "default", Name: "other-secret", Kind: "Secret"},
			want: false,
		},
		{
			name: "multiple elements in cert store, matches",
			state: map[CACertificateRef]CACertificate{
				{Namespace: "default", Name: "secret", Kind: "Secret"}:   {raw: []byte("my-secret")},
				{Namespace: "default", Name: "secret-2", Kind: "Secret"}: {raw: []byte("my-second-secret")},
			},
			ref:  CACertificateRef{Namespace: "default", Name: "secret", Kind: "Secret"},
			want: true,
		},
		{
			name: "multiple elements in cert store, no match",
			state: map[CACertificateRef]CACertificate{
				{Namespace: "default", Name: "secret", Kind: "Secret"}:   {raw: []byte("my-secret")},
				{Namespace: "default", Name: "secret-2", Kind: "Secret"}: {raw: []byte("my-second-secret")},
			},
			ref:  CACertificateRef{Namespace: "default", Name: "other-secret", Kind: "Secret"},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			manager := &backendManager{adapter: &MockAdapter{}, store: newBackendStore()}
			for ref, cert := range tc.state {
				manager.store.UpsertCertificate(ref, cert.raw)
			}

			got := manager.IsWatchedCertificateRef(tc.ref)

			if got != tc.want {
				t.Errorf(`IsWatchedCertificate(...) = %t, wanted %t`, got, tc.want)
			}
		})
	}
}

func TestBackendManagerUpsertCertificate(t *testing.T) {
	tests := []struct {
		name        string
		initial     map[CACertificateRef]CACertificate
		ref         CACertificateRef
		newValue    []byte
		wantChanged bool
		wantExists  bool
	}{
		{
			name:        "empty starting state, valid CA certificate",
			initial:     map[CACertificateRef]CACertificate{},
			ref:         CACertificateRef{Name: "ca-secret", Namespace: "default", Group: "core"},
			newValue:    testdata.CACertificatePEM,
			wantChanged: true,
			wantExists:  true,
		},
		{
			name:        "empty starting state, invalid CA certificate",
			initial:     map[CACertificateRef]CACertificate{},
			ref:         CACertificateRef{Name: "ca-secret", Namespace: "default", Group: "core"},
			newValue:    []byte("invalid-cert"),
			wantChanged: false,
			wantExists:  false,
		},
		{
			name: "singleton starting state with overwrite, valid CA certificate",
			initial: map[CACertificateRef]CACertificate{
				{Name: "ca-secret", Namespace: "default", Group: "core"}: {raw: []byte("hello")},
			},
			ref:         CACertificateRef{Name: "ca-secret", Namespace: "default", Group: "core"},
			newValue:    testdata.CACertificatePEM,
			wantChanged: true,
			wantExists:  true,
		},
		{
			name: "singleton starting state with overwrite, invalid CA certificate",
			initial: map[CACertificateRef]CACertificate{
				{Name: "ca-secret", Namespace: "default"}: {raw: []byte("hello")},
			},
			ref:         CACertificateRef{Name: "ca-secret", Namespace: "default", Group: "core"},
			newValue:    []byte("invalid-cert"),
			wantChanged: false,
			wantExists:  true,
		},
		{
			name: "singleton starting state with insertion, valid CA certificate",
			initial: map[CACertificateRef]CACertificate{
				{Name: "ca-secret", Namespace: "default"}: {raw: []byte("hello")},
			},
			ref:         CACertificateRef{Name: "ca-secret-2", Namespace: "default", Group: "core"},
			newValue:    testdata.CACertificatePEM,
			wantChanged: true,
			wantExists:  true,
		},
		{
			name: "singleton starting state with insertion, invalid CA certificate",
			initial: map[CACertificateRef]CACertificate{
				{Name: "ca-secret", Namespace: "default"}: {raw: []byte("hello")},
			},
			ref:         CACertificateRef{Name: "ca-secret-2", Namespace: "default", Group: "core"},
			newValue:    []byte("invalid-cert"),
			wantChanged: false,
			wantExists:  false,
		},
		{
			name: "multi-value starting state with overwrite, valid CA certificate",
			initial: map[CACertificateRef]CACertificate{
				{Name: "ca-secret", Namespace: "default", Group: "core"}:    {raw: []byte("hello")},
				{Name: "other-secret", Namespace: "default", Group: "core"}: {raw: []byte("other-secret")},
			},
			ref:         CACertificateRef{Name: "ca-secret", Namespace: "default", Group: "core"},
			newValue:    testdata.CACertificatePEM,
			wantChanged: true,
			wantExists:  true,
		},
		{
			name: "multi-value starting state with overwrite, invalid CA certificate",
			initial: map[CACertificateRef]CACertificate{
				{Name: "ca-secret", Namespace: "default"}:    {raw: []byte("hello")},
				{Name: "other-secret", Namespace: "default"}: {raw: []byte("other-secret")},
			},
			ref:         CACertificateRef{Name: "ca-secret", Namespace: "default", Group: "core"},
			newValue:    []byte("invalid-cert"),
			wantChanged: false,
			wantExists:  true,
		},
		{
			name: "multi-value starting state with insertion, valid CA certificate",
			initial: map[CACertificateRef]CACertificate{
				{Name: "ca-secret", Namespace: "default"}:    {raw: []byte("hello")},
				{Name: "other-secret", Namespace: "default"}: {raw: []byte("other-secret")},
			},
			ref:         CACertificateRef{Name: "ca-secret-2", Namespace: "default", Group: "core"},
			newValue:    testdata.CACertificatePEM,
			wantChanged: true,
			wantExists:  true,
		},
		{
			name: "multi-value starting state with insertion, invalid CA certificate",
			initial: map[CACertificateRef]CACertificate{
				{Name: "ca-secret", Namespace: "default"}:    {raw: []byte("hello")},
				{Name: "other-secret", Namespace: "default"}: {raw: []byte("other-secret")},
			},
			ref:         CACertificateRef{Name: "ca-secret-2", Namespace: "default", Group: "core"},
			newValue:    []byte("invalid-cert"),
			wantChanged: false,
			wantExists:  false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			adapter := &MockAdapter{}
			manager := &backendManager{adapter: adapter, store: newBackendStore()}
			manager.version.Store(0)
			for ref, cert := range tc.initial {
				manager.store.UpsertCertificate(ref, cert.raw)
			}

			manager.store.mu.Lock()
			original := manager.store.certs[tc.ref]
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

func TestBackendManagerDeleteCertificate(t *testing.T) {
	tests := []struct {
		name         string
		ref          CACertificateRef
		initial      func(m *MockAdapter) *backendManager
		wantDeletion bool
	}{
		{
			name: "empty store",
			ref:  CACertificateRef{Namespace: "ns", Name: "foo"},
			initial: func(m *MockAdapter) *backendManager {
				return &backendManager{adapter: m, store: newBackendStore()}
			},
			wantDeletion: false,
		},
		{
			name: "element already deleted",
			ref:  CACertificateRef{Namespace: "ns", Name: "foo"},
			initial: func(m *MockAdapter) *backendManager {
				s := newBackendStore()
				s.UpsertCertificate(CACertificateRef{Namespace: "ns", Name: "foo"}, []byte("certificate"))
				s.DeleteCertificate(CACertificateRef{Namespace: "ns", Name: "foo"})
				return &backendManager{adapter: m, store: s}
			},
			wantDeletion: false,
		},
		{
			name: "element successfully deleted",
			ref:  CACertificateRef{Namespace: "ns", Name: "foo"},
			initial: func(m *MockAdapter) *backendManager {
				s := newBackendStore()
				s.UpsertCertificate(CACertificateRef{Namespace: "ns", Name: "foo"}, []byte("certificate"))
				return &backendManager{adapter: m, store: s}
			},
			wantDeletion: true,
		},
		{
			name: "normalised input",
			ref:  CACertificateRef{Namespace: "ns", Name: "foo", Group: "core"},
			initial: func(m *MockAdapter) *backendManager {
				s := newBackendStore()
				s.UpsertCertificate(CACertificateRef{Namespace: "ns", Name: "foo"}, []byte("certificate"))
				return &backendManager{adapter: m, store: s}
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

func TestBackendManagerUpsertServicePorts(t *testing.T) {
	tests := []struct {
		name        string
		setup       func(*backendManager)
		ports       map[string]uint16
		wantChanged bool
	}{
		{
			name:  "empty store",
			setup: func(bm *backendManager) {},
			ports: map[string]uint16{
				"https": 443,
			},
			wantChanged: true,
		},
		{
			name: "empty to empty",
			setup: func(m *backendManager) {
				m.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "default", Name: "pol1"}, BackendTLSPolicy{
					TargetRefs: sets.NewSimpleSetOf(TargetRef{
						Namespace: "default",
						Name:      "svc",
						Kind:      "Service",
						Group:     "core",
					}),
					CACertificates: sets.NewSimpleSet[CACertificateRef](),
				})
			},
			ports:       map[string]uint16{},
			wantChanged: false,
		},
		{
			name: "add 1 port",
			setup: func(m *backendManager) {
				m.store.mu.Lock()
				m.store.services[targetRef{Namespace: "default", Name: "svc", Kind: "Service", Group: "core"}] = service{
					Sections:     make(map[string]serviceSection),
					BasePolicies: sets.NewConcurrentSet[BackendTLSPolicyName](),
				}
				m.store.mu.Unlock()
			},
			ports: map[string]uint16{
				"https": 443,
			},
			wantChanged: true,
		},
		{
			name: "modify 1 port",
			setup: func(m *backendManager) {
				m.store.mu.Lock()
				m.store.services[targetRef{Namespace: "default", Name: "svc", Kind: "Service", Group: "core"}] = service{
					Sections: map[string]serviceSection{
						"https": {Port: 8443},
					},
					BasePolicies: sets.NewConcurrentSet[BackendTLSPolicyName](),
				}
				m.store.mu.Unlock()
			},
			ports:       map[string]uint16{"https": 443},
			wantChanged: true,
		},
		{
			name: "no change",
			setup: func(m *backendManager) {
				m.store.mu.Lock()
				m.store.services[targetRef{Namespace: "default", Name: "svc", Kind: "Service", Group: "core"}] = service{
					Sections: map[string]serviceSection{
						"https": {Port: 8443},
						"tls":   {Port: 1234},
					},
					BasePolicies: sets.NewConcurrentSet[BackendTLSPolicyName](),
				}
				m.store.mu.Unlock()
			},
			ports:       map[string]uint16{"https": 8443, "tls": 1234},
			wantChanged: false,
		},
		{
			name: "delete all ports",
			setup: func(m *backendManager) {
				m.store.mu.Lock()
				m.store.services[targetRef{Namespace: "default", Name: "svc", Kind: "Service", Group: "core"}] = service{
					Sections: map[string]serviceSection{
						"https": {Port: 8443},
						"tls":   {Port: 1234},
					},
					BasePolicies: sets.NewConcurrentSet[BackendTLSPolicyName](),
				}
				m.store.mu.Unlock()
			},
			ports:       map[string]uint16{},
			wantChanged: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			adapter := &MockAdapter{}
			manager := &backendManager{store: newBackendStore(), adapter: adapter}
			tc.setup(manager)
			before := adapter.OnBackendChangeCalled
			manager.version.Store(0)

			manager.UpsertServicePorts(ServiceName{Namespace: "default", Name: "svc"}, tc.ports)

			changed := adapter.OnBackendChangeCalled == before+1
			if changed != tc.wantChanged {
				t.Errorf(`UpsertServicePorts(%+v) = %t, wanted %t`, tc.ports, changed, tc.wantChanged)
			}
			version := manager.version.Load()
			if tc.wantChanged && version != 1 {
				t.Errorf("version = %d, expected to be incremented to 1", version)
			} else if !tc.wantChanged && version != 0 {
				t.Errorf("version = %d, expected to be left at 0", version)
			}

			manager.store.mu.RLock()
			ref := targetRef{Namespace: "default", Name: "svc", Kind: "Service", Group: "core"}
			service, exists := manager.store.services[ref]
			if !exists {
				t.Fatalf(`expected service %+v to exist in %+v`, ref, manager.store.services)
			}
			for sn, port := range tc.ports {
				sec, exists := service.Sections[sn]
				if !exists {
					t.Errorf(`Section %+s does not exist, expected it to`, sn)
				}
				if sec.Port != port {
					t.Errorf(`Section [%s] port = %d, wanted %d`, sn, sec.Port, port)
				}
			}
			if len(service.Sections) != len(tc.ports) {
				t.Errorf("service has %d sections, wanted %d", len(service.Sections), len(tc.ports))
			}
			manager.store.mu.RUnlock()
		})
	}
}

func TestBackendManagerIsWatchedService(t *testing.T) {
	inputRef := BackendTLSPolicyName{Namespace: "default", Name: "svc"}
	tests := []struct {
		name string
		refs []BackendTLSPolicyName
		want bool
	}{
		{
			name: "no refs watched",
			refs: make([]BackendTLSPolicyName, 0),
			want: false,
		},
		{
			name: "watched",
			refs: []BackendTLSPolicyName{inputRef},
			want: true,
		},
		{
			name: "multiple watched, no match",
			refs: []BackendTLSPolicyName{
				{Namespace: inputRef.Namespace, Name: "svc1"},
				{Namespace: inputRef.Namespace, Name: "svc2"},
				{Namespace: inputRef.Namespace, Name: "sVC"},
				{Namespace: inputRef.Namespace, Name: "SVc"},
			},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mgr := &backendManager{store: newBackendStore(), adapter: &MockAdapter{}}
			for _, ref := range tc.refs {
				mgr.UpsertServicePorts(ref, map[string]uint16{"https": 443})
			}

			watched := mgr.IsWatchedService(inputRef)

			if watched != tc.want {
				t.Errorf(`IsWatchedService() = %t, wanted %t`, watched, tc.want)
			}
		})
	}
}

func TestBackendManagerDeleteService(t *testing.T) {
	inputRef := BackendTLSPolicyName{Namespace: "default", Name: "svc"}
	tests := []struct {
		name         string
		initial      func(m *MockAdapter) *backendManager
		wantDeletion bool
	}{
		{
			name: "empty store",
			initial: func(m *MockAdapter) *backendManager {
				return &backendManager{adapter: m, store: newBackendStore()}
			},
			wantDeletion: false,
		},
		{
			name: "element already deleted",
			initial: func(m *MockAdapter) *backendManager {
				mgr := &backendManager{adapter: m, store: newBackendStore()}
				mgr.UpsertServicePorts(inputRef, map[string]uint16{"https": 443})
				mgr.DeleteService(inputRef)
				return mgr
			},
			wantDeletion: false,
		},
		{
			name: "element successfully deleted",
			initial: func(m *MockAdapter) *backendManager {
				mgr := &backendManager{adapter: m, store: newBackendStore()}
				mgr.UpsertServicePorts(inputRef, map[string]uint16{"https": 443})
				return mgr
			},
			wantDeletion: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			adapter := &MockAdapter{}
			manager := tc.initial(adapter)
			manager.version.Store(0)
			callsBefore := adapter.OnBackendChangeCalled

			manager.DeleteService(inputRef)

			changed := adapter.OnBackendChangeCalled == callsBefore+1
			if changed != tc.wantDeletion {
				t.Errorf(`DeleteService(%+v) = %t, wanted %t`, inputRef, changed, tc.wantDeletion)
			}
			version := manager.version.Load()
			if tc.wantDeletion && version != 1 {
				t.Errorf("version = %d, expected to be incremented to 1", version)
			} else if !tc.wantDeletion && version != 0 {
				t.Errorf("version = %d, expected to be left at 0", version)
			}
			if manager.IsWatchedService(inputRef) {
				t.Fatal("expected service to be removed")
			}
		})
	}
}

func TestBackendManagerSnapshotToRequest(t *testing.T) {
	tests := []struct {
		name  string
		setup func(*backendManager)
		want  client.UpsertTLSPoolRequest
	}{
		{
			name:  "empty store",
			setup: func(m *backendManager) {},
			want:  client.UpsertTLSPoolRequest{Version: 0},
		},
		{
			name: "simple single server",
			setup: func(m *backendManager) {
				m.version.Store(100)
				certRef := CACertificateRef{Namespace: "default", Name: "ca-secret", Kind: "Secret", Group: "core"}
				m.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "default", Name: "tlspol1"}, BackendTLSPolicy{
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
				Services: []client.ServiceTLS{
					{
						Name:      "svc1",
						Namespace: "default",
						Default: client.BackendTLS{
							Certificates:          []uint{0},
							UseSystemCertificates: false,
							ServerName:            "svc1.default",
							SubjectAltNames:       []string{"svc1.default", "svc1.default.local"},
						},
					},
				},
				Certificates: []client.BackendTLSCertificate{testdata.CACertificateBase64},
			},
		},
		{
			name: "multiple services, no conflicts",
			setup: func(m *backendManager) {
				certRef := CACertificateRef{Namespace: "default", Name: "ca-secret", Kind: "Secret", Group: "core"}
				m.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "default", Name: "tlspol1"}, BackendTLSPolicy{
					CreatedAt:       time.Now(),
					TargetRefs:      sets.NewSimpleSetOf(TargetRef{Namespace: "default", Name: "svc1", Kind: "Service", Group: "core"}),
					CACertificates:  sets.NewSimpleSetOf(certRef),
					Hostname:        "svc1.default",
					SubjectAltNames: sets.NewSimpleSet[string](),
				})
				m.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "default", Name: "tlspol2"}, BackendTLSPolicy{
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
				Services: []client.ServiceTLS{
					{
						Name:      "svc1",
						Namespace: "default",
						Default: client.BackendTLS{
							Certificates:          []uint{0},
							UseSystemCertificates: false,
							ServerName:            "svc1.default",
							SubjectAltNames:       []string{},
						},
					},
					{
						Name:      "svc2",
						Namespace: "default",
						Default: client.BackendTLS{
							Certificates:          []uint{},
							UseSystemCertificates: true,
							ServerName:            "svc2.default",
							SubjectAltNames:       []string{"svc2.default", "svc2.default.local"},
						},
					},
				},
				Certificates: []client.BackendTLSCertificate{testdata.CACertificateBase64},
			},
		},
		{
			name: "policy with missing CA certificate",
			setup: func(m *backendManager) {
				validRef := CACertificateRef{Namespace: "default", Name: "valid", Kind: "Secret", Group: "core"}
				missingRef := CACertificateRef{Namespace: "default", Name: "missing", Kind: "Secret", Group: "core"}
				m.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "default", Name: "tlspol"}, BackendTLSPolicy{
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
				Services: []client.ServiceTLS{
					{
						Name:      "svc",
						Namespace: "default",
						Default: client.BackendTLS{
							ServerName:   "svc.default",
							Certificates: []uint{0, 1},
						},
					},
				},
				Certificates: []client.BackendTLSCertificate{testdata.CACertificateBase64, {}},
			},
		},
		{
			name: "single service with conflicts",
			setup: func(m *backendManager) {
				certRef := CACertificateRef{Namespace: "default", Name: "ca-secret", Kind: "Secret", Group: "core"}
				serviceRef := TargetRef{Namespace: "default", Name: "svc", Kind: "Service", Group: "core"}
				m.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "default", Name: "policy1"}, BackendTLSPolicy{
					CreatedAt:       time.Date(2025, time.December, 12, 13, 14, 15, 16, time.UTC),
					TargetRefs:      sets.NewSimpleSetOf(serviceRef),
					CACertificates:  sets.NewSimpleSetOf(certRef),
					Hostname:        "dont.pick.this",
					SubjectAltNames: sets.NewSimpleSetOf("dont.pick.this"),
				})
				// This second policy has a "later" name but an earlier
				// creation time so will be chosen for the given service.
				m.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "default", Name: "policy2"}, BackendTLSPolicy{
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
				Services: []client.ServiceTLS{
					{
						Name:      "svc",
						Namespace: "default",
						Default: client.BackendTLS{
							Certificates:          []uint{},
							UseSystemCertificates: true,
							ServerName:            "pick.this",
							SubjectAltNames:       []string{"pick.this"},
						},
					},
				},
			},
		},
		{
			name: "multiple services each with conflicting policies",
			setup: func(m *backendManager) {
				svc1 := TargetRef{Namespace: "default", Name: "svc1", Kind: "Service", Group: "core"}
				svc2 := TargetRef{Namespace: "default", Name: "svc2", Kind: "Service", Group: "core"}
				m.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "default", Name: "p1"}, BackendTLSPolicy{
					CreatedAt:             time.Date(2025, time.January, 1, 0, 0, 0, 0, time.UTC),
					TargetRefs:            sets.NewSimpleSetOf(svc1),
					UseSystemCertificates: true,
					SubjectAltNames:       sets.NewSimpleSet[string](),
					Hostname:              "svc1.old",
				})
				m.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "default", Name: "p2"}, BackendTLSPolicy{
					CreatedAt:             time.Date(2025, time.January, 2, 0, 0, 0, 0, time.UTC),
					TargetRefs:            sets.NewSimpleSetOf(svc1),
					UseSystemCertificates: true,
					SubjectAltNames:       sets.NewSimpleSet[string](),
					Hostname:              "svc1.new",
				})
				m.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "default", Name: "p3"}, BackendTLSPolicy{
					CreatedAt:             time.Date(2025, time.January, 3, 0, 0, 0, 0, time.UTC),
					TargetRefs:            sets.NewSimpleSetOf(svc2),
					UseSystemCertificates: true,
					SubjectAltNames:       sets.NewSimpleSet[string](),
					Hostname:              "svc2.only",
				})
			},
			want: client.UpsertTLSPoolRequest{
				Version: 3,
				Services: []client.ServiceTLS{
					{
						Name:      "svc1",
						Namespace: "default",
						Default: client.BackendTLS{
							ServerName:            "svc1.old",
							UseSystemCertificates: true,
						},
					},
					{
						Name:      "svc2",
						Namespace: "default",
						Default: client.BackendTLS{
							ServerName:            "svc2.only",
							UseSystemCertificates: true,
						},
					},
				},
			},
		},
		{
			name: "certs shared across multiple services",
			setup: func(m *backendManager) {
				certRef := CACertificateRef{Namespace: "default", Name: "ca-secret", Kind: "Secret", Group: "core"}
				m.UpsertCertificate(certRef, testdata.CACertificatePEM)
				m.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "default", Name: "p1"}, BackendTLSPolicy{
					TargetRefs:      sets.NewSimpleSetOf(TargetRef{Namespace: "default", Name: "svc1", Kind: "Service", Group: "core"}),
					SubjectAltNames: sets.NewSimpleSet[string](),
					CACertificates:  sets.NewSimpleSetOf(certRef),
					Hostname:        "svc1.default",
				})
				m.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "default", Name: "p2"}, BackendTLSPolicy{
					TargetRefs:      sets.NewSimpleSetOf(TargetRef{Namespace: "default", Name: "svc2", Kind: "Service", Group: "core"}),
					SubjectAltNames: sets.NewSimpleSet[string](),
					CACertificates:  sets.NewSimpleSetOf(certRef),
					Hostname:        "svc2.default",
				})
			},
			want: client.UpsertTLSPoolRequest{
				Version:      3,
				Certificates: []client.BackendTLSCertificate{testdata.CACertificateBase64},
				Services: []client.ServiceTLS{
					{
						Name:      "svc1",
						Namespace: "default",
						Default: client.BackendTLS{
							ServerName:   "svc1.default",
							Certificates: []uint{0},
						},
					},
					{
						Name:      "svc2",
						Namespace: "default",
						Default: client.BackendTLS{
							ServerName:   "svc2.default",
							Certificates: []uint{0},
						},
					},
				},
			},
		},
		{
			name: "port-specific configs, no default",
			setup: func(m *backendManager) {
				ca := CACertificateRef{Namespace: "default", Name: "ca-secret", Kind: "Secret", Group: "core"}
				m.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "default", Name: "pol1"}, BackendTLSPolicy{
					TargetRefs: sets.NewSimpleSetOf(TargetRef{
						Namespace: "default", Name: "svc1", Group: "core", Kind: "Service", SectionName: "https",
					}),
					CACertificates:  sets.NewSimpleSetOf(ca),
					Hostname:        "443.svc1.default",
					SubjectAltNames: sets.NewSimpleSet[string](),
				})
				m.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "default", Name: "pol2"}, BackendTLSPolicy{
					TargetRefs: sets.NewSimpleSetOf(TargetRef{
						Namespace: "default", Name: "svc1", Group: "core", Kind: "Service", SectionName: "proxy",
					}),
					CACertificates:  sets.NewSimpleSetOf(ca),
					Hostname:        "8443.svc1.default",
					SubjectAltNames: sets.NewSimpleSet[string](),
				})
				m.UpsertCertificate(ca, testdata.CACertificatePEM)
				m.UpsertServicePorts(ServiceName{Namespace: "default", Name: "svc1"}, map[string]uint16{
					"https": 443,
					"proxy": 8443,
				})
			},
			want: client.UpsertTLSPoolRequest{
				Version:      4,
				Certificates: []client.BackendTLSCertificate{testdata.CACertificateBase64},
				Services: []client.ServiceTLS{
					{
						Name:      "svc1",
						Namespace: "default",
						Ports: map[uint16]client.BackendTLS{
							443: {
								ServerName:   "443.svc1.default",
								Certificates: []uint{0},
							},
							8443: {
								ServerName:   "8443.svc1.default",
								Certificates: []uint{0},
							},
						},
					},
				},
			},
		},
		{
			name: "port-specific configs with default on same policy",
			setup: func(m *backendManager) {
				ca := CACertificateRef{Namespace: "default", Name: "ca-secret", Kind: "Secret", Group: "core"}
				m.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "default", Name: "pol1"}, BackendTLSPolicy{
					TargetRefs: sets.NewSimpleSetOf(
						TargetRef{Namespace: "default", Name: "svc1", Group: "core", Kind: "Service", SectionName: "https"},
						TargetRef{Namespace: "default", Name: "svc1", Group: "core", Kind: "Service", SectionName: ""},
					),
					CACertificates:  sets.NewSimpleSetOf(ca),
					Hostname:        "svc1.default",
					SubjectAltNames: sets.NewSimpleSet[string](),
				})
				m.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "default", Name: "pol2"}, BackendTLSPolicy{
					TargetRefs: sets.NewSimpleSetOf(TargetRef{
						Namespace: "default", Name: "svc1", Group: "core", Kind: "Service", SectionName: "proxy",
					}),
					CACertificates:  sets.NewSimpleSetOf(ca),
					Hostname:        "8443.svc1.default",
					SubjectAltNames: sets.NewSimpleSet[string](),
				})
				m.UpsertCertificate(ca, testdata.CACertificatePEM)
				m.UpsertServicePorts(ServiceName{Namespace: "default", Name: "svc1"}, map[string]uint16{
					"https": 443,
					"proxy": 8443,
				})
			},
			want: client.UpsertTLSPoolRequest{
				Version:      4,
				Certificates: []client.BackendTLSCertificate{testdata.CACertificateBase64},
				Services: []client.ServiceTLS{
					{
						Name:      "svc1",
						Namespace: "default",
						Default: client.BackendTLS{
							ServerName:   "svc1.default",
							Certificates: []uint{0},
						},
						Ports: map[uint16]client.BackendTLS{
							443: {
								ServerName:   "svc1.default",
								Certificates: []uint{0},
							},
							8443: {
								ServerName:   "8443.svc1.default",
								Certificates: []uint{0},
							},
						},
					},
				},
			},
		},
		{
			name: "port-specific configs with default on separate policy",
			setup: func(m *backendManager) {
				ca := CACertificateRef{Namespace: "default", Name: "ca-secret", Kind: "Secret", Group: "core"}
				m.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "default", Name: "pol1"}, BackendTLSPolicy{
					TargetRefs: sets.NewSimpleSetOf(TargetRef{
						Namespace: "default", Name: "svc1", Group: "core", Kind: "Service", SectionName: "https",
					}),
					CACertificates:  sets.NewSimpleSetOf(ca),
					Hostname:        "443.svc1.default",
					SubjectAltNames: sets.NewSimpleSet[string](),
				})
				m.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "default", Name: "pol2"}, BackendTLSPolicy{
					TargetRefs: sets.NewSimpleSetOf(TargetRef{
						Namespace: "default", Name: "svc1", Group: "core", Kind: "Service", SectionName: "proxy",
					}),
					CACertificates:  sets.NewSimpleSetOf(ca),
					Hostname:        "8443.svc1.default",
					SubjectAltNames: sets.NewSimpleSet[string](),
				})
				m.UpsertBackendPolicy(BackendTLSPolicyName{Namespace: "default", Name: "pol3"}, BackendTLSPolicy{
					TargetRefs: sets.NewSimpleSetOf(TargetRef{
						Namespace: "default", Name: "svc1", Group: "core", Kind: "Service", SectionName: "",
					}),
					CACertificates:  sets.NewSimpleSetOf(ca),
					Hostname:        "svc1.default",
					SubjectAltNames: sets.NewSimpleSet[string](),
				})
				m.UpsertCertificate(ca, testdata.CACertificatePEM)
				m.UpsertServicePorts(ServiceName{Namespace: "default", Name: "svc1"}, map[string]uint16{
					"https": 443,
					"proxy": 8443,
				})
			},
			want: client.UpsertTLSPoolRequest{
				Version:      5,
				Certificates: []client.BackendTLSCertificate{testdata.CACertificateBase64},
				Services: []client.ServiceTLS{
					{
						Name:      "svc1",
						Namespace: "default",
						Default: client.BackendTLS{
							ServerName:   "svc1.default",
							Certificates: []uint{0},
						},
						Ports: map[uint16]client.BackendTLS{
							443: {
								ServerName:   "443.svc1.default",
								Certificates: []uint{0},
							},
							8443: {
								ServerName:   "8443.svc1.default",
								Certificates: []uint{0},
							},
						},
					},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			mgr := NewBackendTLSManager(fake.NewFakeClient(), logr.Discard(), &MockAdapter{}).(*backendManager)
			mgr.version.Store(0)
			tc.setup(mgr)

			req := mgr.SnapshotToRequest()

			if req.Version != tc.want.Version {
				t.Errorf("version = %d, wanted %d", req.Version, tc.want.Version)
			}
			slices.SortFunc(req.Services, sortServices)
			slices.SortFunc(tc.want.Services, sortServices)
			slices.SortFunc(req.Certificates, func(a, b client.BackendTLSCertificate) int { return bytes.Compare(a, b) })
			slices.SortFunc(tc.want.Certificates, func(a, b client.BackendTLSCertificate) int { return bytes.Compare(a, b) })
			if !slices.EqualFunc(req.Certificates, tc.want.Certificates, func(a, b client.BackendTLSCertificate) bool {
				return bytes.Equal(a, b)
			}) {
				t.Fatalf(`certificates = %v, wanted %v`, req.Certificates, tc.want.Certificates)
			}
			if !slices.EqualFunc(req.Services, tc.want.Services, serviceEqual) {
				t.Fatalf(`services = %+v, wanted %+v`, req.Services, tc.want.Services)
			}
		})
	}
}

func sortServices(a, b client.ServiceTLS) int {
	if a.Namespace != b.Namespace {
		return strings.Compare(a.Namespace, b.Namespace)
	}
	return strings.Compare(a.Name, b.Name)
}

func serviceEqual(a, b client.ServiceTLS) bool {
	backendTLSEqual := func(a, b client.BackendTLS) bool {
		return a.UseSystemCertificates == b.UseSystemCertificates &&
			a.ServerName == b.ServerName &&
			sets.Equal(sets.NewSimpleSetOf(a.Certificates...), sets.NewSimpleSetOf(b.Certificates...)) &&
			sets.Equal(sets.NewSimpleSetOf(a.SubjectAltNames...), sets.NewSimpleSetOf(b.SubjectAltNames...))
	}
	return a.Name == b.Name &&
		a.Namespace == b.Namespace &&
		backendTLSEqual(a.Default, b.Default) &&
		maps.EqualFunc(a.Ports, b.Ports, backendTLSEqual)
}
