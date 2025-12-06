package tls

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"maps"
	"math/big"
	"testing"
	"time"

	"github.com/sktylr/kubequic/internal/sets"
)

type MockAdapter struct {
	OnBackendChangeCalled uint
}

func (m *MockAdapter) OnBackendChange() {
	m.OnBackendChangeCalled++
}

func TestUpsertBackend(t *testing.T) {
	refA := CACertificateRef{Namespace: "ns1", Name: "caA"}
	refB := CACertificateRef{Namespace: "ns1", Name: "caB"}
	tests := []struct {
		name         string
		initial      map[string]BackendTLS
		namespace    string
		key          string
		newValue     BackendTLS
		wantChanged  bool
		wantFinalVal BackendTLS
	}{
		{
			name:         "insert new backend",
			initial:      map[string]BackendTLS{},
			namespace:    "default",
			key:          "svc1",
			newValue:     BackendTLS{Hostname: "example.com"},
			wantChanged:  true,
			wantFinalVal: BackendTLS{Hostname: "example.com"},
		},
		{
			name: "no change when all fields identical",
			initial: map[string]BackendTLS{
				"default/svc1": {
					Hostname:        "example.com",
					SubjectAltNames: sets.NewSetOf("a.example.com", "b.example.com"),
					CACertificates:  sets.NewSetOf(refA),
				},
			},
			namespace: "default",
			key:       "svc1",
			newValue: BackendTLS{
				Hostname:        "example.com",
				SubjectAltNames: sets.NewSetOf("a.example.com", "b.example.com"),
				CACertificates:  sets.NewSetOf(refA),
			},
			wantChanged: false,
			wantFinalVal: BackendTLS{
				Hostname:        "example.com",
				SubjectAltNames: sets.NewSetOf("a.example.com", "b.example.com"),
				CACertificates:  sets.NewSetOf(refA),
			},
		},
		{
			name: "hostname differs",
			initial: map[string]BackendTLS{
				"default/svc1": {Hostname: "old.example.com"},
			},
			namespace:   "default",
			key:         "svc1",
			newValue:    BackendTLS{Hostname: "new.example.com"},
			wantChanged: true,
			wantFinalVal: BackendTLS{
				Hostname: "new.example.com",
			},
		},
		{
			name: "subjectAltNames grows by 1 element",
			initial: map[string]BackendTLS{
				"default/svc1": {SubjectAltNames: sets.NewSetOf("a.example.com")},
			},
			namespace: "default",
			key:       "svc1",
			newValue: BackendTLS{
				SubjectAltNames: sets.NewSetOf("a.example.com", "b.example.com"),
			},
			wantChanged: true,
			wantFinalVal: BackendTLS{
				SubjectAltNames: sets.NewSetOf("a.example.com", "b.example.com"),
			},
		},
		{
			name: "CA certificates change changed",
			initial: map[string]BackendTLS{
				"default/svc1": {CACertificates: sets.NewSetOf(refA)},
			},
			namespace:   "default",
			key:         "svc1",
			newValue:    BackendTLS{CACertificates: sets.NewSetOf(refA, refB)},
			wantChanged: true,
			wantFinalVal: BackendTLS{
				CACertificates: sets.NewSetOf(refA, refB),
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			adapter := &MockAdapter{}
			store := NewCACertificateStore(adapter)

			store.mu.Lock()
			maps.Copy(store.services, tc.initial)
			store.mu.Unlock()

			store.UpsertBackend(tc.namespace, tc.key, tc.newValue)

			callbackInvoked := adapter.OnBackendChangeCalled == 1
			if callbackInvoked != tc.wantChanged {
				t.Fatalf("UpsertBackend callback invoked = %v, want %v",
					callbackInvoked, tc.wantChanged)
			}

			store.mu.RLock()
			got, ok := store.services[tc.namespace+"/"+tc.key]
			store.mu.RUnlock()

			if !ok {
				t.Fatalf("expected backend to exist at key %q", tc.key)
			}
			if got.Hostname != tc.wantFinalVal.Hostname ||
				(got.CACertificates != nil && !got.CACertificates.Equal(tc.wantFinalVal.CACertificates)) ||
				(got.SubjectAltNames != nil && !got.SubjectAltNames.Equal(tc.wantFinalVal.SubjectAltNames)) {
				t.Fatalf("stored backend = %+v, want %+v", got, tc.wantFinalVal)
			}
		})
	}
}

func TestDeleteBackend(t *testing.T) {
	tests := []struct {
		name         string
		key          string
		namespace    string
		initial      func(m *MockAdapter) *CACertificateStore
		wantDeletion bool
	}{
		{
			name:      "empty store",
			key:       "foo",
			namespace: "ns",
			initial: func(m *MockAdapter) *CACertificateStore {
				return NewCACertificateStore(m)
			},
			wantDeletion: false,
		},
		{
			name:      "element already deleted",
			key:       "foo",
			namespace: "ns",
			initial: func(m *MockAdapter) *CACertificateStore {
				s := NewCACertificateStore(m)
				s.UpsertBackend("ns", "foo", BackendTLS{})
				s.DeleteBackend("ns", "foo")
				return s
			},
			wantDeletion: false,
		},
		{
			name:      "element successfully deleted",
			key:       "foo",
			namespace: "ns",
			initial: func(m *MockAdapter) *CACertificateStore {
				s := NewCACertificateStore(m)
				s.UpsertBackend("ns", "foo", BackendTLS{})
				return s
			},
			wantDeletion: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			adapter := &MockAdapter{}
			store := tc.initial(adapter)
			callsBefore := adapter.OnBackendChangeCalled

			store.DeleteBackend(tc.namespace, tc.key)

			changed := adapter.OnBackendChangeCalled == callsBefore+1
			if changed != tc.wantDeletion {
				t.Errorf(`DeleteBackend(%s, %s) = %t, wanted %t`, tc.namespace, tc.key, changed, tc.wantDeletion)
			}

			store.mu.RLock()
			if _, exists := store.services[tc.namespace+"/"+tc.key]; exists {
				t.Errorf(`Expected [%s/%s] to be deleted, was still present`, tc.namespace, tc.key)
			}
			store.mu.RUnlock()
		})
	}
}

func TestIsCACertificateValid(t *testing.T) {
	makeTestCert := func(isCA bool, notBefore, notAfter time.Time) []byte {
		priv, _ := rsa.GenerateKey(rand.Reader, 2048)
		template := &x509.Certificate{
			SerialNumber:          big.NewInt(1),
			Subject:               pkix.Name{CommonName: "test"},
			NotBefore:             notBefore,
			NotAfter:              notAfter,
			IsCA:                  isCA,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		}
		der, _ := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)

		var buf bytes.Buffer
		pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: der})
		return buf.Bytes()
	}

	now := time.Now()
	validCA := makeTestCert(true, now.Add(-time.Hour), now.Add(time.Hour))
	expiredCA := makeTestCert(true, now.Add(-2*time.Hour), now.Add(-time.Hour))
	notYetCA := makeTestCert(true, now.Add(time.Hour), now.Add(2*time.Hour))
	nonCA := makeTestCert(false, now.Add(-time.Hour), now.Add(time.Hour))

	tests := []struct {
		name     string
		raw      []byte
		expected bool
	}{
		{
			name:     "valid CA certificate",
			raw:      validCA,
			expected: true,
		},
		{
			name:     "expired CA certificate",
			raw:      expiredCA,
			expected: false,
		},
		{
			name:     "not yet valid CA certificate",
			raw:      notYetCA,
			expected: false,
		},
		{
			name:     "non-CA certificate",
			raw:      nonCA,
			expected: false,
		},
		{
			name:     "malformed PEM",
			raw:      []byte("this is not PEM"),
			expected: false,
		},
		{
			name:     "valid CA certificate with trailing PEM (rest non-empty)",
			raw:      append(validCA, []byte("-----BEGIN FOO-----\nabc\n-----END FOO-----\n")...),
			expected: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := IsCACertificateValid(tc.raw)
			if got != tc.expected {
				t.Fatalf("IsCACertificateValid(...) = %v; want %v", got, tc.expected)
			}
		})
	}
}

func TestIsWatchedCertificateRef(t *testing.T) {
	tests := []struct {
		name  string
		state map[CACertificateRef]*Certificate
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
			state: map[CACertificateRef]*Certificate{
				{Namespace: "default", Name: "secret", Kind: "Secret"}: {raw: []byte("my-secret")},
			},
			ref:  CACertificateRef{Namespace: "default", Name: "secret", Kind: "Secret"},
			want: true,
		},
		{
			name: "single element in cert store, no match",
			state: map[CACertificateRef]*Certificate{
				{Namespace: "default", Name: "secret", Kind: "Secret"}: {raw: []byte("my-secret")},
			},
			ref:  CACertificateRef{Namespace: "default", Name: "other-secret", Kind: "Secret"},
			want: false,
		},
		{
			name: "multiple elements in cert store, matches",
			state: map[CACertificateRef]*Certificate{
				{Namespace: "default", Name: "secret", Kind: "Secret"}:   {raw: []byte("my-secret")},
				{Namespace: "default", Name: "secret-2", Kind: "Secret"}: {raw: []byte("my-second-secret")},
			},
			ref:  CACertificateRef{Namespace: "default", Name: "secret", Kind: "Secret"},
			want: true,
		},
		{
			name: "multiple elements in cert store, no match",
			state: map[CACertificateRef]*Certificate{
				{Namespace: "default", Name: "secret", Kind: "Secret"}:   {raw: []byte("my-secret")},
				{Namespace: "default", Name: "secret-2", Kind: "Secret"}: {raw: []byte("my-second-secret")},
			},
			ref:  CACertificateRef{Namespace: "default", Name: "other-secret", Kind: "Secret"},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			store := NewCACertificateStore(&MockAdapter{})
			store.mu.Lock()
			maps.Copy(store.certs, tc.state)
			store.mu.Unlock()

			got := store.IsWatchedCertificateRef(tc.ref)

			if got != tc.want {
				t.Errorf(`IsWatchedCertificate(...) = %t, wanted %t`, got, tc.want)
			}
		})
	}
}
