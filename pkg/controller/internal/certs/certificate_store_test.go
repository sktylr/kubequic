package certs

import "testing"

func TestCertificateStoreUpsertCertificate(t *testing.T) {
	inputRef := CertificateRef{Namespace: "default", Name: "secret", Kind: "Secret", Group: "core"}
	tests := []struct {
		name        string
		initial     map[CertificateRef]certificate
		in          certificate
		wantChanged bool
	}{
		{
			name:    "empty store",
			initial: map[CertificateRef]certificate{},
			in: certificate{
				IsCA: false,
				Cert: []byte("secret cert"),
				Key:  []byte("secret key"),
			},
			wantChanged: true,
		},
		{
			name: "store has elements but none match ref",
			initial: map[CertificateRef]certificate{
				{Namespace: "default", Name: "secret1", Kind: "Secret"}: {Cert: []byte("ca-cert"), IsCA: true},
				{Namespace: "default", Name: "secret2", Kind: "Secret"}: {Cert: []byte("cert"), Key: []byte("key"), IsCA: false},
			},
			in: certificate{
				IsCA: true,
				Cert: []byte("secret cert"),
			},
			wantChanged: true,
		},
		{
			name: "element present with different content",
			initial: map[CertificateRef]certificate{
				inputRef: {Cert: []byte("old-cert"), Key: []byte("new-key"), IsCA: false},
			},
			in: certificate{
				IsCA: false,
				Cert: []byte("new-cert"),
				Key:  []byte("new-key"),
			},
			wantChanged: true,
		},
		{
			name: "element present with same content",
			initial: map[CertificateRef]certificate{
				inputRef: {Cert: []byte("new-cert"), Key: []byte("new-key"), IsCA: false},
			},
			in: certificate{
				IsCA: false,
				Cert: []byte("new-cert"),
				Key:  []byte("new-key"),
			},
			wantChanged: false,
		},
		{
			name: "ref is normalised before insert",
			initial: map[CertificateRef]certificate{
				{Namespace: inputRef.Namespace, Name: inputRef.Name, Kind: inputRef.Kind}: {
					Cert: []byte("unchanged-cert"),
					Key:  []byte("unchanged-key"),
					IsCA: false,
				},
			},
			in: certificate{
				Cert: []byte("unchanged-cert"),
				Key:  []byte("unchanged-key"),
				IsCA: false,
			},
			wantChanged: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newCertificateStore()
			for ref, cert := range tc.initial {
				s.UpsertCertificate(ref, cert)
			}

			changed := s.UpsertCertificate(inputRef, tc.in)

			if changed != tc.wantChanged {
				t.Errorf("UpsertCertificate = %t, wanted %t", changed, tc.wantChanged)
			}
			s.mu.RLock()
			cert, ok := s.certs[inputRef]
			if !ok {
				t.Fatal("cert was not present in store")
			}
			if !cert.Equal(tc.in) {
				t.Errorf("stored = %+v, wanted %+v", cert, tc.in)
			}
			s.mu.RUnlock()
		})
	}
}

func TestCertificateStoreDeleteCertificate(t *testing.T) {
	ref := CertificateRef{Namespace: "ns", Name: "tls", Kind: "Secret"}
	tests := []struct {
		name  string
		setup func(s *certificateStore)
		want  bool
	}{
		{
			name:  "empty store",
			setup: func(s *certificateStore) {},
			want:  false,
		},
		{
			name: "element already deleted",
			setup: func(s *certificateStore) {
				s.UpsertCertificate(ref, certificate{IsCA: false, Cert: []byte("cert"), Key: []byte("key")})
				s.DeleteCertificate(ref)
			},
			want: false,
		},
		{
			name: "element successfully deleted",
			setup: func(s *certificateStore) {
				s.UpsertCertificate(ref, certificate{IsCA: false, Cert: []byte("cert"), Key: []byte("key")})
			},
			want: true,
		},
		{
			name: "normalises ref correctly",
			setup: func(s *certificateStore) {
				normalisedRef := CertificateRef{
					Namespace: ref.Namespace,
					Name:      ref.Name,
					Kind:      ref.Kind,
					Group:     "core",
				}
				s.UpsertCertificate(normalisedRef, certificate{IsCA: false, Cert: []byte("cert"), Key: []byte("key")})
			},
			want: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newCertificateStore()
			tc.setup(s)

			changed := s.DeleteCertificate(ref)

			if changed != tc.want {
				t.Errorf(`DeleteCertificate(%+v) = %t, wanted %t`, ref, changed, tc.want)
			}
			s.mu.RLock()
			if _, exists := s.certs[ref]; exists {
				t.Errorf(`Expected [%+v] to be deleted, was still present`, ref)
			}
			s.mu.RUnlock()
		})
	}
}

func TestCertificateStoreGetCertificate(t *testing.T) {
	ref := CertificateRef{Namespace: "ns", Name: "tls", Kind: "Secret"}
	tests := []struct {
		name      string
		setup     func(s *certificateStore)
		want      certificate
		wantFound bool
	}{
		{
			name:      "empty store",
			setup:     func(s *certificateStore) {},
			wantFound: false,
		},
		{
			name: "element does not exist",
			setup: func(s *certificateStore) {
				s.UpsertCertificate(CertificateRef{Namespace: "foo", Name: "bar", Kind: "baz"}, certificate{})
				s.UpsertCertificate(CertificateRef{Namespace: "foo", Name: "qux", Kind: "baz"}, certificate{})
			},
			wantFound: false,
		},
		{
			name: "element exists",
			setup: func(s *certificateStore) {
				s.UpsertCertificate(ref, certificate{Cert: []byte("cert"), Key: []byte("key"), IsCA: false})
			},
			want:      certificate{Cert: []byte("cert"), Key: []byte("key"), IsCA: false},
			wantFound: true,
		},
		{
			name: "returns latest modification to element",
			setup: func(s *certificateStore) {
				s.UpsertCertificate(ref, certificate{Cert: []byte("cert"), Key: []byte("key"), IsCA: false})
				s.UpsertCertificate(ref, certificate{Cert: []byte("ca-cert"), IsCA: true})
			},
			want:      certificate{Cert: []byte("ca-cert"), IsCA: true},
			wantFound: true,
		},
		{
			name: "normalises ref before lookup",
			setup: func(s *certificateStore) {
				normalisedRef := CertificateRef{
					Namespace: ref.Namespace,
					Name:      ref.Name,
					Kind:      ref.Kind,
					Group:     "core",
				}
				s.UpsertCertificate(normalisedRef, certificate{Cert: []byte("cert"), Key: []byte("key"), IsCA: false})
			},
			want:      certificate{Cert: []byte("cert"), Key: []byte("key"), IsCA: false},
			wantFound: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newCertificateStore()
			tc.setup(s)

			got, found := s.GetCertificate(ref)

			if found != tc.wantFound {
				t.Errorf("found = %t, wanted %t", found, tc.wantFound)
			}
			if !got.Equal(tc.want) {
				t.Errorf("GetCertificate = %+v, wanted %+v", got, tc.want)
			}
		})
	}
}

func TestCertificateStoreEnsureCertificate(t *testing.T) {
	ref := CertificateRef{Namespace: "ns", Name: "name", Kind: "Secret"}
	tests := []struct {
		name  string
		setup func(s *certificateStore)
		isCA  bool
		want  certificate
	}{
		{
			name:  "empty store always inserts",
			setup: func(s *certificateStore) {},
			isCA:  true,
			want:  certificate{IsCA: true},
		},
		{
			name: "element present never modifies",
			setup: func(s *certificateStore) {
				s.UpsertCertificate(ref, certificate{IsCA: true, Cert: []byte("cert")})
			},
			isCA: false,
			want: certificate{IsCA: true, Cert: []byte("cert")},
		},
		{
			name: "element present but deleted re-inserts modifies",
			setup: func(s *certificateStore) {
				s.UpsertCertificate(ref, certificate{IsCA: true, Cert: []byte("cert")})
				s.DeleteCertificate(ref)
			},
			isCA: true,
			want: certificate{IsCA: true},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newCertificateStore()
			tc.setup(s)

			s.EnsureCertificate(ref, tc.isCA)

			cert, ok := s.GetCertificate(ref)
			if !ok {
				t.Fatal("certificate should always exist after EnsureCertificate(...)")
			}
			if !cert.Equal(tc.want) {
				t.Errorf("cert = %+v, wanted %+v", cert, tc.want)
			}
		})
	}
}

func TestCertificateStoreReadonlyClone(t *testing.T) {
	tests := []struct {
		name   string
		setup  func(s *certificateStore)
		mutate func(s *certificateStore)
		assert func(t *testing.T, clone readonlyCertificateStore)
	}{
		{
			name:  "empty store remains empty after mutation",
			setup: func(s *certificateStore) {},
			mutate: func(s *certificateStore) {
				s.UpsertCertificate(CertificateRef{Namespace: "ns", Name: "name"}, certificate{IsCA: true})
			},
			assert: func(t *testing.T, clone readonlyCertificateStore) {
				if clone.Certs.Size() != 0 {
					t.Errorf("expected empty certs, got %+v", clone.Certs)
				}
			},
		},
		{
			name: "single certificate snapshot is immutable",
			setup: func(s *certificateStore) {
				s.UpsertCertificate(CertificateRef{Namespace: "ns", Name: "name"}, certificate{IsCA: false, Key: []byte("key"), Cert: []byte("cert")})
			},
			mutate: func(s *certificateStore) {
				s.DeleteCertificate(CertificateRef{Namespace: "ns", Name: "name"})
				s.UpsertCertificate(CertificateRef{Namespace: "ns", Name: "name-2"}, certificate{IsCA: false, Key: []byte("key"), Cert: []byte("cert")})
			},
			assert: func(t *testing.T, clone readonlyCertificateStore) {
				if clone.Certs.Size() != 1 {
					t.Errorf("clone has %d certs, wanted 1", clone.Certs.Size())
				}
				cert, ok := clone.Certs.Get(CertificateRef{Namespace: "ns", Name: "name", Group: "core"})
				if !ok {
					t.Error("expected original cert to exist")
				}
				want := certificate{IsCA: false, Cert: []byte("cert"), Key: []byte("key")}
				if !cert.Equal(want) {
					t.Errorf("cert = %+v, wanted %+v", cert, want)
				}
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := newCertificateStore()
			tc.setup(s)
			clone := s.ReadonlyClone()
			tc.mutate(s)
			tc.assert(t, clone)
		})
	}
}
