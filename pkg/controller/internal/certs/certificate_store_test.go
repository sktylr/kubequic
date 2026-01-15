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
