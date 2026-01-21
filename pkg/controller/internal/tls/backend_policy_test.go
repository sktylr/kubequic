package tls

import (
	"strings"
	"testing"
	"time"
)

type namedPolicy struct {
	name   string
	policy BackendTLSPolicy
}

func TestPolicyHasGreaterPrecedence(t *testing.T) {
	variants := []struct {
		name string
		toA  func(string) string
		toB  func(string) string
	}{
		{
			name: "lower-lower",
			toA:  strings.ToLower,
			toB:  strings.ToLower,
		},
		{
			name: "lower-upper",
			toA:  strings.ToLower,
			toB:  strings.ToUpper,
		},
		{
			name: "upper-lower",
			toA:  strings.ToUpper,
			toB:  strings.ToLower,
		},
		{
			name: "upper-upper",
			toA:  strings.ToUpper,
			toB:  strings.ToUpper,
		},
	}
	tests := []struct {
		name string
		a    namedPolicy
		b    namedPolicy
		want bool
	}{
		{
			name: `"a" has strictly earlier creation time`,
			a:    namedPolicy{name: "same name", policy: BackendTLSPolicy{CreatedAt: time.Date(2025, time.December, 23, 13, 11, 0, 0, time.UTC)}},
			b:    namedPolicy{name: "same name", policy: BackendTLSPolicy{CreatedAt: time.Date(2025, time.December, 23, 13, 11, 0, 1, time.UTC)}},
			want: true,
		},
		{
			name: `"a" has strictly later creation time`,
			a:    namedPolicy{name: "same name", policy: BackendTLSPolicy{CreatedAt: time.Date(2025, time.December, 23, 13, 11, 0, 1, time.UTC)}},
			b:    namedPolicy{name: "same name", policy: BackendTLSPolicy{CreatedAt: time.Date(2025, time.December, 23, 13, 11, 0, 0, time.UTC)}},
			want: false,
		},
		{
			name: `"a" has strictly later creation time and strictly earlier name lexicographically`,
			a:    namedPolicy{name: "a", policy: BackendTLSPolicy{CreatedAt: time.Date(2025, time.December, 23, 13, 11, 0, 1, time.UTC)}},
			b:    namedPolicy{name: "b", policy: BackendTLSPolicy{CreatedAt: time.Date(2025, time.December, 23, 13, 11, 0, 0, time.UTC)}},
			want: false,
		},
		{
			name: `same creation time, "a" has strictly earlier name lexicographically`,
			a:    namedPolicy{name: "a", policy: BackendTLSPolicy{CreatedAt: time.Date(2025, time.December, 23, 13, 11, 0, 0, time.UTC)}},
			b:    namedPolicy{name: "b", policy: BackendTLSPolicy{CreatedAt: time.Date(2025, time.December, 23, 13, 11, 0, 0, time.UTC)}},
			want: true,
		},
		{
			name: `same creation time, "a" has strictly later name lexicographically`,
			a:    namedPolicy{name: "baz", policy: BackendTLSPolicy{CreatedAt: time.Date(2025, time.December, 23, 13, 11, 0, 0, time.UTC)}},
			b:    namedPolicy{name: "bar", policy: BackendTLSPolicy{CreatedAt: time.Date(2025, time.December, 23, 13, 11, 0, 0, time.UTC)}},
			want: false,
		},
		{
			name: "same creation time, same name",
			a:    namedPolicy{name: "same name", policy: BackendTLSPolicy{CreatedAt: time.Date(2025, time.December, 23, 13, 11, 0, 0, time.UTC)}},
			b:    namedPolicy{name: "same name", policy: BackendTLSPolicy{CreatedAt: time.Date(2025, time.December, 23, 13, 11, 0, 0, time.UTC)}},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for _, variant := range variants {
				t.Run(variant.name, func(t *testing.T) {
					a := variant.toA(tc.a.name)
					b := variant.toB(tc.b.name)
					got := policyHasGreaterPrecedence(a, tc.a.policy, b, tc.b.policy)
					if got != tc.want {
						t.Errorf(`policyHasGreaterPrecedence = %t, wanted %t`, got, tc.want)
					}
				})
			}
		})
	}
}
