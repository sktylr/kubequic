package routing

import (
	"testing"
	"time"

	"github.com/sktylr/kubequic/internal/sets"
	"github.com/sktylr/kubequic/pkg/proxy/internal/cmp"
)

func TestRuleSetMatchesHost(t *testing.T) {
	tests := []struct {
		name      string
		hostnames sets.Set[cmp.StringMatcher]
		host      string
		want      bool
	}{
		{
			name:      "nil hostnames always matches",
			hostnames: nil,
			host:      "foo",
			want:      true,
		},
		{
			name:      "empty hostnames always matches",
			hostnames: sets.NewSimpleSet[cmp.StringMatcher](),
			host:      "foo",
			want:      true,
		},
		{
			name:      "singleton hostnames with exact matching element matches",
			hostnames: sets.NewSimpleSetOf(cmp.NewExactMatcher("example.com")),
			host:      "example.com",
			want:      true,
		},
		{
			name:      "singleton hostnames with suffix matching element matches",
			hostnames: sets.NewSimpleSetOf(cmp.NewSuffixMatcher(".example.com")),
			host:      "test.example.com",
			want:      true,
		},
		{
			name:      "multi-element hostnames with exact matching element matches",
			hostnames: sets.NewSimpleSetOf(cmp.NewExactMatcher("foo.bar"), cmp.NewExactMatcher("example.com")),
			host:      "example.com",
			want:      true,
		},
		{
			name:      "multi-element hostnames with suffix matching element matches",
			hostnames: sets.NewSimpleSetOf(cmp.NewSuffixMatcher("*.org"), cmp.NewSuffixMatcher(".example.com")),
			host:      "foo.example.com",
			want:      true,
		},
		{
			name:      "singleton hostnames with exact non-matching element does not match",
			hostnames: sets.NewSimpleSetOf(cmp.NewExactMatcher("example.com")),
			host:      "example.org",
			want:      false,
		},
		{
			name:      "singleton hostnames with suffix non-matching element does not match",
			hostnames: sets.NewSimpleSetOf(cmp.NewSuffixMatcher(".example.com")),
			host:      "example.com",
			want:      false,
		},
		{
			name:      "multi-element hostnames with exact non-matching element does not match",
			hostnames: sets.NewSimpleSetOf(cmp.NewExactMatcher("foo.bar"), cmp.NewExactMatcher("example.com")),
			host:      "foo.com",
			want:      false,
		},
		{
			name:      "multi-element hostnames with suffix non-matching element does not match",
			hostnames: sets.NewSimpleSetOf(cmp.NewSuffixMatcher("*.org"), cmp.NewSuffixMatcher(".example.com")),
			host:      "foo.example.net",
			want:      false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rs := &RuleSet{Hostnames: tc.hostnames}
			got := rs.MatchesHost(tc.host)
			if got != tc.want {
				t.Errorf("MatchesHostname(%+s) = %t, wanted %t", tc.host, got, tc.want)
			}
		})
	}
}

func TestRuleSetHasGreaterPrecedence(t *testing.T) {
	tests := []struct {
		name string
		a    *RuleSet
		b    *RuleSet
		want bool
	}{
		{
			name: "a nil with b non-nil returns false",
			a:    nil,
			b:    &RuleSet{},
			want: false,
		},
		{
			name: "a nil with b nil returns false",
			a:    nil,
			b:    nil,
			want: false,
		},
		{
			name: "a non-nil with b nil returns true",
			a:    &RuleSet{},
			b:    nil,
			want: true,
		},
		{
			name: "a created earlier returns true",
			a:    &RuleSet{CreatedAt: time.Date(2026, time.January, 17, 0, 1, 2, 3, time.UTC)},
			b:    &RuleSet{CreatedAt: time.Date(2026, time.January, 17, 0, 1, 2, 4, time.UTC)},
			want: true,
		},
		{
			name: "b created earlier returns false",
			a:    &RuleSet{CreatedAt: time.Date(2026, time.January, 17, 0, 1, 2, 4, time.UTC)},
			b:    &RuleSet{CreatedAt: time.Date(2026, time.January, 17, 0, 1, 2, 3, time.UTC)},
			want: false,
		},
		{
			name: "same creation time and namespace but earlier name returns true",
			a: &RuleSet{
				CreatedAt: time.Date(2026, time.January, 17, 0, 1, 2, 3, time.UTC),
				Namespace: "default",
				Name:      "a",
			},
			b: &RuleSet{
				CreatedAt: time.Date(2026, time.January, 17, 0, 1, 2, 3, time.UTC),
				Namespace: "default",
				Name:      "b",
			},
			want: true,
		},
		{
			name: "same creation time and namespace but later name returns false",
			a: &RuleSet{
				CreatedAt: time.Date(2026, time.January, 17, 0, 1, 2, 3, time.UTC),
				Namespace: "default",
				Name:      "b",
			},
			b: &RuleSet{
				CreatedAt: time.Date(2026, time.January, 17, 0, 1, 2, 3, time.UTC),
				Namespace: "default",
				Name:      "a",
			},
			want: false,
		},
		{
			name: "same creation time and earlier namespace returns true",
			a: &RuleSet{
				CreatedAt: time.Date(2026, time.January, 17, 0, 1, 2, 3, time.UTC),
				Namespace: "default",
				Name:      "b",
			},
			b: &RuleSet{
				CreatedAt: time.Date(2026, time.January, 17, 0, 1, 2, 3, time.UTC),
				Namespace: "e",
				Name:      "a",
			},
			want: true,
		},
		{
			name: "same creation time and later namespace returns false",
			a: &RuleSet{
				CreatedAt: time.Date(2026, time.January, 17, 0, 1, 2, 3, time.UTC),
				Namespace: "e",
				Name:      "a",
			},
			b: &RuleSet{
				CreatedAt: time.Date(2026, time.January, 17, 0, 1, 2, 3, time.UTC),
				Namespace: "default",
				Name:      "b",
			},
			want: false,
		},
		{
			name: "identical returns false",
			a: &RuleSet{
				CreatedAt: time.Date(2026, time.January, 17, 0, 1, 2, 3, time.UTC),
				Namespace: "default",
				Name:      "a",
			},
			b: &RuleSet{
				CreatedAt: time.Date(2026, time.January, 17, 0, 1, 2, 3, time.UTC),
				Namespace: "default",
				Name:      "a",
			},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.a.HasGreaterPrecedence(tc.b)
			if got != tc.want {
				t.Errorf("HasGreaterPrecedence(...) = %t, wanted %t", got, tc.want)
			}
		})
	}
}
