package cmp

import "testing"

func TestStringMatchers(t *testing.T) {
	mustRegex := func(pattern string) StringMatcher {
		t.Helper()
		m, err := NewRegexMatcher(pattern)
		if err != nil {
			t.Fatalf("error while compiling regex: %+v, pattern=%s", err, pattern)
		}
		return m
	}

	type testCase struct {
		name string
		m    StringMatcher
		in   string
		want bool
	}
	suite := []struct {
		name  string
		tests []testCase
	}{
		{
			name: "exact",
			tests: []testCase{
				{
					name: "empty matcher matches empty input",
					m:    NewExactMatcher(""),
					in:   "",
					want: true,
				},
				{
					name: "empty matcher does not match non-empty input",
					m:    NewExactMatcher(""),
					in:   "a",
					want: false,
				},
				{
					name: "non-empty matcher does not match empty input",
					m:    NewExactMatcher("b"),
					in:   "",
					want: false,
				},
				{
					name: "same case matcher matches input",
					m:    NewExactMatcher("foobar"),
					in:   "foobar",
					want: true,
				},
				{
					name: "different case matcher does not match input",
					m:    NewExactMatcher("foobar"),
					in:   "Foobar",
					want: false,
				},
			},
		},
		{
			name: "wildcard",
			tests: []testCase{
				{
					name: "empty input fails to match",
					m:    NewWildcardMatcher(),
					in:   "",
					want: false,
				},
				{
					name: "single-character input succeeds",
					m:    NewWildcardMatcher(),
					in:   "a",
					want: true,
				},
				{
					name: "multi-character input succeeds",
					m:    NewWildcardMatcher(),
					in:   "abc",
					want: true,
				},
			},
		},
		{
			name: "suffix",
			tests: []testCase{
				{
					name: "empty input fails",
					m:    NewSuffixMatcher("suffix"),
					in:   "",
					want: false,
				},
				{
					name: "must have non-empty prefix",
					m:    NewSuffixMatcher("suffix"),
					in:   "suffix",
					want: false,
				},
				{
					name: "exact suffix and single character prefix",
					m:    NewSuffixMatcher("suffix"),
					in:   "ssuffix",
					want: true,
				},
				{
					name: "exact suffix and multi character prefix",
					m:    NewSuffixMatcher("suffix"),
					in:   "prefix.suffix",
					want: true,
				},
			},
		},
		{
			name: "regex",
			tests: []testCase{
				{
					name: "match",
					m:    mustRegex(`^/foo/bar/\d{4,}/purchases$`),
					in:   "/foo/bar/1234/purchases",
					want: true,
				},
				{
					name: "multiple eligible matches",
					m:    mustRegex(`/foo/[a-zA-Z0-9]+/bar`),
					in:   "/foo/bar/bar/foo/123/bar/foo/a/bar",
					want: true,
				},
				{
					name: "no match",
					m:    mustRegex(`^/foo/bar/\d{4,}/purchases$`),
					in:   "/foo/bar/1234/purchases/abc",
					want: false,
				},
			},
		},
	}
	for _, test := range suite {
		t.Run(test.name, func(t *testing.T) {
			for _, tc := range test.tests {
				t.Run(tc.name, func(t *testing.T) {
					got := tc.m.Matches(tc.in)
					if got != tc.want {
						t.Errorf("Matches(%+s) = %t, wanted %t", tc.in, got, tc.want)
					}
				})
			}
		})
	}
}
