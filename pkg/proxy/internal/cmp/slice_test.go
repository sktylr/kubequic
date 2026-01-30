package cmp

import "testing"

func TestSliceMatchers(t *testing.T) {
	type testCase struct {
		name string
		m    SliceMatcher[string]
		in   []string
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
					name: "empty list matches",
					m:    NewExactSliceMatcher([]string{}),
					in:   []string{},
					want: true,
				},
				{
					name: "single element list with same element matches",
					m:    NewExactSliceMatcher([]string{"match"}),
					in:   []string{"match"},
					want: true,
				},
				{
					name: "single element list with different element does not match",
					m:    NewExactSliceMatcher([]string{"no match"}),
					in:   []string{"match"},
					want: false,
				},
				{
					name: "multi-element list with same elements in same order matches",
					m:    NewExactSliceMatcher([]string{"1", "2", "3", "match"}),
					in:   []string{"1", "2", "3", "match"},
					want: true,
				},
				{
					name: "multi-element list with same elements in different order does not match",
					m:    NewExactSliceMatcher([]string{"1", "2", "3", "match"}),
					in:   []string{"match", "1", "2", "3"},
					want: false,
				},
				{
					name: "multi-element list with same elements except one does not match",
					m:    NewExactSliceMatcher([]string{"1", "2", "3", "match"}),
					in:   []string{"1", "2", "4", "match"},
					want: false,
				},
				{
					name: "multi-element list with same elements missing one does not match",
					m:    NewExactSliceMatcher([]string{"1", "2", "3", "match"}),
					in:   []string{"1", "2", "4"},
					want: false,
				},
			},
		},
		{
			name: "prefix",
			tests: []testCase{
				{
					name: "empty slice matches empty slice",
					m:    NewPrefixSliceMatcher([]string{}),
					in:   []string{},
					want: true,
				},
				{
					name: "empty slice matches any non-empty slice",
					m:    NewPrefixSliceMatcher([]string{}),
					in:   []string{"non", "empty"},
					want: true,
				},
				{
					name: "matches when input exactly matches prefix",
					m:    NewPrefixSliceMatcher([]string{"a", "prefix"}),
					in:   []string{"a", "prefix"},
					want: true,
				},
				{
					name: "matches when input has correct prefix and a suffix",
					m:    NewPrefixSliceMatcher([]string{"wants", "prefix"}),
					in:   []string{"wants", "prefix", "matcher"},
					want: true,
				},
				{
					name: "does not match when input shorter than prefix",
					m:    NewPrefixSliceMatcher([]string{"a", "long", "prefix"}),
					in:   []string{"a", "long"},
					want: false,
				},
				{
					name: "does not match when input does not equal prefix",
					m:    NewPrefixSliceMatcher([]string{"a", "long", "prefix"}),
					in:   []string{"a", "short", "prefix", "no", "match"},
					want: false,
				},
			},
		},
	}

	for _, s := range suite {
		t.Run(s.name, func(t *testing.T) {
			for _, tc := range s.tests {
				t.Run(tc.name, func(t *testing.T) {
					got := tc.m.Matches(tc.in)
					if got != tc.want {
						t.Errorf("Matches(...) = %t, wanted %t", got, tc.want)
					}
				})
			}
		})
	}
}
