package cmp

import "testing"

type noopTrueMatcher[T any] struct{}

func (m *noopTrueMatcher[T]) Matches(_ T) bool {
	return true
}

func TestBooleanMatchers(t *testing.T) {
	type testCase struct {
		name string
		m    matcher[int]
		in   int
		want bool
	}
	suite := []struct {
		name  string
		tests []testCase
	}{
		{
			name: "or",
			tests: []testCase{
				{
					name: "empty conditions returns false",
					m:    NewBooleanOrMatcher([]matcher[int]{}),
					in:   10,
					want: false,
				},
				{
					name: "singleton condition failing returns false",
					m: NewBooleanOrMatcher([]matcher[int]{
						NewExactMatcher(11),
					}),
					in:   10,
					want: false,
				},
				{
					name: "singleton condition passing returns true",
					m: NewBooleanOrMatcher([]matcher[int]{
						NewExactMatcher(10),
					}),
					in:   10,
					want: true,
				},
				{
					name: "no matches in multi-element condition returns false",
					m: NewBooleanOrMatcher([]matcher[int]{
						NewExactMatcher(11),
						NewExactMatcher(12),
						NewExactMatcher(9),
					}),
					in:   10,
					want: false,
				},
				{
					name: "one match in multi-element condition returns true",
					m: NewBooleanOrMatcher([]matcher[int]{
						NewExactMatcher(10),
						NewExactMatcher(12),
						NewExactMatcher(9),
					}),
					in:   10,
					want: true,
				},
				{
					name: "multiple matches in multi-element condition returns true",
					m: NewBooleanOrMatcher([]matcher[int]{
						NewExactMatcher(10),
						NewExactMatcher(12),
						NewExactMatcher(10),
					}),
					in:   10,
					want: true,
				},
				{
					name: "supports recursive composition",
					m: NewBooleanOrMatcher([]matcher[int]{
						NewExactMatcher(9),
						NewBooleanOrMatcher([]matcher[int]{
							NewExactMatcher(10),
							NewExactMatcher(11),
						}),
					}),
					in:   10,
					want: true,
				},
			},
		},
		{
			name: "and",
			tests: []testCase{
				{
					name: "returns false when no conditions supplied",
					m:    NewBooleanAndMatcher([]matcher[int]{}),
					in:   2,
					want: false,
				},
				{
					name: "singleton condition failing returns false",
					m: NewBooleanOrMatcher([]matcher[int]{
						NewExactMatcher(4),
					}),
					in:   3,
					want: false,
				},
				{
					name: "singleton condition passing returns true",
					m: NewBooleanOrMatcher([]matcher[int]{
						NewExactMatcher(4),
					}),
					in:   4,
					want: true,
				},
				{
					name: "both conditions matching returns true",
					m: NewBooleanAndMatcher([]matcher[int]{
						NewExactMatcher(4),
						&noopTrueMatcher[int]{},
					}),
					in:   4,
					want: true,
				},
				{
					name: "single condition matching in multi-condition expression returns false",
					m: NewBooleanAndMatcher([]matcher[int]{
						NewExactMatcher(5),
						&noopTrueMatcher[int]{},
					}),
					in:   4,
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
						t.Errorf("Matches(%+v) = %t, wanted %t", tc.in, got, tc.want)
					}
				})
			}
		})
	}
}
