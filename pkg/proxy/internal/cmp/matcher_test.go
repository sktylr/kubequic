package cmp

import "testing"

func TestExactMatcher(t *testing.T) {
	tests := []struct {
		name string
		m    Matcher
		in   string
		want bool
	}{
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
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.m.Matches(tc.in)
			if got != tc.want {
				t.Errorf("Matches(%s) = %t, wanted %t", tc.in, got, tc.want)
			}
		})
	}
}
