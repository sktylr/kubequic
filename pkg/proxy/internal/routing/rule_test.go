package routing

import (
	"strings"
	"testing"
)

func TestRuleBestMatch(t *testing.T) {
	tests := []struct {
		name  string
		setup func() (matches []*match, want *match)
		input routingContext
	}{
		{
			name: "should prioritise exact path match over prefix match",
			setup: func() (matches []*match, want *match) {
				want = newMatch(newExactPathMatcher("/foo/bar/baz"))
				matches = []*match{
					newMatch(newExactPathMatcher("/foo/bar")),
					newMatch(newPrefixPathMatcher("/foo/bar/baz")),
					newMatch(newPrefixPathMatcher("/foo")),
					want,
					newMatch(newPrefixPathMatcher("/foo/bar")),
					newMatch(newExactPathMatcher("/foo/bar/baz/qux")),
				}
				return matches, want
			},
			input: routingContext{PathContext: pathContextFromRaw("/foo/bar/baz")},
		},
		{
			name: "should prioritise exact path match over regex match",
			setup: func() (matches []*match, want *match) {
				re1, _ := newRegexPathMatcher(`^/foo/[a-z]+$`)
				re2, _ := newRegexPathMatcher("[a-z/]+")
				want = newMatch(newExactPathMatcher("/foo/bar"))
				matches = []*match{
					newMatch(re1),
					want,
					newMatch(re2),
				}
				return matches, want
			},
			input: routingContext{PathContext: pathContextFromRaw("/foo/bar")},
		},
		{
			name: "should prioritise prefix path match over regex match",
			setup: func() (matches []*match, want *match) {
				re1, _ := newRegexPathMatcher(`^/foo/[a-z]+/abc$`)
				re2, _ := newRegexPathMatcher("[a-z/]+")
				want = newMatch(newPrefixPathMatcher("/foo/bar"))
				matches = []*match{
					newMatch(re1),
					want,
					newMatch(re2),
				}
				return matches, want
			},
			input: routingContext{PathContext: pathContextFromRaw("/foo/bar/abc")},
		},
		{
			name: "should prioritise longer prefix path match over shorter prefix match",
			setup: func() (matches []*match, want *match) {
				want = newMatch(newPrefixPathMatcher("/a/long/prefix/match"))
				matches = []*match{
					newMatch(newPrefixPathMatcher("/a/long/prefix")),
					newMatch(newPrefixPathMatcher("/a/long/prefix")),
					want,
					newMatch(newPrefixPathMatcher("/a/long")),
					newMatch(newPrefixPathMatcher("a")),
				}
				return matches, want
			},
			input: routingContext{PathContext: pathContextFromRaw("/a/long/prefix/match/confirmed")},
		},
		{
			name: "should select regex path match if no exact or prefix match",
			setup: func() (matches []*match, want *match) {
				re, _ := newRegexPathMatcher(`^/foo/match/\d{4,}[a-z]+/bar$`)
				want = newMatch(re)
				matches = []*match{
					newMatch(newPrefixPathMatcher("/foo/match/1234")),
					newMatch(newExactPathMatcher("/foo/match")),
					want,
					newMatch(newPrefixPathMatcher("/no/match")),
				}
				return matches, want
			},
			input: routingContext{PathContext: pathContextFromRaw("/foo/match/1234abc/bar")},
		},
		{
			name: "should prioritise first regex path match over second regex match",
			setup: func() (matches []*match, want *match) {
				re1, _ := newRegexPathMatcher(`^/foo/bar/[a-z]{3,4}/baz$`)
				want = newMatch(re1)
				re2, _ := newRegexPathMatcher(`^/foo/bar/bar/baz`)
				matches = []*match{
					want,
					newMatch(re2),
				}
				return matches, want
			},
			input: routingContext{PathContext: pathContextFromRaw("/foo/bar/bar/baz")},
		},
		{
			name: "should not select anything when matches are empty",
			setup: func() (matches []*match, want *match) {
				return []*match{}, nil
			},
			input: routingContext{PathContext: pathContextFromRaw("/")},
		},
		{
			name: "should allow prefix path matches to exactly match",
			setup: func() (matches []*match, want *match) {
				matches = []*match{newMatch(newPrefixPathMatcher("/match/this/prefix"))}
				return matches, matches[0]
			},
			input: routingContext{PathContext: pathContextFromRaw("/match/this/prefix")},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			matches, want := tc.setup()
			r := rule{Matches: matches}

			best, found := r.BestMatch(tc.input)

			if found != (want != nil) {
				t.Fatalf("found = %t, wanted %t", found, want != nil)
			}
			if found && best != want {
				t.Errorf("best = %+v@%X, wanted %+v@%X", *best, &best, *want, &want)
			}
		})
	}
}

func newMatch(p *pathMatcher) *match {
	return &match{Path: p}
}

func pathContextFromRaw(s string) pathContext {
	if !strings.HasPrefix(s, "/") {
		s = "/" + s
	}
	return pathContext{
		Segments: strings.Split(s, "/"),
		Raw:      s,
	}
}
