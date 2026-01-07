package cmp

// Matcher defines an interface to use for comparing strings.
type Matcher interface {
	// Matches determines whether the given string matches the [Matcher]'s
	// rules.
	Matches(string) bool
}

type exactMatcher struct {
	s string
}

type wildcardMatcher struct{}

// NewExactMatcher returns a matcher that only matches exactly against the
// given string.
func NewExactMatcher(s string) Matcher {
	return &exactMatcher{s: s}
}

// NewWildcardMatcher returns a [Matcher] that matches against any non-empty
// input.
func NewWildcardMatcher() Matcher {
	return &wildcardMatcher{}
}

func (m *exactMatcher) Matches(s string) bool {
	return m.s == s
}

func (m *wildcardMatcher) Matches(s string) bool {
	return s != ""
}
