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

// NewExactMatcher returns a matcher that only matches exactly against the
// given string.
func NewExactMatcher(s string) Matcher {
	return &exactMatcher{s: s}
}

func (m *exactMatcher) Matches(s string) bool {
	return m.s == s
}
