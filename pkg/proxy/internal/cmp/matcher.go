package cmp

import "strings"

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

type suffixMatcher struct {
	s string
}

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

// NewSuffixMatcher returns a [Matcher] that matches against a string with the
// given suffix and non-empty prefix. For example, given a suffix "foo", the
// input "bar-foo" will match but "foo" itself will not.
func NewSuffixMatcher(s string) Matcher {
	return &suffixMatcher{s: s}
}

func (m *exactMatcher) Matches(s string) bool {
	return m.s == s
}

func (m *wildcardMatcher) Matches(s string) bool {
	return s != ""
}

func (m *suffixMatcher) Matches(s string) bool {
	pre, has := strings.CutSuffix(s, m.s)
	return has && len(pre) > 0
}
