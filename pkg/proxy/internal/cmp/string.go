package cmp

import "strings"

// StringMatcher defines an interface to use for comparing strings.
type StringMatcher = matcher[string]

type suffixMatcher struct {
	s string
}

// NewWildcardMatcher returns a [StringMatcher] that matches against any
// non-empty input.
func NewWildcardMatcher() StringMatcher {
	return NewSuffixMatcher("")
}

// NewSuffixMatcher returns a [StringMatcher] that matches against a string
// with the given suffix and non-empty prefix. For example, given a suffix
// "foo", the input "bar-foo" will match but "foo" itself will not.
func NewSuffixMatcher(s string) StringMatcher {
	return &suffixMatcher{s: s}
}

func (m *suffixMatcher) Matches(s string) bool {
	pre, has := strings.CutSuffix(s, m.s)
	return has && len(pre) > 0
}
