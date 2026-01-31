package cmp

import (
	"errors"
	"regexp"
	"strings"
)

var ErrRegexPatternInvalid = errors.New("cmp: regex pattern is invalid")

// StringMatcher defines an interface to use for comparing strings.
type StringMatcher = Matcher[string]

type suffixMatcher struct {
	s string
}

type regexMatcher struct {
	re *regexp.Regexp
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

// NewRegexMatcher returns a matcher that returns true if the input matches the
// given regular expression pattern. An error is returned if the pattern cannot
// be compiled.
func NewRegexMatcher(pattern string) (StringMatcher, error) {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, errors.Join(ErrRegexPatternInvalid, err)
	}
	return &regexMatcher{re: re}, nil
}

func (m *suffixMatcher) Matches(s string) bool {
	pre, has := strings.CutSuffix(s, m.s)
	return has && len(pre) > 0
}

func (m *regexMatcher) Matches(s string) bool {
	return m.re.MatchString(s)
}
