package cmp

import "slices"

type SliceMatcher[T any] = Matcher[[]T]

type exactSliceMatcher[T comparable] struct {
	want []T
}

type prefixSliceMatcher[T comparable] struct {
	size  int
	exact SliceMatcher[T]
}

// NewExactSliceMatcher returns a matcher that operates over slices, requiring
// that the input slice matches exactly the content of the given slice.
func NewExactSliceMatcher[T comparable](want []T) SliceMatcher[T] {
	return &exactSliceMatcher[T]{want: want}
}

// NewPrefixSliceMatcher returns a matcher that requires that the input has at
// least the given prefix to match. It accepts the input where it exactly
// matches the given prefix.
func NewPrefixSliceMatcher[T comparable](prefix []T) SliceMatcher[T] {
	return &prefixSliceMatcher[T]{
		size:  len(prefix),
		exact: NewExactSliceMatcher(prefix),
	}
}

func (m *exactSliceMatcher[T]) Matches(s []T) bool {
	return slices.Equal(s, m.want)
}

func (m *prefixSliceMatcher[T]) Matches(s []T) bool {
	if len(s) < m.size {
		return false
	}
	return m.exact.Matches(s[:m.size])
}
