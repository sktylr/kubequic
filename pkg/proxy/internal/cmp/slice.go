package cmp

import "slices"

type SliceMatcher[T any] = matcher[[]T]

type exactSliceMatcher[T comparable] struct {
	want []T
}

// NewExactSliceMatcher returns a matcher that operates over slices, requiring
// that the input slice matches exactly the content of the given slice.
func NewExactSliceMatcher[T comparable](want []T) SliceMatcher[T] {
	return &exactSliceMatcher[T]{want: want}
}

func (m *exactSliceMatcher[T]) Matches(s []T) bool {
	return slices.Equal(s, m.want)
}
