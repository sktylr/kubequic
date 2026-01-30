package cmp

type matcher[T any] interface {
	// Matches determines whether the given value matches the [matcher]'s
	// rules.
	Matches(T) bool
}

type exactMatcher[T comparable] struct {
	t T
}

// NewExactMatcher returns a matcher that only matches exactly against the
// given value.
func NewExactMatcher[T comparable](t T) matcher[T] {
	return &exactMatcher[T]{t: t}
}

func (m *exactMatcher[T]) Matches(t T) bool {
	return m.t == t
}
