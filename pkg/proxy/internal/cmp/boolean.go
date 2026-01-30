package cmp

type booleanOrMatcher[T any] struct {
	ms []matcher[T]
}

type booleanAndMatcher[T any] struct {
	ms []matcher[T]
}

// NewBooleanOrMatcher returns a composite matcher that returns true if any of
// the given matcher match the input.
func NewBooleanOrMatcher[T any](matches []matcher[T]) matcher[T] {
	return &booleanOrMatcher[T]{ms: matches}
}

// NewBooleanAndMatcher returns a composite matcher that returns true if all of
// the given matcher match the input. An empty matchers list returns false.
func NewBooleanAndMatcher[T any](matches []matcher[T]) matcher[T] {
	return &booleanAndMatcher[T]{ms: matches}
}

func (m *booleanOrMatcher[T]) Matches(t T) bool {
	for _, matcher := range m.ms {
		if matcher.Matches(t) {
			return true
		}
	}
	return false
}

func (m *booleanAndMatcher[T]) Matches(t T) bool {
	for _, matcher := range m.ms {
		if !matcher.Matches(t) {
			return false
		}
	}
	return len(m.ms) > 0
}
