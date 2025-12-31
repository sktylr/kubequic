package sets

type simpleSet[T comparable] struct {
	m map[T]struct{}
}

// NewSimpleSetOf creates a new set of the given type and inserts the provided
// elements.
func NewSimpleSetOf[T comparable](elems ...T) Set[T] {
	s := NewSimpleSet[T]()
	for _, v := range elems {
		s.Add(v)
	}
	return s
}

// NewSimpleSet creates an empty set of the given type.
func NewSimpleSet[T comparable]() Set[T] {
	return &simpleSet[T]{m: make(map[T]struct{})}
}

func (s *simpleSet[T]) Add(t T) {
	s.m[t] = struct{}{}
}

func (s *simpleSet[T]) Contains(t T) bool {
	_, exists := s.m[t]
	return exists
}

func (s *simpleSet[T]) Remove(t T) {
	delete(s.m, t)
}

func (s *simpleSet[T]) ToSlice() []T {
	res := make([]T, 0, len(s.m))
	s.ForEach(func(t T) {
		res = append(res, t)
	})
	return res
}

func (s *simpleSet[T]) ForEach(fn func(T)) {
	s.ForEachUntil(func(t T) bool {
		fn(t)
		return false
	})
}

func (s *simpleSet[T]) ForEachUntil(fn func(T) bool) {
	for k := range s.m {
		if fn(k) {
			return
		}
	}
}

func (s *simpleSet[T]) Size() uint {
	return uint(len(s.m))
}

// equal checks two [simpleSet]s for equality by elements. It is assumed
// that the caller has already checked that both s and other are non-nil.
func (s *simpleSet[T]) equal(other *simpleSet[T]) bool {
	if len(s.m) != len(other.m) {
		return false
	}

	for k := range s.m {
		if _, exists := other.m[k]; !exists {
			return false
		}
	}

	return true
}
