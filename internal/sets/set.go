package sets

import "sync"

// Type Set is a data structure that allows for O(1) lookup, insertion and
// deletion in the average case, and stores homogenous data.
type Set[T comparable] struct {
	mu sync.RWMutex
	m  map[T]struct{}
}

// NewSet creates a new set structure that stores elements of the provided
// type.
func NewSet[T comparable]() *Set[T] {
	return &Set[T]{
		m: make(map[T]struct{}),
	}
}

// Add inserts an element into the set. It is considered a no-op if the element
// already exists.
func (s *Set[T]) Add(t T) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[t] = struct{}{}
}

// Contains determines whether the provided element exists in the set.
func (s *Set[T]) Contains(t T) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, exists := s.m[t]
	return exists
}

// Remove deletes an element from the set. It is idempotent and can be called
// multiple times with the same element with no ill-effect.
func (s *Set[T]) Remove(t T) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, t)
}
