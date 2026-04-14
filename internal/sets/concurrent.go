package sets

import (
	"sync"
	"unsafe"
)

// Type concurrentSet is a [Set] that can be safely used across multiple
// go-routines.
type concurrentSet[T comparable] struct {
	mu sync.RWMutex
	s  *simpleSet[T]
}

// NewConcurrentSetOf creates a new thread-safe set of the given type and
// inserts the provided elements.
func NewConcurrentSetOf[T comparable](elems ...T) Set[T] {
	s := NewConcurrentSet[T]().(*concurrentSet[T])
	// We can afford to skip the mutex here since we know the object has not
	// exited the scope yet.
	for _, v := range elems {
		s.s.Add(v)
	}
	return s
}

// NewConcurrentSet creates a new thread-safe set structure that stores
// elements of the provided type.
func NewConcurrentSet[T comparable]() Set[T] {
	return &concurrentSet[T]{s: NewSimpleSet[T]().(*simpleSet[T])}
}

func (s *concurrentSet[T]) Add(t T) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.s.Add(t)
}

func (s *concurrentSet[T]) Contains(t T) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.s.Contains(t)
}

func (s *concurrentSet[T]) Remove(t T) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.s.Remove(t)
}

func (s *concurrentSet[T]) ToSlice() []T {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.s.ToSlice()
}

func (s *concurrentSet[T]) ForEach(fn func(T)) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.s.ForEach(fn)
}

func (s *concurrentSet[T]) ForEachUntil(fn func(T) bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	s.s.ForEachUntil(fn)
}

func (s *concurrentSet[T]) Size() uint {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.s.Size()
}

// equal checks two [concurrentSet]s for equality by elements. It is assumed
// that the caller has already checked that both s and other are non-nil.
func (s *concurrentSet[T]) equal(other *concurrentSet[T]) bool {
	// We may be in a situation where multiple go-routines attempt to determine
	// equality in different orders - e.g. a.Equal(b) in go-routine 1,
	// b.Equal(a) in go-routine 2. Using their deterministic memory address
	// avoids deadlocks.
	first, second := s, other
	// #nosec G103 - this is needed to deterministically decide on the order of
	// locking.
	if uintptr(unsafe.Pointer(second)) < uintptr(unsafe.Pointer(first)) {
		first, second = second, first
	}

	first.mu.RLock()
	second.mu.RLock()
	defer first.mu.RUnlock()
	defer second.mu.RUnlock()

	return first.s.equal(second.s)
}
