package sets

import (
	"sync"
	"unsafe"
)

// Type Set is a data structure that allows for O(1) lookup, insertion and
// deletion in the average case, and stores homogenous data.
type Set[T comparable] interface {
	Add(T)
	Contains(T) bool
	Remove(T)
	ForEach(func(T))
	Size() uint
}

type concurrentSet[T comparable] struct {
	mu sync.RWMutex
	m  map[T]struct{}
}

// NewConcurrentSetOf creates a new set of the given type and inserts the
// provided elements.
func NewConcurrentSetOf[T comparable](elems ...T) Set[T] {
	s := NewConcurrentSet[T]().(*concurrentSet[T])
	// We can afford to skip the mutex here since we know the object has not
	// exited the scope yet.
	for _, v := range elems {
		s.m[v] = struct{}{}
	}
	return s
}

// NewConcurrentSet creates a new set structure that stores elements of the
// provided type.
func NewConcurrentSet[T comparable]() Set[T] {
	return &concurrentSet[T]{m: make(map[T]struct{})}
}

// Equal compares the contents of two homogenous sets.
func Equal[T comparable](a, b Set[T]) bool {
	if a == nil || b == nil {
		return a == b
	}

	switch a := a.(type) {
	case *concurrentSet[T]:
		b, ok := b.(*concurrentSet[T])
		if !ok {
			return false
		}
		return a.equal(b)
	default:
		return false
	}
}

// Add inserts an element into the set. It is considered a no-op if the element
// already exists.
func (s *concurrentSet[T]) Add(t T) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[t] = struct{}{}
}

// Contains determines whether the provided element exists in the set.
func (s *concurrentSet[T]) Contains(t T) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, exists := s.m[t]
	return exists
}

// Remove deletes an element from the set. It is idempotent and can be called
// multiple times with the same element with no ill-effect.
func (s *concurrentSet[T]) Remove(t T) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, t)
}

// ForEach allows for iteration over the elements in the set. Iteration order
// is **not** deterministic, but is guaranteed to be stable - namely no writes
// can happen once iteration has started.
func (s *concurrentSet[T]) ForEach(fn func(T)) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	for k := range s.m {
		fn(k)
	}
}

// Size returns the total number of elements in a set.
func (s *concurrentSet[T]) Size() uint {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return uint(len(s.m))
}

func (s *concurrentSet[T]) equal(other *concurrentSet[T]) bool {
	// We may be in a situation where multiple go-routines attempt to determine
	// equality in different orders - e.g. a.Equal(b) in go-routine 1,
	// b.Equal(a) in go-routine 2. Using their deterministic memory address
	// avoids deadlocks.
	first, second := s, other
	if uintptr(unsafe.Pointer(second)) < uintptr(unsafe.Pointer(first)) {
		first, second = second, first
	}

	first.mu.RLock()
	second.mu.RLock()
	defer first.mu.RUnlock()
	defer second.mu.RUnlock()

	if len(first.m) != len(second.m) {
		return false
	}

	for k := range first.m {
		if _, exists := second.m[k]; !exists {
			return false
		}
	}

	return true
}
