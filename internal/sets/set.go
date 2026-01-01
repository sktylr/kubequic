package sets

import "maps"

// Type Set is a data structure that allows for O(1) lookup, insertion and
// deletion in the average case, and stores homogenous data.
type Set[T comparable] interface {
	// Add inserts an element into the set. It can be called multiple times
	// with the same element with no ill-effect.
	Add(T)

	// Contains checks for the presence of the given element.
	Contains(T) bool

	// Remove deletes the element from the set. Like [Set.Add], it can be
	// called multiple times with no ill-effect
	Remove(T)

	// ToSlice converts the set into a slice. The order of appearance in the
	// slice will not necessarily match the order of insertion, but each
	// element in the set will appear exactly once in the slice.
	ToSlice() []T

	// Size returns the total number of elements currently in the set.
	Size() uint

	// For each allows for iteration over the elements in the set. It will
	// invoke the provided callback for every element in the set exactly once.
	// There is no guarantee about the order the elements are visited in.
	ForEach(func(T))

	// ForEachUntil iterates over the values in a set until the provided
	// callback returns true. Note that the order of iteration is not
	// guaranteed so use of this method is only recommended for complex occurs-
	// check style usages.
	ForEachUntil(func(T) bool)
}

// Equal compares the contents of two homogenous sets.
func Equal[T comparable](a, b Set[T]) bool {
	if a == nil || b == nil {
		return (a == nil || a.Size() == 0) && (b == nil || b.Size() == 0)
	}

	switch a := a.(type) {
	case *concurrentSet[T]:
		b, ok := b.(*concurrentSet[T])
		if !ok {
			return false
		}
		return a.equal(b)
	case *simpleSet[T]:
		b, ok := b.(*simpleSet[T])
		if !ok {
			return false
		}
		return a.equal(b)
	default:
		return false
	}
}

// CloneToSimple takes a set as input and perform a shallow clone to a new
// simple set.
func CloneToSimple[T comparable](in Set[T]) Set[T] {
	if in == nil {
		return NewSimpleSet[T]()
	}

	var original map[T]struct{}
	switch in := in.(type) {
	case *simpleSet[T]:
		original = in.m
	case *concurrentSet[T]:
		in.mu.RLock()
		defer in.mu.RUnlock()
		original = in.s.m
	}

	next := maps.Clone(original)
	return &simpleSet[T]{m: next}
}
