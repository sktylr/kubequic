package maps

import (
	"maps"

	"github.com/sktylr/kubequic/internal/sets"
)

// A ReadonlyMap is an immutable structure that stores key-value pairs. Once
// created, entries cannot be added, modified nor removed. If a value's pointer
// is modified, this will have the desired effect of changing the value. This
// implementation is not natively thread-safe.
type ReadonlyMap[K comparable, V any] struct {
	m map[K]V
}

// NewReadonlyMap creates a readonly map from the given mutable source. Only a
// shallow copy is performed, so care must be taken where keys or values
// themselves can be mutated.
func NewReadonlyMap[K comparable, V any](m map[K]V) *ReadonlyMap[K, V] {
	return NewReadonlyMapFunc(m, maps.Clone)
}

// NewReadonlyMapFunc creates a new [ReadonlyMap] using a custom cloning
// operation. This should be used in place of [NewReadonlyMap] where a shallow
// clone is not sufficient.
func NewReadonlyMapFunc[K comparable, V any](m map[K]V, clone func(map[K]V) map[K]V) *ReadonlyMap[K, V] {
	return &ReadonlyMap[K, V]{m: clone(m)}
}

// Get looks a key up in the map, returning the value and a boolean indicating
// its presence.
func (m *ReadonlyMap[K, V]) Get(k K) (V, bool) {
	val, ok := m.m[k]
	return val, ok
}

// ForEach iterates over each key-value pair in the map, invoking the callback
// for each element. The iteration order is not-deterministic but is guaranteed
// to visit every pair exactly once.
func (m *ReadonlyMap[K, V]) ForEach(fn func(K, V)) {
	for k, v := range m.m {
		fn(k, v)
	}
}

// Size returns the map's size.
func (m *ReadonlyMap[K, V]) Size() uint {
	return uint(len(m.m))
}

// Keys returns a [sets.Set] containing all of the keys of the map.
func (m *ReadonlyMap[K, V]) Keys() sets.Set[K] {
	keys := sets.NewSimpleSet[K]()
	m.ForEach(func(k K, _ V) {
		keys.Add(k)
	})
	return keys
}
