package maps

// A ReadonlyMap is an immutable structure that stores key-value pairs. Once
// created, entries cannot be added, modified nor removed. If a value's pointer
// is modified, this will have the desired effect of changing the value. This
// implementation is not natively thread-safe.
type ReadonlyMap[K comparable, V any] struct {
	m map[K]V
}

// NewReadonlyMap creates a readonly map from the given mutable source.
func NewReadonlyMap[K comparable, V any](m map[K]V) *ReadonlyMap[K, V] {
	return &ReadonlyMap[K, V]{m: m}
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
