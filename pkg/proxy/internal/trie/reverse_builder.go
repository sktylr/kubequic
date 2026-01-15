package trie

type ReverseTrieBuilder[V any] struct {
	t *reverseTrie[V]
}

// ReverseTrie is an immutable structure that allows searching over strings by
// their suffixes. It also supports both exact and wildcard matches. It should
// be created using [ReverseTrieBuilder].
type ReverseTrie[V any] interface {
	// Find attempts to lookup an element in the trie with the given key. It
	// returns a tuple containing the value and a boolean indicating whether
	// the element was found successfully.
	Find(string) (*V, bool)
	// FindAll finds all eligible values that match the given string. There is
	// no guarantee provided about the order of elements returned.
	FindAll(string) []*V
}

// NewReverseTrieBuilder instantiates a new [ReverseTrieBuilder] that can be
// used to build an immutable [ReverseTrie].
func NewReverseTrieBuilder[V any]() *ReverseTrieBuilder[V] {
	return &ReverseTrieBuilder[V]{t: newReverseTrie[V]()}
}

// Add inserts a new element to the trie. If this element already exists, it
// is overwritten with the new value.
func (b *ReverseTrieBuilder[V]) Add(key string, val *V) *ReverseTrieBuilder[V] {
	b.t.Insert(key, val)
	return b
}

// AddFallback inserts a catch-all fallback that will be returned by
// [ReverseTrie.Find] if no keys match the input key.
func (b *ReverseTrieBuilder[V]) AddFallback(val *V) *ReverseTrieBuilder[V] {
	return b.Add(wildcardCharacter, val)
}

// Build constructs a new [ReverseTrie] instance from the elements added to the
// builder. It should only be used once per builder, as it wipes its context
// after each call.
func (b *ReverseTrieBuilder[V]) Build() ReverseTrie[V] {
	t := b.t
	b.t = nil
	return t
}
