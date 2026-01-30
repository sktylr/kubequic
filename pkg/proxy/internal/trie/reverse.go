package trie

import (
	"strings"

	"github.com/sktylr/kubequic/pkg/proxy/internal/cmp"
)

const wildcardCharacter = "*"

type reverseTrie[V any] struct {
	root *reverseTrieNode[V]
}

type reverseTrieNode[V any] struct {
	m        cmp.StringMatcher
	v        *V
	nsegs    int
	wildcard bool
	children []*reverseTrieNode[V]
}

func newReverseTrie[V any]() *reverseTrie[V] {
	return &reverseTrie[V]{root: &reverseTrieNode[V]{}}
}

func newReverseTrieNode[V any](key string, nsegs int) *reverseTrieNode[V] {
	n := &reverseTrieNode[V]{
		nsegs:    nsegs,
		wildcard: key == wildcardCharacter,
		children: make([]*reverseTrieNode[V], 0),
	}
	if n.wildcard {
		n.m = cmp.NewWildcardMatcher()
	} else {
		n.m = cmp.NewExactMatcher(key)
	}
	return n
}

func (t *reverseTrie[V]) Find(s string) (*V, bool) {
	terminal := make([]*reverseTrieNode[V], 0)
	eligible := []*reverseTrieNode[V]{t.root}
	segments := strings.Split(s, ".")

	for i := len(segments) - 1; i >= 0; i-- {
		seg := segments[i]
		eligibleChildren := make([]*reverseTrieNode[V], 0)
		for _, curr := range eligible {
			for _, child := range curr.children {
				if child.m.Matches(seg) {
					isTerminal := child.v != nil
					if i == 0 && !child.wildcard && isTerminal {
						return child.v, true
					}
					if child.wildcard && isTerminal {
						terminal = append(terminal, child)
					} else {
						eligibleChildren = append(eligibleChildren, child)
					}
				}
			}
		}
		if (len(terminal) | len(eligibleChildren)) == 0 {
			return nil, false
		}
		eligible = eligibleChildren
	}

	eligible = append(eligible, terminal...)
	var found *reverseTrieNode[V]
	for _, e := range eligible {
		if e.v != nil && e.HasStrictlyGreaterPrecedence(found) {
			found = e
		}
	}

	if found == nil {
		return nil, false
	}

	return found.v, true
}

func (t *reverseTrie[V]) FindAll(s string) []*V {
	terminal := make([]*V, 0)
	eligible := []*reverseTrieNode[V]{t.root}
	segments := strings.Split(s, ".")

	for i := len(segments) - 1; i >= 0; i-- {
		seg := segments[i]
		eligibleChildren := make([]*reverseTrieNode[V], 0)
		for _, curr := range eligible {
			for _, child := range curr.children {
				if child.m.Matches(seg) {
					if child.v != nil &&
						((i == 0 && !child.wildcard) ||
							child.wildcard) {
						terminal = append(terminal, child.v)
					} else {
						eligibleChildren = append(eligibleChildren, child)
					}
				}
			}
		}
		eligible = eligibleChildren
	}

	return terminal
}

// Insert inserts an element into the trie, returning the previous value under
// the given key.
func (t *reverseTrie[V]) Insert(s string, val *V) {
	segments := strings.Split(s, ".")
	nsegs := strings.Count(s, ".")

	curr := t.root
	for i := len(segments) - 1; i >= 0; i-- {
		seg := segments[i]
		curr = curr.GetOrCreateChild(seg, nsegs)
	}

	curr.v = val
}

// GetOrCreateChild finds the child of the current node corresponding to the
// given key, creating a new child if needed.
func (n *reverseTrieNode[V]) GetOrCreateChild(key string, nsegs int) *reverseTrieNode[V] {
	wildcard := key == wildcardCharacter
	var best *reverseTrieNode[V]
	for _, child := range n.children {
		if child.SameKey(key) {
			if !wildcard {
				return child
			} else {
				// The only way we have matched against this is if the child is
				// also a wildcard (since we would have created it as a
				// wildcard on insertion - namely there would never be a
				// situation where we would perform NewExactMatcher("*")). We
				// therefore mark it as the best child we have found so far,
				// which ensures that if we cannot find a better match, we
				// group all wildcard children under the same parent - keeping
				// the trie sparser.
				best = child
			}
		}
	}

	if best != nil {
		return best
	}

	newChild := newReverseTrieNode[V](key, nsegs)
	n.children = append(n.children, newChild)
	return newChild
}

// HasStrictlyGreaterPrecedence determines whether a node has a strictly
// greater precedence over another node. Precedence is determined by the node's
// specificity - an exact match always beats one that contains a wildcard
// element. If both entries contain wildcards, then specificity is determined
// by the number of segments each rule has - a higher number of segments
// indicates are more specific node.
func (n *reverseTrieNode[V]) HasStrictlyGreaterPrecedence(other *reverseTrieNode[V]) bool {
	if n == nil || other == nil {
		return n != nil && n != other
	}
	if !n.wildcard {
		// Technically this shouldn't be called for an exact matcher, however
		// we handle it just in case.
		return other.wildcard
	}
	if !other.wildcard {
		return !n.wildcard
	}
	return n.nsegs > other.nsegs
}

// SameKey indicates whether the given key can logically be considered
// equivalent to the current key. It should only be used in the context of
// insertions as it does not correctly match for lookups.
func (n *reverseTrieNode[V]) SameKey(key string) bool {
	return (n.wildcard && key == wildcardCharacter) || (!n.wildcard && n.m.Matches(key))
}
