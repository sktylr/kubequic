package trie

import (
	"fmt"
	"testing"
)

func BenchmarkFindExact(b *testing.B) {
	for _, size := range []int{10, 1_000, 100_000} {
		b.Run(fmt.Sprintf("size=%d", size), func(b *testing.B) {
			rules := make(map[string]int, size)
			for i := range size {
				rules[fmt.Sprintf("host%d.example.com", i)] = i
			}
			trie := buildTrie(rules)
			search := fmt.Sprintf("host%d.example.com", size-1)

			b.ResetTimer()
			for b.Loop() {
				if _, ok := trie.Find(search); !ok {
					b.Fatal("expected match")
				}
			}
		})
	}
}

func BenchmarkFindWildcard(b *testing.B) {
	cases := []struct {
		name   string
		rules  map[string]int
		search string
	}{
		{
			name: "shallow",
			rules: map[string]int{
				"*.com": 1,
			},
			search: "foo.com",
		},
		{
			name: "deep",
			rules: map[string]int{
				"*.test.example.com": 1,
			},
			search: "a.b.c.test.example.com",
		},
	}

	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			trie := buildTrie(tc.rules)

			b.ResetTimer()
			for b.Loop() {
				if _, ok := trie.Find(tc.search); !ok {
					b.Fatal("expected match")
				}
			}
		})
	}
}

func BenchmarkFindMiss(b *testing.B) {
	cases := []struct {
		name   string
		rules  map[string]int
		search string
	}{
		{
			name:   "early",
			rules:  map[string]int{"foo.bar": 1},
			search: "baz.qux",
		},
		{
			name:   "late",
			rules:  map[string]int{"foo.bar.baz": 1},
			search: "foo.bar.qux",
		},
	}

	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			trie := buildTrie(tc.rules)

			b.ResetTimer()
			for b.Loop() {
				if _, ok := trie.Find(tc.search); ok {
					b.Fatal("unexpected match")
				}
			}
		})
	}
}

func BenchmarkFindPrecedence(b *testing.B) {
	trie := buildTrie(map[string]int{
		"*.com":                1,
		"*.example.com":        2,
		"*.test.example.com":   3,
		"foo.test.example.com": 4,
	})

	for b.Loop() {
		v, ok := trie.Find("foo.test.example.com")
		if !ok || *v != 4 {
			b.Fatal("wrong precedence")
		}
	}
}

func buildTrie[V any](rules map[string]V) ReverseTrie[V] {
	b := NewReverseTrieBuilder[V]()
	for k, v := range rules {
		// We copy the value so that the address is unique.
		val := v
		b.Add(k, &val)
	}
	return b.Build()
}
