package trie

import (
	"fmt"
	"testing"
)

func BenchmarkReverseTrieFindExact(b *testing.B) {
	for _, size := range []int{10, 1_000, 100_000} {
		b.Run(fmt.Sprintf("size=%d", size), func(b *testing.B) {
			rules := make(map[string]int, size)
			for i := range size {
				rules[fmt.Sprintf("host%d.example.com", i)] = i
			}
			trie := buildReverseTrie(rules)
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

func BenchmarkReverseTrieFindWildcard(b *testing.B) {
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
			trie := buildReverseTrie(tc.rules)

			b.ResetTimer()
			for b.Loop() {
				if _, ok := trie.Find(tc.search); !ok {
					b.Fatal("expected match")
				}
			}
		})
	}
}

func BenchmarkReverseTrieFindMiss(b *testing.B) {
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
			trie := buildReverseTrie(tc.rules)

			b.ResetTimer()
			for b.Loop() {
				if _, ok := trie.Find(tc.search); ok {
					b.Fatal("unexpected match")
				}
			}
		})
	}
}

func BenchmarkReverseTrieFindPrecedence(b *testing.B) {
	trie := buildReverseTrie(map[string]int{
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

func BenchmarkReverseTrieFindAllExactMiss(b *testing.B) {
	for _, size := range []int{10, 1_000, 100_000} {
		b.Run(fmt.Sprintf("size=%d", size), func(b *testing.B) {
			rules := make(map[string]int, size)
			for i := range size {
				rules[fmt.Sprintf("host%d.example.com", i)] = i
			}
			trie := buildReverseTrie(rules)

			b.ResetTimer()
			for b.Loop() {
				if got := trie.FindAll("not.present.example.com"); len(got) != 0 {
					b.Fatal("unexpected match")
				}
			}
		})
	}
}

func BenchmarkReverseTrieFindAllExactHit(b *testing.B) {
	for _, size := range []int{10, 1_000, 100_000} {
		b.Run(fmt.Sprintf("size=%d", size), func(b *testing.B) {
			rules := make(map[string]int, size)
			for i := range size {
				rules[fmt.Sprintf("host%d.example.com", i)] = i
			}
			trie := buildReverseTrie(rules)
			want := size - 1
			search := fmt.Sprintf("host%d.example.com", want)

			b.ResetTimer()
			for b.Loop() {
				got := trie.FindAll(search)
				if len(got) != 1 || *got[0] != want {
					b.Fatalf("expected one match = 1, got %+v", got)
				}
			}
		})
	}
}

func BenchmarkReverseTrieFindAllDeepWildcardFewMatches(b *testing.B) {
	trie := buildReverseTrie(map[string]int{
		"*.com":              1,
		"*.example.com":      2,
		"*.test.example.com": 3,
	})

	b.ResetTimer()
	for b.Loop() {
		got := trie.FindAll("a.b.c.test.example.com")
		if len(got) != 3 {
			b.Fatal("expected 3 matches")
		}
	}
}

func BenchmarkReverseTrieFindAllManyMatches(b *testing.B) {
	for _, matches := range []int{1, 10, 100, 1_000} {
		b.Run(fmt.Sprintf("matches=%d", matches), func(b *testing.B) {
			rules := make(map[string]int, matches)
			for i := range matches {
				rules[fmt.Sprintf("*.level%d.example.com", i)] = i
			}
			trie := buildReverseTrie(rules)
			want := matches - 1
			search := fmt.Sprintf("foo.level%d.example.com", want)

			b.ResetTimer()
			for b.Loop() {
				got := trie.FindAll(search)
				if len(got) != 1 || *got[0] != want {
					b.Fatalf("expected one match = %d, got %+v", want, got)
				}
			}
		})
	}
}

func BenchmarkReverseTrieFindAllWideTrieNarrowMatch(b *testing.B) {
	for _, width := range []int{100, 1_000, 10_000} {
		b.Run(fmt.Sprintf("width=%d", width), func(b *testing.B) {
			rules := make(map[string]int, width+2)
			for i := range width {
				rules[fmt.Sprintf("host%d.other%d", i, i)] = i
			}
			rules["*.example.com"] = 1
			rules["*.test.example.com"] = 2

			trie := buildReverseTrie(rules)

			b.ResetTimer()
			for b.Loop() {
				got := trie.FindAll("foo.test.example.com")
				if len(got) != 2 || (*got[0] == 1 && *got[1] != 2) || (*got[0] == 2 && *got[1] != 1) {
					b.Fatalf("matches = %+v, wanted {1, 2}", got)
				}
			}
		})
	}
}

func BenchmarkReverseTrieFindAllLargeMiss(b *testing.B) {
	rules := make(map[string]int)
	for i := range 100_000 {
		rules[fmt.Sprintf("host%d.example.com", i)] = i
	}

	trie := buildReverseTrie(rules)

	b.ResetTimer()
	for b.Loop() {
		if got := trie.FindAll("not.present.example.com"); len(got) != 0 {
			b.Fatal("unexpected match")
		}
	}
}

func BenchmarkReverseTrieFindAllMixedMatches(b *testing.B) {
	trie := buildReverseTrie(map[string]int{
		"*.com":                1,
		"*.example.com":        2,
		"*.test.example.com":   3,
		"foo.test.example.com": 4,
		"bar.test.example.com": 5,
	})

	b.ResetTimer()
	for b.Loop() {
		got := trie.FindAll("foo.test.example.com")
		if len(got) != 4 {
			b.Fatal("expected 4 matches")
		}
	}
}

func buildReverseTrie[V any](rules map[string]V) ReverseTrie[V] {
	b := NewReverseTrieBuilder[V]()
	for k, v := range rules {
		// We copy the value so that the address is unique.
		val := v
		b.Add(k, &val)
	}
	return b.Build()
}
