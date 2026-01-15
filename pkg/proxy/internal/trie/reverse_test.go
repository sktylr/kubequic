package trie

import (
	"slices"
	"testing"
)

func TestReverseTrieLookup(t *testing.T) {
	t.Run("not found", func(t *testing.T) {
		tests := []struct {
			name   string
			in     map[string]int
			search string
		}{
			{
				name:   "empty trie",
				in:     map[string]int{},
				search: "abc",
			},
			{
				name:   "empty trie, empty lookup",
				in:     map[string]int{},
				search: "",
			},
			{
				name:   "exact match but not value node",
				in:     map[string]int{"foo.bar.baz": 18},
				search: "bar.baz",
			},
			{
				name:   "substring match",
				in:     map[string]int{"foo.bar.baz": 18},
				search: "qux.foo.bar.baz",
			},
			{
				name:   "partial label match",
				in:     map[string]int{"foo.bar": 1},
				search: "o.bar",
			},
			{
				name:   "label concatenation mismatch",
				in:     map[string]int{"foo.bar": 1},
				search: "foobar",
			},
			{
				name:   "diverges mid path",
				in:     map[string]int{"foo.bar.baz": 1},
				search: "foo.qux.baz",
			},
			{
				name:   "diverges at leaf",
				in:     map[string]int{"foo.bar.baz": 1},
				search: "foo.bar.qux",
			},
			{
				name:   "leading dot",
				in:     map[string]int{"foo.bar": 1},
				search: ".foo.bar",
			},
			{
				name:   "leading dot on wildcard",
				in:     map[string]int{"*.foo.bar": 1},
				search: ".foo.bar",
			},
			{
				name:   "trailing dot",
				in:     map[string]int{"foo.bar": 1},
				search: "foo.bar.",
			},
			{
				name:   "double dot",
				in:     map[string]int{"foo.bar": 1},
				search: "foo..bar",
			},
			{
				name:   "wildcard does not match partial label",
				in:     map[string]int{"*.bar": 1},
				search: "foobar",
			},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				b := NewReverseTrieBuilder[int]()
				for k, v := range tc.in {
					b.Add(k, &v)
				}
				trie := b.Build()

				val, found := trie.Find(tc.search)
				if found || val != nil {
					t.Errorf("reverseTrie.Find(%+s) = (%v, %t), expected (<nil>, false)", tc.search, val, found)
				}
			})
		}
	})

	t.Run("found", func(t *testing.T) {
		tests := []struct {
			name   string
			in     map[string]int
			search string
			want   int
		}{
			{
				name:   "exact single element trie",
				in:     map[string]int{"foo.bar": 18},
				search: "foo.bar",
				want:   18,
			},
			{
				name:   "wildcard single element trie",
				in:     map[string]int{"*.bar.baz": 18},
				search: "foo.bar.baz",
				want:   18,
			},
			{
				name: "prioritises exact match",
				in: map[string]int{
					"foo.bar.baz": 18,
					"*.bar.baz":   0,
					"*.baz":       0,
				},
				search: "foo.bar.baz",
				want:   18,
			},
			{
				name: "prioritises higher segment counts",
				in: map[string]int{
					"*.com":              0,
					"*.example.com":      0,
					"*.test.example.com": 42,
				},
				search: "another.test.example.com",
				want:   42,
			},
			{
				name: "wildcard must be terminal",
				in: map[string]int{
					"*.com":              0,
					"*.example.com":      10,
					"*.test.example.com": 1,
				},
				search: "test.example.com",
				want:   10,
			},
			{
				name:   "wildcard can have additional segments",
				in:     map[string]int{"*.bar.baz": 18},
				search: "foo.bar.bar.baz",
				want:   18,
			},
			{
				name: "deep wildcard matches even with many extra labels",
				in: map[string]int{
					"*.example.com": 5,
				},
				search: "a.b.c.d.e.example.com",
				want:   5,
			},
			{
				name: "exact match at internal node",
				in: map[string]int{
					"example.com":     10,
					"foo.example.com": 20,
				},
				search: "example.com",
				want:   10,
			},
			{
				name: "uses fallback if no other match found",
				in: map[string]int{
					"foo.example.bar": 10,
					"*.org":           11,
					wildcardCharacter: 20,
				},
				search: "foo.example.com",
				want:   20,
			},
			{
				name: "fallback has less priority than any other match",
				in: map[string]int{
					"*.com":           20,
					wildcardCharacter: 10,
				},
				search: "hello.com",
				want:   20,
			},
			{
				name: "wildcard and exact matches",
				in: map[string]int{
					"*.com":                20,
					"*.example.com":        21,
					"*.test.example.com":   22,
					"foo.test.example.com": 23,
					"*.net":                10,
					"foo.test":             11,
					"test.example.com":     12,
				},
				search: "foo.test.example.com",
				want:   23,
			},
		}

		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				b := NewReverseTrieBuilder[int]()
				for k, v := range tc.in {
					b.Add(k, &v)
				}
				trie := b.Build()

				got, found := trie.Find(tc.search)

				if !found {
					t.Fatal("element not found, expected it to be")
				}
				if got == nil || *got != tc.want {
					t.Errorf("Find(%+s) = %d, wanted %d", tc.search, *got, tc.want)
				}
			})
		}
	})
}

func TestReverseTrieFindAll(t *testing.T) {
	tests := []struct {
		name   string
		in     map[string]int
		search string
		want   []int
	}{
		{
			name:   "empty trie",
			in:     map[string]int{},
			search: "foo",
			want:   []int{},
		},
		{
			name: "populated trie, no matches",
			in: map[string]int{
				"*.example.com": 10,
				"*.net":         20,
			},
			search: "hello.com",
			want:   []int{},
		},
		{
			name: "singular wildcard match",
			in: map[string]int{
				"*.example.com": 20,
				"*.net":         10,
			},
			search: "test.example.com",
			want:   []int{20},
		},
		{
			name: "singular exact match",
			in: map[string]int{
				"example.com": 20,
				"com":         10,
				"*.net":       11,
			},
			search: "example.com",
			want:   []int{20},
		},
		{
			name: "multiple wildcard matches",
			in: map[string]int{
				"*.com":                  20,
				"*.example.com":          21,
				"*.test.example.com":     22,
				"*.foo.test.example.com": 11,
				"*.net":                  10,
			},
			search: "foo.test.example.com",
			want:   []int{20, 21, 22},
		},
		{
			name: "wildcard and exact matches",
			in: map[string]int{
				"*.com":                20,
				"*.example.com":        21,
				"*.test.example.com":   22,
				"foo.test.example.com": 23,
				"*.net":                10,
				"foo.test":             11,
				"test.example.com":     12,
			},
			search: "foo.test.example.com",
			want:   []int{20, 21, 22, 23},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b := NewReverseTrieBuilder[int]()
			for k, v := range tc.in {
				b.Add(k, &v)
			}
			trie := b.Build()

			got := trie.FindAll(tc.search)

			values := make([]int, 0, len(got))
			for _, v := range got {
				if v == nil {
					t.Fatal("received nil value")
				}
				values = append(values, *v)
			}
			slices.Sort(values)
			slices.Sort(tc.want)
			if !slices.Equal(values, tc.want) {
				t.Errorf("got = %+v, wanted %+v", values, tc.want)
			}
		})
	}
}

func TestReverseNodeHasStrictlyGreaterPrecedence(t *testing.T) {
	tests := []struct {
		name string
		a    *reverseTrieNode[int]
		b    *reverseTrieNode[int]
		want bool
	}{
		{
			name: "both nil",
			a:    nil,
			b:    nil,
			want: false,
		},
		{
			name: "caller nil",
			a:    nil,
			b:    &reverseTrieNode[int]{},
			want: false,
		},
		{
			name: "argument nil",
			a:    &reverseTrieNode[int]{},
			b:    nil,
			want: true,
		},
		{
			name: "caller is exact match, callee is wildcard",
			a:    &reverseTrieNode[int]{wildcard: false},
			b:    &reverseTrieNode[int]{wildcard: true},
			want: true,
		},
		{
			name: "caller is wildcard, callee is exact match",
			a:    &reverseTrieNode[int]{wildcard: true},
			b:    &reverseTrieNode[int]{wildcard: false},
			want: false,
		},
		{
			name: "both wildcards, equal number of segments",
			a:    &reverseTrieNode[int]{wildcard: true, nsegs: 3},
			b:    &reverseTrieNode[int]{wildcard: true, nsegs: 3},
			want: false,
		},
		{
			name: "both wildcards, caller has more segments",
			a:    &reverseTrieNode[int]{wildcard: true, nsegs: 4},
			b:    &reverseTrieNode[int]{wildcard: true, nsegs: 3},
			want: true,
		},
		{
			name: "both wildcards, callee has more segments",
			a:    &reverseTrieNode[int]{wildcard: true, nsegs: 3},
			b:    &reverseTrieNode[int]{wildcard: true, nsegs: 4},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := tc.a.HasStrictlyGreaterPrecedence(tc.b)
			if got != tc.want {
				t.Errorf("%+v.HasStrictlyGreaterPrecedence(%+v) = %t, wanted %t", tc.a, tc.b, got, tc.want)
			}
		})
	}
}
