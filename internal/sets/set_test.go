package sets

import (
	"slices"
	"testing"
)

type implementation[T comparable] struct {
	name     string
	newEmpty func() Set[T]
	newOf    func(elems ...T) Set[T]
}

func implementations[T comparable]() []implementation[T] {
	return []implementation[T]{
		{
			name:     "concurrent",
			newEmpty: NewConcurrentSet[T],
			newOf:    NewConcurrentSetOf[T],
		},
		{
			name:     "simple",
			newEmpty: NewSimpleSet[T],
			newOf:    NewSimpleSetOf[T],
		},
	}
}

func TestSetAdd(t *testing.T) {
	for _, impl := range implementations[int]() {
		t.Run(impl.name, func(t *testing.T) {
			tests := []struct {
				name     string
				initial  []int
				toAdd    []int
				expected []int
			}{
				{
					name:     "add to empty set",
					initial:  []int{},
					toAdd:    []int{1, 2},
					expected: []int{1, 2},
				},
				{
					name:     "add duplicates",
					initial:  []int{1},
					toAdd:    []int{1, 2},
					expected: []int{1, 2},
				},
				{
					name:     "add nothing",
					initial:  []int{1, 2},
					toAdd:    []int{},
					expected: []int{1, 2},
				},
			}

			for _, tc := range tests {
				t.Run(tc.name, func(t *testing.T) {
					s := impl.newOf(tc.initial...)
					for _, v := range tc.toAdd {
						s.Add(v)
					}
					for _, want := range tc.expected {
						if !s.Contains(want) {
							t.Errorf("expected set to contain %v", want)
						}
					}
				})
			}
		})
	}
}

func TestSetContains(t *testing.T) {
	for _, impl := range implementations[string]() {
		t.Run(impl.name, func(t *testing.T) {
			tests := []struct {
				name     string
				initial  []string
				query    string
				expected bool
			}{
				{
					name:     "contains existing",
					initial:  []string{"a", "b"},
					query:    "a",
					expected: true,
				},
				{
					name:     "does not contain",
					initial:  []string{"a", "b"},
					query:    "c",
					expected: false,
				},
				{
					name:     "empty set",
					initial:  []string{},
					query:    "a",
					expected: false,
				},
			}

			for _, tc := range tests {
				t.Run(tc.name, func(t *testing.T) {
					s := impl.newOf(tc.initial...)

					got := s.Contains(tc.query)
					if got != tc.expected {
						t.Errorf("Contains(%v) = %v; want %v", tc.query, got, tc.expected)
					}
				})
			}
		})
	}
}

func TestSetRemove(t *testing.T) {
	for _, impl := range implementations[int]() {
		t.Run(impl.name, func(t *testing.T) {
			tests := []struct {
				name       string
				initial    []int
				toRemove   []int
				shouldHave []int
				shouldNot  []int
			}{
				{
					name:       "remove existing",
					initial:    []int{1, 2, 3},
					toRemove:   []int{2},
					shouldHave: []int{1, 3},
					shouldNot:  []int{2},
				},
				{
					name:       "remove multiple existing",
					initial:    []int{1, 2, 3},
					toRemove:   []int{2, 3},
					shouldHave: []int{1},
					shouldNot:  []int{2, 3},
				},
				{
					name:       "add duplicates, remove 1",
					initial:    []int{1, 2, 3, 3},
					toRemove:   []int{3},
					shouldHave: []int{1, 2},
					shouldNot:  []int{3},
				},
				{
					name:       "remove duplicates",
					initial:    []int{1, 2, 3},
					toRemove:   []int{3, 3, 3},
					shouldHave: []int{1, 2},
					shouldNot:  []int{3},
				},
				{
					name:       "remove non-existing",
					initial:    []int{1},
					toRemove:   []int{99},
					shouldHave: []int{1},
					shouldNot:  []int{99},
				},
				{
					name:       "remove from empty set",
					initial:    []int{},
					toRemove:   []int{1},
					shouldHave: []int{},
					shouldNot:  []int{1},
				},
			}

			for _, tc := range tests {
				t.Run(tc.name, func(t *testing.T) {
					s := impl.newOf(tc.initial...)

					for _, tr := range tc.toRemove {
						s.Remove(tr)
					}

					for _, v := range tc.shouldHave {
						if !s.Contains(v) {
							t.Errorf("expected set to still contain %v", v)
						}
					}
					for _, v := range tc.shouldNot {
						if s.Contains(v) {
							t.Errorf("expected set NOT to contain %v", v)
						}
					}
				})
			}
		})
	}
}

func TestSetEqual(t *testing.T) {
	t.Run("homogenous", func(t *testing.T) {
		for _, impl := range implementations[int]() {
			t.Run(impl.name, func(t *testing.T) {
				tests := []struct {
					name    string
					initial Set[int]
					compare Set[int]
					want    bool
				}{
					{
						name:    `"a" empty, "b" nil`,
						initial: impl.newEmpty(),
						compare: nil,
						want:    true,
					},
					{
						name:    `"a" nil, "b" empty`,
						initial: nil,
						compare: impl.newEmpty(),
						want:    true,
					},
					{
						name:    "both nil",
						initial: nil,
						compare: nil,
						want:    true,
					},
					{
						name:    "1 nil, other singleton",
						initial: impl.newOf(1),
						compare: nil,
						want:    false,
					},
					{
						name:    "both empty",
						initial: impl.newEmpty(),
						compare: impl.newEmpty(),
						want:    true,
					},
					{
						name:    "singletons, same element",
						initial: impl.newOf(14),
						compare: impl.newOf(14),
						want:    true,
					},
					{
						name:    "singletons, different element",
						initial: impl.newOf(14),
						compare: impl.newOf(18),
						want:    false,
					},
					{
						name:    "different length",
						initial: impl.newOf(14),
						compare: impl.newOf(14, 15),
						want:    false,
					},
					{
						name:    "length > 1, same elements",
						initial: impl.newOf(14, 15, 16),
						compare: impl.newOf(14, 15, 16),
						want:    true,
					},
				}

				for _, tc := range tests {
					t.Run(tc.name, func(t *testing.T) {
						got := Equal(tc.initial, tc.compare)
						if got != tc.want {
							t.Errorf(`Equal(...) = %t, wanted %t`, got, tc.want)
						}
					})
				}
			})
		}
	})
}

func TestSetForEach(t *testing.T) {
	for _, impl := range implementations[int]() {
		t.Run(impl.name, func(t *testing.T) {
			tests := []struct {
				name  string
				elems []int
			}{
				{
					name:  "empty set",
					elems: []int{},
				},
				{
					name:  "1 element",
					elems: []int{42},
				},
				{
					name:  "multiple elements",
					elems: []int{1, 2, 3},
				},
			}

			for _, tc := range tests {
				t.Run(tc.name, func(t *testing.T) {
					s := impl.newOf(tc.elems...)

					var visited []int
					s.ForEach(func(i int) {
						visited = append(visited, i)
					})

					slices.Sort(tc.elems)
					slices.Sort(visited)
					if len(tc.elems) != len(visited) {
						t.Errorf(`wanted to visit %d elements, visited %d instead`, len(tc.elems), len(visited))
					}
					if !slices.Equal(tc.elems, visited) {
						t.Errorf(`expected visited = %v, got %v`, tc.elems, visited)
					}
				})
			}
		})
	}
}

func TestSetSize(t *testing.T) {
	for _, impl := range implementations[int]() {
		t.Run(impl.name, func(t *testing.T) {
			tests := []struct {
				name     string
				set      Set[int]
				wantSize uint
			}{
				{
					name:     "empty",
					set:      impl.newEmpty(),
					wantSize: 0,
				},
				{
					name:     "singleton",
					set:      impl.newOf(1),
					wantSize: 1,
				},
				{
					name:     "multiple",
					set:      impl.newOf(1, 4, 6),
					wantSize: 3,
				},
			}

			for _, tc := range tests {
				t.Run(tc.name, func(t *testing.T) {
					size := tc.set.Size()
					if size != tc.wantSize {
						t.Errorf(`Size() = %d, wanted %d`, size, tc.wantSize)
					}
				})
			}
		})
	}
}

func TestSetToSlice(t *testing.T) {
	for _, impl := range implementations[int]() {
		t.Run(impl.name, func(t *testing.T) {
			tests := []struct {
				name string
				set  Set[int]
				want []int
			}{
				{
					name: "empty",
					set:  impl.newEmpty(),
					want: []int{},
				},
				{
					name: "singleton",
					set:  impl.newOf(1),
					want: []int{1},
				},
				{
					name: "duplicates",
					set:  impl.newOf(1, 1, 1),
					want: []int{1},
				},
				{
					name: "multiple unique elements",
					set:  impl.newOf(1, 2, 3),
					want: []int{1, 2, 3},
				},
				{
					name: "contains deletions",
					set: func() Set[int] {
						s := impl.newOf(1, 2, 3)
						s.Remove(2)
						return s
					}(),
					want: []int{1, 3},
				},
			}

			for _, tc := range tests {
				t.Run(tc.name, func(t *testing.T) {
					got := tc.set.ToSlice()

					slices.Sort(got)
					slices.Sort(tc.want)
					if !slices.Equal(got, tc.want) {
						t.Fatalf("got %+v, wanted %+v", got, tc.want)
					}
				})
			}
		})
	}
}

func TestSetCloneToSimple(t *testing.T) {
	tests := []struct {
		name    string
		initial []int
	}{
		{
			name:    "empty",
			initial: []int{},
		},
		{
			name:    "singleton",
			initial: []int{1},
		},
		{
			name:    "multiple elements",
			initial: []int{1, 2, 3},
		},
		{
			name:    "duplicates in input",
			initial: []int{1, 1, 2, 2},
		},
	}

	for _, impl := range implementations[int]() {
		t.Run(impl.name, func(t *testing.T) {
			for _, tc := range tests {
				t.Run(tc.name, func(t *testing.T) {
					original := impl.newOf(tc.initial...)

					clone := CloneToSimple(original)

					if clone == nil {
						t.Fatalf("clone is nil")
					}
					if _, ok := clone.(*simpleSet[int]); !ok {
						t.Fatalf("clone is %T, want *simpleSet[int]", clone)
					}

					origSlice := original.ToSlice()
					cloneSlice := clone.ToSlice()
					slices.Sort(origSlice)
					slices.Sort(cloneSlice)
					if !slices.Equal(origSlice, cloneSlice) {
						t.Fatalf("initial clone mismatch: original=%v clone=%v", original, clone)
					}

					original.Add(99)
					original.Remove(1)
					if clone.Contains(99) {
						t.Errorf("clone contains element added to original")
					}
					for _, v := range cloneSlice {
						if !clone.Contains(v) {
							t.Errorf("clone lost element %v after original mutation", v)
						}
					}

					clone.Add(123)
					clone.Remove(2)
					if original.Contains(123) {
						t.Errorf("original contains element added to clone")
					}
				})
			}
		})
	}

	t.Run("nil input", func(t *testing.T) {
		clone := CloneToSimple[int](nil)

		if clone == nil {
			t.Fatalf("clone is nil")
		}
		if _, ok := clone.(*simpleSet[int]); !ok {
			t.Fatalf("clone is %T, want *simpleSet[int]", clone)
		}
		if clone.Size() != 0 {
			t.Errorf("clone size = %d, want 0", clone.Size())
		}
	})
}

func TestSetForEachUntil(t *testing.T) {
	tests := []struct {
		name         string
		elems        []int
		fn           func(int) bool
		wantCallsMin int
		wantCallsMax int
		wantMatched  bool
	}{
		{
			name:         "empty set",
			elems:        []int{},
			fn:           func(int) bool { return true },
			wantCallsMin: 0,
			wantCallsMax: 0,
			wantMatched:  false,
		},
		{
			name:         "all elements satisfy predicate",
			elems:        []int{2, 4, 6},
			fn:           func(i int) bool { return i%2 == 0 },
			wantCallsMin: 1,
			wantCallsMax: 1,
			wantMatched:  true,
		},
		{
			name:         "no elements satisfy predicate",
			elems:        []int{1, 3, 5},
			fn:           func(i int) bool { return i%2 == 0 },
			wantCallsMin: 3,
			wantCallsMax: 3,
			wantMatched:  false,
		},
		{
			name:         "some elements satisfy predicate",
			elems:        []int{1, 2, 3, 4},
			fn:           func(i int) bool { return i%2 == 0 },
			wantCallsMin: 1,
			wantCallsMax: len([]int{1, 2, 3, 4}),
			wantMatched:  true,
		},
		{
			name:         "single element satisfies predicate",
			elems:        []int{10},
			fn:           func(i int) bool { return i == 10 },
			wantCallsMin: 1,
			wantCallsMax: 1,
			wantMatched:  true,
		},
		{
			name:         "single element does not satisfy predicate",
			elems:        []int{10},
			fn:           func(i int) bool { return i == 5 },
			wantCallsMin: 1,
			wantCallsMax: 1,
			wantMatched:  false,
		},
	}

	for _, impl := range implementations[int]() {
		t.Run(impl.name, func(t *testing.T) {
			for _, tc := range tests {
				t.Run(tc.name, func(t *testing.T) {
					s := impl.newOf(tc.elems...)
					calls := 0
					matched := false

					s.ForEachUntil(func(i int) bool {
						calls++
						if tc.fn(i) {
							matched = true
							return true
						}
						return false
					})

					if calls < tc.wantCallsMin || calls > tc.wantCallsMax {
						t.Errorf("callback called %d times; want between %d and %d", calls, tc.wantCallsMin, tc.wantCallsMax)
					}
					if matched != tc.wantMatched {
						t.Errorf("matched = %v; want %v", matched, tc.wantMatched)
					}
				})
			}
		})
	}
}

func TestSetsLess(t *testing.T) {
	tests := []struct {
		name string
		a    []int
		b    []int
		want Set[int]
	}{
		{
			name: "both nil",
			want: nil,
		},
		{
			name: "both empty",
			a:    []int{},
			b:    []int{},
			want: NewSimpleSet[int](),
		},
		{
			name: "A empty",
			a:    []int{},
			b:    []int{1},
			want: NewSimpleSet[int](),
		},
		{
			name: "A nil",
			a:    nil,
			b:    []int{1},
			want: NewSimpleSet[int](),
		},
		{
			name: "B empty",
			a:    []int{1},
			b:    []int{},
			want: NewSimpleSetOf(1),
		},
		{
			name: "B nil",
			a:    []int{1},
			b:    nil,
			want: NewSimpleSetOf(1),
		},
		{
			name: "both with elements, no difference",
			a:    []int{1, 2, 3},
			b:    []int{3, 2, 1},
			want: NewSimpleSet[int](),
		},
		{
			name: "both with elements 1 difference",
			a:    []int{1, 2, 3, 4},
			b:    []int{3, 2, 1},
			want: NewSimpleSetOf(4),
		},
		{
			name: "both with elements, multiple differences",
			a:    []int{1, 2, 3, 4, 5, 6},
			b:    []int{3, 2, 1},
			want: NewSimpleSetOf(4, 5, 6),
		},
	}

	for _, impl := range implementations[int]() {
		t.Run(impl.name, func(t *testing.T) {
			for _, tc := range tests {
				t.Run(tc.name, func(t *testing.T) {
					var a, b Set[int]
					if tc.a != nil {
						a = impl.newOf(tc.a...)
					}
					if tc.b != nil {
						b = impl.newOf(tc.b...)
					}

					less := Less(a, b)

					if !Equal(less, tc.want) {
						t.Errorf("Less(...) = %+v, wanted %+v", less, tc.want)
					}
				})
			}
		})
	}
}
