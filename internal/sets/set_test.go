package sets

import (
	"slices"
	"sync"
	"testing"
)

func TestSetAdd(t *testing.T) {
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
			s := NewSet[int]()
			for _, v := range tc.initial {
				s.Add(v)
			}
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
}

func TestSetContains(t *testing.T) {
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
			s := NewSet[string]()
			for _, v := range tc.initial {
				s.Add(v)
			}

			got := s.Contains(tc.query)
			if got != tc.expected {
				t.Errorf("Contains(%v) = %v; want %v", tc.query, got, tc.expected)
			}
		})
	}
}

func TestSetRemove(t *testing.T) {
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
			s := NewSet[int]()
			for _, v := range tc.initial {
				s.Add(v)
			}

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
}

func TestSetConcurrency(t *testing.T) {
	s := NewSet[int]()
	const n = 1000
	var wg sync.WaitGroup

	for i := range n {
		wg.Add(1)
		go func(val int) {
			defer wg.Done()
			s.Add(val)
		}(i)
	}

	for i := range n {
		wg.Add(1)
		go func(val int) {
			defer wg.Done()
			s.Remove(val)
		}(i)
	}

	for i := range n {
		wg.Add(1)
		go func(val int) {
			defer wg.Done()
			_ = s.Contains(val)
		}(i)
	}

	wg.Wait()

	for i := range n {
		if s.Contains(i) {
			t.Errorf("expected element %d to be removed", i)
		}
	}
}

func TestSetEqual(t *testing.T) {
	tests := []struct {
		name    string
		initial *Set[int]
		compare *Set[int]
		want    bool
	}{
		{
			name:    "Handles nil caller",
			compare: NewSet[int](),
			want:    false,
		},
		{
			name:    "Handles nil comparison",
			initial: NewSet[int](),
			want:    false,
		},
		{
			name:    "both empty",
			initial: NewSet[int](),
			compare: NewSet[int](),
			want:    true,
		},
		{
			name: "singletons, same element",
			initial: func() *Set[int] {
				s := NewSet[int]()
				s.Add(14)
				return s
			}(),
			compare: func() *Set[int] {
				s := NewSet[int]()
				s.Add(14)
				return s
			}(),
			want: true,
		},
		{
			name: "singletons, different element",
			initial: func() *Set[int] {
				s := NewSet[int]()
				s.Add(14)
				return s
			}(),
			compare: func() *Set[int] {
				s := NewSet[int]()
				s.Add(18)
				return s
			}(),
			want: false,
		},
		{
			name: "different length",
			initial: func() *Set[int] {
				s := NewSet[int]()
				s.Add(14)
				return s
			}(),
			compare: func() *Set[int] {
				s := NewSet[int]()
				s.Add(14)
				s.Add(15)
				return s
			}(),
			want: false,
		},
		{
			name: "length > 1, same elements",
			initial: func() *Set[int] {
				s := NewSet[int]()
				s.Add(14)
				s.Add(15)
				s.Add(16)
				return s
			}(),
			compare: func() *Set[int] {
				s := NewSet[int]()
				s.Add(14)
				s.Add(15)
				s.Add(16)
				return s
			}(),
			want: true,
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
}

func TestSetForEach(t *testing.T) {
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
			s := NewSetOf(tc.elems...)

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
}

func TestSetSize(t *testing.T) {
	tests := []struct {
		name     string
		set      *Set[int]
		wantSize uint
	}{
		{
			name:     "empty",
			set:      NewSet[int](),
			wantSize: 0,
		},
		{
			name:     "singleton",
			set:      NewSetOf(1),
			wantSize: 1,
		},
		{
			name:     "multiple",
			set:      NewSetOf(1, 4, 6),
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
}
