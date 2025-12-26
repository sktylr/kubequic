package maps

import (
	"testing"

	"github.com/sktylr/kubequic/internal/sets"
)

func TestReadonlyGet(t *testing.T) {
	tests := []struct {
		name    string
		in      map[string]string
		key     string
		wantOk  bool
		wantVal string
	}{
		{
			name:   "empty map",
			in:     map[string]string{},
			key:    "foo",
			wantOk: false,
		},
		{
			name: "singleton map, present",
			in: map[string]string{
				"foo": "bar",
			},
			key:     "foo",
			wantOk:  true,
			wantVal: "bar",
		},
		{
			name: "singleton map, not present",
			in: map[string]string{
				"foo": "bar",
			},
			key:    "baz",
			wantOk: false,
		},
		{
			name: "multi-value map, present",
			in: map[string]string{
				"foo": "bar",
				"baz": "qux",
			},
			key:     "baz",
			wantOk:  true,
			wantVal: "qux",
		},
		{
			name: "multi-value map, not present",
			in: map[string]string{
				"foo": "bar",
				"baz": "qux",
			},
			key:    "corge",
			wantOk: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := NewReadonlyMap(tc.in)

			val, ok := m.Get(tc.key)

			if ok != tc.wantOk {
				t.Fatalf(`Get(%s) found = %t, wanted %t`, tc.key, ok, tc.wantOk)
			}
			if val != tc.wantVal {
				t.Errorf(`Get(%s) = %s, wanted %s`, tc.key, val, tc.wantVal)
			}
		})
	}
}

func TestReadonlyMapForEach(t *testing.T) {
	tests := []struct {
		name    string
		initial map[int]string
	}{
		{
			name:    "empty map",
			initial: map[int]string{},
		},
		{
			name:    "single element",
			initial: map[int]string{1: "one"},
		},
		{
			name: "multiple elements",
			initial: map[int]string{
				1: "one",
				2: "two",
				3: "three",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := NewReadonlyMap(tc.initial)

			visited := make(map[int]string)
			m.ForEach(func(k int, v string) {
				if _, exists := visited[k]; exists {
					t.Fatalf("key %v visited more than once", k)
				}
				visited[k] = v
			})

			if len(visited) != len(tc.initial) {
				t.Errorf("wanted to visit %d elements, visited %d instead", len(tc.initial), len(visited))
			}

			for k, v := range tc.initial {
				got, ok := visited[k]
				if !ok {
					t.Errorf("key %v was not visited", k)
				} else if got != v {
					t.Errorf("for key %v: expected value %q, got %q", k, v, got)
				}
			}
		})
	}
}

func TestReadonlySize(t *testing.T) {
	tests := []struct {
		name string
		m    *ReadonlyMap[string, int]
		want uint
	}{
		{
			name: "empty map",
			m:    NewReadonlyMap(map[string]int{}),
			want: 0,
		},
		{
			name: "singleton map",
			m: NewReadonlyMap(map[string]int{
				"key": 0,
			}),
			want: 1,
		},
		{
			name: "multiple elements",
			m: NewReadonlyMap(map[string]int{
				"key1": 1,
				"key2": 2,
				"key3": 3,
				"key4": 4,
			}),
			want: 4,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.m.Size() != tc.want {
				t.Errorf(`Size() = %d, wanted %d`, tc.m.Size(), tc.want)
			}
		})
	}
}

func TestReadonlyKeys(t *testing.T) {
	tests := []struct {
		name string
		in   map[string]string
		want sets.Set[string]
	}{
		{
			name: "empty",
			in:   map[string]string{},
			want: sets.NewSimpleSet[string](),
		},
		{
			name: "single element",
			in: map[string]string{
				"key": "value",
			},
			want: sets.NewSimpleSetOf("key"),
		},
		{
			name: "duplicate insertions",
			in: func() map[string]string {
				m := make(map[string]string, 2)
				m["key1"] = "value1"
				m["key2"] = "value2"
				m["key1"] = "value1"
				return m
			}(),
			want: sets.NewSimpleSetOf("key1", "key2"),
		},
		{
			name: "multiple elements",
			in: map[string]string{
				"k1": "v1",
				"k2": "v2",
				"k3": "k4",
			},
			want: sets.NewSimpleSetOf("k1", "k2", "k3"),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			m := NewReadonlyMap(tc.in)

			keys := m.Keys()

			if !sets.Equal(tc.want, keys) {
				t.Fatalf(`keys = %+v, wanted %+v`, keys, tc.want)
			}
		})
	}
}
