package maps

import "testing"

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
