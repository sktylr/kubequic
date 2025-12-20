package sets

import (
	"sync"
	"testing"
)

func TestSetConcurrency(t *testing.T) {
	s := NewConcurrentSet[int]()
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
