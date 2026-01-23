package metrics

import "time"

// AverageRPS calculates the sustained requests-per-second metric.
func AverageRPS(n int, d time.Duration) float64 {
	return float64(n) / d.Seconds()
}

// PeakRPS returns the highest requests initiated during a single second.
func PeakRPS(times []time.Time) int {
	bucket := make(map[int64]int)
	for _, t := range times {
		sec := t.Unix()
		bucket[sec]++
	}
	best := 0
	for _, count := range bucket {
		best = max(best, count)
	}
	return best
}
