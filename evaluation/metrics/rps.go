package metrics

import (
	"fmt"
	"strings"
	"time"

	"github.com/sktylr/kubequic/evaluation/scenario"
)

type RequestsPerSecond struct {
	Average float64
	Peak    int
}

type rpsConsumer struct {
	RequestStarts []time.Time
}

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

func NewRPSConsumer() SampleConsumer[RequestsPerSecond] {
	return &rpsConsumer{}
}

func (c *rpsConsumer) Allocate(size int) {
	c.RequestStarts = make([]time.Time, 0, size)
}

func (c *rpsConsumer) On2xx(s scenario.Sample) {
	c.RequestStarts = append(c.RequestStarts, s.FirstWrite)
}

func (c *rpsConsumer) Metrics(sc *scenario.Scenario) RequestsPerSecond {
	return RequestsPerSecond{
		Average: AverageRPS(len(c.RequestStarts), sc.Duration),
		Peak:    PeakRPS(c.RequestStarts),
	}
}

func (rps RequestsPerSecond) String() string {
	var sb strings.Builder
	sb.WriteString("  - Requests per second:\n")
	fmt.Fprintf(&sb, "    - Mean: %.3f\n", rps.Average)
	fmt.Fprintf(&sb, "    - Peak: %d\n", rps.Peak)
	return sb.String()
}
