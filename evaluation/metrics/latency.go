package metrics

import (
	"slices"
	"time"

	"github.com/sktylr/kubequic/evaluation/scenario"
)

type Latencies struct {
	Mean time.Duration
	P50  time.Duration
	P90  time.Duration
	P95  time.Duration
	P99  time.Duration
	P999 time.Duration
	Max  time.Duration
}

type latencyConsumer struct {
	Latencies []time.Duration
}

func NewLatencyConsumer() SampleConsumer[Latencies] {
	return &latencyConsumer{}
}

func (c *latencyConsumer) Allocate(size int) {
	c.Latencies = make([]time.Duration, 0, size)
}

func (c *latencyConsumer) On2xx(s scenario.Sample) {
	c.Latencies = append(c.Latencies, s.End.Sub(s.FirstWrite))
}

func (c *latencyConsumer) Metrics(_ *scenario.Scenario) Latencies {
	slices.Sort(c.Latencies)
	p50, _ := nthPercentile(c.Latencies, p50)
	p90, _ := nthPercentile(c.Latencies, p90)
	p95, _ := nthPercentile(c.Latencies, p95)
	p99, _ := nthPercentile(c.Latencies, p99)
	p999, _ := nthPercentile(c.Latencies, p999)
	return Latencies{
		Mean: meanDuration(c.Latencies),
		P50:  p50,
		P90:  p90,
		P95:  p95,
		P99:  p99,
		P999: p999,
		Max:  c.Latencies[len(c.Latencies)-1],
	}
}
