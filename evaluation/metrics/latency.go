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

func (c *latencyConsumer) Metrics(_ scenario.Scenario) Latencies {
	slices.Sort(c.Latencies)
	p50, _ := Percentile50(c.Latencies)
	p90, _ := Percentile90(c.Latencies)
	p95, _ := Percentile95(c.Latencies)
	p99, _ := Percentile99(c.Latencies)
	p999, _ := Percentile999(c.Latencies)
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
