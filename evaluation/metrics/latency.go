package metrics

import (
	"slices"
	"time"

	"github.com/sktylr/kubequic/evaluation/scenario"
)

type Latencies struct {
	Mean time.Duration
	P50  DurationOrError
	P90  DurationOrError
	P95  DurationOrError
	P99  DurationOrError
	P999 DurationOrError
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
	l := Latencies{
		Mean: meanDuration(c.Latencies),
		Max:  c.Latencies[len(c.Latencies)-1],
	}
	l.P50.duration, l.P50.err = nthPercentile(c.Latencies, p50)
	l.P90.duration, l.P90.err = nthPercentile(c.Latencies, p90)
	l.P95.duration, l.P95.err = nthPercentile(c.Latencies, p95)
	l.P99.duration, l.P99.err = nthPercentile(c.Latencies, p99)
	l.P999.duration, l.P999.err = nthPercentile(c.Latencies, p999)
	return l
}
