package metrics

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sktylr/kubequic/evaluation/scenario"
)

type QueueHealth struct {
	Delay            QueueDelay
	ArrivalSkew      QueueArrivalSkew
	ConcurrentHealth QueueConcurrentHealth
	// GrowthRatio is a measure of how queue delay is growing over time. In a
	// healthy system, we expect delays to be relatively evenly distributed,
	// whereas a degraded system may have shorter delays at the beginning and
	// longer delays at the end.
	GrowthRatio float64

	sc *scenario.Scenario
}

type QueueDelay queueTimeHealth

type QueueArrivalSkew queueTimeHealth

type QueueConcurrentHealth struct {
	MaxWorkersActive int
	PinnedRatio      float64
}

type queueTimeHealth struct {
	Mean time.Duration
	P95  DurationOrError
	P99  DurationOrError
	Max  time.Duration
}

type queueEvent struct {
	T time.Time
	// Delta indicates whether the number of workers increases or decreases
	// with this event - i.e. a delta of +1 indicates that a new worker joined,
	// a delta of -1 indicates that a worker exited.
	Delta int
}

type timedDelay struct {
	T     time.Time
	Delay time.Duration
}

type queueHealthConsumer struct {
	Events       []queueEvent
	Delays       []time.Duration
	TimedDelays  []timedDelay
	ArrivalSkews []time.Duration
	FirstArrival time.Time
	LastArrival  time.Time
}

func NewQueueHealthConsumer() SampleConsumer[QueueHealth] {
	return &queueHealthConsumer{}
}

func (c *queueHealthConsumer) Allocate(size int) {
	c.Events = make([]queueEvent, 0, 2*size)
	c.Delays = make([]time.Duration, 0, size)
	c.TimedDelays = make([]timedDelay, 0, size)
	c.ArrivalSkews = make([]time.Duration, 0, size)
}

func (c *queueHealthConsumer) On2xx(s scenario.Sample) {
	d := s.Start.Sub(s.Scheduled)
	c.Delays = append(c.Delays, d)
	c.ArrivalSkews = append(c.ArrivalSkews, s.FirstWrite.Sub(s.Scheduled))
	c.Events = append(c.Events,
		queueEvent{T: s.Start, Delta: +1},
		queueEvent{T: s.End, Delta: -1},
	)
	c.TimedDelays = append(c.TimedDelays, timedDelay{
		T:     s.Scheduled,
		Delay: d,
	})
	if c.FirstArrival.IsZero() || s.FirstWrite.Before(c.FirstArrival) {
		c.FirstArrival = s.FirstWrite
	}
	if s.FirstWrite.After(c.LastArrival) {
		c.LastArrival = s.FirstWrite
	}
}

func (c *queueHealthConsumer) Metrics(s *scenario.Scenario) QueueHealth {
	slices.SortFunc(c.Events, func(a, b queueEvent) int { return a.T.Compare(b.T) })
	slices.Sort(c.Delays)
	slices.Sort(c.ArrivalSkews)
	return QueueHealth{
		Delay:            c.CalculateQueueDelay(),
		ArrivalSkew:      c.CalculateArrivalSkews(),
		ConcurrentHealth: c.CalculateConcurrentUsage(s),
		GrowthRatio:      c.CalculateGrowthRatio(),
		sc:               s,
	}
}

func (c *queueHealthConsumer) CalculateQueueDelay() QueueDelay {
	qd := QueueDelay{
		Mean: meanDuration(c.Delays),
		Max:  c.Delays[len(c.Delays)-1],
	}
	qd.P95.duration, qd.P95.err = nthPercentile(c.Delays, p95)
	qd.P99.duration, qd.P99.err = nthPercentile(c.Delays, p99)
	return qd
}

func (c *queueHealthConsumer) CalculateArrivalSkews() QueueArrivalSkew {
	qas := QueueArrivalSkew{
		Mean: meanDuration(c.ArrivalSkews),
		Max:  c.ArrivalSkews[len(c.ArrivalSkews)-1],
	}
	qas.P95.duration, qas.P95.err = nthPercentile(c.ArrivalSkews, p95)
	qas.P99.duration, qas.P99.err = nthPercentile(c.ArrivalSkews, p99)
	return qas
}

func (c *queueHealthConsumer) CalculateConcurrentUsage(s *scenario.Scenario) QueueConcurrentHealth {
	h := QueueConcurrentHealth{}
	var pinnedDuration time.Duration
	active := 0
	var lastTime time.Time

	for _, e := range c.Events {
		if !lastTime.IsZero() && active == s.ConcurrentWorkers {
			pinnedDuration += e.T.Sub(lastTime)
		}
		active += e.Delta
		h.MaxWorkersActive = max(active, h.MaxWorkersActive)
		lastTime = e.T
	}

	runDuration := c.LastArrival.Sub(c.FirstArrival)
	h.PinnedRatio = float64(pinnedDuration) / float64(runDuration)

	return h
}

func (c *queueHealthConsumer) CalculateGrowthRatio() float64 {
	slices.SortFunc(c.TimedDelays, func(a, b timedDelay) int { return a.T.Compare(b.T) })
	n := len(c.TimedDelays)
	earlyDelays := c.TimedDelays[:n/4]
	lateDelays := c.TimedDelays[3*n/4:]
	return float64(meanTimedDelay(lateDelays)) / float64(meanTimedDelay(earlyDelays)+1)
}

func (qh QueueHealth) String() string {
	var sb strings.Builder
	sb.WriteString("Queue Health:\n")

	sb.WriteString("  - Delay:\n")
	fmt.Fprintf(&sb, "    - Mean: %s\n", qh.Delay.Mean.String())
	fmt.Fprintf(&sb, "    - P95: %s\n", qh.Delay.P95.String())
	fmt.Fprintf(&sb, "    - P99: %s\n", qh.Delay.P99.String())
	fmt.Fprintf(&sb, "    - Max: %s\n", qh.Delay.Max.String())

	sb.WriteString("\n  - Arrival Skew:\n")
	fmt.Fprintf(&sb, "    - Mean: %s\n", qh.ArrivalSkew.Mean.String())
	fmt.Fprintf(&sb, "    - P95: %s\n", qh.ArrivalSkew.P95.String())
	fmt.Fprintf(&sb, "    - P99: %s\n", qh.ArrivalSkew.P99.String())
	fmt.Fprintf(&sb, "    - Max: %s\n", qh.ArrivalSkew.Max.String())

	sb.WriteString("\n  - Concurrency:\n")
	fmt.Fprintf(&sb, "    - Max workers active: %d / %d\n", qh.ConcurrentHealth.MaxWorkersActive, qh.sc.ConcurrentWorkers)
	fmt.Fprintf(&sb, "    - Time pinned at worker limit: %.2f%%\n", 100*qh.ConcurrentHealth.PinnedRatio)

	sb.WriteString("\n  - Growth:\n")
	fmt.Fprintf(&sb, "    - Ratio (late/early): %.2f\n", qh.GrowthRatio)

	return sb.String()
}

func meanDuration(ds []time.Duration) time.Duration {
	var sum time.Duration
	for _, d := range ds {
		sum += d
	}
	return sum / time.Duration(len(ds))
}

func meanTimedDelay(tds []timedDelay) time.Duration {
	var sum time.Duration
	for _, td := range tds {
		sum += td.Delay
	}
	return sum / time.Duration(len(tds))
}
