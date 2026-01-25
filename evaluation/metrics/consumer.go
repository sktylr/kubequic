package metrics

import (
	"time"

	"github.com/sktylr/kubequic/evaluation/scenario"
)

// SampleConsumer defines an interface for consuming samples.
type SampleConsumer[V any] interface {
	// Allocate can be used to pre-allocate slices to avoid re-sizing. It is
	// invoked before the samples are processed and is called with the total
	// number of samples.
	Allocate(size int)
	// On2xx is called whenever the sample has a response status code between
	// 200 and 299.
	On2xx(scenario.Sample)
	// Metrics computes the metrics from the consumer.
	Metrics(scenario.Scenario) V
}

// DurationOrError is a structure that contains either a [time.Duration] or an
// [error]. It is used when calculation of certain metrics (e.g. P99) may
// produce errors.
type DurationOrError struct {
	duration time.Duration
	err      error
}

func (de DurationOrError) String() string {
	if de.err != nil {
		return de.err.Error()
	}
	return de.duration.String()
}
