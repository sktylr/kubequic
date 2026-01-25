package metrics

import (
	"errors"
	"fmt"
	"math"
	"time"
)

var ErrSampleSizeTooSmall = errors.New("metrics: sample size is too small for percentile")

var (
	p50  = 0.50
	p90  = 0.90
	p95  = 0.95
	p99  = 0.99
	p999 = 0.999
)

// percentileSamples defines the minimum number of samples needed for a given
// percentile to be of statistical relevance.
var percentileSamples = map[float64]int{
	p50:  20,
	p90:  50,
	p95:  100,
	p99:  1_000,
	p999: 10_000,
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

func (de DurationOrError) GreaterThan(other time.Duration) bool {
	return de.err != nil && de.duration > other
}

// nthPercentile calculates the value in the nth percentile of the given slice.
// The input slice is assumed to be sorted, and the function will return an
// error if the slice does not contain enough elements for the requested
// percentile.
func nthPercentile[V comparable](elems []V, n float64) (V, error) {
	total := len(elems)
	if total < percentileSamples[n] {
		var v V
		return v, fmt.Errorf("%w: p=%.3f, sample=%d", ErrSampleSizeTooSmall, n*100.0, total)
	}

	i := int(math.Ceil(n*float64(total))) - 1
	return elems[i], nil
}
